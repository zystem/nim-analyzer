## Output: text for a person, SARIF 2.1.0 for code scanning, JUnit XML for CI.

import std/[json, os, strutils, xmltree]
import findings

const
  toolName* = "nim-analyzer"
  toolVersion* = "0.1.0"
  toolUri = "https://github.com/zystem/nim-analyzer"

proc relPath(file, root: string): string =
  if root.len > 0 and file.startsWith(root & "/"):
    file.relativePath(root)
  else:
    file

proc utf8Len(s: string; i: int): int =
  ## Length of the well-formed UTF-8 sequence at `i`, or 0 (also for an
  ## overlong form, a surrogate and anything above U+10FFFF).
  let b = s[i].ord
  var n, lo, hi: int
  case b
  of 0xC2 .. 0xDF: (n, lo, hi) = (2, 0x80, 0xBF)
  of 0xE0: (n, lo, hi) = (3, 0xA0, 0xBF)
  of 0xED: (n, lo, hi) = (3, 0x80, 0x9F)
  of 0xE1 .. 0xEC, 0xEE, 0xEF: (n, lo, hi) = (3, 0x80, 0xBF)
  of 0xF0: (n, lo, hi) = (4, 0x90, 0xBF)
  of 0xF1 .. 0xF3: (n, lo, hi) = (4, 0x80, 0xBF)
  of 0xF4: (n, lo, hi) = (4, 0x80, 0x8F)
  else: return 0
  if i + n > s.len: return 0
  if s[i + 1].ord notin lo .. hi: return 0
  for k in i + 2 ..< i + n:
    if s[k].ord notin 0x80 .. 0xBF: return 0
  n

proc escapeText*(s: string): string =
  ## A file name or a message made safe for a terminal and for XML 1.0:
  ## control characters (C0, DEL, C1), bytes that are not UTF-8 and the bidi
  ## controls that reorder what a reader sees are written as `\xHH` or
  ## `\u{HHHH}`; a backslash as `\\`. Printable UTF-8 is kept.
  var i = 0
  while i < s.len:
    let b = s[i].ord
    if b == ord('\\'):
      result.add "\\\\"
      inc i
    elif b < 0x20 or b == 0x7F:
      result.add "\\x" & toHex(b, 2)
      inc i
    elif b < 0x80:
      result.add s[i]
      inc i
    else:
      let n = utf8Len(s, i)
      if n == 0:
        result.add "\\x" & toHex(b, 2)
        inc i
        continue
      var cp = b and (0xFF shr (n + 1))
      for k in i + 1 ..< i + n: cp = (cp shl 6) or (s[k].ord and 0x3F)
      if cp in 0x80 .. 0x9F or cp in 0x202A .. 0x202E or cp in 0x2066 .. 0x2069 or
          cp in [0x200E, 0x200F, 0x061C, 0xFFFE, 0xFFFF]:
        result.add "\\u{" & toHex(cp, 4) & "}"
      else:
        result.add s[i ..< i + n]
      inc i, n

proc text*(fs: seq[Finding]; root: string): string =
  for f in fs:
    let r = rules[f.rule]
    result.add "$1:$2:$3: $4: [$5 $6] $7\n" % [escapeText(relPath(f.file, root)),
      $f.line, $f.col, $f.level, $f.rule, r.name, escapeText(f.message)]

proc sarif*(fs: seq[Finding]; root: string): JsonNode =
  var rs = newJArray()
  for r in rules:
    rs.add %*{
      "id": $r.id, "name": r.name,
      "shortDescription": {"text": r.short},
      "help": {"text": r.help},
      "defaultConfiguration": {"level": $r.level}}
  var results = newJArray()
  for f in fs:
    let inRoot = root.len > 0 and f.file.startsWith(root & "/")
    var art = %*{"uri": relPath(f.file, root)}
    if inRoot: art["uriBaseId"] = %"SRCROOT"
    results.add %*{
      "ruleId": $f.rule, "ruleIndex": ord(f.rule), "level": $f.level,
      "message": {"text": f.message},
      "locations": [{"physicalLocation": {
        "artifactLocation": art,
        "region": {"startLine": f.line, "startColumn": f.col}}}]}
  var run = %*{
    "tool": {"driver": {"name": toolName, "version": toolVersion,
                        "informationUri": toolUri, "rules": rs}},
    "results": results}
  if root.len > 0:
    run["originalUriBaseIds"] = %*{"SRCROOT": {"uri": "file://" & root & "/"}}
  %*{"version": "2.1.0",
     "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
     "runs": [run]}

proc junit*(fs: seq[Finding]; root: string; failLevel: Level;
            compileErrors: int): string =
  ## One test case for each rule (a failure when it has findings at or above
  ## `failLevel`) and one for the compilation itself (an error when the
  ## compiler reported errors: the analysis is then incomplete).
  var failures = 0
  var errors = 0
  var cases: seq[XmlNode]
  let comp = newElement("testcase")
  comp.attrs = {"classname": toolName, "name": "compile"}.toXmlAttributes
  if compileErrors > 0:
    inc errors
    let e = newElement("error")
    e.attrs = {"message": $compileErrors & " compiler error(s); analysis incomplete"}.toXmlAttributes
    comp.add e
  cases.add comp
  for r in rules:
    let tc = newElement("testcase")
    tc.attrs = {"classname": toolName & "." & $r.id, "name": r.name}.toXmlAttributes
    var hits: seq[Finding]
    for f in fs:
      if f.rule == r.id: hits.add f
    var failing = 0
    for f in hits:
      if f.level >= failLevel: inc failing
    let props = newElement("properties")
    for (k, v) in [("findings", $hits.len), ("failing", $failing)]:
      let p = newElement("property")
      p.attrs = {"name": k, "value": v}.toXmlAttributes
      props.add p
    tc.add props
    if failing > 0:
      inc failures
      let fl = newElement("failure")
      fl.attrs = {"message": $failing & " finding(s)", "type": $r.level}.toXmlAttributes
      fl.add newText(text(hits, root))
      tc.add fl
    elif hits.len > 0:
      let so = newElement("system-out")
      so.add newText(text(hits, root))
      tc.add so
    cases.add tc
  let suite = newElement("testsuite")
  suite.attrs = {"name": toolName, "tests": $cases.len, "failures": $failures,
                 "errors": $errors, "skipped": "0"}.toXmlAttributes
  for c in cases: suite.add c
  let top = newElement("testsuites")
  top.add suite
  xmlHeader & $top & "\n"
