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

proc text*(fs: seq[Finding]; root: string): string =
  for f in fs:
    let r = rules[f.rule]
    result.add "$1:$2:$3: $4: [$5 $6] $7\n" % [relPath(f.file, root), $f.line,
      $f.col, $f.level, $f.rule, r.name, f.message]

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
