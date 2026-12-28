## Runs the built analyser on the fixtures and checks its SARIF and JUnit
## output with parsers. A line "# expect: NA001" in a fixture means exactly one
## finding of that rule on that line; no other finding is allowed.

import std/[compilesettings, json, os, osproc, sets, streams, strtabs, strutils,
  syncio, tables, unittest, xmlparser, xmltree]

const
  here = currentSourcePath.parentDir
  fixtures = here / "fixtures"
  outDir = here.parentDir / "build" / "test-results"
  # The analyser's own output on the fixtures holds failures on purpose
  # (bad.nim); it goes to a sub-folder, so that a check of *.xml in outDir
  # reads only this program's results.
  fixtureOut = outDir / "fixtures"

# The binary under test; tools/coverage.py points it at an instrumented build.
let bin = getEnv("NIM_ANALYZER_BIN", here.parentDir / "build" / "nim-analyzer")

createDir(fixtureOut)
let junitOut = newJUnitOutputFormatter(newFileStream(outDir / "tanalyzer.xml", fmWrite))
addOutputFormatter(junitOut)
addOutputFormatter(newConsoleOutputFormatter())

proc runWith(exe: string; args: openArray[string]): (string, int) =
  let p = startProcess(exe, workingDir = here, args = args,
                       options = {poStdErrToStdOut})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  (output, code)

proc run(args: openArray[string]): (string, int) = runWith(bin, args)

proc markers(fixture: string): seq[(string, string)] =
  ## ("NA001@7", level) for each marker; the level is "" unless the marker
  ## names one (`NA006/note`).
  var n = 0
  for line in lines(fixture):
    inc n
    let i = line.find("# expect: ")
    if i >= 0:
      for word in line[i + "# expect: ".len .. ^1].split({',', ' '}):
        let parts = word.split('/')
        let id = parts[0]
        if id.len == 5 and id.startsWith("NA") and id[2..4].allCharsInSet(Digits):
          result.add (id & "@" & $n, if parts.len > 1: parts[1] else: "")

proc expected(fixture: string): HashSet[string] =
  ## "NA001@7" for each marker.
  for (k, _) in markers(fixture): result.incl k

proc sarifLevels(file: string): Table[string, string] =
  ## "NA001@7" -> the SARIF level of that result.
  let j = parseFile(file)
  for r in j["runs"][0]["results"]:
    let region = r["locations"][0]["physicalLocation"]["region"]
    result[r["ruleId"].getStr & "@" & $region["startLine"].getInt] = r["level"].getStr

proc sarifFindings(file: string): HashSet[string] =
  let j = parseFile(file)
  for r in j["runs"][0]["results"]:
    let region = r["locations"][0]["physicalLocation"]["region"]
    result.incl r["ruleId"].getStr & "@" & $region["startLine"].getInt

proc analyse(name: string): tuple[code: int, sarif, junit: string] =
  let sarif = fixtureOut / name & ".sarif"
  let junit = fixtureOut / name & ".junit.xml"
  removeFile(sarif)
  removeFile(junit)
  let (output, code) = run(["--sarif:" & sarif, "--junit:" & junit,
                            "--format:text", "fixtures" / name & ".nim"])
  checkpoint output
  (code, sarif, junit)

proc junitCases(file: string): seq[XmlNode] =
  let x = loadXml(file)
  doAssert x.tag == "testsuites"
  for suite in x.findAll("testsuite"):
    for tc in suite.findAll("testcase"):
      result.add tc

suite "fixtures":
  test "bad.nim: every marked finding and nothing else":
    let r = analyse("bad")
    check r.code == 1
    check fileExists(r.sarif)
    check fileExists(r.junit)
    let want = expected(fixtures / "bad.nim")
    let got = sarifFindings(r.sarif)
    check want.len == 83
    for x in want - got: checkpoint "missing: " & x
    for x in got - want: checkpoint "unexpected: " & x
    check got == want

  test "bad.nim: the levels that markers name":
    let r = analyse("bad")
    let levels = sarifLevels(r.sarif)
    var named = 0
    for (k, level) in markers(fixtures / "bad.nim"):
      if level.len > 0:
        inc named
        checkpoint k & " wants " & level & ", got " & levels.getOrDefault(k)
        check levels.getOrDefault(k) == level
    # every NA006 marker names its level: from the command line or the
    # environment a note, from anywhere else a warning
    var na006 = 0
    for (k, level) in markers(fixtures / "bad.nim"):
      if k.startsWith("NA006@"):
        inc na006
        check level in ["note", "warning"]
    check na006 == 6
    check named == na006

  test "bad.nim: JUnit has a failing case for each rule with findings":
    let r = analyse("bad")
    var failing: HashSet[string]
    var compileOk = false
    for tc in junitCases(r.junit):
      if tc.attr("name") == "compile":
        compileOk = tc.child("error") == nil
      elif tc.child("failure") != nil:
        failing.incl tc.attr("classname").split('.')[^1]
    check compileOk
    # NA010 is a note: below the default --fail-level (warning).
    check failing == toHashSet(["NA001", "NA002", "NA003", "NA004", "NA005",
                                "NA006", "NA007", "NA008", "NA009", "NA011",
                                "NA012", "NA013", "NA014"])

  test "good.nim: no finding, exit 0":
    let r = analyse("good")
    check r.code == 0
    check sarifFindings(r.sarif).len == 0
    var failures = 0
    for tc in junitCases(r.junit):
      if tc.child("failure") != nil or tc.child("error") != nil: inc failures
    check failures == 0

  test "broken.nim: a compile error is exit 2 and a JUnit error":
    let r = analyse("broken")
    check r.code == 2
    var compileError = false
    for tc in junitCases(r.junit):
      if tc.attr("name") == "compile": compileError = tc.child("error") != nil
    check compileError

suite "command line":
  test "--fail-level:error ignores warnings":
    let (_, code) = run(["--fail-level:error", "fixtures/good.nim"])
    check code == 0
    let (_, code2) = run(["--fail-level:error", "fixtures/bad.nim"])
    check code2 == 1  # bad.nim has NA003 and NA005 (errors)

  test "a usage error is exit 2":
    let (_, code) = run(["--format:xml", "fixtures/good.nim"])
    check code == 2
    let (_, code2) = run(["fixtures/does-not-exist.nim"])
    check code2 == 2

  test "--sarif and --junit create their folder":
    let dir = fixtureOut / "new" / "deeper"
    removeDir(fixtureOut / "new")
    let (_, code) = run(["--sarif:" & dir / "g.sarif", "--junit:" & dir / "g.xml",
                         "fixtures/good.nim"])
    check code == 0
    check fileExists(dir / "g.sarif")
    check fileExists(dir / "g.xml")

  test "an output file that cannot be written is exit 2":
    # a regular file where a folder is needed
    writeFile(fixtureOut / "plain", "")
    let (_, code) = run(["--junit:" & fixtureOut / "plain" / "x.xml", "fixtures/good.nim"])
    check code == 2

  test "a temporary folder that cannot be made is exit 2":
    # TMPDIR names a regular file: createTempDir fails
    writeFile(fixtureOut / "notadir", "")
    let p = startProcess(bin, workingDir = here, args = ["fixtures/good.nim"],
                         env = newStringTable({"TMPDIR": fixtureOut / "notadir",
                                               "PATH": getEnv("PATH"),
                                               "HOME": getEnv("HOME")}),
                         options = {poStdErrToStdOut})
    let output = p.outputStream.readAll()
    let code = p.waitForExit()
    p.close()
    checkpoint output
    check code == 2
    check "cannot create a temporary folder" in output

  test "--list-rules names every rule":
    let (output, code) = run(["--list-rules"])
    check code == 0
    for i in 1 .. 14:
      check ("NA" & align($i, 3, '0')) in output

suite "toolchain":
  # A toolchain of another Nim version: lib/system.nim, bin/nim, and the
  # version in lib/system/compilation.nim.
  proc fakeToolchain(dir: string) =
    removeDir(dir)
    createDir(dir / "lib" / "system")
    createDir(dir / "bin")
    writeFile(dir / "lib" / "system.nim", "")
    writeFile(dir / "bin" / "nim", "")
    writeFile(dir / "lib" / "system" / "compilation.nim",
              "const\n  NimMajor* {.intdefine.}: int = 2\n" &
              "  NimMinor* {.intdefine.}: int = 4\n  NimPatch* {.intdefine.}: int = 99\n")

  const builtWith = $NimMajor & "." & $NimMinor & "." & $NimPatch

  test "--nim-prefix with the toolchain of the build works":
    let (output, code) = run(["--nim-prefix:" & querySetting(libPath).parentDir,
                              "fixtures/good.nim"])
    checkpoint output
    check code == 0

  test "--nim-prefix with no toolchain in it is exit 2":
    let (output, code) = run(["--nim-prefix:" & fixtureOut / "no-toolchain",
                              "fixtures/good.nim"])
    checkpoint output
    check code == 2
    check "holds no Nim toolchain" in output

  test "a toolchain of another Nim version is exit 2":
    let fake = fixtureOut / "fake-toolchain"
    fakeToolchain(fake)
    let (output, code) = run(["--nim-prefix:" & fake, "fixtures/good.nim"])
    checkpoint output
    check code == 2
    check ("is Nim 2.4.99; this build of nim-analyzer needs Nim " & builtWith) in output

  test "lib/nim beside the program comes before the folder of the build":
    # the program in app/bin, a toolchain of another version in app/lib/nim:
    # it is taken (and refused), though the build's toolchain exists
    let app = fixtureOut / "app"
    removeDir(app)
    createDir(app / "bin")
    copyFileWithPermissions(bin, app / "bin" / "nim-analyzer")
    fakeToolchain(app / "lib" / "nim")
    let (output, code) = runWith(app / "bin" / "nim-analyzer", ["fixtures/good.nim"])
    checkpoint output
    check code == 2
    check (app / "lib" / "nim" & " is Nim 2.4.99") in output
    removeDir(app)

suite "output":
  test "control characters in a path are escaped in text and JUnit":
    # ESC sequences that clear a line and set the title, BEL, a raw 0x9B (CSI
    # on 8-bit terminals), U+0085 and U+202E (right-to-left override) in UTF-8,
    # a backslash; SARIF keeps the path exact (std/json escapes it).
    let evil = "esc\e[2K\e]0;t\a\x9B\xC2\x85\xE2\x80\xAE\\x"
    let dir = fixtureOut / evil
    removeDir(dir)
    createDir(dir)
    writeFile(dir / "m.nim", "import std/os\ndiscard execShellCmd(\"ls\")\n")
    let sarif = fixtureOut / "escape.sarif"
    let junit = fixtureOut / "escape.junit.xml"
    let (output, code) = run(["--root:" & fixtureOut, "--sarif:" & sarif,
                              "--junit:" & junit, dir / "m.nim"])
    checkpoint output
    check code == 1
    var raw = 0
    for ch in output:
      if (ch < ' ' and ch != '\n') or ch == '\x7F' or ch == '\x9B': inc raw
    check raw == 0
    check "\xE2\x80\xAE" notin output   # U+202E
    check "\xC2\x85" notin output        # U+0085
    check r"esc\x1B[2K\x1B]0;t\x07\x9B\u{0085}\u{202E}\\x/m.nim:2:" in output
    # JUnit embeds the text: it must still be well-formed XML.
    var embedded = ""
    for tc in junitCases(junit):
      if tc.attr("classname").endsWith("NA001"):
        embedded = tc.child("failure").innerText
    check r"\x1B[2K" in embedded
    let uri = parseFile(sarif)["runs"][0]["results"][0]["locations"][0][
      "physicalLocation"]["artifactLocation"]["uri"].getStr
    check uri == evil / "m.nim"
    removeDir(dir)

suite "docs":
  test "docs/rules.md has a section for every rule":
    let (output, code) = run(["--list-rules"])
    check code == 0
    let page = readFile(here.parentDir / "docs" / "rules.md")
    for line in output.splitLines:
      let w = line.splitWhitespace
      if w.len < 2: continue
      # "## NA001 shell-exec"
      check ("## " & w[0] & " " & w[1]) in page

junitOut.close()
