## nim-analyzer: a static analyser for Nim that runs the Nim compiler's own
## front end (parse, semantic check) and checks the typed AST.

import std/[algorithm, compilesettings, exitprocs, json, os, osproc, parseopt, streams,
  strutils, syncio, tempfiles]
import compiler/[ast, cmdlinehelper, commands, condsyms, idents, lineinfos,
  modulegraphs, options, pathutils, pipelines]
import nim_analyzer/[checks, findings, report]

const usage = """nim-analyzer """ & toolVersion & """ - static analysis of Nim code

Usage:
  nim-analyzer [options] [compiler options] PROJECT.nim

Options:
  --format:text|sarif   what to print on standard output (default: text)
  --sarif:FILE          also write SARIF 2.1.0 to FILE
  --junit:FILE          also write JUnit XML to FILE
  --fail-level:LEVEL    note, warning or error: the lowest level of a finding
                        that makes the exit code 1 (default: warning)
  --root:DIR            paths in the output are relative to DIR (default: the
                        current folder)
  --include-dir:DIR     analyse files under DIR too (default: only the folder
                        of PROJECT.nim and below); may be repeated
  --nim-prefix:DIR      the Nim toolchain to check the code with: DIR holds
                        bin/nim, lib/ and config/ (default: DIR/../lib/nim
                        next to this program, then the folder set when it
                        was built); it must be the Nim version it was built
                        with
  --list-rules          print the rules and exit
  --version             print the version and exit
  -h, --help            print this help and exit

Any other option is a Nim compiler option (-d:X, --path:DIR, ...) and is used
to compile the project, as `nim check` would.

Exit code: 0 no finding at or above --fail-level; 1 such findings;
2 usage error or the project does not compile (the analysis is incomplete);
3 internal error of the analyser.
"""

type Opts = object
  format: string
  sarifFile, junitFile, root: string
  failLevel: Level
  includeDirs: seq[string]
  project: string
  compilerArgs: seq[string]   ## compiler options, given again to `nim icconfig`
  nimPrefix: string           ## --nim-prefix, or ""
  quiet: bool                 ## the user set --hints or --warnings

var
  opts = Opts(format: "text", failLevel: lvWarning)
  ctx: Ctx
  root: string
  started, finished: bool

var tmpDir: string

proc removeTmp() =
  if tmpDir.len > 0:
    try: removeDir(tmpDir)
    except OSError: stderr.writeLine "nim-analyzer: cannot remove ", tmpDir
    tmpDir = ""

proc posixExit(code: cint) {.importc: "_exit", header: "<unistd.h>", noreturn.}

when defined(nimAnalyzerCoverage):
  # _exit skips the atexit handler that writes the gcov counters; the build
  # of tools/coverage.py writes them first.
  proc gcovDump() {.importc: "__gcov_dump", cdecl.}

proc die(msg: string) =
  stderr.writeLine "nim-analyzer: " & msg
  quit 2

proc listRules() =
  for r in rules:
    echo $r.id, "  ", alignLeft(r.name, 20), alignLeft($r.level, 8), r.short
  quit 0

proc processCmdLine(pass: TCmdLinePass; cmd: string; conf: ConfigRef) =
  var p = initOptParser(cmd)
  while true:
    p.next()
    case p.kind
    of cmdEnd: break
    of cmdLongOption, cmdShortOption:
      case p.key.toLowerAscii.multiReplace(("-", ""), ("_", ""))
      of "h", "help":
        stdout.write usage
        quit 0
      of "version":
        echo toolName, " ", toolVersion, " (Nim ", NimVersion, ")"
        quit 0
      of "listrules": listRules()
      of "format":
        if p.val notin ["text", "sarif"]: die "--format must be text or sarif"
        opts.format = p.val
      of "sarif":
        if p.val.len == 0: die "--sarif needs a file"
        opts.sarifFile = p.val
      of "junit":
        if p.val.len == 0: die "--junit needs a file"
        opts.junitFile = p.val
      of "faillevel":
        case p.val
        of "note": opts.failLevel = lvNote
        of "warning": opts.failLevel = lvWarning
        of "error": opts.failLevel = lvError
        else: die "--fail-level must be note, warning or error"
      of "root":
        if p.val.len == 0: die "--root needs a folder"
        opts.root = p.val
      of "nimprefix":
        if p.val.len == 0: die "--nim-prefix needs a folder"
        opts.nimPrefix = p.val
      of "includedir":
        if p.val.len == 0: die "--include-dir needs a folder"
        if pass == passCmd1: opts.includeDirs.add p.val
      else:
        if pass == passCmd1:
          let prefix = if p.kind == cmdLongOption: "--" else: "-"
          opts.compilerArgs.add(prefix & p.key & (if p.val.len > 0: ":" & p.val else: ""))
          if p.key.normalize in ["hints", "warnings"]: opts.quiet = true
        processSwitch(pass, p, conf)
    of cmdArgument:
      if opts.project.len > 0 and opts.project != p.key:
        die "only one project file may be given"
      opts.project = p.key
      if pass == passCmd1: conf.projectName = p.key

# The toolchain the code is checked with. The front end of this program is
# the compiler of one Nim version, linked in; the standard library and the
# `nim` it runs for the configuration must be of the same version.
const
  # `-d:nimAnalyzerPrefix=/opt/nim` at build time; by default the toolchain
  # this program was built with
  nimAnalyzerPrefix {.strdefine.} = querySetting(libPath).parentDir
  builtWith = $NimMajor & "." & $NimMinor & "." & $NimPatch

proc isToolchain(dir: string): bool =
  fileExists(dir / "lib" / "system.nim") and fileExists(dir / "bin" / "nim")

proc toolchainVersion(dir: string): string =
  ## "2.4.2" from lib/system/compilation.nim, or "" when it cannot be read.
  var parts: array[3, string]
  try:
    for line in lines(dir / "lib" / "system" / "compilation.nim"):
      let l = line.strip
      for i, name in ["NimMajor*", "NimMinor*", "NimPatch*"]:
        if l.startsWith(name) and '=' in l:
          parts[i] = l[l.rfind('=') + 1 .. ^1].strip
  except IOError, OSError:
    return ""
  for x in parts:
    if x.len == 0 or not x.allCharsInSet(Digits): return ""
  parts.join(".")

proc findToolchain(): string =
  ## --nim-prefix; else lib/nim beside the folder of this program (an
  ## AppImage, or a toolchain unpacked next to it); else the folder set at
  ## build time. The version must be the one this program was built with.
  if opts.nimPrefix.len > 0:
    result = absolutePath(opts.nimPrefix).normalizedPath
    if not isToolchain(result):
      die "--nim-prefix: " & result & " holds no Nim toolchain (bin/nim and lib/system.nim)"
  else:
    let beside = (getAppDir().parentDir / "lib" / "nim").normalizedPath
    if isToolchain(beside): result = beside
    elif isToolchain(nimAnalyzerPrefix): result = nimAnalyzerPrefix
    else:
      die "cannot find the Nim toolchain: tried " & beside & " and " &
        nimAnalyzerPrefix & "; give --nim-prefix:DIR"
  let v = toolchainVersion(result)
  if v != builtWith:
    let found = if v.len > 0: "is Nim " & v else: "has no readable version"
    die "the Nim toolchain at " & result & " " & found & "; this build of " &
      "nim-analyzer needs Nim " & builtWith & " (its front end and the standard " &
      "library must be the same version)"

var nimPrefix: string  ## the toolchain in use, set by main

proc precompileConfig(project: string; dir: string): string =
  ## The project's nim.cfg and config.nims are evaluated once by the `nim` of
  ## the same toolchain (`nim icconfig`), and loadConfigs replays the result.
  ## NimScript is not run in this process: this build has -d:drnim, and the
  ## NimScript module graph the compiler makes for config.nims has no
  ## compatibleProps hook (a nil call in sigmatch).
  let nimExe = nimPrefix / "bin" / "nim"
  if not fileExists(nimExe): die "cannot find the compiler " & nimExe
  result = dir / "config.cfg.nif"
  var args = @["icconfig", "--hints:off", "--icConfigOut:" & result]
  args.add opts.compilerArgs
  # nim has no "--" end of options: an absolute path starts with '/', so it
  # cannot be taken for an option.
  args.add absolutePath(project)
  let p = startProcess(nimExe, args = args, options = {poStdErrToStdOut})
  let output = p.outputStream.readAll()
  let code = p.waitForExit()
  p.close()
  if code != 0 or not fileExists(result):
    stderr.write output
    die "the project's configuration could not be loaded (nim icconfig, exit " & $code & ")"

proc onBody(g: ModuleGraph; owner: PSym; body: PNode) {.nimcall.} =
  ctx.analyzeBody(owner, body)

proc alwaysCompatible(g: ModuleGraph; f, a: PType): bool {.nimcall.} = true

proc writeOutput(file, content: string) =
  ## A file that cannot be written is exit 2, never the "findings" exit 1 of
  ## an unhandled exception.
  try:
    let dir = file.parentDir
    if dir.len > 0: createDir(dir)
    writeFile(file, content)
  except IOError, OSError:
    die "cannot write " & file & ": " & getCurrentExceptionMsg()

proc emit(errs: int) =
  ctx.finish()  # the rules run over all the bodies seen, also after a stop
  var fs = ctx.findings
  fs.sort()
  case opts.format
  of "sarif": echo pretty(sarif(fs, root))
  else: stdout.write text(fs, root)
  if opts.sarifFile.len > 0: writeOutput(opts.sarifFile, pretty(sarif(fs, root)) & "\n")
  if opts.junitFile.len > 0: writeOutput(opts.junitFile, junit(fs, root, opts.failLevel, errs))

proc onCompilerQuit() =
  ## The compiler calls `quit 1` by itself on a fatal error. Exit code 1 means
  ## "findings" here, so a stop inside the compiler is turned into exit 2 and
  ## the output files are still written (with the compile case as an error).
  if started and not finished:
    finished = true
    try:
      emit(max(1, ctx.conf.errorCounter))
      stderr.writeLine "nim-analyzer: the compiler stopped; the analysis is incomplete"
    except CatchableError:
      discard "exit 2 below is the verdict; a missing output file shows the rest"
    flushFile(stdout)
    flushFile(stderr)
    when defined(nimAnalyzerCoverage): gcovDump()
    posixExit(2)

proc main() =
  let conf = newConfigRef()
  let cache = newIdentCache()
  let prog = NimProg(supportsStdinFile: false, processCmdLine: processCmdLine)
  prog.initDefinesProg(conf, "nim_analyzer")
  # the default toolchain while the command line is read (`$lib` in an
  # option); findToolchain below sets the one in use
  conf.libpath = AbsoluteDir(nimAnalyzerPrefix / "lib")
  conf.prefixDir = AbsoluteDir(nimAnalyzerPrefix)
  conf.setCmd cmdCheck
  processSwitch("hints", "off", passCmd1, unknownLineInfo, conf)
  processSwitch("warnings", "off", passCmd1, unknownLineInfo, conf)
  if paramCount() == 0:
    stdout.write usage
    quit 2
  prog.processCmdLineAndProjectPath(conf)
  if opts.project.len == 0: die "no project file given (see --help)"
  if not fileExists(opts.project): die "cannot open " & opts.project
  # the standard library of the toolchain (findToolchain checks its version)
  nimPrefix = findToolchain()
  conf.libpath = AbsoluteDir(nimPrefix / "lib")
  conf.prefixDir = AbsoluteDir(nimPrefix)
  try:
    tmpDir = createTempDir("nim-analyzer-", "")
  except OSError:
    die "cannot create a temporary folder (set TMPDIR to a writable one): " &
      getCurrentExceptionMsg()
  addExitProc(removeTmp)  # quit skips `defer`; exit procs still run
  conf.icPreparsedConfig = precompileConfig(opts.project, tmpDir)
  var graph = newModuleGraph(cache, conf)
  if not prog.loadConfigsAndProcessCmdLine(cache, conf, graph): quit 2
  removeTmp()  # only loadConfigs reads it
  conf.setCmd cmdCheck
  if not opts.quiet:  # a replayed config may have switched them on
    processSwitch("hints", "off", passCmd2, unknownLineInfo, conf)
    processSwitch("warnings", "off", passCmd2, unknownLineInfo, conf)

  # The same settings as `nim check` (compiler/nim.nim and main.commandCheck).
  if conf.backend == backendInvalid: conf.backend = backendC
  if conf.selectedGC == gcUnselected: initOrcDefines(conf)
  conf.searchPaths.add(conf.libpath)
  conf.errorMax = high(int)  # go on after an error, as `nim check` does
  root = absolutePath(if opts.root.len > 0: opts.root else: getCurrentDir())
    .normalizedPath
  var dirs = @[conf.projectPath.string.normalizedPath]
  for d in opts.includeDirs: dirs.add absolutePath(d).normalizedPath
  ctx = Ctx(conf: conf, projectDirs: dirs)

  graph.strongSemCheck = onBody
  graph.compatibleProps = alwaysCompatible
  defineSymbol(conf.symbols, "nimcheck")
  defineSymbol(conf.symbols, "nimAnalyzer")
  setPipeLinePass(graph, SemPass)
  started = true
  addExitProc(onCompilerQuit)
  try:
    compilePipelineProject(graph)
  except CatchableError, Defect:
    # Exit code 3 keeps an internal fault apart from "findings" (1).
    stderr.writeLine "nim-analyzer: internal error: ", getCurrentExceptionMsg()
    stderr.writeLine getCurrentException().getStackTrace()
    quit 3

  finished = true
  let errs = ctx.conf.errorCounter
  emit(errs)
  if errs > 0:
    stderr.writeLine "nim-analyzer: the project has ", errs,
      " compiler error(s); the analysis is incomplete"
    quit 2
  for f in ctx.findings:
    if f.level >= opts.failLevel: quit 1
  quit 0

main()
