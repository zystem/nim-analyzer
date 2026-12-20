# Package
version       = "0.1.0"
author        = "Andrii Zahriadskyi"
description   = "Static analyser for Nim: the compiler's own front end, typed-AST security rules, SARIF and JUnit output."
license       = "MIT"
srcDir        = "src"
bin           = @["nim_analyzer"]
namedBin      = {"nim_analyzer": "nim-analyzer"}.toTable

# The analyser links the Nim compiler as a library (compiler/*.nim of the
# toolchain that builds it) and checks code with that same front end.
requires "nim >= 2.4.0"

# The fixtures of the SQL rules import db_connector.
taskRequires "test", "db_connector >= 0.1.0"
taskRequires "test", "checksums >= 0.2.1"

task build_analyzer, "Build build/nim-analyzer":
  mkDir "build"
  exec "nim c -d:release --hints:off --nimcache:build/nimcache/analyzer --out:build/nim-analyzer src/nim_analyzer.nim"

task test, "Build, then run the tests; the result is build/test-results/tanalyzer.xml":
  exec "nimble build_analyzer"
  exec "nim c -r --hints:off --nimcache:build/nimcache/test --out:build/tanalyzer tests/tanalyzer.nim"
