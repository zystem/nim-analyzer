# nim-analyzer

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18439/badge)](https://www.bestpractices.dev/projects/18439)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/zystem/nim-analyzer/badge)](https://scorecard.dev/viewer/?uri=github.com/zystem/nim-analyzer)

A static analyser for Nim that finds security faults (command and SQL
injection, untrusted paths, secrets compared with `==`, swallowed exceptions,
weak hashes) in the code as the compiler sees it after the semantic check.

**Use it** to check your Nim code in CI and get SARIF for GitHub code scanning
and JUnit XML for a pipeline. **Do not use it** as proof that code is safe: it
follows untrusted input through local variables, globals, fields of objects,
closures, `proc` values, methods and across the calls of the project's own
routines, but not into a routine of the project that a routine outside it
calls back (see [docs/rules.md](docs/rules.md)), it is version 0.1.0, and it
has no path-sensitive engine yet. It is not a style linter.

## How it works

```
  PROJECT.nim ──► nim icconfig  (the toolchain's own nim: nim.cfg, config.nims)
                       │ precompiled config
                       ▼
  nim-analyzer ──► Nim compiler front end, linked as a library
                   (parse, sem, sempass2 — the same as `nim check`)
                       │ typed AST of every routine and every module's
                       │ top-level code (hook: graph.strongSemCheck)
                       ▼
                   rules (src/nim_analyzer/checks.nim)
                       │
                       ▼
                   text │ SARIF 2.1.0 │ JUnit XML │ exit code
```

The rules see resolved symbols, not names: `execShellCmd` is reported only
when it is `os.execShellCmd`; templates and macros are expanded; default
arguments are filled in (so `execProcess(cmd)` is known to use `/bin/sh`).

## Try it

Needs a Nim 2.4 toolchain with its `compiler/` sources (the analyser is built
with, and checks code with, the compiler of that toolchain): 2.4.0 and 2.4.2
were run. Run on 2026-12-20, Linux amd64, Nim 2.4.0:

```bash
nimble build_analyzer
```

The binary is `build/nim-analyzer`. Check the example:

```bash
build/nim-analyzer examples/demo.nim
```

```
examples/demo.nim:4:23: warning: [NA002 shell-exec-dynamic] os.execShellCmd runs a shell command built at run time
examples/demo.nim:7:9: warning: [NA007 secret-compare] 'token' looks like a secret and is compared with ==
examples/demo.nim:9:1: error: [NA003 command-injection] grepFor passes untrusted input to os.execShellCmd (grepFor -> os.execShellCmd)
examples/demo.nim:11:16: error: [NA003 command-injection] osproc.execCmd runs a shell command that holds untrusted input
```

The exit code is 1 (findings at or above `warning`). Line 4 is NA002: inside
`grepFor` the command is built from a parameter, not from untrusted input.
Line 9 is NA003: the call passes `paramStr(1)` to that parameter, and the
summary of `grepFor` says the parameter reaches `execShellCmd`.

For CI, write SARIF and JUnit as well:

```bash
build/nim-analyzer --sarif:build/nim-analyzer.sarif --junit:build/nim-analyzer.xml src/myproject.nim
```

Next: the rules and what each one does not find, [docs/rules.md](docs/rules.md).

## Command line

```
nim-analyzer [options] [compiler options] PROJECT.nim
```

| Option | Default | Meaning |
|---|---|---|
| `--format:text\|sarif` | `text` | what is printed on standard output; in text, control characters in paths and messages are written as `\xHH` (see [docs/security.md](docs/security.md)) |
| `--sarif:FILE` | none | also write SARIF 2.1.0 |
| `--junit:FILE` | none | also write JUnit XML: one test case per rule, one for the compilation |
| `--fail-level:note\|warning\|error` | `warning` | the lowest level that makes the exit code 1 |
| `--root:DIR` | current folder | paths in the output are relative to it |
| `--include-dir:DIR` | none | analyse files under DIR too; may be repeated |
| `--list-rules`, `--version`, `-h` | | print and exit |

Only files under the folder of `PROJECT.nim` (and `--include-dir`) are
analysed; the standard library and packages are compiled but not reported.
Any other option is a compiler option (`-d:X`, `--path:DIR`) and is used to
compile the project, as `nim check` would. Compiler hints and warnings are off
unless `--hints` or `--warnings` is given.

| Exit code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-level` |
| 1 | such findings |
| 2 | usage error, or the project does not compile: the analysis is incomplete (JUnit: the `compile` case is an error) |
| 3 | internal error of the analyser |

## Ways to install

| Way | For |
|---|---|
| `nimble build_analyzer` in a clone | development and CI (the only way in 0.1.0) |

There is no release, image or package yet.

## Glossary

- **typed AST**: the syntax tree after the compiler's semantic check: every
  identifier is bound to a symbol and every node has a type.
- **taint**: a value that holds untrusted input (see docs/rules.md).
- **SARIF**: the JSON format for static analysis results that GitHub code
  scanning reads.

## Documents

- Know: [docs/rules.md](docs/rules.md) (reference: every rule);
  [SECURITY.md](SECURITY.md) (how to report a vulnerability; analysing code
  runs its compile-time code); [docs/security.md](docs/security.md)
  (explanation: threat model and assurance case).
- Behave: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Contribute: [CONTRIBUTING.md](CONTRIBUTING.md) (tests, sign-off),
  [GOVERNANCE.md](GOVERNANCE.md) (who decides, access, if a maintainer cannot
  go on), [CHANGELOG.md](CHANGELOG.md). CI (`.github/workflows/ci.yml`) runs the tests in the image
  `ghcr.io/zystem/nim:2.4.2-alpine`, checks the JUnit XML with
  `tools/junit_check.py` of zystem/ci, runs the analyser on its own code, and
  checks `Signed-off-by:` on every commit of a pull request (DCO);
  `.github/workflows/scorecard.yml` runs OpenSSF Scorecard.
  `nimble test` builds the analyser and runs `tests/tanalyzer.nim`,
  which runs it on `tests/fixtures/` and checks the SARIF and JUnit output with
  parsers; the result is `build/test-results/tanalyzer.xml`. A line with
  `# expect: NA003` in `tests/fixtures/bad.nim` must give exactly that finding.

## Status and plan

What was run (2026-12-20): `nimble test` (10 cases pass) on Nim 2.4.0 and,
in the CI image `ghcr.io/zystem/nim:2.4.2-alpine`, on Nim 2.4.2; the analyser
on itself (no finding), on nim-globmatch (none), nim-promlite and nim-kubeclient
(NA008 only), nim-hsm (the project has compiler errors of its own under
`nim check` too, so the result there is incomplete). Not run: macOS, Windows,
any Nim other than 2.4.0 and 2.4.2.

Plan, roughly in order:
1. Input followed into a routine of the project that a routine outside the
   project calls back (`sequtils.apply(xs, check)`); across the project's
   routines, globals, fields, closures, `proc` values and methods: done, see
   docs/rules.md.
2. A path-sensitive engine in the manner of the clang static analyzer:
   nil dereference, use after `=destroy`/`close`, unchecked results of C calls,
   index out of range, resource leaks (files, sockets, processes).
3. Branch coverage of Nim code (in the manner of gcov, but on the Nim
   source): the same front end puts a counter on every branch of the typed
   AST, after templates and macros are expanded, for the whole project: both
   sides of every `if`/`elif`, the missing `else` included, every `of` of a
   `case`, `while` entered or not, `try`/`except`, both outcomes of `and`/`or`
   and of an `if` expression. Output: lcov and JSON per file, line and branch.
   gcov on the C that Nim generates counts the compiler's own branches (bounds,
   overflow and nil checks, the exception test after each call, destructors)
   against the line, so its branch figure says nothing about the Nim code.
   Searched on 2026-12-21: the nimble packages `coco` (gcov and lcov) and
   `coverage` (a `{.cov.}` macro on the untyped AST of marked procs, explicit
   branches only, last change 2021) do not do this.
4. A query layer over the typed AST for user rules (in the manner of CodeQL).
5. Rules for `cast`, `ptr`/`addr` escaping, `{.push checks: off.}`, and the
   other unsafe parts of the language.
6. The OpenSSF badges, releases with provenance.

Internals: `compiler/sempass2.nim` calls `graph.strongSemCheck` only when the
compiler is built with `-d:drnim` (set in `src/config.nims`). The NimScript
module graph the compiler makes for `config.nims` would then call a nil
`compatibleProps`, so the configuration is evaluated by the toolchain's own
`nim icconfig` and replayed (`conf.icPreparsedConfig`).
