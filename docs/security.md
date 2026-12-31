# Security (explanation)

What nim-analyzer promises about security, what it does not, and why it is
believed. To report a vulnerability see [SECURITY.md](../SECURITY.md). This
page is also the project's assurance case.

## Requirements for the user

- **Analysing code runs it.** The analyser compiles the project as `nim check`
  does. The toolchain's `nim` runs the project's `config.nims`, and the
  compiler runs macros, `static:` blocks, `staticExec` and `gorge` with the
  rights of the user who started the analyser. Analyse code you do not trust
  only in a container or a VM that holds no secret, as you would build it.
- **A clean result is not proof of safety.** The rules follow untrusted input
  through locals, globals, fields, closures, `proc` values, methods and the
  project's own routines, and have the limits written in
  [rules.md](rules.md). Exit code 0 means "no finding the rules can see".
- **Exit code 2 means the analysis is incomplete**: the project did not
  compile, so code after the first error may not have been checked. Treat it
  as a failure in CI, not as a pass.

## Threat model

The analyser is a command-line program. Its inputs are the command line, the
project's source and configuration, and the toolchain. Its outputs are text on
standard output, a SARIF file, a JUnit XML file and the exit code.

| Threat | Countermeasure | Evidence |
|---|---|---|
| Hostile source makes the analyser run commands | Not prevented: the compiler runs compile-time code by design (see above). The analyser itself starts only the toolchain's `nim` (`nim icconfig`), with an argument list and no shell | `precompileConfig` in `src/nim_analyzer.nim`; the analyser's own rule NA001 on its code finds no shell call |
| The analyser writes or deletes files it was not told to | Writes only the `--sarif` and `--junit` files (creating their folder) and one temporary folder from `createTempDir`, removed at exit | `writeOutput`, `removeTmp` in `src/nim_analyzer.nim`; tests "output folders" and "cannot write" |
| A report carries markup that changes what a reader sees | SARIF is built with `std/json`, which escapes every string, and JUnit with `std/xmltree`, which escapes markup; the text that JUnit embeds is escaped as in the next row, so the file stays well-formed XML 1.0 | `src/nim_analyzer/report.nim`; the tests parse both files |
| A file name with control characters changes a terminal (text output) | The text output writes control characters (C0, DEL, C1), bytes that are not UTF-8 and the bidi controls (U+202A to U+202E, U+2066 to U+2069, U+200E, U+200F, U+061C) as `\xHH` or `\u{HHHH}`, and a backslash as `\\`, in paths and messages | `escapeText` in `src/nim_analyzer/report.nim`; test "control characters in a path are escaped in text and JUnit" (fails without the escaping, run 2026-12-21) |
| A crash or hang on code that `nim check` accepts | The analyser runs the same compiler front end; a quit inside the compiler is exit 2, an internal error is exit 3, never a pass | the "broken" test; exit codes in the README |
| A wrong verdict (a finding missed or invented) | Each rule has fixtures where every expected finding is marked (`# expect:`) and a clean fixture | `tests/fixtures/`, `tests/tanalyzer.nim` |
| The wrong toolchain is used (another Nim version, or a folder that is not a toolchain) | The toolchain is taken from `--nim-prefix`, `lib/nim` beside the program, or the folder set at build time, in that order; a folder without `bin/nim` and `lib/system.nim` is not used, and a version other than the build's is exit 2 | `findToolchain` in `src/nim_analyzer.nim`; the tests of the suite "toolchain" |
| A weakness in a dependency | Only the Nim toolchain at run time; CI uses an image pinned by digest and Actions pinned by commit hash, updated by Renovate | `.github/workflows/`, `renovate.json` |
| A compromised build | The jobs have the least permissions; no secret in CI (0 Actions secrets); two builds from the same tree must give the same SHA-256; a new dependency with a known vulnerability fails the dependency review | `.github/workflows/`, `tools/check_repeatable.py`, [SECURITY.md](../SECURITY.md) |
| A memory fault becomes exploitable | The release binary is built with a stack protector, `_FORTIFY_SOURCE=2`, as a static PIE (musl, so the same file runs in the image and from the packages), with full RELRO and a non-executable stack; CI checks the ELF file | `src/config.nims`, `tools/check_hardening.py` |

## Secure design principles

- **Least privilege**: the analyser needs no network and writes only where it
  is told; the workflows have `contents: read` unless a job needs more.
- **Economy of mechanism**: about 850 lines of Nim on top of the compiler's
  own front end; parsing and type checking are not re-implemented.
- **Fail closed**: an option it does not know, a project that does not
  compile, an output it cannot write and an internal error all give a non-zero
  exit code; none is reported as clean.
- **No shell**: processes are started with an argument list
  (`startProcess(cmd, args = ...)`), never through `/bin/sh`.
- **Open design**: the rules and their limits are public in
  [rules.md](rules.md).

## Common weaknesses (CWE Top 25 that could apply)

| Weakness | How it is held |
|---|---|
| OS command injection (CWE-78) | No shell; the one program started gets an argument list |
| Path traversal (CWE-22) | Output paths are the user's own options; nothing is written from names found in the analysed code |
| Out-of-bounds read or write (CWE-125, CWE-787) | Nim's bounds and overflow checks stay on in the release build (`-d:release`, not `-d:danger`); no sanitizer or fuzz run yet |
| Uncontrolled resource use (CWE-400) | Bounded by the compiler's own limits; not tested against hostile input yet |
| Improper neutralisation of output (CWE-116, CWE-150) | SARIF, JUnit and the text output are escaped (see the threat model) |
| Cryptographic and credential problems (CWE-327, CWE-798) | No cryptography, no credentials |

## What was and was not run

Run on 2026-12-21: the tests (10 cases), the analyser on its own code (no
finding), a build with the style check and the warnings of
[CONTRIBUTING.md](../CONTRIBUTING.md) as errors (no warning), the hardening
check (5 of 5; an unhardened test binary fails all 5), two builds with one
SHA-256, line coverage of `src/` 91.0 % (gcov, Nim 2.4.2). Not run: fuzzing,
AddressSanitizer, a review by a person other than the author, a third-party
audit.
