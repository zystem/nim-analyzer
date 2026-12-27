# nim-analyzer

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18439/badge)](https://www.bestpractices.dev/projects/18439)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/zystem/nim-analyzer/badge)](https://scorecard.dev/viewer/?uri=github.com/zystem/nim-analyzer)

A static analyser for Nim that finds security faults (command and SQL
injection, untrusted paths, secrets compared with `==`, swallowed exceptions,
weak hashes, unchecked results of privilege drops, `fsync` and short writes)
in the code as the compiler sees it after the semantic check.

**Use it** to check your Nim code in CI and get SARIF for GitHub code scanning
and JUnit XML for a pipeline. **Do not use it** as proof that code is safe: it
follows untrusted input through local variables, globals, fields of objects,
closures, `proc` values, methods, callbacks given to the standard library and
across the calls of the project's own routines, but it does not look into the
body of a routine outside the project (see [docs/rules.md](docs/rules.md)), it
is version 0.3.0, and its path-sensitive engine has three rules so far
(NA011, a file, stream, process or socket not closed on some path; NA012, one
used or closed again after a close; NA013, a local `ref` or `ptr` used while
nil, also when it comes from a routine of the project that can return nil).
It is not a style linter.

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
                   rules (src/nim_analyzer/checks.nim; the paths of
                   each routine: src/nim_analyzer/paths.nim)
                       │
                       ▼
                   text │ SARIF 2.1.0 │ JUnit XML │ exit code
```

The rules see resolved symbols, not names: `execShellCmd` is reported only
when it is `os.execShellCmd`; templates and macros are expanded; default
arguments are filled in (so `execProcess(cmd)` is known to use `/bin/sh`).

## Try it

With Docker, nothing else to install. The image holds the analyser and the
Nim 2.4.2 toolchain it checks code with. Mount the project read-only at
`/src`; the analyser needs a writable `/tmp` only. In a clone of this
repository:

```bash
docker run --rm --read-only --tmpfs /tmp -v "$PWD/examples:/src:ro" ghcr.io/zystem/nim-analyzer:0.3.0 demo.nim
```

```
demo.nim:4:23: warning: [NA002 shell-exec-dynamic] os.execShellCmd runs a shell command built at run time
demo.nim:7:9: warning: [NA007 secret-compare] 'token' looks like a secret and is compared with ==
demo.nim:9:1: error: [NA003 command-injection] grepFor passes untrusted input to os.execShellCmd (grepFor -> os.execShellCmd)
demo.nim:11:16: error: [NA003 command-injection] osproc.execCmd runs a shell command that holds untrusted input
```

(Run on 2026-12-26 with the published image, digest
`sha256:6dcd79625bcfa3a2a9deb4486d05fad8bafb56114bfde3680fc2103c74e1c17e`.)

The exit code is 1 (findings at or above `warning`). Line 4 is NA002: inside
`grepFor` the command is built from a parameter, not from untrusted input.
Line 9 is NA003: the call passes `paramStr(1)` to that parameter, and the
summary of `grepFor` says the parameter reaches `execShellCmd`.

For CI, write SARIF and JUnit as well. The project's folder is mounted
read-write so that the files land in it, and the analyser runs as your user
so that it may write there (the image's own user, 65534, may not: exit code
2, "cannot write"):

```bash
docker run --rm --tmpfs /tmp --user "$(id -u):$(id -g)" -v "$PWD:/src" ghcr.io/zystem/nim-analyzer:0.3.0 --sarif:build/nim-analyzer.sarif --junit:build/nim-analyzer.xml src/myproject.nim
```

It prints the findings as above, exits with 1 and leaves
`build/nim-analyzer.sarif` (4 results) and `build/nim-analyzer.xml` (15 test
cases: one per rule and one for the compilation; 3 rules failed). Run on
2026-12-26 with the published 0.3.0 image, on a copy of `examples/demo.nim`
as `src/myproject.nim`.

A project with nimble dependencies needs them in the container too: mount
the folder that holds them and pass `--path:DIR` for each, as to `nim check`.

From source, with a Nim 2.4 toolchain that has its `compiler/` sources (2.4.0
and 2.4.2 were run):

```bash
nimble build_analyzer
build/nim-analyzer examples/demo.nim
```

It prints the same four lines, with `examples/` in front of the paths.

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
| `--nim-prefix:DIR` | `lib/nim` beside the program's folder, then the folder set at build time | the Nim toolchain to check the code with: DIR holds `bin/nim`, `lib/` and `config/`; it must be the Nim version the analyser was built with |
| `--list-rules`, `--version`, `-h` | | print and exit |

Only files under the folder of `PROJECT.nim` (and `--include-dir`) are
analysed; the standard library and packages are compiled but not reported.
Any other option is a compiler option (`-d:X`, `--path:DIR`) and is used to
compile the project, as `nim check` would. Compiler hints and warnings are off
unless `--hints` or `--warnings` is given.

The toolchain (since 0.3.0; 0.2.0 reads it only at the paths of its build):
the analyser's front end is the compiler of one Nim version, linked in, and
the standard library and the `nim` it runs for the project's configuration
must be of the same version. It takes the first of: `--nim-prefix:DIR`;
`lib/nim` beside the folder of the program (`/usr/bin/nim-analyzer` looks at
`/usr/lib/nim`; an AppImage has this layout); the folder set at build time
with `-d:nimAnalyzerPrefix=DIR` (by default the toolchain it was built
with). A folder with no `bin/nim` and `lib/system.nim` is skipped (or, for
`--nim-prefix`, refused). The version in `lib/system/compilation.nim` is
compared with the one of the build, and a difference is exit 2:

```
nim-analyzer: the Nim toolchain at /opt/nim is Nim 2.4.0; this build of nim-analyzer needs Nim 2.4.2 (its front end and the standard library must be the same version)
```

The other messages: `--nim-prefix: DIR holds no Nim toolchain (bin/nim and
lib/system.nim)`, and `cannot find the Nim toolchain: tried DIR and DIR;
give --nim-prefix:DIR`; both are exit 2.

| Exit code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-level` |
| 1 | such findings |
| 2 | usage error, or the project does not compile: the analysis is incomplete (JUnit: the `compile` case is an error) |
| 3 | internal error of the analyser |

## Ways to install

| Way | For |
|---|---|
| The image `ghcr.io/zystem/nim-analyzer:0.3.0` (linux/amd64) | CI and everyday use: it holds the Nim 2.4.2 toolchain the analyser needs |
| The archive `nim-analyzer-0.3.0-linux-amd64-musl.tar.gz` of the GitHub release | a musl system with a Nim 2.4.2 toolchain, as `ghcr.io/zystem/nim:2.4.2-alpine`: the binary finds it at `/usr/local/src/nim` (the path of its build) or where `--nim-prefix:DIR` says (its `README.txt` gives the order) |
| `nimble build_analyzer` in a clone | development, or another Nim 2.4 toolchain |

Each release is made by `.github/workflows/release.yml` from a tag, with the
shared workflow `release-program.yml` of zystem/ci: the image is signed with
cosign (keyless) and has a provenance attestation in the registry; the
archive has a provenance attestation (`.intoto.jsonl`), an SPDX SBOM, and a
signed `SHA256SUMS`. The archive holds the same binary as the image (copied
out of it). SLSA Build L2: the files are built by this repository's own job.
Verify before use:

```bash
gh attestation verify nim-analyzer-0.3.0-linux-amd64-musl.tar.gz --repo zystem/nim-analyzer --signer-workflow zystem/ci/.github/workflows/release-program.yml
```

```
Loaded digest sha256:1bff837baca11cc468cd54cc62db1f16a84613ad452487a72bf3e7c1ae556a04 for file://nim-analyzer-0.3.0-linux-amd64-musl.tar.gz
Loaded 1 attestation from GitHub API
...
✓ Verification succeeded!

The following 1 attestation matched the policy criteria

- Attestation #1
  - Build repo:..... zystem/nim-analyzer
  - Build workflow:. .github/workflows/release.yml@refs/tags/v0.3.0
  - Signer repo:.... zystem/ci
  - Signer workflow: .github/workflows/release-program.yml@39804df978e2027b9e4b13363166f47f346b7f17
```

The image is checked the same way, and prints the same lines for its digest:

```bash
gh attestation verify oci://ghcr.io/zystem/nim-analyzer:0.3.0 --repo zystem/nim-analyzer --signer-workflow zystem/ci/.github/workflows/release-program.yml
```

```
Loaded digest sha256:6dcd79625bcfa3a2a9deb4486d05fad8bafb56114bfde3680fc2103c74e1c17e for oci://ghcr.io/zystem/nim-analyzer:0.3.0
...
✓ Verification succeeded!
```

(`...` cuts the list of policy criteria. `gh` prints these lines only on a
terminal; elsewhere it prints nothing and the exit code, 0, is the answer;
`--format json` prints the attestation, with the digest and both workflows.)
With cosign instead of `gh`, the signed `SHA256SUMS` and the image:

```bash
cosign verify-blob --bundle SHA256SUMS.sigstore.json --certificate-identity-regexp '^https://github\.com/zystem/ci/\.github/workflows/release-program\.yml@.*$' --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS
```

```
Verified OK
```

```bash
cosign verify --certificate-identity-regexp '^https://github\.com/zystem/ci/\.github/workflows/release-program\.yml@.*$' --certificate-oidc-issuer https://token.actions.githubusercontent.com ghcr.io/zystem/nim-analyzer:0.3.0
```

It ends with "The code-signing certificate was verified using trusted
certificate authority certificates" and prints the signatures as JSON (cut
here). All four were run on 2026-12-26, on the published 0.3.0 (the two
`gh` commands with `--format json`, not on a terminal: the digests and the
workflows above are from that output); the binary in the archive and the one
in the image had the same SHA-256
(`48004e5e06de444e91bd6cda4b0f074c6f89060563af70124bcb8400cd2312b2`). The
binary of the archive, run in `ghcr.io/zystem/nim:2.4.2-alpine` on
`examples/demo.nim`, printed the four findings of "Try it" with exit 1, both
with no option and with `--nim-prefix:/usr/local/src/nim`; with
`--nim-prefix:/tmp` it printed `--nim-prefix: /tmp holds no Nim toolchain
(bin/nim and lib/system.nim)` and exit 2.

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
  `tools/junit_check.py` of zystem/ci, runs the analyser on its own code
  (its SARIF goes to GitHub code scanning, on `main` and on pull requests
  from this repository), and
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

What was run (2026-12-23, the callbacks): `nimble test` (12 cases pass) on
Nim 2.4.0, the analyser on itself (no finding), and on ten of the author's
projects (nim-globmatch, nim-promlite, nim-kubeclient, imagepin, nimgrpc and
its protoc plugin, two exporters, ringstore, kubik): the same findings as
0.1.0, none added or lost.

What was run (2026-12-23, the path engine and NA011): `nimble test` (12 cases
pass; six leaks in tests/fixtures/bad.nim, twelve closed or passed-on
resources in tests/fixtures/good.nim), the analyser on itself (no finding),
line coverage 93.8 %, and the same ten projects: no NA011 there and no other
finding changed. Not run: a project known to leak a file.

What was run (2026-12-23, NA012 use-after-close): `nimble test` (12 cases
pass; seven uses or second closes in tests/fixtures/bad.nim, four resources
opened again, tested for nil, opened in a loop or a FileStream closed twice in
tests/fixtures/good.nim), the analyser on itself (no finding), line coverage
94.0 %, and the same ten projects: no NA012 there and no other finding
changed. Not run: a project known to use a file after closing it.

What was run (2026-12-23, NA013 nil-deref): `nimble test` (12 cases pass;
five nil dereferences in tests/fixtures/bad.nim, nine locals that are
tested, set, asserted or set by a closure in tests/fixtures/good.nim), the
analyser on itself (no finding), line coverage 94.2 %, and the same ten
projects: no NA013 there and no other finding changed. Not run: a project
known to dereference nil.

What was run (2026-12-24, NA013 on routines that return nil): `nimble test`
(12 cases pass; five more nil dereferences in tests/fixtures/bad.nim: a
local from a routine that returns nil, one through a wrapper, a call
dereferenced with no test and on the side of a test that found it nil,
`result` before it is set; callers that test the result, the same call
twice, or assert it, and routines that never return nil in
tests/fixtures/good.nim), the analyser on itself (no finding, after one
place in paths.nim that NA013 reported was written so that the test and the
use are of the same value), line coverage 94.5 %, and the same ten
projects: 8 routines there return nil (in nim-kubeclient, nimgrpc,
k8s-image-availability-exporter and kubik), every use of them is tested, and
no finding changed. A first version reported two places in nim-kubeclient
that test a call and then use the same call again
(`item.get("name") != nil and item.get("name").kind == ...`); a test of the
same call now counts.

What was run (2026-12-25, NA014 unchecked-result): `nimble test` (12 cases
pass; seven discarded results in tests/fixtures/bad.nim: `setgroups`
imported from C, `setgid`, `setuid`, `chdir`, `posix.write`, `fsync`,
`writeBuffer`; tested results, `close` and a write to standard error in
tests/fixtures/good.nim), the analyser on itself (no finding), line coverage
94.5 %, and the same ten projects: one new finding, `discard fsync(fd)` of a folder in ringstore
(src/ringstore/store.nim:191), and no other finding changed. A first version
also reported `discard posix.write(1, ...)` in a signal handler of kubik,
right before `exitnow`; a write to the descriptor 1 or 2 is now left out.

What was run (2026-12-26, `--nim-prefix` and the toolchain check):
`nimble test` (16 cases pass; four new ones: the toolchain of the build by
`--nim-prefix`, a folder with no toolchain, a toolchain of another version,
and `lib/nim` beside a copy of the program taken before the folder of the
build), by hand a build with `-d:nimAnalyzerPrefix` set to a missing folder
("cannot find the Nim toolchain", exit 2), the analyser on itself (no
finding), line coverage 94.5 %, the hardening and repeatable-build checks,
the image built locally (the demo gives the same four findings, exit 1), and
the same ten projects: no finding changed. Not run: a deb, rpm or AppImage
of Nim (nim-pkg has not released one yet).

Plan, roughly in order:
1. Input followed across the project's routines, globals, fields, closures,
   `proc` values, methods and callbacks given to routines outside the project
   (`sequtils.apply(xs, check)`): done, see docs/rules.md.
2. A path-sensitive engine in the manner of the clang static analyzer. The
   engine and its first rules, resource leaks (NA011: files, streams,
   processes, sockets), use after `close` (NA012) and nil dereference of a
   local (NA013), are done; next:
   index out of range, paths that leave by an exception. Unchecked results
   of C calls (NA014) are done, on the typed AST without the engine.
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
