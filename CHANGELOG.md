# Changelog

All notable changes. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/).

Each release lists the vulnerabilities it fixes that were publicly known. None
so far.

## [Unreleased]

### Changed

- The dependency review is the shared workflow `dependency-review.yml` of
  zystem/ci v0.1.7 (still failing on any severity); its check is
  `dependency-review / dependency-review`. All zystem/ci pins, the two
  checkouts of its tools included, are at v0.1.7, and Renovate now moves
  those two checkouts with the rest.

## [0.4.0] - 2027-01-01

A deb, an rpm and an AppImage with the Nim toolchain inside; the release
binary is a static PIE.

### Added

- A deb, an rpm and an AppImage for linux/amd64 in each release, with the
  Nim 2.4.2 toolchain the analyser needs (bin/nim, lib/ and config/ of the
  deb of zystem/nim-pkg, pinned by SHA-256 and its attestation verified)
  under `/usr/lib/nim-analyzer`, and `/usr/bin/nim-analyzer`. Each is made
  from the binary of the archive by `tools/package.py` of zystem/ci, twice
  with the same bytes, signed like the other files, and installed and run
  on Debian 12 and Fedora 43 by the release job before it is published.
- `tools/run_tests.py`: the tests of the tools (`tests/tools/`), JUnit XML,
  in CI.

### Changed

- The release binary is a static PIE (musl, no interpreter): the same file
  runs in the image, from the archive and from the packages, on glibc
  systems too. `tools/check_hardening.py` takes a file with no interpreter
  as PIE when DT_FLAGS_1 has DF_1_PIE, and finds the stack protector in its
  symbol table (defined `__stack_chk_fail`); a shared library and a file
  linked at a fixed address still fail.
- The archive is `nim-analyzer-X.Y.Z-linux-amd64.tar.gz` (no `-musl`): its
  binary no longer needs a musl system.

## [0.3.2] - 2026-12-29

NA006 from the command line or the environment is a note.

### Changed

- NA006 path-from-input is a note, not a warning, when every input that
  reaches the path came from the command line or the environment
  (`paramStr`, `commandLineParams`, `getEnv`, `envPairs`): the operator who
  runs the program chose that file (nim-kubeclient reads `$KUBECONFIG` and
  the files it names). The message says "input from the command line or
  the environment". A path from the network, an HTTP request or standard
  input stays a warning. NA003 and NA005 are unchanged.

## [0.3.1] - 2026-12-27

A fix of NA007, which reported checksums of public data.

### Fixed

- NA007 secret-compare reported every `==` on a name with the word
  `digest`, also a checksum of public data compared with a peer's value
  (`dayDigest(dir, day) == digest`, seen in ringstore). A digest is now
  reported only when one side is made with a key: an HMAC- or
  signature-named routine, or a call given a key or a secret, directly or
  through a local variable.

## [0.3.0] - 2026-12-26

A new rule (NA014), NA013 across the routines of the project, and the Nim
toolchain found at run time. The ten projects the author runs it on gave one
new finding: a `discard fsync(fd)` (NA014); its fix there is under review.

### Added

- `--nim-prefix:DIR`: the Nim toolchain to check the code with. Without it
  the analyser takes `lib/nim` beside the folder of the program (the layout
  of an AppImage), then the folder set at build time
  (`-d:nimAnalyzerPrefix=DIR`, by default the toolchain it was built with);
  0.2.0 read only the paths of its build. A toolchain of another Nim version
  than the build is refused with exit 2 and a message that names both
  versions, before it can fail in the middle of the analysis.

- CI uploads the SARIF of the analyser on its own code to GitHub code
  scanning (`github/codeql-action/upload-sarif`), on `main` and on pull
  requests from this repository, in a job of its own that alone may write
  security events.
- NA013 nil-deref follows routines of the project that return nil on a
  path (`return nil`, a `result` not set on some path, or the result of
  another such routine): `let n = find(k)` and on to `n.f` with no test is
  reported, and so is `find(k).f`. A test of the same call
  (`if find(k) != nil: echo find(k).f`) counts. `result` is followed from
  the start of its routine: `result.f = 1` before `new(result)` is
  reported.

- NA014 unchecked-result: `discard` of the result of a call that reports a
  failure only by its result: a privilege drop (`setuid`, `setgid`, and
  `setgroups` and others imported from C), `chdir`, `chroot`, `fsync`,
  `fdatasync`, `ftruncate`, `dup2`, `mlock`, and a read or write that may do
  only a part (`write`, `read`, `pwrite`, `pread`, `send`, `recv` of
  `posix`; `writeBuffer` and the like of `syncio`; `trySend` of `net`).
  `close`, and a write to standard output or error, are left out.

### Changed

- NA013: after `x != nil` (the side where it is not nil) `x` is taken to be
  not nil, where before it kept what it was.

## [0.2.0] - 2026-12-24

Three rules on a new path-sensitive engine, and input followed through
callbacks. The ten projects the author runs it on gave the same findings as
0.1.0: none of the new rules found anything there.

### Added

- A path-sensitive engine (src/nim_analyzer/paths.nim): the body of each
  routine is walked path by path, through `if`, `case`, loops, `break`,
  `continue`, `return`, `defer` and `try`/`finally`; a test of the result of
  an open splits the paths.
- NA011 resource-leak: a file, stream, process or socket opened into a local
  variable and not closed on a path that leaves the routine. A resource that
  is returned, stored or passed on is not reported; paths that leave by an
  exception are not followed.
- NA012 use-after-close: on the same paths, a resource used by a routine of
  its module (or a field of it read) after a path closed it, and a File or a
  Process closed a second time (`fclose` of a freed FILE; handles closed
  again). A second close of a FileStream, a Socket or a MemFile does nothing
  and is not reported.
- NA013 nil-deref: on the same paths, a local `ref` or `ptr` dereferenced
  where it is surely nil: declared without a value, assigned `nil`, or on the
  nil side of a test (`if x == nil: echo "none"`, then `x.f`). A value from a
  call or a parameter is not reported until a test says it is nil. A failed
  `assert` or `doAssert` now ends its path for the path rules.
- Callbacks: a routine of the project passed to a routine outside the project
  (`apply(words, runEach)`, `xs.map(fromEnv)`, an anonymous `proc`) is taken
  to be called with the other arguments of that call. A parameter that reaches
  a sink gives a finding at the callback when another argument holds input;
  what the callback returns or writes into a global or a field is followed.

## [0.1.0] - 2026-12-22

The first release.

### Added

- The image `ghcr.io/zystem/nim-analyzer` (linux/amd64, with the Nim 2.4.2
  toolchain) and the archive with the same binary, made from a tag by
  `.github/workflows/release.yml` and signed by the shared
  `release-program.yml` of zystem/ci (provenance, SBOM, signed
  `SHA256SUMS`, cosign on the image).

- Rules NA001 to NA010 on Nim's typed AST: shell and command injection, SQL
  built at run time and SQL injection, paths from input, secrets compared
  with `==`, empty `except`, weak hashes, insecure random
  ([docs/rules.md](docs/rules.md)).
- Text, SARIF 2.1.0 and JUnit XML output; exit codes 0, 1, 2, 3.
- CI in the image `ghcr.io/zystem/nim:2.4.2-alpine`, the analyser run on its
  own code, DCO, OpenSSF Scorecard, Dependabot for Actions
  (replaced by Renovate, see below).
- SECURITY.md, GOVERNANCE.md, CONTRIBUTING.md, CODE_OF_CONDUCT.md,
  docs/security.md (threat model and assurance case).
- Coding standard: the style check and a list of warnings are errors in the
  build of the analyser and of the tests.
- Release builds are hardened (stack protector, `_FORTIFY_SOURCE=2`, PIE,
  full RELRO, non-executable stack); CI checks the binary
  (`tools/check_hardening.py`), that two builds are identical
  (`tools/check_repeatable.py`), and that the tests cover at least 80 % of
  the lines of `src/` (`tools/coverage.py`); dependency review on pull
  requests.
- Renovate replaces Dependabot, which does not read nimble: Actions and the
  zystem/ci workflows by commit hash, the CI image (patches of Nim 2.4), the
  test dependency `checksums`.

- Untrusted input is followed across the calls of the project's routines:
  each routine gets a summary (parameters that reach the result, `var`
  parameters and the sinks of NA003, NA005, NA006), computed again until none
  changes. A call that passes input to such a parameter is reported at the
  call, with the routines on the way. A routine returning input, or writing it
  into a `var` parameter, is a source to its callers.
- Untrusted input is followed through global variables and fields of objects
  (one place per field of a type, not per object) and into closures and
  nested routines (checked as a part of the outer routine). A routine that
  writes a parameter into a global or a field passes input on when a caller
  passes input.
- Calls through methods and `proc` values are followed: a method call uses
  every method of the project with that name and as many parameters; a call
  through a `proc` value uses every routine of the project taken as a value
  with the same parameter types.

### Fixed

- A temporary folder that cannot be made (a read-only `/tmp`) gave an
  unhandled exception and exit code 1, the code for findings; it is now exit
  code 2 with a message that names `TMPDIR`.

- `--sarif` and `--junit` into a folder that does not exist: the folder is now
  created; a file that cannot be written gives exit code 2 (it was an
  unhandled exception, exit code 1).
- The text output (and the text that JUnit embeds) printed paths and messages
  as they were: a file name with control characters could clear or rewrite
  lines in a terminal and made the JUnit file invalid XML. Control characters,
  bytes that are not UTF-8 and the bidi controls are now written as `\xHH` or
  `\u{HHHH}`. SARIF was already escaped.
