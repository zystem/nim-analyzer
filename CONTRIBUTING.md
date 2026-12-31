# Contributing

Bugs, missed findings, false findings and ideas go to the issue tracker:
<https://github.com/zystem/nim-analyzer/issues>. A vulnerability goes to the
private channel in [SECURITY.md](SECURITY.md), not to a public issue.

## Quick start for development

You need a Nim 2.4 toolchain with its `compiler/` sources (2.4.0 and 2.4.2
were run), a C compiler and git.

```sh
git clone https://github.com/zystem/nim-analyzer
cd nim-analyzer
nimble install --depsOnly -y
nimble test      # builds build/nim-analyzer and runs tests/tanalyzer.nim
```

The verdict is the exit code (0) and the JUnit report
`build/test-results/tanalyzer.xml` (10 test cases, none failed or in error on
2026-12-20). CI checks the report with `tools/junit_check.py` of
[zystem/ci](https://github.com/zystem/ci).

## Change the code

1. Fork, branch from `main`, make the change, open a pull request. One pull
   request does one thing.
2. **A change in behaviour comes with a test in the same pull request.**
   - A new rule or a new sink: a line with `# expect: NAxxx` in
     `tests/fixtures/bad.nim` that must give exactly that finding.
   - A fixed false finding: a case in `tests/fixtures/good.nim`.
3. A new rule also gets its section `## NAxxx name` in
   [docs/rules.md](docs/rules.md) (a test fails without it). A new option or
   message gets its line in the README and the changelog.
4. Before you push, run `nimble test` and the analyser on its own code:

   ```sh
   build/nim-analyzer src/nim_analyzer.nim
   ```

   It must print nothing and exit 0.

5. CI also runs the tests of the tools and three checks; run them when you
   change the build or a tool:

   ```sh
   python3 -I tools/run_tests.py --junit build/checks/tools.xml
   python3 -I tools/check_hardening.py build/nim-analyzer build/checks/hardening.xml
   python3 -I tools/check_repeatable.py build/checks/repeatable.xml
   python3 -I tools/coverage.py 80 build/checks/coverage.xml
   ```

   The first checks the release binary (PIE, full RELRO, no executable
   stack, stack protector); the second builds twice and compares SHA-256;
   the third measures the line coverage of `src/` by the tests (gcov; 91.0 %
   on 2026-12-21) and fails below 80 %. Each writes JUnit XML.

CI runs the same in the image `ghcr.io/zystem/nim:2.4.2-alpine`. All required
checks must pass; none is switched off, loosened or skipped to get a pass.

## Coding standard

- Nim's own style ([NEP 1](https://nim-lang.org/docs/nep1.html)), checked by
  the compiler: `--styleCheck:error`.
- These warnings are errors: Deprecated, UnusedImport, ProveInit,
  UnsafeDefault, UnsafeSetLen, CaseTransition, ObservableStores,
  ResultShadowed, BareExcept, ImplicitTemplateRedefinition, HoleEnumConv,
  AnyEnumConv, StdPrefix, UnreachableCode, UnreachableElse, Uninit,
  CStringConv, EnumConv, User. The list is in `src/config.nims` for the
  analyser and in `nim_analyzer.nimble` for the test program (there without
  the warnings that std/unittest's own templates raise; the file says which).
  Nim reports them for this package only, not for the compiler sources it
  links.
- The analyser is clean on its own code (no finding at or above `warning`).
- No shell: a process is started with an argument list. No new dependency
  without a reason (see "Dependencies").
- A finding of the compiler or the analyser is mended in the code, never
  switched off.

The checks run in every `nimble build_analyzer` and `nimble test`, so a
pull request that breaks the standard fails CI.

## Developer Certificate of Origin (sign-off)

Every commit of a pull request carries a `Signed-off-by` line. It says that
you have the right to submit the change under the MIT licence and agree to the
Developer Certificate of Origin 1.1 (<https://developercertificate.org>).

- Add it with `git commit -s`. It looks like
  `Signed-off-by: Your Name <you@example.com>`, with the email of the commit's
  author or committer.
- The check `dco / Signed-off-by` fails a pull request with a commit that has
  no sign-off.
- To add it to commits you have already made: `git rebase --signoff main`,
  then push again.

## Dependencies

The analyser depends only on the Nim compiler and its standard library; the
tests also use `db_connector` and `checksums`. A new dependency needs a reason
in the pull request: what it does that the standard library does not, its
licence, who maintains it. The GitHub Actions are pinned by commit hash and
updated by the self-hosted Renovate of the maintainer with the shared Nim
preset `github>zystem/renovatebot:nim` (`renovate.json`; Dependabot does
not read nimble); the CI image is pinned by digest and Renovate proposes its
patch versions of 2.4. The test dependencies are minimums (`>=`), which the
preset does not raise, and `db_connector` has no tags upstream: check both
by hand when you change the tests.

## Licence

By contributing you agree that your contribution is licensed under the MIT
licence of the project (see [LICENSE](LICENSE)).
