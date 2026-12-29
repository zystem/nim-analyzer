# Security policy

## Report a vulnerability

Do not open a public issue. Use GitHub's private report:
<https://github.com/zystem/nim-analyzer/security/advisories/new>
(the "Security" tab, "Report a vulnerability").

Say which version you used (`nim-analyzer --version`), the Nim version, the
command line, the code you analysed (or a small piece that shows it), and what
happened. A report gets a first answer within 7 days (one active maintainer:
this is a goal, not a promise).

## What happens to a report

1. The maintainer confirms the report privately (goal: within 7 days) and says
   whether it counts (see below).
2. The fix is made in a private branch of the advisory, with a regression
   test; the reporter may check it.
3. A release with the fix is made and the advisory is published, with a CVE
   when GitHub assigns one. The goal is to publish within 90 days of the
   report; a reporter who needs more or less time says so.
4. The reporter is credited by name in the advisory, unless they ask not to be.

Every report gets an answer, also when it is not a vulnerability. None has
been reported so far (2026-12-20).

## What counts

**Analysing code runs it.** nim-analyzer compiles the project as `nim check`
does: the project's `config.nims` is run by the toolchain's `nim`, and macros,
`static:` blocks, `staticExec` and `gorge` run at compile time with the rights
of the user who started the analyser. This is how Nim works, not a fault of the
analyser, and it is not a sandbox. Analyse code you do not trust only in a
container or a VM that holds no secret.

A vulnerability here:

- the analyser writes, reads or deletes a file other than the ones it is told
  to (`--sarif`, `--junit`, its own temporary folder), or runs a program other
  than the toolchain's `nim`;
- its output (SARIF, JUnit XML, text) can be made to carry markup or escape
  sequences that change what a reader of the report (GitHub code scanning, a
  CI page, a terminal) shows or does;
- a crash or a hang of the analyser on code that the same `nim check` accepts.

Not a vulnerability, report it as a public issue: a missed finding or a false
finding of a rule (the limits of each rule are in
[docs/rules.md](docs/rules.md)).

## Supported versions

Only the latest release gets fixes, including security fixes: 0.3.2, since
2026-12-29 (0.3.1 and older get none any more). When a new release is made, the one
before it gets no security updates any more. How to verify a release: the README, "Ways to
install".

## Verifying a release

The files and the image of a release are signed by the release workflow
(Sigstore, keyless): the commands and what they print are in the README,
"Ways to install". The release tag itself is signed with a maintainer's
SSH key (`git tag -s`), from 0.1.0 on. The public keys are in
[docs/allowed_signers](docs/allowed_signers), both of type ed25519:

| Maintainer | Fingerprint | Tags signed |
|---|---|---|
| zystem (owner) | `SHA256:lW4afK66UsIcTD4xXiwz2vutEsLvEYqYk+pTx+MuPHo` | v0.1.0 to v0.3.2 |
| Juliesergienko | `SHA256:CJ6sDaGpNVxXxgfEprcfe2dzmDGtEaJmmhc2vsnVSgU` | none yet (added 2026-12-28, so that she can release when the owner cannot) |

The second line's principal is `*` (any identity), so `git tag -v` names
the tagger's address, not a fixed one; the fingerprint is what to check. It
is limited to `namespaces="git"`: the key is accepted for git signatures
only, not for a signature made for another purpose (`ssh-keygen -Y sign -n
file`).
The owner's key is in the owner's GitHub account as a signing key, so
GitHub shows the owner's tags as "Verified"; the second key was not in
Juliesergienko's account on 2026-12-28 (her tags show "Verified" only once
it is). To check a tag yourself:

```bash
git clone https://github.com/zystem/nim-analyzer && cd nim-analyzer
git -c gpg.ssh.allowedSignersFile=docs/allowed_signers tag -v v0.1.0
```

```
Good "git" signature for 10708003+zystem@users.noreply.github.com with ED25519 key SHA256:lW4afK66UsIcTD4xXiwz2vutEsLvEYqYk+pTx+MuPHo
object 496b0738731b3fa5bb6f5a5ad5676c7659d28625
type commit
tag v0.1.0
...
```

(`...` cuts the tagger line and the message; run on 2026-12-22 in a fresh
clone; the file then came from this change.) The output must say
`Good "git" signature` and show one of the fingerprints above. Compare the
fingerprint with the one in the maintainer's GitHub account, since the file
in the repository is only as trustworthy as the repository. A change of the
key is announced in the release notes and made in a commit that the
previous key signed.

## Published data on vulnerabilities

Each fixed vulnerability is published as a GitHub security advisory of this
repository, with the versions affected and the version fixed:
<https://github.com/zystem/nim-analyzer/security/advisories>. None so far
(2026-12-20).

## Secrets

The project holds no secret: the workflows use only the automatic
`GITHUB_TOKEN`, with the least permissions, and no key, token or password is in
the repository or its settings (checked 2026-12-20: 0 Actions secrets). GitHub
secret scanning and push protection are on.

## Findings in dependencies and in the code

The analyser depends only on the Nim compiler and its standard library; the
tests also use `db_connector` and `checksums`. The CI runs in an image pinned
by digest and uses GitHub Actions pinned by commit hash; Renovate proposes
new versions of the Actions and the CI image every week (`renovate.json`).
The test dependencies are minimums, checked by hand.

- **A known vulnerability in a dependency** (the Nim toolchain, a test
  dependency, an Action, the CI image), found by a report, Renovate, the
  dependency review or Scorecard: critical or high severity is fixed within 14 days (an update, or
  a change that no longer uses the faulty part); medium within 60 days; low
  before the next release. A release is not made while a finding of any
  severity is open. A licence that is not OSI-approved is not accepted.
- **A finding of analysis** (the compiler's warnings and style check, the
  analyser on its own code): mended in the same pull request or the next one.
  No finding is switched off.
