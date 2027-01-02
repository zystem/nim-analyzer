# Governance

nim-analyzer is a small project with two maintainers; nearly all the code is
written by one of them. This file says how it is run, so that a contributor
knows what to expect, a user knows what the controls are, and the project can
go on if one maintainer cannot.

## Decisions

- A change is merged when the required checks pass (`test (Nim 2.4.2)`,
  `dco / Signed-off-by` and `dependency-review / dependency-review`, set in
  the ruleset `main`; the last one since 2027-01-02, when the shared
  workflow of zystem/ci replaced the repository's own `dependency review`)
  and a maintainer agrees. Nobody else's approval is required (see "Reviews").
- A new rule, option or message comes with a test, its line in the docs and a
  changelog line (see [CONTRIBUTING.md](CONTRIBUTING.md)).
- A disagreement is settled in the issue or pull request in public; when the
  maintainers disagree, the owner decides and says why.

## Roles

| Role | Who | What they do |
|---|---|---|
| Maintainer, owner | [@zystem](https://github.com/zystem) | decides, reviews and merges, makes releases, answers security reports, holds the settings of the repository and the OpenSSF badge entry |
| Maintainer | [@Juliesergienko](https://github.com/Juliesergienko) | reviews and merges pull requests, triages issues, can make a release |
| Contributor | anyone | opens issues and pull requests under [CONTRIBUTING.md](CONTRIBUTING.md) |
| Reporter | anyone | reports a vulnerability privately under [SECURITY.md](SECURITY.md) |

## Reviews

One person writes nearly all the code, so a required approval by a second
person would block every merge. The required checks decide instead, and the
maintainers review each other's changes by convention. This is a known limit,
not a claim of independent review.

## Access to sensitive resources

Members with access to sensitive resources (the repository settings, the
releases, the badge entry), as of 2026-12-20. This is the complete list; it is
changed in this file when access is given or taken back.

| Who | Access | State |
|---|---|---|
| [@zystem](https://github.com/zystem) | admin of the repository; owns the badge entry | active |
| [@Juliesergienko](https://github.com/Juliesergienko) | write access to the repository (invited 2026-12-20; the invitation was open when this file was written) | second maintainer; has not yet made a change here |

There is no secret to share: the workflows use only the automatic
`GITHUB_TOKEN` (0 Actions secrets, checked 2026-12-20), and the project has no
registry account or domain name.

## Adding people

A contributor gets no more than read access by default. Before anyone is given
write access or more, the owner reads their earlier pull requests and reviews
and asks for their GitHub account to use two-factor authentication. The new
access is written in the table above in a pull request, with the date. Access
is taken back when a person is inactive for a year or asks for it.

## If one maintainer cannot go on

The project must be able to answer issues, accept changes and release a
version within a week of the loss of either maintainer.

| Task | What it needs | Who can do it |
|---|---|---|
| create and close issues, label and answer | write access | either |
| review and merge a pull request | write access; the required checks pass (the ruleset `main`) | either |
| make a release | write access to push a tag, signed with the maintainer's own SSH key, which is in [docs/allowed_signers](docs/allowed_signers) (both maintainers' keys are); the release workflow signs the files with its own identity, no person holds a project key | either |
| update the dependencies | Renovate opens the pull requests (Actions, the CI image, `checksums`); merge them when CI passes | either |
| change the settings, the ruleset, the security settings, give or take access, the badge entry | admin | the owner only (a personal repository has no role between write and owner) |
| read private vulnerability reports | admin or security manager | the owner only; see [SECURITY.md](SECURITY.md) |

Nothing else is needed: the CI keeps no secret that a person could lose, and
the licence (MIT) lets anyone who has the repository carry on.

If the **owner** is the one who cannot go on, the second maintainer carries on
with write access as above. Taking over the settings and the badge entry needs
the owner's account to be handed over or the repository to be transferred
(Settings, Transfer ownership); the owner keeps the arrangement for that in a
place the second maintainer can reach. Moving the project to an organisation
with two owners would remove this single point; it is not planned yet.

## Status

Maintained; the latest release is 0.4.0 (2027-01-01). If the project is abandoned, this
file and the README will say so.
