# Rules (reference)

Every rule of nim-analyzer 0.1.0: what it finds, its default level, what it
does not find, and what to write instead. `nim-analyzer --list-rules` prints
the same list; a test (`tests/tanalyzer.nim`, suite "docs") fails when a rule
has no section here.

Levels: `error`, `warning`, `note`. The exit code is 1 when a finding is at
or above `--fail-level` (default `warning`). A level cannot be changed per rule
yet, and there is no way to switch a rule off.

**Untrusted input** (rules NA003, NA005, NA006) is the result of:
`paramStr`, `commandLineParams`, `getEnv`, `envPairs`; `readLine`,
`readAll`, `readLines` of `syncio`; `recv`, `recvLine`, `recvFrom` of `net`
and `asyncnet`; `getContent`, `postContent`, `body` of `httpclient`; the
fields `body`, `url`, `headers`, `hostname` of an `asynchttpserver.Request`.
It is followed through `let`/`var`, assignment, `add`/`&=` and other calls with a `var` string as
the first argument, `for` loops, and any expression whose type is a string,
a `cstring`, a `char` or a sequence or array of them. A number, a `bool` or
an object made from input is not followed. A value passed through
`quoteShell`, `quoteShellPosix`, `quoteShellWindows`, `quoteShellCommand` or
`dbQuote` counts as cleaned (for every rule).

**Across routines.** For every routine of the project (the files that are
analysed) the analyser computes a summary: which parameters reach its result,
which reach its `var` parameters, and which reach a sink of NA003, NA005 or
NA006 inside it, also through the routines it calls. A call then uses the
summary, so:

- `runIt(paramStr(1))`, where `runIt(cmd)` runs `execShellCmd(cmd)`, gives
  NA003 at the call, with the routines on the way in the message
  (`runIt -> os.execShellCmd`); inside `runIt` the same line is NA002, since
  the command is built from a parameter there;
- a routine that returns untrusted input (`proc arg(): string = paramStr(1)`)
  and one that writes it into a `var` parameter are sources to their callers;
- the summary is exact: a routine whose result does not depend on its
  parameter, or that cleans it with `quoteShell`, passes no input on.

The summaries are computed again until none changes (recursion included). A
routine outside the project (the standard library, a package) has no summary:
its result counts as holding the input of any of its arguments that are
strings, and its body is not looked into.

**Not followed (0.1.0):** a global variable, a field of an object, a closure
or a routine called through a `proc` value or a method. Such a flow gives
NA002 or NA004 at most, never NA003 or NA005.

## NA001 shell-exec

- Level: warning.
- Finds: a call that runs a command through `/bin/sh -c`, with a constant
  command: `os.execShellCmd`, `osproc.execCmd`, `osproc.execCmdEx`, and
  `osproc.execProcess` / `osproc.startProcess` when their options hold
  `poEvalCommand` (`execProcess` has it by default).
- Instead: `startProcess(cmd, args = [...], options = {poUsePath})`.

## NA002 shell-exec-dynamic

- Level: warning.
- Finds: the calls of NA001 with a command that is built at run time and
  holds no untrusted input that the analyser can see.
- Instead: the same as NA001; do not build shell commands from strings.

## NA003 command-injection

- Level: error.
- Finds: the calls of NA001 with a command that holds untrusted input.
- Instead: pass the input as one element of `args` to `startProcess` without
  `poEvalCommand`.

## NA004 sql-dynamic

- Level: warning.
- Finds: an `SqlQuery` of `db_connector` (`sql(...)`) made from a string built
  at run time.
- Instead: a constant query with `?` placeholders and the values as arguments:
  `db.exec(sql"delete from t where id = ?", id)`.

## NA005 sql-injection

- Level: error.
- Finds: an `SqlQuery` made from a string that holds untrusted input.
- Instead: the same as NA004.

## NA006 path-from-input

- Level: warning.
- Finds: untrusted input passed as a path (a parameter named `filename`,
  `path`, `dir`, `source`, `dest`, `file`, `src` or `dst`) to `readFile`,
  `writeFile`, `open`, `readLines`, `lines`, `removeFile`, `tryRemoveFile`,
  `removeDir`, `createDir`, `existsOrCreateDir`, `copyFile`,
  `copyFileWithPermissions`, `moveFile`, `copyDir`, `moveDir`, `openAsync`,
  `newFileStream`, `openFileStream` of the standard library.
- Instead: refuse `..`, absolute paths and links, or map the input to a name
  you choose (`extractFilename` and a fixed folder).

## NA007 secret-compare

- Level: warning.
- Finds: `==` between two strings or byte sequences where one side is named
  like a secret. The name is split into words (`apiKey` gives `api`, `key`);
  a secret is a word among `secret`, `token`, `password`, `passwd`, `pwd`,
  `passphrase`, `apikey`, `hmac`, `mac`, `digest`, `signature`, `sig`, `otp`,
  `nonce`, `csrf`, `credential(s)`, `auth`, or `key` after `api`, `priv`,
  `private`, `secret`, `session`, `auth`, `signing`, `master`.
- Not reported: a comparison with a constant (`sig == ""`); a name that ends
  in a word that describes a secret rather than holding it (`tokenLabel`,
  `passwordLen`, `keyId`: the list is `notSecretTails` in
  `src/nim_analyzer/checks.nim`); a comparison where the other side is such a
  name (`q.alg == macJose(k)`).
- Instead: compare in constant time: OR together the XOR of every byte pair,
  check the lengths, then test the result once.

## NA008 empty-except

- Level: warning.
- Finds: an `except` branch whose body is empty, `discard` or only comments,
  with or without an exception type.
- Instead: handle the error, log it, or let it pass; catch the narrowest type.

## NA009 weak-hash

- Level: warning.
- Finds: `toMD5`, `getMD5`, `md5Init`, `md5Update`, `md5Final` (module `md5`,
  e.g. `checksums/md5`) and `secureHash`, `secureHashFile`, `newSha1State`,
  `update`, `finalize` (module `sha1`).
- Instead: SHA-256 or better for integrity; a password hash (argon2, scrypt,
  bcrypt) for passwords.

## NA010 insecure-random

- Level: note.
- Finds: `rand`, `sample`, `shuffle`, `gauss` of `std/random`.
- Instead: `std/sysrand` (`urandom`) for keys, tokens, nonces and passwords.
  Below the default `--fail-level`, so it does not change the exit code.
