# Rules (reference)

Every rule of nim-analyzer 0.4.0: what it finds, its default level, what it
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
The first four (the command line and the environment) are the **operator's
input**: whoever runs the program chose it. They are followed the same way
and count for NA003 and NA005 as any input; for NA006 they give a note (see
there).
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

**Globals, fields, closures.** A global variable and a field of an object
are places shared by the whole project:

- input written into a global (`lastArg = paramStr(1)` in one routine, also at
  the top level of a module) is input at every read of it, in any routine;
- input written into a field (`c.path = getEnv("CFG")`, `Config(path: ...)`,
  `c.path.add x`) is input at every read of that field, **of any object of
  that type**: the field is one place, not one per object. This can give a
  finding for an object that never held input, but no flow is missed for
  being in another object;
- a routine that writes a parameter into a global or a field
  (`proc setName(c: var Config; n: string) = c.name = n`) makes it input when
  a caller passes input;
- the body of a routine declared inside another one (a closure, a nested
  `proc`, an anonymous `proc`) is checked as a part of the outer routine, so a
  captured variable keeps what it holds there. The finding is reported once,
  inside the outer routine.

**Methods and `proc` values.** What a call may run is taken broadly, so
that no routine it may run is left out:

- a call to a `method` uses the summaries of every method of the project
  with the same name and as many parameters (the overrides, and also methods
  of the same name for unrelated types). The path names the type each one is
  for: `draw(Square) -> os.execShellCmd`;
- a call through a `proc` value (a variable, a field, a parameter, `h(x)` or
  `job.run(x)`) uses the summaries of every routine of the project that is
  taken as a value somewhere in the project (assigned, passed, put into an
  object; an anonymous `proc` too) and has the same parameter types. A
  routine that is only ever called by its name is not one of them.

**Callbacks.** A routine of the project passed to a routine outside the
project (`sequtils.apply(words, runEach)`, `xs.map(fromEnv)`,
`algorithm.sort(xs, cmp)`, an anonymous `proc` given in place) may be called
there. The outside routine's body is not looked into, so it is taken that it
calls the routine, with any of its other arguments for every parameter:

- a parameter of the callback that reaches a sink is a finding at the
  callback's argument when another argument of the call holds input:
  `apply may call runEach with untrusted input, which reaches
  os.execShellCmd (apply -> runEach -> os.execShellCmd)`;
- what the callback returns is a part of the call's result (input read
  inside `fromEnv` comes back through `map`);
- what the callback writes into a global or a field is written there.

This finds a flow the outside routine may not make (`sort` passes elements,
not the comparator's other arguments) and misses what the outside routine
passes from its own state or from a later call (a handler stored by one call
and run by another): only the arguments of the same call are counted.

**Not followed:** a routine outside the project held by a `proc` value is not
looked into: the result of a call through a value also holds the input of
its arguments.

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

- Level: warning; a note when every input that reaches the path is the
  operator's (`paramStr`, `commandLineParams`, `getEnv`, `envPairs`), with
  the message "uses input from the command line or the environment as a
  path". A program or a client library reads the files its operator names
  (`$KUBECONFIG`, a path given on the command line): that is its purpose,
  not a traversal. A note is below the default `--fail-level`, so it does
  not change the exit code; it stays in the text, SARIF and JUnit output.
  Give `--fail-level:note` where the environment is not the operator's, as
  in a setuid program or a CGI script.
- Finds: untrusted input passed as a path (a parameter named `filename`,
  `path`, `dir`, `source`, `dest`, `file`, `src` or `dst`) to `readFile`,
  `writeFile`, `open`, `readLines`, `lines`, `removeFile`, `tryRemoveFile`,
  `removeDir`, `createDir`, `existsOrCreateDir`, `copyFile`,
  `copyFileWithPermissions`, `moveFile`, `copyDir`, `moveDir`, `openAsync`,
  `newFileStream`, `openFileStream` of the standard library.
- Instead: for a path from a peer (the network, an HTTP request, standard
  input), refuse `..`, absolute paths and links, or map the input to a name
  you choose (`extractFilename` and a fixed folder). For the note, nothing
  is to be written when the operator is meant to choose the file.

## NA007 secret-compare

- Level: warning.
- Finds: `==` between two strings or byte sequences where one side is named
  like a secret. The name is split into words (`apiKey` gives `api`, `key`);
  a secret is a word among `secret`, `token`, `password`, `passwd`, `pwd`,
  `passphrase`, `apikey`, `hmac`, `mac`, `signature`, `sig`, `otp`,
  `nonce`, `csrf`, `credential(s)`, `auth`, or `key` after `api`, `priv`,
  `private`, `secret`, `session`, `auth`, `signing`, `master`.
- A name with the word `digest` is reported only when one side is made with
  a key: a call of a routine whose name has `hmac`, `mac`, `sign`,
  `signature` or `keyed`, or a call given an argument named like a secret or
  with the word `key` (`hmacSha256(secretKey, msg) == digest`); for a local
  variable, a value given to it in the same routine (its definition or an
  assignment). A checksum of public data compared with a peer's
  (`dayDigest(dir, day) == digest`) leaks nothing and is not reported. A key
  that reaches the digest through a field, a global or another routine's
  body is not seen.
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

## NA011 resource-leak

- Level: warning.
- Finds: a resource opened into a local variable that a path leaves the
  routine with, still open. The resources: `open` of `syncio` (both forms),
  `newFileStream` and `openFileStream` of `streams`, `startProcess` of
  `osproc`, `newSocket` and `dial` of `net`, `open` of `memfiles`. Closed by
  `close` of the same modules. Reported at the open, with where the path
  leaves: `syncio.open opens 'f', and a path leaves readFirst at line 11
  without closing it`.
- How: the body of each routine is walked path by path (src/nim_analyzer/
  paths.nim): both sides of every `if`, every branch of `case`, a loop run
  zero or more times, `break`, `continue`, `return`, `defer` and
  `try`/`finally` (a path that leaves runs them). Paths are kept apart, not
  merged. A test of the open splits the paths: after `if not open(f, p):
  return` or `if s == nil: return` (also `s.isNil`), the path that returns
  has nothing open. A call to a `{.noreturn.}` routine (`quit`) ends its path.
- Not reported, because the resource is no longer the routine's to close:
  it is returned (also as the value of the body), assigned to `result`, a
  field, a global or another variable; passed to a routine other than those
  of the modules above (a routine of the project may close it); wrapped into
  a new resource (`newFileStream(f)`); named inside a closure.
- Does not find: a path that leaves by an exception (`raise`, or a call that
  raises between the open and the close), since nearly every call may raise;
  `let ok = open(f, p)` followed by a test of `ok` (the variable is not
  followed, so `f` is left out); a resource opened again before it is closed;
  a resource held in a field or a global. A routine with more than 512 paths
  at one point is not checked.
- Instead: `defer: f.close()` right after the open, or `try`/`finally`.

## NA012 use-after-close

- Level: warning.
- Finds, on the same paths and for the same resources as NA011:
  - a resource used after a path closed it: a call of a routine of its
    module (`f.readLine()`, `s.readAll()`, `f.write(x)`), or a field or an
    index read (`m.size`). Reported at the use: `syncio.readLine uses 'f'
    after a path closed it at line 6`;
  - a File or a Process closed a second time: `'f' is closed again after a
    path closed it at line 12`. A second `close` of a File calls `fclose` on
    a FILE that was freed; of a Process, closes its handles again, whose
    numbers may by then belong to other files.
- Reported when at least one path reaches the use closed, as with NA011:
  `if done: s.close()` followed by `s.readAll()` is reported. The line of the
  close is the first close that a path reached it from. A `close` in a
  `defer` that follows an explicit `close` is a second close.
- Not reported:
  - a second `close` of a FileStream, a Socket or a MemFile, which do
    nothing the second time (they set their handle to nil or to an invalid
    value);
  - a test of the variable (`f.isNil`, `f == nil`, `$f`), or `echo f`;
  - a use after the variable was opened again (`f = open(p)`) or given
    another value;
  - a resource passed to a routine outside its module after a close (that
    routine may test it).
- Does not find: the cases NA011 does not follow (a path that leaves by an
  exception, `let ok = open(f, p)`, a resource in a field or a global); two
  variables that hold the same resource (`let g = f` hands it over, and `f`
  is no longer followed).
- Instead: close a resource once, after its last use; use `defer:
  f.close()` and no explicit `close`, or open it again before using it.

## NA013 nil-deref

- Level: warning.
- Finds: a local `ref` or `ptr` variable dereferenced (`x.field`, `x[]`,
  `x[i]`) on a path where it is surely nil. It is surely nil:
  - after `var x: T` with no value;
  - after `x = nil`;
  - on the side of a test where it is nil: `x == nil`, `x.isNil`, and the
    other side of `x != nil`, `not x.isNil`, also inside `and` and `or`;
  - after `x = find(k)` (or `let x = find(k)`), on one of two paths, when
    `find` is a routine of the project that returns nil on a path of its
    own: `return nil`, a `result` it never sets on some path (a loop that
    finds nothing and falls off the end), or the result of another such
    routine.

  The result of such a routine dereferenced with no variable is reported
  too: `find(k).f` with no test, or `find(k).f` on the side of
  `find(k) == nil`. A test of the same call, with the same arguments (names,
  literals and fields only), counts: `if find(k) != nil: echo find(k).f` is
  not reported. `result` itself is followed from the start of its routine,
  so `result.f = 1` before `new(result)` is reported.

  Reported at the dereference, with where the path made it nil: `'it' is
  dereferenced while nil on a path: tested as nil at line 17`; `'it' is
  dereferenced while nil on a path: the result of lookup, which can return
  nil (line 9), at line 21`; `the result of lookup is dereferenced with no
  test, and lookup can return nil (line 9)`.
- How: on the same paths as NA011 (src/nim_analyzer/paths.nim). A test of
  `x` keeps apart the paths where it is nil and those where it is not, and
  drops a path from the side it cannot take. A failed `assert` or
  `doAssert` ends its path, so `doAssert x != nil` is a test. Which routines
  return nil is found by the same walk, before the checks: a path that
  leaves the routine with `result` nil marks it, with the line where it
  became nil; this is done again until no routine is added
  (src/nim_analyzer/checks.nim, `findNilReturns`).
- Not reported:
  - a parameter, and a value from a routine outside the project, a method,
    a `proc` value, or a routine of the project that never returns nil:
    they may be nil or not, until a test says it is nil;
  - a variable given a value by `new(x)`, an object constructor, `new(T)`,
    `create(T)`;
  - a variable passed by `var` or by `addr`, or named inside a closure (the
    closure or the routine may set it);
  - a global, a field.
- Does not find: a nil from a routine outside the project (`getOrDefault`
  of a table of refs, for example), unless it is tested; a path that leaves
  by an exception. How two values are related is not followed: after
  `let n = if x != nil: 1 else: 0`, `if n > 0: x.f` is reported, since the
  path where `x` is nil goes on to `x.f`; test `x` itself there. As with
  NA011, a path is not checked for whether it can really run: a loop that
  runs zero times is a path (`var last: T; for x in xs: last = x; last.f` is
  reported).
- Instead: give it a value on every path before the use, or return (or
  raise) on the side of the test where it is nil.

## NA014 unchecked-result

- Level: warning.
- Finds: `discard` of the result of a call that reports a failure only by
  its result:
  - a privilege drop: `setuid`, `setgid`, `seteuid`, `setegid`, `setreuid`,
    `setregid` of `posix`, and `setresuid`, `setresgid`, `setgroups`,
    `initgroups` where the project imports them from C itself (`importc`).
    If it fails, the program goes on with the privileges it had;
  - a change of folder: `chdir`, `fchdir` of `posix`, and `chroot`
    imported from C;
  - `fsync`, `fdatasync`, `ftruncate`, `dup2`, `mlock`, `mlockall` of
    `posix` (also imported from C): a failure is not seen;
  - a read or a write that may do only a part: `write`, `read`, `pwrite`,
    `pread`, `send`, `recv`, `sendto`, `recvfrom` of `posix`;
    `writeBuffer`, `readBuffer`, `writeBytes`, `writeChars`, `readBytes`,
    `readChars` of `syncio`; `send` and `recv` of `net` with a `pointer`
    and a size; `trySend` of `net`.

  Reported at the name of the routine: `the result of posix.setuid is
  discarded: if it fails, the program goes on with the privileges it had`.
- How: on the typed AST, at each `discard` statement whose value is such a
  call (after conversions). Nim makes every result that is not used be
  discarded, so `discard` is where a result is dropped.
- Not reported:
  - `close` of `posix`: it is discarded on purpose in many places (closing
    a descriptor after another failure), and it is left out;
  - `posix.write` to the descriptor 1 or 2 (standard output or error), as a
    literal or a constant: text for a person, often written in a signal
    handler right before exit, where nothing can be done with a failure;
  - `send` of `net` with a string and `recv` into a `var string`: the first
    raises on a failure, the second leaves the length in the string.
- Does not find: a result put into a variable that is never tested
  (`let n = posix.write(...)` and no test of `n`); a routine outside this
  list, such as one of a library that returns an error code.
- Instead: test the result. Stop when a privilege drop, a change of folder
  or `fsync` fails; repeat a short read or write until all of it is done, or
  fail.
