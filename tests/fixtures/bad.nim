# A line with an expect comment must give exactly the rules it names.
import std/[net, os, osproc, random, sequtils, streams, strutils]
import checksums/md5
import db_connector/db_sqlite
from std/posix import nil

proc shell() =
  discard execShellCmd("ls -l")                         # expect: NA001
  discard execCmd("uname")                               # expect: NA001
  let n = 3
  discard execCmd("sleep " & $n)                         # expect: NA002
  discard execProcess("date")                            # expect: NA001
  let p = startProcess("ls", options = {poEvalCommand})  # expect: NA001
  p.close()

proc injection() =
  let user = paramStr(1)
  var cmd = "grep "
  cmd.add user
  discard execShellCmd(cmd)                              # expect: NA003
  for word in getEnv("WORDS").split(','):
    discard execCmdEx("echo " & word)                    # expect: NA003
  # quoteShell cleans the input (no NA003), but the command is still sh.
  discard execShellCmd("ls " & quoteShell(user))         # expect: NA002

proc sqlq(db: DbConn; id: string) =
  db.exec(sql("delete from t where id = " & id))         # expect: NA004
  let name = stdin.readLine()
  discard db.getAllRows(sql("select * from t where n = '" & name & "'"))  # expect: NA005

proc paths() =
  let f = paramStr(2)
  echo readFile("/srv/data/" & f)                        # expect: NA006/note
  removeFile(f)                                          # expect: NA006/note

# a path that came from a peer, not from the operator: a warning
proc fromPeer(sock: Socket) =
  let name = sock.recvLine()
  removeFile("/srv/spool/" & name)                       # expect: NA006/warning
  let line = stdin.readLine()
  discard readFile(line)                                 # expect: NA006/warning

proc check(token, expected: string): bool =
  token == expected                                      # expect: NA007

proc verify(mac: seq[byte]; want: seq[byte]): bool =
  result = mac == want                                   # expect: NA007

# a digest is a secret when it is made with a key
proc hmacSha256(key, msg: string): string = key & msg
proc tagOf(key, msg: string): string = msg & key

proc verifyDigest(secretKey, msg, digest: string): bool =
  hmacSha256(secretKey, msg) == digest                   # expect: NA007

proc verifyLocal(key, msg, digest: string): bool =
  let expected = tagOf(key, msg)
  expected == digest                                     # expect: NA007

proc swallow() =
  try:
    discard parseInt("x")
  except:                                                # expect: NA008
    discard
  try:
    discard parseInt("y")
  except ValueError:                                     # expect: NA008
    discard

proc weak(s: string): string =
  echo rand(10)                                          # expect: NA010
  $toMD5(s)                                              # expect: NA009

# --- across routines: a parameter is followed into the callee ---------------

proc runIt(cmd: string) =
  discard execShellCmd(cmd)                              # expect: NA002

proc userArg(): string = paramStr(1)

proc readName(s: var string) =
  s = getEnv("NAME")

proc deleteIt(path: string) =
  removeFile(path)

proc cleanup(dir: string) =
  deleteIt(dir & "/tmp")

proc findUser(db: DbConn; name: string): seq[Row] =
  db.getAllRows(sql("select * from u where n = '" & name & "'"))  # expect: NA004

proc constant(x: string): string = "ls"

proc quoted(x: string): string = quoteShell(x)

proc rec(s: string; n: int): string =
  if n == 0: s else: rec(s, n - 1)

proc across(db: DbConn) =
  runIt(paramStr(1))                                     # expect: NA003
  discard execShellCmd("echo " & userArg())              # expect: NA003
  var name = ""
  readName(name)
  discard execShellCmd("echo " & name)                   # expect: NA003
  cleanup(paramStr(2))                                   # expect: NA006/note
  discard findUser(db, paramStr(3))                      # expect: NA005
  discard execShellCmd(rec(paramStr(4), 3))              # expect: NA003
  # The summaries are exact: the input does not reach these commands.
  discard execShellCmd(constant(paramStr(5)))            # expect: NA002
  discard execShellCmd("ls " & quoted(paramStr(6)))      # expect: NA002

# --- globals, fields of objects, closures ----------------------------------

var lastArg = ""
proc remember() = lastArg = paramStr(1)

var saved = ""
proc save(s: string) = saved = s

let topArg = getEnv("TOP")

type
  Config = object
    path, name, note: string
  Opts = ref object
    dir: string

proc load(): Config = Config(path: getEnv("CFG"))
proc setName(c: var Config; n: string) = c.name = n

proc useConfig(c: Config) =
  removeFile(c.path)                                     # expect: NA006/note
  discard execShellCmd("echo " & c.name)                 # expect: NA003
  discard execShellCmd(c.note)                           # expect: NA003

proc useOpts(o: Opts) =
  removeDir(o.dir)                  # only a constant is ever written into dir

proc globalsFields() =
  remember()
  discard execShellCmd("echo " & lastArg)                # expect: NA003
  save(getEnv("SAVED"))
  discard execShellCmd(saved)                            # expect: NA003
  discard execShellCmd(topArg)                           # expect: NA003
  var c = load()
  c.setName(paramStr(2))
  c.note.add getEnv("NOTE")
  useConfig(c)
  useOpts(Opts(dir: "/tmp/x"))
  let cmd = paramStr(3)
  proc inner() =
    discard execShellCmd(cmd)                            # expect: NA003
  inner()
  let f = proc () = discard execShellCmd("echo " & cmd)  # expect: NA003
  f()

# --- proc values and methods ------------------------------------------------

type
  Handler = proc (s: string)
  Job = object
    run: Handler
  Shape = ref object of RootObj
  Square = ref object of Shape

method draw(x: Shape; arg: string) {.base.} = echo arg
method draw(x: Square; arg: string) =
  discard execShellCmd(arg)                              # expect: NA002

proc shellOut(s: string) =
  discard execShellCmd(s)                                # expect: NA002

proc valuesMethods() =
  let h: Handler = shellOut
  h(paramStr(1))                                         # expect: NA003
  let j = Job(run: shellOut)
  j.run(getEnv("JOB"))                                   # expect: NA003
  let s: Shape = Square()
  s.draw(paramStr(2))                                    # expect: NA003
  let anon = proc (cmd: string; n: int) =
    discard execShellCmd(cmd)                            # expect: NA002
  anon(getEnv("ANON"), 1)                                # expect: NA003
  # a proc value of another type cannot hold shellOut
  let count: proc (n: int) = proc (n: int) = echo n
  count(paramStr(3).len)

# --- callbacks from routines outside the project ----------------------------

var cbSeen: string

proc runEach(cmd: string) =
  discard execShellCmd(cmd)                              # expect: NA002

proc fromEnv(name: string): string = getEnv(name)
proc keep(s: string) = cbSeen = s

proc callbacksOutside() =
  let words = getEnv("WORDS").split(',')
  apply(words, runEach)                                  # expect: NA003
  # the same callback with constant input
  apply(@["date"], runEach)
  words.apply(
    proc (w: string) =                                   # expect: NA003
      discard execShellCmd("echo " & w))                 # expect: NA002
  # what a callback returns comes back through map
  let vals = @["HOME"].map(fromEnv)
  discard execShellCmd(vals[0])                          # expect: NA003
  # what a callback writes into a global
  apply(words, keep)
  discard execShellCmd(cbSeen)                           # expect: NA003

# --- resources not closed on a path (NA011) ----------------------------------

proc leakAtEnd(p: string) =
  let f = open(p)                                        # expect: NA011
  echo f.readLine()

proc leakOnReturn(p: string): string =
  let f = open(p)                                        # expect: NA011
  result = f.readLine()
  if result.len == 0: return
  f.close()

proc leakWhenOpened(p: string) =
  var f: File
  if open(f, p):                                         # expect: NA011
    echo f.readLine()

proc leakProcess() =
  let x = startProcess("ls", options = {poUsePath})      # expect: NA011
  echo x.outputStream.readAll()

proc leakOnBreak(ps: seq[string]) =
  for p in ps:
    let f = open(p)                                      # expect: NA011
    if p.len == 0: break
    f.close()

proc leakStream(p: string) =
  let s = newFileStream(p)                               # expect: NA011
  if s == nil: return
  echo s.readAll()

proc leaks() =
  leakAtEnd("a")
  echo leakOnReturn("a")
  leakWhenOpened("a")
  leakProcess()
  leakOnBreak(@["a"])
  leakStream("a")

# --- resources used or closed again after a close (NA012) --------------------

proc readClosed(p: string) =
  let f = open(p)
  f.close()
  echo f.readLine()                                      # expect: NA012

proc closedTwice(p: string) =
  let f = open(p)
  defer: f.close()                                       # expect: NA012
  echo f.readLine()
  f.close()

proc closedOnOnePath(p: string; done: bool) =
  let s = newFileStream(p)
  if s == nil: return
  if done: s.close()
  echo s.readAll()                                       # expect: NA012
  s.close()

proc closedInLoop(xs: seq[string]) =
  let f = open("out.txt", fmWrite)
  defer: f.close()                                       # expect: NA012
  for x in xs:
    f.write(x)                                           # expect: NA012
    f.close()                                            # expect: NA012

proc processTwice() =
  let x = startProcess("ls", options = {poUsePath})
  x.close()
  x.close()                                              # expect: NA012

proc afterClose() =
  readClosed("a")
  closedTwice("a")
  closedOnOnePath("a", true)
  closedInLoop(@["a"])
  processTwice()

# --- a local ref or ptr dereferenced while nil (NA013) ------------------------

type Item = ref object
  id: int

proc lookup(xs: seq[Item]; id: int): Item =
  for x in xs:
    if x.id == id: return x

proc neverSet() =
  var it: Item
  echo it.id                                             # expect: NA013

proc testedNil(xs: seq[Item]) =
  let it = lookup(xs, 1)
  if it == nil:
    echo "not found"
  echo it.id                                             # expect: NA013

proc setNil(drop: bool) =
  var it = Item(id: 1)
  if drop: it = nil
  it.id = 2                                              # expect: NA013

proc lastOf(xs: seq[Item]) =
  var last: Item
  for x in xs: last = x
  echo last.id                                           # expect: NA013

proc nilPtr() =
  var p: ptr int
  p[] = 1                                                # expect: NA013

# lookup returns nil when no item has the id: its callers must test
proc firstOf(xs: seq[Item]): Item =
  result = lookup(xs, 0)                                 # nil when lookup is

proc fromLookup(xs: seq[Item]) =
  let it = lookup(xs, 2)
  echo it.id                                             # expect: NA013

proc fromWrapper(xs: seq[Item]) =
  var it: Item
  it = firstOf(xs)
  it.id = 3                                              # expect: NA013

proc directCall(xs: seq[Item]) =
  echo lookup(xs, 4).id                                  # expect: NA013

proc directTestedNil(xs: seq[Item]) =
  if lookup(xs, 5) == nil:
    echo lookup(xs, 5).id                                # expect: NA013

proc resultNotSet(): Item =
  result.id = 6                                          # expect: NA013

proc nilDerefs() =
  neverSet()
  testedNil(@[])
  setNil(true)
  lastOf(@[])
  nilPtr()
  fromLookup(@[])
  fromWrapper(@[])
  directCall(@[])
  directTestedNil(@[])
  discard resultNotSet()

shell()
injection()
paths()
echo check("a", "b"), verify(@[], @[])
echo verifyDigest("k", "m", "d"), verifyLocal("k", "m", "d")
fromPeer(newSocket())
swallow()
globalsFields()
valuesMethods()
callbacksOutside()
leaks()
# --- a result that reports a failure, discarded (NA014) -----------------------

proc setgroups(size: csize_t; list: pointer): cint {.importc, header: "<grp.h>".}

proc dropPrivileges(uid: posix.Uid; gid: posix.Gid) =
  discard setgroups(0, nil)                              # expect: NA014
  discard posix.setgid(gid)                              # expect: NA014
  discard posix.setuid(uid)                              # expect: NA014
  discard posix.chdir("/")                               # expect: NA014

proc saveAll(fd: cint; data: string; f: File) =
  discard posix.write(fd, data.cstring, data.len)        # expect: NA014
  discard posix.fsync(fd)                                # expect: NA014
  discard f.writeBuffer(data.cstring, data.len)          # expect: NA014

afterClose()
nilDerefs()
dropPrivileges(0, 0)
saveAll(1, "", stdout)
echo weak("x")
