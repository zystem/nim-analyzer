# Nothing here may give a finding.
import std/[os, osproc, streams, strutils, sysrand]
import db_connector/db_sqlite
from std/posix import nil

proc run() =
  let user = paramStr(1)
  let p = startProcess("grep", args = [user, "file"], options = {poUsePath})
  p.close()
  echo user.len + 1

proc sqlq(db: DbConn; id: string) =
  db.exec(sql"delete from t where id = ?", id)

proc names(a, b: string): bool =
  a == b                                                 # not a secret name

proc handled() =
  try:
    discard parseInt("x")
  except ValueError as e:
    echo "bad number: ", e.msg

proc tok(): seq[byte] = urandom(16)

run()
echo names("a", "b"), tok().len
handled()

proc algOf(k: string): string = "HS256"
proc macJose(k: string): string = "HS" & k
proc pick(alg, tokenLabel, wantLabel, sig: string): bool =
  alg == macJose("256") or tokenLabel == wantLabel or sig == ""
echo pick("a", "b", "c", "d"), algOf("x")

# a digest of public data, compared with a peer's: nothing secret leaks
proc dayDigest(dir, day: string): string = dir & day
proc sameDay(dir, day, digest: string): bool =
  dayDigest(dir, day) == digest
proc sameLocal(dir, day, peerDigest: string): bool =
  var mine = ""
  mine = dayDigest(dir, day)
  mine == peerDigest
echo sameDay("a", "b", "c"), sameLocal("a", "b", "c")

# Resources closed on every path, or passed on: no NA011.
type Holder = object
  f: File
var keptFile: File

proc closedByDefer(p: string): string =
  let f = open(p)
  defer: f.close()
  if p.len == 0: return ""
  f.readLine()

proc closedByFinally(p: string) =
  var f: File
  if not open(f, p): return
  try:
    echo f.readLine()
  finally:
    close(f)

proc returned(p: string): File =
  let f = open(p)
  f

proc stored(p: string): Holder =
  let f = open(p)
  result.f = f

proc kept(p: string) =
  let f = open(p)
  keptFile = f

proc closeIt(f: File) = f.close()

proc passedOn(p: string) =
  let f = open(p)
  closeIt(f)

proc captured(p: string): proc () =
  let f = open(p)
  result = proc () = f.close()

proc streamNil(p: string) =
  let s = newFileStream(p)
  if s.isNil: return
  defer: s.close()
  echo s.readAll()

proc stops(p: string) =
  let f = open(p)
  if p.len == 0: quit(1)
  f.close()

proc loopsUntilEnd(p: string) =
  let f = open(p)
  while true:
    if f.endOfFile: break
    echo f.readLine()
  f.close()

proc everyBranch(p: string; k: int) =
  let f = open(p)
  case k
  of 0: f.close()
  else: f.close()

proc wrapped(p: string) =
  let f = open(p)
  let s = newFileStream(f)
  s.close()

echo closedByDefer("a"); closedByFinally("a"); discard returned("a")
discard stored("a"); kept("a"); passedOn("a"); discard captured("a")
proc openedAgain(p: string) =
  var f = open(p)
  f.close()
  f = open(p)
  echo f.readLine()
  f.close()

proc nilAfterClose(p: string) =
  var f: File
  if not open(f, p): return
  echo f.readLine()
  f.close()
  if f.isNil: echo "never opened"

proc openedInLoop(ps: seq[string]) =
  for p in ps:
    let f = open(p)
    echo f.readLine()
    f.close()

proc streamTwice(p: string) =
  # a FileStream that is closed again does nothing (fsClose sets f to nil)
  let s = newFileStream(p)
  if s == nil: return
  s.close()
  s.close()

streamNil("a"); stops("a"); loopsUntilEnd("a"); everyBranch("a", 1); wrapped("a")
type Item = ref object
  id: int

proc lookup(xs: seq[Item]; id: int): Item =
  for x in xs:
    if x.id == id: return x

proc returnsOnNil(xs: seq[Item]) =
  let it = lookup(xs, 1)
  if it == nil: return
  echo it.id

proc raisesOnNil(xs: seq[Item]) =
  let it = lookup(xs, 1)
  if it.isNil: raise newException(ValueError, "not found")
  echo it.id

proc assertsNotNil(given: bool) =
  var it: Item
  if given: it = Item(id: 1)
  doAssert it != nil
  echo it.id

proc setOnNil(xs: seq[Item]) =
  var it = lookup(xs, 1)
  if it.isNil: it = Item()
  echo it.id

proc setByNew() =
  var it: Item
  new(it)
  it.id = 1

proc setOnEveryBranch(k: int) =
  var it: Item
  case k
  of 0: it = Item()
  else: it = new(Item)
  echo it.id

proc testedInLoop(xs: seq[Item]) =
  var best: Item
  for x in xs:
    if best == nil or x.id > best.id: best = x
  if best != nil: echo best.id

proc setByClosure() =
  var it: Item
  proc fill() = it = Item()
  fill()
  echo it.id

proc fromParam(it: Item) =
  if it.isNil: echo "nil"
  echo "given"

# lookup returns nil when no item has the id; these callers test it
proc testedResult(xs: seq[Item]) =
  let it = lookup(xs, 2)
  if it != nil: echo it.id

proc testedCallTwice(xs: seq[Item]) =
  if lookup(xs, 3) != nil and lookup(xs, 3).id > 0:
    echo lookup(xs, 3).id
  if not lookup(xs, 4).isNil: echo lookup(xs, 4).id

proc assertedResult(xs: seq[Item]) =
  let it = lookup(xs, 5)
  doAssert it != nil
  echo it.id

proc orRaise(xs: seq[Item]; id: int): Item =
  result = lookup(xs, id)
  if result == nil: raise newException(KeyError, "no item " & $id)

proc made(): Item =
  new(result)
  result.id = 6

proc built(): Item = Item(id: 7)

proc neverNil(xs: seq[Item]) =
  echo orRaise(xs, 8).id
  echo made().id
  let b = built()
  echo b.id

# results that report a failure: tested, or left alone where nothing is lost
proc checkedCalls(uid: posix.Uid; fd: cint; data: string) =
  if posix.setuid(uid) != 0: quit "cannot drop privileges"
  if posix.write(fd, data.cstring, data.len) != data.len: quit "short write"
  if posix.fsync(fd) != 0: quit "fsync failed"
  discard posix.close(fd)                     # close is left out
  discard posix.write(2, "bye\n".cstring, 4)  # standard error

checkedCalls(0, 1, "")
testedResult(@[]); testedCallTwice(@[]); assertedResult(@[]); neverNil(@[])
openedAgain("a"); nilAfterClose("a"); openedInLoop(@["a"]); streamTwice("a")
returnsOnNil(@[]); raisesOnNil(@[]); assertsNotNil(true); setOnNil(@[])
setByNew(); setOnEveryBranch(0); testedInLoop(@[]); setByClosure(); fromParam(nil)
