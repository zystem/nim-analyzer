# Nothing here may give a finding.
import std/[os, osproc, streams, strutils, sysrand]
import db_connector/db_sqlite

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
openedAgain("a"); nilAfterClose("a"); openedInLoop(@["a"]); streamTwice("a")
