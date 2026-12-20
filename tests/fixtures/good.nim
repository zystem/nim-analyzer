# Nothing here may give a finding.
import std/[os, osproc, strutils, sysrand]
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
