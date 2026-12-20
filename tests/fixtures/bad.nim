# A line with an expect comment must give exactly the rules it names.
import std/[os, osproc, random, strutils]
import checksums/md5
import db_connector/db_sqlite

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
  echo readFile("/srv/data/" & f)                        # expect: NA006
  removeFile(f)                                          # expect: NA006

proc check(token, expected: string): bool =
  token == expected                                      # expect: NA007

proc verify(mac: seq[byte]; want: seq[byte]): bool =
  result = mac == want                                   # expect: NA007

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

shell()
injection()
paths()
echo check("a", "b"), verify(@[], @[])
swallow()
echo weak("x")
