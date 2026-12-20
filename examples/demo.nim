import std/[os, osproc]

proc grepFor(word: string) =
  discard execShellCmd("grep -r " & word & " .")

proc checkToken(token, expected: string): bool =
  token == expected

grepFor(paramStr(1))
let user = paramStr(1)
discard execCmd("id " & user)
echo checkToken("a", "b")
