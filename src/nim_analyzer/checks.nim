## The rules. Each routine body arrives here after semantic checking: every
## identifier is resolved to its symbol, overloads are chosen, templates and
## macros are expanded and default arguments are filled in. A rule therefore
## matches `os.execShellCmd` by its symbol and module, not by its name.

import std/[sets, strutils, tables]
import compiler/[ast, astalgo, lineinfos, msgs, options]
import findings

type
  Ctx* = ref object
    conf*: ConfigRef
    projectDirs*: seq[string]   ## absolute folders whose files are analysed
    isProject: Table[int32, bool]
    seen: HashSet[string]
    findings*: seq[Finding]

  Sink = object
    modules: seq[string]
    names: seq[string]
    params: seq[string]         ## names of the parameters that are the sink

const
  shellAlways = [("os", "execShellCmd"), ("osproc", "execCmd"),
                 ("osproc", "execCmdEx")]
  shellIfEval = [("osproc", "execProcess"), ("osproc", "startProcess")]

  pathSink = Sink(
    modules: @["syncio", "os", "osfiles", "osdirs", "oscommon", "paths", "files",
               "dirs", "asyncfile", "streams", "memfiles"],
    names: @["readFile", "writeFile", "open", "readLines", "lines", "removeFile",
             "tryRemoveFile", "removeDir", "createDir", "existsOrCreateDir",
             "copyFile", "copyFileWithPermissions", "moveFile", "copyDir",
             "moveDir", "openAsync", "newFileStream", "openFileStream", "memfiles.open"],
    params: @["filename", "path", "dir", "source", "dest", "file", "src", "dst"])

  sqlSink = Sink(modules: @["db_common", "db_sqlite", "db_postgres", "db_mysql"],
                 names: @["sql"], params: @["query"])

  # Calls whose result is untrusted input.
  sources = {
    "cmdline": @["paramStr", "commandLineParams"],
    "os": @["paramStr", "commandLineParams", "getEnv", "envPairs"],
    "envvars": @["getEnv", "envPairs"],
    "syncio": @["readLine", "readAll", "readLines"],
    "net": @["recv", "recvLine", "recvFrom"],
    "asyncnet": @["recv", "recvLine", "recvFrom"],
    "httpclient": @["getContent", "postContent", "body"],
  }.toTable

  # Fields of a request object that hold what the client sent.
  sourceFields = {"asynchttpserver": @["body", "url", "headers", "hostname"]}.toTable

  # A value passed through one of these is taken as cleaned.
  sanitizers = ["quoteShell", "quoteShellPosix", "quoteShellWindows",
                "quoteShellCommand", "dbQuote"]

  secretWords = ["secret", "token", "password", "passwd", "pwd", "passphrase",
                 "apikey", "hmac", "mac", "digest", "signature", "sig", "otp",
                 "nonce", "csrf", "credential", "credentials", "auth"]

const notSecretTails = ["label", "serial", "name", "id", "type", "kind", "url",
  "uri", "path", "file", "count", "len", "length", "size", "index", "idx",
  "prefix", "suffix", "header", "field", "mode", "version", "info", "format",
  "alg", "algorithm", "scheme", "method", "model", "slot", "env", "var", "flag",
  "policy", "ttl", "expiry", "expires", "time", "date", "source", "location"]

# --- helpers ---------------------------------------------------------------

proc moduleOf(s: PSym): string =
  let m = getModule(s.skipGenericOwner)
  if m != nil: m.name.s else: ""

proc callee(n: PNode): PSym =
  if n.kind in nkCallKinds and n.len > 0 and n[0].kind == nkSym and
      n[0].sym.kind in routineKinds:
    n[0].sym
  else:
    nil

proc isCallTo(n: PNode; module, name: string): bool =
  let s = callee(n)
  s != nil and s.name.s == name and moduleOf(s) == module

proc paramName(s: PSym; i: int): string =
  ## Name of the formal parameter that argument `i` (1-based) binds to.
  let t = s.typ
  if t == nil or t.n == nil or i >= t.n.len: return ""
  let p = t.n[i]
  if p.kind == nkSym: p.sym.name.s else: ""

proc firstParamIsVar(s: PSym): bool =
  let t = s.typ
  if t == nil or t.n == nil or t.n.len < 2 or t.n[1].kind != nkSym: return false
  let pt = t.n[1].sym.typ
  pt != nil and pt.kind == tyVar

proc skipConv(n: PNode): PNode =
  result = n
  while result.kind in {nkHiddenStdConv, nkHiddenSubConv, nkConv, nkHiddenDeref,
                        nkStringToCString, nkCStringToString, nkHiddenAddr,
                        nkStmtListExpr} and result.len > 0:
    result = result[^1]

proc isConstString(n: PNode): bool =
  let n = skipConv(n)
  case n.kind
  of nkStrLit..nkTripleStrLit, nkNilLit: true
  of nkSym: n.sym.kind == skConst
  else: false

proc isStringish(t: PType): bool =
  if t == nil: return false
  let t = t.skipTypes(abstractInst + {tyVar, tyLent, tySink, tyRange})
  case t.kind
  of tyString, tyCstring, tyChar: true
  of tySequence, tyArray, tyOpenArray, tyVarargs, tyUncheckedArray:
    let e = t.elementType.skipTypes(abstractInst)
    e.kind in {tyString, tyCstring, tyChar, tyUInt8}
  else: false

proc rootSym(n: PNode): PSym =
  var n = n
  while true:
    case n.kind
    of nkSym: return n.sym
    of nkDotExpr, nkBracketExpr, nkHiddenDeref, nkDerefExpr, nkCheckedFieldExpr,
       nkHiddenAddr, nkAddr, nkHiddenStdConv, nkHiddenSubConv, nkConv,
       nkObjDownConv, nkObjUpConv:
      if n.len == 0: return nil
      n = if n.kind in {nkHiddenStdConv, nkHiddenSubConv, nkConv}: n[^1] else: n[0]
    else: return nil

proc splitWords(s: string): seq[string] =
  ## "apiKey_value" -> @["api", "key", "value"]
  var cur = ""
  for i, c in s:
    if c == '_' or not c.isAlphaNumeric:
      if cur.len > 0: result.add cur.toLowerAscii
      cur = ""
    elif c.isUpperAscii and cur.len > 0 and not s[i-1].isUpperAscii:
      result.add cur.toLowerAscii
      cur = $c
    else:
      cur.add c
  if cur.len > 0: result.add cur.toLowerAscii

proc operandName(n: PNode): string =
  let n = skipConv(n)
  case n.kind
  of nkSym: n.sym.name.s
  of nkDotExpr, nkCheckedFieldExpr:
    if n.len > 1 and n[1].kind == nkSym: n[1].sym.name.s else: ""
  of nkBracketExpr: operandName(n[0])
  of nkCallKinds:
    let s = callee(n)
    if s != nil: s.name.s else: ""
  else: ""

proc looksSecret(name: string): bool =
  let w = splitWords(name)
  # "tokenLabel", "secretName", "passwordLen": data about a secret, not the secret.
  if w.len > 1 and w[^1] in notSecretTails: return false
  for x in w:
    if x in secretWords: return true
  for i in 0 ..< w.len - 1:
    if w[i+1] == "key" and w[i] in ["api", "priv", "private", "secret", "session",
                                    "auth", "signing", "master"]:
      return true

# --- locations and reporting ----------------------------------------------

proc inProject(c: Ctx; info: TLineInfo): bool =
  let k = info.fileIndex.int32
  if k < 0: return false
  if k in c.isProject: return c.isProject[k]
  let f = toFullPath(c.conf, info.fileIndex)
  var r = false
  for d in c.projectDirs:
    if f.startsWith(d & "/"):
      r = true
      break
  c.isProject[k] = r
  r

proc report(c: Ctx; rule: RuleId; info: TLineInfo; msg: string;
            level = rules[rule].level) =
  let f = toFullPath(c.conf, info.fileIndex)
  let line = info.line.int
  let col = info.col.int + 1
  let key = $rule & "|" & f & "|" & $line & "|" & $col
  if c.seen.containsOrIncl(key): return
  c.findings.add Finding(rule: rule, level: level, file: f, line: line, col: col,
                         message: msg)

# --- taint (intra-procedural, flow-insensitive) ----------------------------

type Taint = object
  syms: HashSet[int]

proc key(s: PSym): int = cast[int](s)

proc isSource(n: PNode): bool =
  let s = callee(n)
  if s != nil:
    let m = moduleOf(s)
    return m in sources and s.name.s in sources[m]
  if n.kind == nkDotExpr and n.len > 1 and n[1].kind == nkSym and
      n[0].typ != nil:
    let t = n[0].typ.skipTypes(abstractInst + {tyVar, tyPtr, tyRef})
    if t.sym != nil:
      let m = moduleOf(t.sym)
      return m in sourceFields and t.sym.name.s == "Request" and
        n[1].sym.name.s in sourceFields[m]
  false

proc tainted(t: Taint; n: PNode): bool =
  if n == nil: return false
  case n.kind
  of nkSym:
    return n.sym.key in t.syms
  of nkEmpty, nkNone, nkLiterals, nkNilLit, nkType, nkProcDef, nkFuncDef,
     nkMethodDef, nkIteratorDef, nkLambda, nkDo:
    return false
  else: discard
  if isSource(n): return true
  let s = callee(n)
  if s != nil and s.name.s in sanitizers: return false
  # A number, a bool or an object made from input is not followed further.
  if n.typ != nil and n.kind notin {nkStmtList, nkStmtListExpr} and
      not isStringish(n.typ):
    return false
  let first = if s != nil: 1 else: 0
  for i in first ..< n.safeLen:
    if tainted(t, n[i]): return true
  false

proc mark(t: var Taint; s: PSym): bool =
  if s == nil or s.kind notin {skVar, skLet, skResult, skForVar, skParam, skTemp}:
    return false
  not t.syms.containsOrIncl(s.key)

proc propagate(t: var Taint; n: PNode): bool =
  ## One pass over `n`; true when a new symbol became tainted.
  if n == nil: return false
  case n.kind
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkMacroDef, nkTemplateDef,
     nkConverterDef, nkTypeSection:
    return false
  of nkIdentDefs, nkVarTuple:
    if n.len >= 2 and tainted(t, n[^1]):
      for i in 0 ..< n.len - 2:
        if n[i].kind == nkSym and t.mark(n[i].sym): result = true
  of nkAsgn, nkFastAsgn, nkSinkAsgn:
    if tainted(t, n[1]) and t.mark(rootSym(n[0])): result = true
  of nkForStmt:
    if tainted(t, n[^2]):
      for i in 0 ..< n.len - 2:
        let v = n[i]
        if v.kind == nkSym and t.mark(v.sym): result = true
        elif v.kind == nkVarTuple:
          for x in v:
            if x.kind == nkSym and t.mark(x.sym): result = true
  of nkCallKinds:
    # add(s, x), s &= x, insert(s, x): the first argument is a `var` string.
    let s = callee(n)
    if s != nil and n.len > 2 and firstParamIsVar(s) and isStringish(n[1].typ):
      for i in 2 ..< n.len:
        if tainted(t, n[i]):
          if t.mark(rootSym(n[1])): result = true
          break
  else: discard
  for i in 0 ..< n.safeLen:
    if propagate(t, n[i]): result = true

proc computeTaint(body: PNode): Taint =
  result = Taint(syms: initHashSet[int]())
  var rounds = 0
  while propagate(result, body) and rounds < 50:
    inc rounds

# --- the rules -------------------------------------------------------------

proc hasEvalCommand(n: PNode): bool =
  let n = skipConv(n)
  case n.kind
  of nkSym:
    if n.sym.name.s == "poEvalCommand": return true
    if n.sym.kind == skConst and n.sym.astdef != nil:
      return hasEvalCommand(n.sym.astdef)
  else:
    for i in 0 ..< n.safeLen:
      if hasEvalCommand(n[i]): return true
  false

proc optionsArg(n: PNode): PNode =
  for i in 1 ..< n.len:
    let t = n[i].typ
    if t != nil:
      let st = t.skipTypes(abstractInst)
      if st.kind == tySet and st.elementType.sym != nil and
          st.elementType.sym.name.s == "ProcessOption":
        return n[i]
  nil

proc argFor(n: PNode; s: PSym; names: openArray[string]): seq[PNode] =
  for i in 1 ..< n.len:
    if paramName(s, i) in names: result.add n[i]

proc checkShell(c: Ctx; n: PNode; t: Taint; at: TLineInfo) =
  let s = callee(n)
  if s == nil or n.len < 2: return
  let m = moduleOf(s)
  var shell = false
  for (mm, nn) in shellAlways:
    if m == mm and s.name.s == nn: shell = true
  for (mm, nn) in shellIfEval:
    if m == mm and s.name.s == nn:
      let o = optionsArg(n)
      if o != nil and hasEvalCommand(o): shell = true
  if not shell: return
  let cmd = n[1]
  let what = m & "." & s.name.s
  if tainted(t, cmd):
    c.report(NA003, at, what & " runs a shell command that holds untrusted input")
  elif not isConstString(cmd):
    c.report(NA002, at, what & " runs a shell command built at run time")
  else:
    c.report(NA001, at, what & " runs the command through /bin/sh")

proc checkSinks(c: Ctx; n: PNode; t: Taint; at: TLineInfo) =
  let s = callee(n)
  if s == nil: return
  let m = moduleOf(s)
  if m in pathSink.modules and s.name.s in pathSink.names:
    for a in argFor(n, s, pathSink.params):
      if tainted(t, a):
        c.report(NA006, at, m & "." & s.name.s & " uses untrusted input as a path")
        break

proc isSqlQueryType(t: PType): bool =
  if t == nil: return false
  let t = t.skipTypes({tyGenericInst, tyAlias, tySink})
  t.kind == tyDistinct and t.sym != nil and t.sym.name.s == "SqlQuery" and
    moduleOf(t.sym) in sqlSink.modules

proc checkSql(c: Ctx; n: PNode; t: Taint; at: TLineInfo) =
  ## db_connector's `sql` is a template: `sql(q)` becomes `SqlQuery(q)`.
  if n.kind notin {nkConv, nkHiddenStdConv, nkHiddenSubConv} or n.len < 2 or
      not isSqlQueryType(n.typ) or not isStringish(n[1].typ):
    return
  let q = n[1]
  if tainted(t, q):
    c.report(NA005, at, "an SQL query holds untrusted input")
  elif not isConstString(q):
    c.report(NA004, at, "an SQL query is built at run time")

proc checkSecretCompare(c: Ctx; n: PNode; at: TLineInfo) =
  let s = callee(n)
  if s == nil or s.name.s != "==" or n.len != 3: return
  if not (isStringish(n[1].typ) and isStringish(n[2].typ)): return
  # A test against a constant (`sig == ""`) leaks nothing secret.
  if isConstString(n[1]) or isConstString(n[2]): return
  # `q.alg == macJose(k)`: when one side is plainly not a secret (an
  # algorithm, a label, a length), neither is the comparison.
  for side in [n[1], n[2]]:
    let w = splitWords(operandName(side))
    if w.len > 0 and w[^1] in notSecretTails: return
  for side in [n[1], n[2]]:
    let name = operandName(side)
    if name.len > 0 and looksSecret(name):
      c.report(NA007, at, "'" & name & "' looks like a secret and is compared with ==")
      return

proc checkWeak(c: Ctx; n: PNode; at: TLineInfo) =
  let s = callee(n)
  if s == nil: return
  case moduleOf(s)
  of "md5":
    if s.name.s in ["toMD5", "getMD5", "md5Init", "md5Update", "md5Final"]:
      c.report(NA009, at, "MD5 (" & s.name.s & ") is broken for security use")
  of "sha1":
    if s.name.s in ["secureHash", "secureHashFile", "newSha1State", "update", "finalize"]:
      c.report(NA009, at, "SHA-1 (" & s.name.s & ") is broken for security use")
  of "random":
    if s.name.s in ["rand", "sample", "shuffle", "gauss"]:
      c.report(NA010, at, "random." & s.name.s & " is not a cryptographic generator")
  else: discard

proc isEmptyBody(n: PNode): bool =
  case n.kind
  of nkEmpty, nkCommentStmt: true
  of nkDiscardStmt: n.len == 0 or n[0].kind == nkEmpty
  of nkStmtList:
    for x in n:
      if not isEmptyBody(x): return false
    true
  else: false

proc checkExcept(c: Ctx; n: PNode; at: TLineInfo) =
  if n.kind != nkExceptBranch or n.len == 0: return
  if isEmptyBody(n[^1]):
    let what = if n.len == 1: "every exception" else: "the exception"
    c.report(NA008, at, "except catches " & what & " and does nothing")

proc visit(c: Ctx; n: PNode; t: Taint; anchor: TLineInfo) =
  if n == nil: return
  case n.kind
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkMacroDef, nkTemplateDef,
     nkConverterDef:
    return # bodies of routines arrive on their own
  else: discard
  # A node expanded from a template outside the project is reported at the
  # nearest enclosing node that is in the project.
  let at = if n.info.fileIndex.int32 >= 0 and c.inProject(n.info): n.info else: anchor
  if n.kind in nkCallKinds:
    c.checkShell(n, t, at)
    c.checkSinks(n, t, at)
    c.checkSecretCompare(n, at)
    c.checkWeak(n, at)
  elif n.kind == nkExceptBranch:
    c.checkExcept(n, at)
  elif n.kind in {nkConv, nkHiddenStdConv, nkHiddenSubConv}:
    c.checkSql(n, t, at)
  for i in 0 ..< n.safeLen:
    c.visit(n[i], t, at)

proc analyzeBody*(c: Ctx; owner: PSym; body: PNode) =
  ## Called for every routine body and every module's top-level statements.
  if body == nil: return
  let info = if owner != nil and owner.kind != skModule: owner.info else: body.info
  if not c.inProject(info) and not c.inProject(body.info): return
  let t = computeTaint(body)
  c.visit(body, t, info)
