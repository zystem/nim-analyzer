## The rules. Each routine body arrives here after semantic checking: every
## identifier is resolved to its symbol, overloads are chosen, templates and
## macros are expanded and default arguments are filled in. A rule therefore
## matches `os.execShellCmd` by its symbol and module, not by its name.

import std/[sets, strutils, tables]
import compiler/[ast, astalgo, lineinfos, msgs, options, types]
import findings, paths

type
  Labels = set[uint8]

  SinkUse = object
    param: uint8      ## the parameter that reaches the sink
    rule: RuleId      ## NA003, NA005 or NA006
    sink: string      ## "os.execShellCmd"
    path: string      ## "grepFor -> os.execShellCmd": the routines on the way

  Summary = object
    ret: Labels                 ## labels that reach the result
    varOut: Table[int, Labels]  ## var parameter -> labels that reach it
    heapOut: Table[int, Labels] ## global or field -> parameters written into it
    sinks: seq[SinkUse]

  Flow = object
    labels: Table[int, Labels]
    heapOut: Table[int, Labels]
    values: Table[int, seq[PNode]] ## local -> the values given to it (NA007)

  Ctx* = ref object
    conf*: ConfigRef
    projectDirs*: seq[string]   ## absolute folders whose files are analysed
    isProject: Table[int32, bool]
    seen: HashSet[string]
    findings*: seq[Finding]
    bodies: seq[(PSym, PNode)]  ## every body of the project, in the order seen
    bodyOf: Table[int, int]     ## routine -> its index in `bodies`
    summaries: Table[int, Summary]
    heap: Table[int, Labels]    ## global or field -> the input labels once input is
                                ## written into it anywhere in the project
    heapChanged: bool
    methods: Table[string, seq[PSym]]  ## name -> the methods of the project
    procValues: seq[PSym]       ## routines of the project taken as a value
    nilReturns: Table[int, int] ## routine -> the line where a path of it
                                ## returns nil (paths.nim)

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

  # Calls whose result is input chosen by whoever runs the program: the
  # command line and the environment (label `operator`).
  operatorSources = {
    "cmdline": @["paramStr", "commandLineParams"],
    "os": @["paramStr", "commandLineParams", "getEnv", "envPairs"],
    "envvars": @["getEnv", "envPairs"],
  }.toTable

  # Calls whose result is untrusted input from elsewhere (label `untrusted`).
  sources = {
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
                 "apikey", "hmac", "mac", "signature", "sig", "otp",
                 "nonce", "csrf", "credential", "credentials", "auth"]

  # A digest is a secret only when it is made with a key (an HMAC, a keyed
  # hash); a checksum of public data leaks nothing when compared with ==.
  keyedOnlyWords = ["digest"]
  # Words in the name of a routine whose result is made with a key.
  keyedCallWords = ["hmac", "mac", "sign", "signature", "keyed"]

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

# --- data flow (flow-insensitive, across the routines of the project) ------
#
# Every value carries a set of labels: 0 means "holds untrusted input", 255
# means "holds input from the command line or the environment" (the operator
# chose it), i in 1 .. 254 means "holds what parameter i of this routine
# held". A routine's summary
# says which labels reach its result, its `var` parameters and the sinks
# inside it; a call to a routine of the project uses the summary instead of
# the body. The summaries are computed again until none changes; then one last
# pass reports.
#
# A global variable and a field of an object (one per field of the type, not
# per object) are locations shared by the whole project: input written into
# one anywhere is seen at every read. A parameter written into one goes into
# the routine's summary, and the caller turns it into input when it passes
# input. The body of a routine declared inside another one (a closure) is part
# of the outer routine's flow, so a captured variable keeps its labels.
#
# A call to a method uses every method of the project with that name and as
# many parameters; a call through a `proc` value uses every routine of the
# project that is taken as a value somewhere and has the same parameter types.
#
# A routine of the project passed to a routine outside the project (a
# callback: `apply(xs, handler)`) may be called there with any of the other
# arguments of that call; what the outside routine passes from elsewhere is
# not known.

const
  untrusted = 0'u8
  operator = 255'u8
  inputs: Labels = {untrusted, operator}
  maxParam = 254

proc key(s: PSym): int =
  ## Unique across modules (an item id is unique within its module only).
  (s.itemId.module.int shl 32) or s.itemId.item.int

proc isRoutine(s: PSym): bool = s != nil and s.kind in routineKinds

proc paramSym(s: PSym; i: int): PSym =
  let t = s.typ
  if t != nil and t.n != nil and i < t.n.len and t.n[i].kind == nkSym: t.n[i].sym
  else: nil

proc resultSym(s: PSym): PSym =
  if s.ast != nil and s.ast.len > resultPos and s.ast[resultPos].kind == nkSym:
    s.ast[resultPos].sym
  else: nil

proc sourceOf(n: PNode): Labels =
  ## The label of a source of input, or {} when `n` is not one.
  let s = callee(n)
  if s != nil:
    let m = moduleOf(s)
    if m in operatorSources and s.name.s in operatorSources[m]: return {operator}
    if m in sources and s.name.s in sources[m]: return {untrusted}
    return {}
  if n.kind == nkDotExpr and n.len > 1 and n[1].kind == nkSym and
      n[0].typ != nil:
    let t = n[0].typ.skipTypes(abstractInst + {tyVar, tyPtr, tyRef})
    if t.sym != nil:
      let m = moduleOf(t.sym)
      if m in sourceFields and t.sym.name.s == "Request" and
          n[1].sym.name.s in sourceFields[m]:
        return {untrusted}
  {}

proc isGlobal(s: PSym): bool =
  s != nil and s.kind in {skVar, skLet} and sfGlobal in s.flags

proc fieldOf(n: PNode): PSym =
  ## The field of `x.f` (also a checked field of a case object), or nil.
  var n = n
  if n.kind == nkCheckedFieldExpr and n.len > 0: n = n[0]
  if n.kind == nkDotExpr and n.len > 1 and n[1].kind == nkSym and
      n[1].sym.kind == skField:
    n[1].sym
  else: nil

proc nestedBody(c: Ctx; n: PNode): PNode =
  ## The body of a routine declared inside another routine, or nil.
  if n.len > namePos and n[namePos].kind == nkSym:
    let s = n[namePos].sym
    if s.owner != nil and s.owner.kind in routineKinds and s.key in c.bodyOf:
      return c.bodies[c.bodyOf[s.key]][1]
  nil

proc addSink(sm: var Summary; u: SinkUse) =
  for x in sm.sinks:
    if x.param == u.param and x.rule == u.rule and x.sink == u.sink: return
  sm.sinks.add u

proc displayName(t: PSym): string =
  ## A method is named with the type it is for: "draw(Square)"; an anonymous
  ## proc by its line.
  result = if t.name.s == ":anonymous": "the proc at line " & $t.info.line
           else: t.name.s
  if t.kind == skMethod and t.typ != nil and t.typ.n != nil and t.typ.n.len > 1:
    let pt = t.typ.n[1].typ.skipTypes({tyVar, tyLent, tyAlias, tyGenericInst})
    result.add "(" & (if pt.sym != nil: pt.sym.name.s else: typeToString(pt)) & ")"

proc merge(into: var Summary; t: PSym; sm: Summary) =
  ## Adds the summary of the callee `t`; a sink's path starts at `t`.
  into.ret = into.ret + sm.ret
  for j, ls in sm.varOut: into.varOut[j] = into.varOut.getOrDefault(j) + ls
  for k, ls in sm.heapOut: into.heapOut[k] = into.heapOut.getOrDefault(k) + ls
  let name = displayName(t)
  for u in sm.sinks:
    into.addSink SinkUse(param: u.param, rule: u.rule, sink: u.sink,
                         path: name & " -> " & u.path)

proc paramCount(s: PSym): int =
  if s.typ != nil and s.typ.n != nil: s.typ.n.len else: 0

proc sameParams(a, b: PType): bool =
  ## Two proc types with the same parameter types.
  let a = a.skipTypes(abstractInst + {tyVar, tyLent})
  let b = b.skipTypes(abstractInst + {tyVar, tyLent})
  if a.kind != tyProc or b.kind != tyProc or a.n == nil or b.n == nil or
      a.n.len != b.n.len:
    return false
  for i in 1 ..< a.n.len:
    if not sameType(a.n[i].typ, b.n[i].typ): return false
  true

proc callSummary(c: Ctx; n: PNode; found: var bool): Summary =
  ## The summary of what a call runs: a routine of the project, every
  ## method of the project it may dispatch to, or every routine of the
  ## project a `proc` value may hold. `found` is false for anything else.
  found = false
  if n.kind notin nkCallKinds or n.len == 0: return
  let s = callee(n)
  var ts: seq[PSym]
  if s != nil:
    if s.kind == skMethod and s.name.s in c.methods:
      for m in c.methods[s.name.s]:
        if paramCount(m) == paramCount(s): ts.add m
    elif s.key in c.bodyOf:
      ts.add s
  elif n[0].typ != nil and
      n[0].typ.skipTypes(abstractInst + {tyVar, tyLent}).kind == tyProc:
    for t in c.procValues:
      if sameParams(t.typ, n[0].typ): ts.add t
  for t in ts:
    found = true
    result.merge(t, c.summaries.getOrDefault(t.key))

proc callbacks(c: Ctx; n: PNode): seq[(PSym, int)] =
  ## Routines of the project passed as an argument to a routine outside the
  ## project (`apply(xs, handler)`, `sort(xs, cmp)`, a lambda), with the
  ## index of the argument: the routine outside may call them.
  let s = callee(n)
  if s == nil or s.key in c.bodyOf or s.kind == skMethod and s.name.s in c.methods:
    return
  for i in 1 ..< n.len:
    var a = skipConv(n[i])
    if a.kind in {nkLambda, nkDo} and a.len > namePos: a = a[namePos]
    if a.kind == nkSym and a.sym.kind in routineKinds and a.sym.key in c.bodyOf:
      result.add (a.sym, i)

proc mapCallback(ls, input: Labels): Labels =
  ## Labels of a callback's summary, in the caller's terms: every parameter
  ## of the callback may get any of the other arguments of the call.
  result = ls * inputs
  if ls - inputs != {}: result = result + input

proc labelsOf(c: Ctx; f: Flow; n: PNode): Labels

proc callbackInput(c: Ctx; f: Flow; n: PNode; cbs: seq[(PSym, int)]): Labels =
  ## What a routine outside the project may pass to the callbacks it got:
  ## its other arguments.
  for i in 1 ..< n.len:
    var isCallback = false
    for (_, j) in cbs:
      if j == i: isCallback = true
    if not isCallback: result = result + c.labelsOf(f, n[i])

proc mapLabels(c: Ctx; f: Flow; call: PNode; ls: Labels): Labels =
  ## Labels of a callee's summary, in the caller's terms.
  for l in ls:
    if l in inputs: result.incl l
    elif l.int < call.len: result = result + c.labelsOf(f, call[l.int])

proc labelsOf(c: Ctx; f: Flow; n: PNode): Labels =
  if n == nil: return {}
  case n.kind
  of nkSym:
    result = f.labels.getOrDefault(n.sym.key)
    if isGlobal(n.sym): result = result + c.heap.getOrDefault(n.sym.key)
    return
  of nkEmpty, nkNone, nkLiterals, nkNilLit, nkType, nkProcDef, nkFuncDef,
     nkMethodDef, nkIteratorDef, nkLambda, nkDo:
    return {}
  else: discard
  let src = sourceOf(n)
  if src != {}: return src
  let s = callee(n)
  if s != nil and s.name.s in sanitizers: return {}
  # A number, a bool or an object made from input is not followed further.
  if n.typ != nil and n.kind notin {nkStmtList, nkStmtListExpr} and
      not isStringish(n.typ):
    return {}
  var found: bool
  let sm = c.callSummary(n, found)
  if found:
    result = c.mapLabels(f, n, sm.ret)
    if s == nil:
      # A proc value may also hold a routine outside the project, which is
      # not looked into: its result holds the input of its arguments.
      for i in 1 ..< n.len: result = result + c.labelsOf(f, n[i])
    return
  # A field is a place of its own: what the object around it holds is not
  # what the field holds.
  let fld = fieldOf(n)
  if fld != nil: return c.heap.getOrDefault(fld.key)
  let first = if s != nil: 1 else: 0
  for i in first ..< n.safeLen:
    result = result + c.labelsOf(f, n[i])
  # `map(xs, f)`: the result may be what a callback of the project returns
  let cbs = c.callbacks(n)
  if cbs.len > 0:
    let input = c.callbackInput(f, n, cbs)
    for (t, _) in cbs:
      result = result + mapCallback(c.summaries.getOrDefault(t.key).ret, input)


proc writeLoc(c: Ctx; f: var Flow; k: int; ls: Labels) =
  ## Labels written into a global or a field.
  let held = c.heap.getOrDefault(k)
  if not (ls * inputs <= held):
    c.heap[k] = held + ls * inputs
    c.heapChanged = true
  let ps = ls - inputs
  if ps != {}:
    let old = f.heapOut.getOrDefault(k)
    if not (ps <= old): f.heapOut[k] = old + ps

proc addLabels(c: Ctx; f: var Flow; s: PSym; ls: Labels): bool =
  if s == nil or ls == {} or
      s.kind notin {skVar, skLet, skResult, skForVar, skParam, skTemp}:
    return false
  if isGlobal(s): c.writeLoc(f, s.key, ls)
  let old = f.labels.getOrDefault(s.key)
  if ls <= old: return false
  f.labels[s.key] = old + ls
  true

proc assign(c: Ctx; f: var Flow; lhs: PNode; ls: Labels): bool =
  ## `lhs = value`: the variable at the root, and the outermost field on the
  ## way (`x.f[i] = v` and `x.f = v` write the field f).
  if ls == {}: return false
  var n = lhs
  while true:
    let fld = fieldOf(n)
    if fld != nil:
      c.writeLoc(f, fld.key, ls)
      break
    if n.kind in {nkBracketExpr, nkHiddenDeref, nkDerefExpr, nkHiddenAddr, nkAddr,
                  nkHiddenStdConv, nkHiddenSubConv, nkConv} and n.len > 0:
      n = if n.kind in {nkHiddenStdConv, nkHiddenSubConv, nkConv}: n[^1] else: n[0]
    else: break
  c.addLabels(f, rootSym(lhs), ls)

proc propagate(c: Ctx; f: var Flow; n: PNode): bool =
  ## One pass over `n`; true when a symbol got a new label.
  if n == nil: return false
  case n.kind
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkConverterDef, nkLambda, nkDo:
    let b = c.nestedBody(n)
    return b != nil and c.propagate(f, b)
  of nkMacroDef, nkTemplateDef, nkTypeSection:
    return false
  of nkIdentDefs, nkVarTuple:
    if n.len >= 2:
      let ls = c.labelsOf(f, n[^1])
      for i in 0 ..< n.len - 2:
        if n[i].kind == nkSym and c.addLabels(f, n[i].sym, ls): result = true
  of nkAsgn, nkFastAsgn, nkSinkAsgn:
    if c.assign(f, n[0], c.labelsOf(f, n[1])): result = true
  of nkObjConstr:
    for i in 1 ..< n.len:
      let x = n[i]
      if x.kind == nkExprColonExpr and x.len == 2 and x[0].kind == nkSym and
          x[0].sym.kind == skField:
        c.writeLoc(f, x[0].sym.key, c.labelsOf(f, x[1]))
  of nkForStmt:
    let ls = c.labelsOf(f, n[^2])
    for i in 0 ..< n.len - 2:
      let v = n[i]
      if v.kind == nkSym and c.addLabels(f, v.sym, ls): result = true
      elif v.kind == nkVarTuple:
        for x in v:
          if x.kind == nkSym and c.addLabels(f, x.sym, ls): result = true
  of nkCallKinds:
    let s = callee(n)
    var found: bool
    let sm = c.callSummary(n, found)
    if found:
      # what the callee writes into its var parameters, globals and fields
      for j, ls in sm.varOut:
        if j < n.len and c.assign(f, n[j], c.mapLabels(f, n, ls)):
          result = true
      for k, ls in sm.heapOut:
        c.writeLoc(f, k, c.mapLabels(f, n, ls))
    let cbs = if found: @[] else: c.callbacks(n)
    if cbs.len > 0:
      # what a callback writes into globals and fields
      let input = c.callbackInput(f, n, cbs)
      for (t, _) in cbs:
        for k, ls in c.summaries.getOrDefault(t.key).heapOut:
          c.writeLoc(f, k, mapCallback(ls, input))
    if found: discard
    elif s != nil and n.len > 2 and firstParamIsVar(s) and isStringish(n[1].typ):
      # add(s, x), s &= x, insert(s, x): the first argument is a `var` string.
      var ls: Labels
      for i in 2 ..< n.len: ls = ls + c.labelsOf(f, n[i])
      if c.assign(f, n[1], ls): result = true
  else: discard
  for i in 0 ..< n.safeLen:
    if c.propagate(f, n[i]): result = true

proc collectValues(f: var Flow; n: PNode) =
  ## The values given to each local, by its definition or an assignment.
  if n == nil: return
  case n.kind
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkConverterDef,
     nkLambda, nkDo, nkMacroDef, nkTemplateDef, nkTypeSection:
    return
  of nkIdentDefs:
    if n.len >= 3 and n[^1].kind != nkEmpty:
      for i in 0 ..< n.len - 2:
        if n[i].kind == nkSym: f.values.mgetOrPut(n[i].sym.key, @[]).add n[^1]
  of nkAsgn, nkFastAsgn, nkSinkAsgn:
    if n[0].kind == nkSym: f.values.mgetOrPut(n[0].sym.key, @[]).add n[1]
  else: discard
  for i in 0 ..< n.safeLen: collectValues(f, n[i])

proc computeFlow(c: Ctx; owner: PSym; body: PNode): Flow =
  collectValues(result, body)
  if owner.isRoutine:
    for i in 1 .. maxParam:
      let p = paramSym(owner, i)
      if p == nil: break
      result.labels[p.key] = {i.uint8}
  var rounds = 0
  while c.propagate(result, body) and rounds < 100:
    inc rounds

proc sameSummary(a, b: Summary): bool =
  if a.ret != b.ret or a.varOut != b.varOut or a.heapOut != b.heapOut or
      a.sinks.len != b.sinks.len:
    return false
  for u in a.sinks:
    var found = false
    for v in b.sinks:
      if u.param == v.param and u.rule == v.rule and u.sink == v.sink:
        found = true
        break
    if not found: return false
  true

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

proc inputWords(rule: RuleId; ls: Labels): string =
  ## How a finding names the input it found.
  if rule == NA006 and untrusted notin ls:
    "input from the command line or the environment"
  else: "untrusted input"

proc inputLevel(rule: RuleId; ls: Labels): Level =
  ## NA006 from the command line or the environment is a note: the operator
  ## who runs the program chose the path; a path from anywhere else keeps
  ## the rule's level.
  if rule == NA006 and untrusted notin ls: lvNote else: rules[rule].level

proc sinkHit(c: Ctx; sm: var Summary; ls: Labels; rule: RuleId; sink: string) =
  ## A sink argument that holds a parameter goes into the routine's summary.
  for l in ls:
    if l notin inputs:
      sm.addSink SinkUse(param: l, rule: rule, sink: sink, path: sink)

proc checkShell(c: Ctx; f: Flow; n: PNode; at: TLineInfo; sm: var Summary;
                report: bool) =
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
  let ls = c.labelsOf(f, cmd)
  c.sinkHit(sm, ls, NA003, what)
  if not report: return
  if ls * inputs != {}:
    c.report(NA003, at, what & " runs a shell command that holds untrusted input")
  elif not isConstString(cmd):
    c.report(NA002, at, what & " runs a shell command built at run time")
  else:
    c.report(NA001, at, what & " runs the command through /bin/sh")

proc checkSinks(c: Ctx; f: Flow; n: PNode; at: TLineInfo; sm: var Summary;
                report: bool) =
  let s = callee(n)
  if s == nil: return
  let m = moduleOf(s)
  if m in pathSink.modules and s.name.s in pathSink.names:
    var ls: Labels
    for a in argFor(n, s, pathSink.params): ls = ls + c.labelsOf(f, a)
    c.sinkHit(sm, ls, NA006, m & "." & s.name.s)
    if report and ls * inputs != {}:
      c.report(NA006, at, m & "." & s.name.s & " uses " & inputWords(NA006, ls) &
               " as a path", inputLevel(NA006, ls))

proc checkCallbacks(c: Ctx; f: Flow; n: PNode; at: TLineInfo; sm: var Summary;
                    report: bool) =
  ## A routine of the project passed to a routine outside the project, whose
  ## parameter reaches a sink, while another argument holds input.
  let cbs = c.callbacks(n)
  if cbs.len == 0: return
  let outside = callee(n).name.s
  let input = c.callbackInput(f, n, cbs)
  if input == {}: return
  for (t, i) in cbs:
    var via: Summary
    via.merge(t, c.summaries.getOrDefault(t.key))
    for u in via.sinks:
      let path = outside & " -> " & u.path
      for l in input:
        if l notin inputs:
          sm.addSink SinkUse(param: l, rule: u.rule, sink: u.sink, path: path)
      if report and input * inputs != {}:
        let arg = skipConv(n[i])
        let site = if c.inProject(arg.info): arg.info else: at
        c.report(u.rule, site, outside & " may call " & displayName(t) &
                 " with " & inputWords(u.rule, input) & ", which reaches " &
                 u.sink & " (" & path & ")", inputLevel(u.rule, input))

proc checkCall(c: Ctx; f: Flow; n: PNode; at: TLineInfo; sm: var Summary;
               report: bool) =
  ## A call to a routine of the project (also through a method or a `proc`
  ## value) whose parameter reaches a sink.
  var found: bool
  let callSm = c.callSummary(n, found)
  if not found:
    c.checkCallbacks(f, n, at, sm, report)
    return
  let s = callee(n)
  let name = if s != nil: s.name.s
             elif operandName(n[0]).len > 0: operandName(n[0])
             else: "a proc value"
  for u in callSm.sinks:
    if u.param.int >= n.len: continue
    let ls = c.labelsOf(f, n[u.param.int])
    for l in ls:
      if l notin inputs:
        sm.addSink SinkUse(param: l, rule: u.rule, sink: u.sink, path: u.path)
    if report and ls * inputs != {}:
      # at the name of the callee, not at the parenthesis of the call
      var callee = n[0]
      if callee.kind == nkDotExpr and callee.len > 1: callee = callee[1]
      let site = if c.inProject(callee.info): callee.info else: at
      c.report(u.rule, site, name & " passes " & inputWords(u.rule, ls) &
               " to " & u.sink & " (" & u.path & ")", inputLevel(u.rule, ls))

proc isSqlQueryType(t: PType): bool =
  if t == nil: return false
  let t = t.skipTypes({tyGenericInst, tyAlias, tySink})
  t.kind == tyDistinct and t.sym != nil and t.sym.name.s == "SqlQuery" and
    moduleOf(t.sym) in sqlSink.modules

proc checkSql(c: Ctx; f: Flow; n: PNode; at: TLineInfo; sm: var Summary;
              report: bool) =
  ## db_connector's `sql` is a template: `sql(q)` becomes `SqlQuery(q)`.
  if n.kind notin {nkConv, nkHiddenStdConv, nkHiddenSubConv} or n.len < 2 or
      not isSqlQueryType(n.typ) or not isStringish(n[1].typ):
    return
  let q = n[1]
  let ls = c.labelsOf(f, q)
  c.sinkHit(sm, ls, NA005, "an SQL query")
  if not report: return
  if ls * inputs != {}:
    c.report(NA005, at, "an SQL query holds untrusted input")
  elif not isConstString(q):
    c.report(NA004, at, "an SQL query is built at run time")

proc isKeyed(f: Flow; n: PNode; depth = 0): bool =
  ## A value made with a key: the result of a routine named like an HMAC or
  ## a signature, or of a call given a key or a secret; for a local, one of
  ## the values given to it.
  let n = skipConv(n)
  if n == nil or depth > 3: return false
  case n.kind
  of nkCallKinds:
    let s = callee(n)
    if s != nil:
      for w in splitWords(s.name.s):
        if w in keyedCallWords: return true
    for i in 1 ..< n.len:
      let name = operandName(skipConv(n[i]))
      if name.len > 0 and (looksSecret(name) or "key" in splitWords(name)):
        return true
  of nkSym:
    for v in f.values.getOrDefault(n.sym.key):
      if isKeyed(f, v, depth + 1): return true
  else: discard

proc checkSecretCompare(c: Ctx; f: Flow; n: PNode; at: TLineInfo) =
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
  # A digest only when one side is made with a key.
  var digestName = ""
  for side in [n[1], n[2]]:
    let name = operandName(side)
    for w in splitWords(name):
      if w in keyedOnlyWords: digestName = name
  if digestName.len > 0 and (isKeyed(f, n[1]) or isKeyed(f, n[2])):
    c.report(NA007, at, "'" & digestName &
      "' is a digest made with a key and is compared with ==")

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

const
  # routines that report a failure only by their result (NA014); the posix
  # names also count when the project imports them from C itself
  privilegeDrops = ["setuid", "setgid", "seteuid", "setegid", "setreuid",
                    "setregid", "setresuid", "setresgid", "setgroups",
                    "initgroups"]
  dirChanges = ["chdir", "fchdir", "chroot"]
  durable = ["fsync", "fdatasync", "ftruncate", "dup2", "mlock", "mlockall"]
  posixIo = ["write", "read", "pwrite", "pread", "send", "recv", "sendto",
             "recvfrom"]
  fileIo = ["writeBuffer", "readBuffer", "writeBytes", "writeChars",
            "readBytes", "readChars"]

proc uncheckedWhy(s: PSym): string =
  ## What is lost when the result of `s` is discarded; "" when nothing is.
  let m = moduleOf(s)
  let name = s.name.s
  let c = m == "posix" or sfImportc in s.flags
  if c and name in privilegeDrops:
    "if it fails, the program goes on with the privileges it had"
  elif c and name in dirChanges:
    "if it fails, the program goes on in the folder it was in"
  elif c and name in durable:
    "a failure is not seen"
  elif m == "posix" and name in posixIo or m == "syncio" and name in fileIo:
    "a failure, or a short " & (if "read" in name or "recv" in name: "read" else: "write") &
      ", is not seen"
  elif m == "net" and name == "trySend":
    "a failed send is not seen"
  elif m == "net" and name in ["send", "recv"] and s.typ != nil and s.typ.len > 2 and
      s.typ[2] != nil and s.typ[2].skipTypes(abstractInst).kind == tyPointer:
    "a failure, or a short " & (if name == "recv": "read" else: "write") & ", is not seen"
  else: ""

proc checkDiscard(c: Ctx; n: PNode; at: TLineInfo) =
  ## `discard posix.setuid(uid)`: NA014.
  if n.kind != nkDiscardStmt or n.len == 0: return
  let call = skipConv(n[0])
  let s = callee(call)
  if s == nil: return
  if moduleOf(s) == "posix" and s.name.s == "write" and call.len > 1:
    # text for a person on standard output or error: a failure there is
    # left alone on purpose (a signal handler before exit, for example)
    let fd = skipConv(call[1])
    if fd.kind in {nkCharLit..nkUInt64Lit} and fd.intVal in [1'i64, 2]: return
  let why = uncheckedWhy(s)
  if why != "":
    # at the name of the routine when it is in the project's text
    let where = if c.inProject(call[0].info): call[0].info else: at
    c.report(NA014, where, "the result of " & moduleOf(s) & "." & s.name.s &
             " is discarded: " & why)

proc checkExcept(c: Ctx; n: PNode; at: TLineInfo) =
  if n.kind != nkExceptBranch or n.len == 0: return
  if isEmptyBody(n[^1]):
    let what = if n.len == 1: "every exception" else: "the exception"
    c.report(NA008, at, "except catches " & what & " and does nothing")

proc visit(c: Ctx; f: Flow; n: PNode; anchor: TLineInfo; sm: var Summary;
           report: bool) =
  if n == nil: return
  case n.kind
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkConverterDef, nkLambda, nkDo:
    # A nested routine is checked with the outer routine's flow (what it
    # captures); every routine is also checked on its own.
    let b = c.nestedBody(n)
    if b != nil: c.visit(f, b, anchor, sm, report)
    return
  of nkMacroDef, nkTemplateDef:
    return
  else: discard
  # A node expanded from a template outside the project is reported at the
  # nearest enclosing node that is in the project.
  let at = if n.info.fileIndex.int32 >= 0 and c.inProject(n.info): n.info else: anchor
  if n.kind in nkCallKinds:
    c.checkShell(f, n, at, sm, report)
    c.checkSinks(f, n, at, sm, report)
    c.checkCall(f, n, at, sm, report)
    if report:
      c.checkSecretCompare(f, n, at)
      c.checkWeak(n, at)
  elif n.kind == nkExceptBranch:
    if report: c.checkExcept(n, at)
  elif n.kind == nkDiscardStmt:
    if report: c.checkDiscard(n, at)
  elif n.kind in {nkConv, nkHiddenStdConv, nkHiddenSubConv}:
    c.checkSql(f, n, at, sm, report)
  for i in 0 ..< n.safeLen:
    c.visit(f, n[i], at, sm, report)

proc anchorOf(owner: PSym; body: PNode): TLineInfo =
  if owner != nil and owner.kind != skModule: owner.info else: body.info

proc summarise(c: Ctx; owner: PSym; body: PNode): Summary =
  let f = c.computeFlow(owner, body)
  c.visit(f, body, anchorOf(owner, body), result, report = false)
  let r = resultSym(owner)
  if r != nil: result.ret = f.labels.getOrDefault(r.key)
  result.heapOut = f.heapOut
  for i in 1 .. maxParam:
    let p = paramSym(owner, i)
    if p == nil: break
    if p.typ != nil and p.typ.kind == tyVar and isStringish(p.typ):
      let ls = f.labels.getOrDefault(p.key) - {i.uint8}
      if ls != {}: result.varOut[i] = ls

proc analyzeBody*(c: Ctx; owner: PSym; body: PNode) =
  ## Called for every routine body and every module's top-level statements;
  ## the bodies of the project are kept for `finish`.
  if body == nil: return
  let info = anchorOf(owner, body)
  if not c.inProject(info) and not c.inProject(body.info): return
  if owner.isRoutine:
    if owner.key in c.bodyOf:
      c.bodies[c.bodyOf[owner.key]] = (owner, body)
      return
    c.bodyOf[owner.key] = c.bodies.len
  c.bodies.add (owner, body)

proc collectValues(c: Ctx; n: PNode; seen: var HashSet[int]) =
  ## Routines of the project that appear as a value, not as the callee.
  if n == nil: return
  case n.kind
  of nkSym:
    let s = n.sym
    if s.kind in routineKinds and s.key in c.bodyOf and not seen.containsOrIncl(s.key):
      c.procValues.add s
    return
  of nkLambda, nkDo:
    if n.len > namePos: c.collectValues(n[namePos], seen)
    return
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkConverterDef,
     nkMacroDef, nkTemplateDef, nkTypeSection, nkPragma:
    return
  of nkCallKinds:
    let first = if callee(n) != nil: 1 else: 0
    for i in first ..< n.len: c.collectValues(n[i], seen)
    return
  else: discard
  for i in 0 ..< n.safeLen: c.collectValues(n[i], seen)

proc nilFrom(c: Ctx): proc (s: PSym): int =
  result = proc (s: PSym): int = c.nilReturns.getOrDefault(s.key)

proc findNilReturns(c: Ctx) =
  ## The routines of the project that return nil on a path, found again until
  ## none is added: `result = find(k)` returns nil when `find` does.
  let nested = proc (n: PNode): PNode = c.nestedBody(n)
  for _ in 0 ..< 50:
    var changed = false
    for (owner, body) in c.bodies:
      if not owner.isRoutine or owner.key in c.nilReturns: continue
      let line = check(owner, body, nested, c.nilFrom).returnsNil
      if line > 0:
        c.nilReturns[owner.key] = line
        changed = true
    if not changed: break

proc checkPaths(c: Ctx; owner: PSym; body: PNode) =
  ## NA011, NA012 and NA013 on the paths of one routine (paths.nim).
  let nested = proc (n: PNode): PNode = c.nestedBody(n)
  let found = check(owner, body, nested, c.nilFrom)
  for l in found.leaks:
    if not c.inProject(l.opened): continue
    let where = if l.atEnd: "reaches the end of " & displayName(owner)
                else: "leaves " & displayName(owner) & " at line " & $l.exit.line
    c.report(NA011, l.opened, l.what & " opens '" & l.name & "', and a path " &
             where & " without closing it")
  for m in found.misuses:
    if not c.inProject(m.at): continue
    let closed = "after a path closed it at line " & $m.closed.line
    let msg =
      if m.again: "'" & m.name & "' is closed again " & closed
      elif m.what == "": "'" & m.name & "' is read " & closed
      else: m.what & " uses '" & m.name & "' " & closed
    c.report(NA012, m.at, msg)
  for d in found.nilDerefs:
    if not c.inProject(d.at): continue
    if d.call != "" and d.why != "":
      c.report(NA013, d.at, "the result of " & d.call & " is dereferenced on a " &
               "path where it was " & d.why & " at line " & $d.since.line)
    elif d.call != "":
      c.report(NA013, d.at, "the result of " & d.call & " is dereferenced with no " &
               "test, and " & d.call & " can return nil (line " & $d.since.line & ")")
    else:
      c.report(NA013, d.at, "'" & d.name & "' is dereferenced while nil on a path: " &
               d.why & " at line " & $d.since.line)

proc finish*(c: Ctx) =
  ## Computes the summaries of the routines until none changes, then checks
  ## every body once and reports.
  var seen: HashSet[int]
  for (owner, body) in c.bodies:
    if owner.isRoutine and owner.kind == skMethod:
      c.methods.mgetOrPut(owner.name.s, @[]).add owner
    c.collectValues(body, seen)
  var rounds = 0
  while rounds < 50:
    inc rounds
    c.heapChanged = false
    var changed = false
    for (owner, body) in c.bodies:
      if not owner.isRoutine:
        discard c.computeFlow(owner, body)  # a module's top level writes globals
        continue
      let sm = c.summarise(owner, body)
      if not sameSummary(sm, c.summaries.getOrDefault(owner.key)):
        c.summaries[owner.key] = sm
        changed = true
    if not changed and not c.heapChanged: break
  c.findNilReturns()
  for (owner, body) in c.bodies:
    if owner.isRoutine:
      c.checkPaths(owner, body)
    # A nested routine is reported inside its outer routine, where what it
    # captures has its labels.
    if owner.isRoutine and owner.owner != nil and owner.owner.kind in routineKinds:
      continue
    let f = c.computeFlow(owner, body)
    var sm: Summary
    c.visit(f, body, anchorOf(owner, body), sm, report = true)
