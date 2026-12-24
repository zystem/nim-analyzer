## The paths of one routine. The body is walked as the program runs it:
## every branch of `if`, `case` and a loop, `return`, `break`, `continue`,
## `defer`, `try`/`finally`. A path is the state of each resource the routine
## opened; paths are kept apart, not merged, except when two are the same.
## A condition that tests the result of an open (`if not open(f, p): return`,
## `if s == nil: return`) splits the paths: the resource is open on one side
## only.
##
## The first rule on it is NA011: a file, a stream, a process or a socket
## opened into a local variable and not closed on a path that leaves the
## routine. A resource that is passed on (returned, stored in a field or a
## global, given to a routine outside the modules that define it, captured by
## a closure) is no longer the routine's to close, and is not reported.
## Paths that leave by an exception are not followed.
##
## The second is NA012: a resource used by a routine of its module after a
## path closed it (`f.close(); f.readLine()`), or closed twice when a second
## close is not harmless (a File: `fclose` of a freed FILE; a Process: its
## handles, which may by then be numbers of other files).
##
## The third is NA013: a local `ref` or `ptr` dereferenced on a path where it
## is surely nil: declared without a value, assigned `nil`, or on the side of
## a test where it is nil (`if x == nil: echo "none"` and on to `x.f`), or
## the result of a routine of the project that returns nil on a path of its
## own (`let n = find(k)` and on to `n.f` with no test). A parameter, and a
## value from any other call, may be nil or not and is not reported.
##
## Whether a routine returns nil is found by the same walk: its `result` is
## followed like a local ref, nil until it is set; a path that leaves the
## routine with it nil makes the routine one that returns nil
## (`Found.returnsNil`). The caller passes these in as `nilFrom`.

import std/[sets, tables]
import compiler/[ast, astalgo, lineinfos]

type
  St = int32
    ## stClosed: not open (never opened, or the open failed); stOpen;
    ## stUnknown: passed on, or opened in a way whose result is not followed;
    ## stShut + k: closed by the close at site k (Walker.closes)
    ## for a ref or ptr: nvSet, not nil; nvNil - k: nil since site k
    ## (Walker.nils); stUnknown: may be either

  State = seq[St]  ## by the number of the resource; a missing one is stClosed
  Paths = seq[State]

  Target = object
    label: PSym     ## the label of `block name:`, nil for a loop or `block:`
    isLoop: bool
    breaks, conts: Paths
    finDepth: int   ## how many finally bodies were open when it began

  Res = object
    idx: int        ## its place in a State
    sym: PSym
    opened: TLineInfo
    what: string
    kind: string    ## the name of its type: "File", "FileStream", ...
    isRef: bool     ## a ref or a ptr followed for nil, not a resource

  Walker = object
    owner: PSym
    nested: proc (n: PNode): PNode
    res: Table[int, Res]
    exits: seq[(State, TLineInfo, bool)]  ## state, where, at the end
    targets: seq[Target]
    fins: seq[PNode]
    closes: seq[TLineInfo]       ## the sites of `close`, by number
    closeAt: Table[string, int]  ## a site's place, by its line and column
    misuses: Table[string, Misuse]
    nils: seq[(TLineInfo, string)]  ## where a ref became nil, and how
    nilAt: Table[string, int]
    derefs: Table[string, NilDeref]
    tooMany: bool
    nilFrom: proc (s: PSym): int  ## > 0: `s` returns nil, at that line
    callAt: Table[string, int]    ## a call tested for nil (`find(k) != nil`),
                                  ## by its text: its key in `res`

  Leak* = object
    opened*: TLineInfo  ## where the resource was opened
    name*: string       ## the variable
    what*: string       ## "syncio.open"
    exit*: TLineInfo    ## the `return` the path leaves by
    atEnd*: bool        ## the path leaves at the end of the routine instead

  Misuse* = object
    at*: TLineInfo      ## the use, or the second close
    name*: string       ## the variable
    what*: string       ## "streams.readLine"; "" for a field or an index
    closed*: TLineInfo  ## the close a path reached it from (the first line)
    again*: bool        ## a second close, not a use

  NilDeref* = object
    at*: TLineInfo      ## the dereference
    name*: string       ## the variable
    since*: TLineInfo   ## where a path made it nil (the first line)
    why*: string        ## "declared without a value", "assigned nil", ...
    call*: string       ## not "": the result of this routine, dereferenced
                        ## with no variable (`find(k).f`); `since` is the line
                        ## where it returns nil, or with `why` the test that
                        ## found it nil

  Found* = object
    leaks*: seq[Leak]
    misuses*: seq[Misuse]
    nilDerefs*: seq[NilDeref]
    returnsNil*: int    ## > 0: a path returns nil; the line it became nil at

const
  stClosed = 0'i32
  stOpen = 1'i32
  stUnknown = 2'i32
  stShut = 3'i32
  nvSet = -1'i32
  nvNil = -2'i32
  # routines of `system` that return a new, not nil, ref or ptr
  allocators = ["new", "create", "createU", "createShared", "createSharedU"]
  maxPaths = 512
  # a second close of these is not harmless (see the top)
  closeOnce = ["File", "Process"]
  # modules whose routines use a resource without taking it over
  resourceModules = ["syncio", "streams", "osproc", "net", "asyncnet",
                     "nativesockets", "memfiles"]
  # routines that open a resource and return it
  openers = [("syncio", "open"), ("streams", "newFileStream"),
             ("streams", "openFileStream"), ("osproc", "startProcess"),
             ("net", "newSocket"), ("net", "dial"), ("memfiles", "open")]
  # routines of `system` that only look at a value
  systemLooks = ["isNil", "==", "!=", "$", "echo", "len", "high", "low"]

proc key(s: PSym): int = (s.itemId.module.int shl 32) or s.itemId.item.int

proc moduleOf(s: PSym): string =
  let m = getModule(s.skipGenericOwner)
  if m != nil: m.name.s else: ""

proc callee(n: PNode): PSym =
  if n.kind in nkCallKinds and n.len > 0 and n[0].kind == nkSym and
      n[0].sym.kind in routineKinds:
    n[0].sym
  else: nil

proc strip(n: PNode): PNode =
  result = n
  while result.kind in {nkHiddenAddr, nkAddr, nkHiddenDeref, nkHiddenStdConv,
                        nkHiddenSubConv, nkConv, nkObjUpConv, nkObjDownConv} and
      result.len > 0:
    result = result[^1]

proc resourceName(t: PType): string =
  ## File (a `ptr CFile`), FileStream, Process, Socket, MemFile, or "": the
  ## name is looked at on every layer, since `ptr` and `ref` hide it.
  var t = t
  while t != nil:
    if t.sym != nil and t.sym.name.s in ["File", "FileStream", "Process",
        "Socket", "AsyncSocket", "MemFile"] and moduleOf(t.sym) in resourceModules:
      return t.sym.name.s
    if t.kind in abstractInst + {tyVar, tyLent, tySink} and t.len > 0:
      t = t.skipModifier
    else:
      return ""

proc isResourceType(t: PType): bool = resourceName(t) != ""

proc isRefType(t: PType): bool =
  t != nil and t.skipTypes(abstractInst).kind in {tyRef, tyPtr} and
    not isResourceType(t)

proc isOpener(s: PSym): bool =
  if s == nil or s.typ == nil or not isResourceType(s.typ.returnType): return false
  (moduleOf(s), s.name.s) in openers

proc isOpenVar(n: PNode): bool =
  ## `open(f, path)` of syncio: opens `f`, the result says whether it did.
  let s = callee(n)
  s != nil and s.name.s == "open" and moduleOf(s) == "syncio" and n.len > 1 and
    s.typ != nil and s.typ.returnType != nil and
    s.typ.returnType.skipTypes(abstractInst).kind == tyBool

proc isClose(s: PSym): bool =
  s != nil and s.name.s == "close" and moduleOf(s) in resourceModules

proc isNotCall(n: PNode): bool =
  let s = callee(n)
  s != nil and s.name.s == "not" and moduleOf(s) == "system" and n.len == 2

proc boolConst(n: PNode; v: var bool): bool =
  if n.typ == nil or n.typ.skipTypes(abstractInst).kind != tyBool: return false
  case n.kind
  of nkIntLit..nkUInt64Lit:
    v = n.intVal != 0
    true
  of nkSym:
    if n.sym.kind == skEnumField or n.sym.kind == skConst and n.sym.astdef != nil:
      if n.sym.kind == skEnumField:
        v = n.sym.position != 0
        return true
      return boolConst(n.sym.astdef, v)
    false
  else: false

# --- states ----------------------------------------------------------------

proc get(s: State; i: int): St = (if i < s.len: s[i] else: stClosed)

proc same(a, b: State): bool =
  for i in 0 ..< max(a.len, b.len):
    if a.get(i) != b.get(i): return false
  true

proc has(ps: Paths; s: State): bool =
  for x in ps:
    if same(x, s): return true
  false

proc add(ps: var Paths; s: State) =
  if not ps.has(s): system.add(ps, s)

# `x = put(x, ...)` may hand the same seq in as `ps` and as `result`: each
# builds a local seq first.

proc union(a, b: Paths): Paths =
  var r = a
  for s in b: r.add s
  r

proc sameSet(a, b: Paths): bool =
  if a.len != b.len: return false
  for s in a:
    if not b.has(s): return false
  true

proc put(ps: Paths; k: int; st: St): Paths =
  var r: Paths
  for s in ps:
    var x = s
    if x.len <= k: x.setLen(k + 1)  # the new places are stClosed
    x[k] = st
    r.add x
  r

proc idx(w: Walker; s: PSym): int = w.res[s.key].idx

proc tracked(w: Walker; n: PNode): PSym =
  let n = strip(n)
  if n.kind == nkSym and n.sym.key in w.res: n.sym else: nil

proc eligible(w: Walker; s: PSym): bool =
  s.kind in {skVar, skLet} and sfGlobal notin s.flags and s.owner == w.owner

proc isRef(w: Walker; s: PSym): bool = s != nil and w.res[s.key].isRef

proc escape(w: Walker; ps: Paths; s: PSym): Paths =
  if s == nil or s.key notin w.res: ps else: ps.put(w.res[s.key].idx, stUnknown)

proc escapeIn(w: Walker; ps: Paths; n: PNode): Paths =
  ## Every resource named anywhere in `n` is passed on.
  result = ps
  if n == nil: return
  if n.kind == nkSym:
    return w.escape(ps, n.sym)
  for i in 0 ..< n.safeLen: result = w.escapeIn(result, n[i])

proc register(w: var Walker; s: PSym; at: PNode; what: PSym) =
  if s.key notin w.res:
    # at the name of the routine, not at the parenthesis of the call
    let info = if at.kind in nkCallKinds and at.len > 0: at[0].info else: at.info
    w.res[s.key] = Res(idx: w.res.len, sym: s, opened: info,
                       what: moduleOf(what) & "." & what.name.s,
                       kind: resourceName(s.typ))

proc registerRef(w: var Walker; s: PSym) =
  if s.key notin w.res:
    w.res[s.key] = Res(idx: w.res.len, sym: s, opened: s.info, isRef: true)

proc site(i: TLineInfo): string =
  $i.fileIndex.int & ":" & $i.line & ":" & $i.col

proc closeSite(w: var Walker; at: TLineInfo): St =
  let k = site(at)
  if k notin w.closeAt:
    w.closeAt[k] = w.closes.len
    w.closes.add at
  stShut + w.closeAt[k].St

proc nilSite(w: var Walker; at: TLineInfo; why: string): St =
  let k = site(at)
  if k notin w.nilAt:
    w.nilAt[k] = w.nils.len
    w.nils.add (at, why)
  nvNil - w.nilAt[k].St

proc callText(n: PNode): string =
  ## A call or one of its arguments as text, when it is made of names,
  ## literals and fields only; "" otherwise. `get(item, "name")` twice is the
  ## same text, and is taken to give the same value both times.
  let n = strip(n)
  case n.kind
  of nkSym: "s" & $n.sym.key
  of nkCharLit..nkUInt64Lit: "i" & $n.intVal
  of nkStrLit..nkTripleStrLit: "t" & $n.strVal.len & ":" & n.strVal
  of nkNilLit: "nil"
  of nkDotExpr, nkHiddenDeref, nkDerefExpr, nkCheckedFieldExpr, nkCallKinds:
    if n.kind in nkCallKinds and callee(n) == nil: return ""
    var r = "(" & $n.kind.int
    for i in 0 ..< n.len:
      let x = callText(n[i])
      if x == "": return ""
      r.add " " & x
    r & ")"
  else: ""

proc nilCall(w: Walker; n: PNode): (PSym, int) =
  ## A call of a routine that returns nil, and the line it does at.
  let c = callee(strip(n))
  if c != nil:
    let line = w.nilFrom(c)
    if line > 0: return (c, line)
  (nil, 0)

proc deref(w: var Walker; ps: Paths; r: PSym; at: TLineInfo): Paths =
  ## `r` is dereferenced at `at`: a finding when a path has it nil. After
  ## it, it is not nil on every path that goes on.
  let i = w.idx(r)
  var first = -1
  for s in ps:
    let st = s.get(i)
    if st <= nvNil:
      let k = (nvNil - st).int
      if first < 0 or w.nils[k][0].line < w.nils[first][0].line: first = k
  if first >= 0 and site(at) notin w.derefs:
    w.derefs[site(at)] = NilDeref(at: at, name: r.name.s, since: w.nils[first][0],
                                  why: w.nils[first][1])
  ps.put(i, nvSet)

proc misuse(w: var Walker; ps: Paths; r: PSym; at: TLineInfo; what: string;
            again: bool) =
  ## Records a use (or a second close) of `r` at `at` when a path reaches it
  ## closed.
  let i = w.idx(r)
  var first = -1
  for s in ps:
    let st = s.get(i)
    if st >= stShut:
      let c = w.closes[st - stShut]
      if first < 0 or c.line < w.closes[first].line: first = (st - stShut).int
  if first < 0: return
  let k = site(at)
  if k notin w.misuses:
    w.misuses[k] = Misuse(at: at, name: r.name.s, what: what,
                          closed: w.closes[first], again: again)

# --- the walk --------------------------------------------------------------

proc exec(w: var Walker; n: PNode; ps: Paths): Paths

proc runFins(w: var Walker; ps: Paths; downTo: int): Paths =
  ## A path that leaves through `finally` bodies (and `defer`) runs them, the
  ## innermost first.
  result = ps
  var i = w.fins.len - 1
  let saved = w.fins
  while i >= downTo:
    let f = saved[i]
    w.fins.setLen(i)  # a `return` inside a finally does not run it again
    result = w.exec(f, result)
    dec i
  w.fins = saved

proc call(w: var Walker; n: PNode; ps: Paths): Paths =
  let s = callee(n)
  if s == nil:
    return w.escapeIn(ps, n)
  result = ps
  if isClose(s) and n.len > 1:
    let r = w.tracked(n[1])
    if r != nil:
      if w.res[r.key].kind in closeOnce:
        w.misuse(result, r, n[0].info, "", again = true)
      return result.put(w.idx(r), w.closeSite(n[0].info))
  let m = moduleOf(s)
  if m == "system" and s.name.s == "new" and n.len == 2:
    let r = w.tracked(n[1])
    if r != nil and w.isRef(r): return result.put(w.idx(r), nvSet)
  # a routine of the modules of resources uses them, unless it wraps one into
  # a new resource (newFileStream(f) closes f when the stream is closed)
  let looks = m in resourceModules and not isResourceType(s.typ.returnType) or
              m == "system" and s.name.s in systemLooks or
              m == "dollars"
  for i in 1 ..< n.len:
    let r = w.tracked(n[i])
    if r != nil and w.isRef(r):
      # passed by value it stays what it was; by `var` or `addr` it may change
      if n[i].kind in {nkHiddenAddr, nkAddr}: result = w.escape(result, r)
      elif n[i].kind == nkHiddenDeref: result = w.deref(result, r, n[i].info)
    elif r != nil:
      if m in resourceModules and looks:
        w.misuse(result, r, n[0].info, m & "." & s.name.s, again = false)
      if not looks: result = w.escape(result, r)
    else:
      result = w.exec(n[i], result)
  # failedAssertImpl (a failed `assert`, `doAssert`) raises, but is not
  # marked noreturn
  if sfNoReturn in s.flags or m == "assertions" and s.name.s == "failedAssertImpl":
    return @[]

proc cond(w: var Walker; n: PNode; ps: Paths): (Paths, Paths) =
  ## The paths on which `n` is true, and those on which it is false.
  if n.kind in {nkStmtListExpr, nkPar} and n.len > 0:
    # a template (`x != nil` is `not (x == nil)`) or parentheses: the
    # statements before the value run, then the value is the test
    var ps = ps
    for i in 0 ..< n.len - 1: ps = w.exec(n[i], ps)
    return w.cond(n[^1], ps)
  var v: bool
  if boolConst(n, v):
    return if v: (ps, @[]) else: (@[], ps)
  if isNotCall(n):
    let (t, f) = w.cond(n[1], ps)
    return (f, t)
  let s = callee(n)
  if s != nil and moduleOf(s) == "system" and n.len == 3 and
      s.name.s in ["and", "or"]:
    let (ta, fa) = w.cond(n[1], ps)
    if s.name.s == "and":
      let (tb, fb) = w.cond(n[2], ta)
      return (tb, union(fa, fb))
    let (tb, fb) = w.cond(n[2], fa)
    return (union(ta, tb), fb)
  if isOpenVar(n):
    let v = strip(n[1])
    if v.kind == nkSym and w.eligible(v.sym):
      var ps = ps
      for i in 2 ..< n.len: ps = w.exec(n[i], ps)
      w.register(v.sym, n, s)
      return (ps.put(w.idx(v.sym), stOpen), ps.put(w.idx(v.sym), stClosed))
  # `x.isNil`, `x == nil`: a failed open gives nil
  if s != nil and moduleOf(s) == "system":
    var r: PSym
    if s.name.s == "isNil" and n.len == 2: r = w.tracked(n[1])
    elif s.name.s == "==" and n.len == 3:
      if strip(n[2]).kind == nkNilLit: r = w.tracked(n[1])
      elif strip(n[1]).kind == nkNilLit: r = w.tracked(n[2])
    var i = -1
    if r != nil and w.isRef(r): i = w.idx(r)
    elif r == nil:
      # `find(k) == nil`: the call is followed by its text, as a ref
      let x = if s.name.s == "isNil": n[1]
              elif strip(n[2]).kind == nkNilLit: n[1] else: n[2]
      let (c, _) = w.nilCall(x)
      let t = if c != nil: callText(x) else: ""
      if t != "":
        if t notin w.callAt:
          w.callAt[t] = -1 - w.callAt.len
          w.res[w.callAt[t]] = Res(idx: w.res.len, sym: c, opened: x.info, isRef: true)
        i = w.res[w.callAt[t]].idx
    if i >= 0:
      # nil on one side, not nil on the other; a path that cannot take a
      # side is dropped from it
      var t, f: Paths
      for x in ps:
        let st = x.get(i)
        if st != nvSet: t.add @[x].put(i, w.nilSite(n.info, "tested as nil"))[0]
        if st > nvNil: f.add @[x].put(i, nvSet)[0]
      return (t, f)
    if r != nil:
      return (ps.put(w.idx(r), stClosed), ps)
  let after = w.exec(n, ps)
  (after, after)

proc isRefTarget(w: Walker; s: PSym): bool =
  ## A local ref or ptr variable, followed for nil.
  if s.key in w.res: w.res[s.key].isRef
  else: w.eligible(s) and isRefType(s.typ)

proc assign(w: var Walker; lhs, rhs: PNode; ps: Paths): Paths =
  let r = strip(rhs)
  let s = callee(r)
  let target = strip(lhs)
  if isOpener(s) and target.kind == nkSym and w.eligible(target.sym):
    var ps = ps
    for i in 1 ..< r.len: ps = w.exec(r[i], ps)
    w.register(target.sym, r, s)
    return ps.put(w.idx(target.sym), stOpen)
  if isOpenVar(r):
    # `let ok = open(f, p)`: whether f is open depends on `ok`, which is not
    # followed
    let v = strip(r[1])
    if v.kind == nkSym and w.eligible(v.sym):
      var ps = ps
      for i in 2 ..< r.len: ps = w.exec(r[i], ps)
      w.register(v.sym, r, s)
      return w.exec(lhs, ps.put(w.idx(v.sym), stUnknown))
  if target.kind == nkSym and (w.isRefTarget(target.sym)):
    w.registerRef(target.sym)
    let i = w.idx(target.sym)
    let src = w.tracked(r)
    if src != nil and w.isRef(src):
      # `x = y`: x is what y is, on each path
      let j = w.idx(src)
      var r: Paths
      for x in ps:
        var y = x
        if y.len <= max(i, j): y.setLen(max(i, j) + 1)
        y[i] = x.get(j)
        r.add y
      return r
    result = w.exec(rhs, ps)
    let (c, line) = w.nilCall(r)
    if c != nil:
      # nil on one path, not nil on the other
      let nv = w.nilSite(r.info, "the result of " & c.name.s &
                         ", which can return nil (line " & $line & "),")
      return union(result.put(i, nv), result.put(i, nvSet))
    let v =
      if r.kind == nkNilLit: w.nilSite(r.info, "assigned nil")
      elif r.kind == nkObjConstr or s != nil and moduleOf(s) == "system" and
          s.name.s in allocators: nvSet
      else: stUnknown
    return result.put(i, v)
  # `g = f`, `result = f`, `obj.f = f`: the resource is passed on; a ref
  # keeps what it is
  let src = w.tracked(r)
  result = if src != nil and w.isRef(src): ps
           elif src != nil: w.escape(ps, src)
           else: w.exec(rhs, ps)
  # a resource variable that gets another value is no longer followed
  let t = w.tracked(target)
  if t != nil: result = result.put(w.idx(t), stUnknown)
  elif target.kind != nkSym: result = w.exec(lhs, result)

proc loop(w: var Walker; c, body: PNode; ps: Paths): Paths =
  w.targets.add Target(isLoop: true, finDepth: w.fins.len)
  var s = ps
  var exits: Paths
  for _ in 0 ..< 64:
    let (t, f) = if c != nil: w.cond(c, s) else: (s, s)
    exits = f
    var outs = w.exec(body, t)
    outs = union(outs, w.targets[^1].conts)
    w.targets[^1].conts = @[]
    let ns = union(s, outs)
    if sameSet(ns, s): break
    s = ns
    if s.len > maxPaths:
      w.tooMany = true
      break
  let tg = w.targets.pop()
  union(exits, tg.breaks)

proc findTarget(w: Walker; label: PNode; loopOnly: bool): int =
  for i in countdown(w.targets.high, 0):
    let t = w.targets[i]
    if label != nil and label.kind == nkSym:
      if t.label == label.sym: return i
    elif not loopOnly or t.isLoop:
      return i
  -1

proc exec(w: var Walker; n: PNode; ps: Paths): Paths =
  if n == nil or ps.len == 0: return ps
  if ps.len > maxPaths:
    w.tooMany = true
    return @[]
  case n.kind
  of nkStmtList, nkStmtListExpr:
    result = ps
    for i in 0 ..< n.len:
      if n[i].kind == nkDefer:
        # the rest of the list runs as the body of a try, the defer as its
        # finally
        w.fins.add n[i][0]
        var rest = newNodeI(nkStmtList, n[i].info)
        for j in i + 1 ..< n.len: rest.add n[j]
        result = w.exec(rest, result)
        w.fins.setLen(w.fins.len - 1)
        return w.exec(n[i][0], result)
      result = w.exec(n[i], result)
  of nkIfStmt, nkIfExpr:
    var rest = ps
    for br in n:
      if br.kind in {nkElifBranch, nkElifExpr}:
        let (t, f) = w.cond(br[0], rest)
        result = union(result, w.exec(br[1], t))
        rest = f
      else:
        result = union(result, w.exec(br[0], rest))
        rest = @[]
    result = union(result, rest)
  of nkCaseStmt:
    let sel = w.exec(n[0], ps)
    var hasElse = false
    for i in 1 ..< n.len:
      let br = n[i]
      if br.kind == nkElse: hasElse = true
      result = union(result, w.exec(br[^1], sel))
    if not hasElse and n[0].typ != nil and
        n[0].typ.skipTypes(abstractInst).kind in {tyString, tyCstring, tyFloat..tyFloat128}:
      result = union(result, sel)
  of nkWhileStmt:
    result = w.loop(n[0], n[1], ps)
  of nkForStmt:
    result = w.loop(nil, n[^1], w.exec(n[^2], ps))
  of nkBlockStmt, nkBlockExpr:
    let label = if n[0].kind == nkSym: n[0].sym else: nil
    w.targets.add Target(label: label, finDepth: w.fins.len)
    let outs = w.exec(n[1], ps)
    let tg = w.targets.pop()
    result = union(outs, tg.breaks)
  of nkBreakStmt:
    let i = w.findTarget(n[0], loopOnly = false)
    if i >= 0:
      let left = w.runFins(ps, w.targets[i].finDepth)
      for s in left: w.targets[i].breaks.add s
    result = @[]
  of nkContinueStmt:
    let i = w.findTarget(nil, loopOnly = true)
    if i >= 0:
      let left = w.runFins(ps, w.targets[i].finDepth)
      for s in left: w.targets[i].conts.add s
    result = @[]
  of nkReturnStmt:
    let before = if n.len > 0: w.exec(n[0], ps) else: ps
    for s in w.runFins(before, 0): w.exits.add (s, n.info, false)
    result = @[]
  of nkRaiseStmt:
    discard w.exec(n[0], ps)
    result = @[]  # a path that leaves by an exception is not followed
  of nkTryStmt:
    var fin: PNode = nil
    for i in 1 ..< n.len:
      if n[i].kind == nkFinally: fin = n[i][0]
    if fin != nil: w.fins.add fin
    let bodyOut = w.exec(n[0], ps)
    result = bodyOut
    # an except branch starts from what held before the body or after it
    let start = union(ps, bodyOut)
    for i in 1 ..< n.len:
      if n[i].kind == nkExceptBranch:
        result = union(result, w.exec(n[i][^1], start))
    if fin != nil:
      w.fins.setLen(w.fins.len - 1)
      result = w.exec(fin, result)
  of nkAsgn, nkFastAsgn, nkSinkAsgn:
    result = w.assign(n[0], n[1], ps)
  of nkVarSection, nkLetSection:
    result = ps
    for d in n:
      if d.kind == nkIdentDefs and d.len >= 3 and d[^1].kind != nkEmpty:
        for i in 0 ..< d.len - 2:
          result = w.assign(d[i], d[^1], result)
      elif d.kind == nkIdentDefs:
        # `var x: Node`: nil; `var x {.noinit.}` is a nkPragmaExpr, left out
        for i in 0 ..< d.len - 2:
          if d[i].kind == nkSym and w.isRefTarget(d[i].sym):
            w.registerRef(d[i].sym)
            result = result.put(w.idx(d[i].sym),
                                w.nilSite(d[i].info, "declared without a value"))
      elif d.kind == nkVarTuple:
        result = w.exec(d[^1], result)
  of nkDiscardStmt:
    if n.len > 0 and isOpenVar(n[0]):
      # `discard open(f, p)`: taken as opened
      let (t, _) = w.cond(n[0], ps)
      result = t
    elif n.len > 0:
      result = w.exec(n[0], ps)
    else: result = ps
  of nkCallKinds:
    result = w.call(n, ps)
  of nkProcDef, nkFuncDef, nkMethodDef, nkIteratorDef, nkConverterDef,
     nkLambda, nkDo:
    # a closure that names a resource may close it later: passed on
    result = ps
    let b = w.nested(n)
    if b != nil: result = w.escapeIn(result, b)
    if n.len > bodyPos: result = w.escapeIn(result, n[bodyPos])
  of nkSym:
    # a value used in a way not followed; a ref read by value stays as it is
    result = if n.sym.key in w.res and w.isRef(n.sym): ps else: w.escape(ps, n.sym)
  of nkDotExpr, nkCheckedFieldExpr, nkBracketExpr, nkDerefExpr, nkHiddenDeref:
    # `p.outputStream`, `x[i]`: a part of the value is read
    result = ps
    let r = w.tracked(n[0])
    if r != nil and w.isRef(r):
      if n.kind in {nkDerefExpr, nkHiddenDeref} or
          n[0].kind in {nkDerefExpr, nkHiddenDeref}:
        result = w.deref(result, r, n.info)
    elif r != nil: w.misuse(result, r, n.info, "", again = false)
    else:
      result = w.exec(n[0], result)
      # `find(k).f`, `find(k)[]`: the result of a routine that returns nil,
      # dereferenced (the `.f` holds a nkHiddenDeref, which comes here too)
      let (c, line) = if n.kind in {nkDerefExpr, nkHiddenDeref}: w.nilCall(n[0])
                      else: (nil, 0)
      var tested = false
      var nilTest = -1  # a test that found this call nil, on a path
      if line > 0:
        # not reported when every path has tested the same call as not nil
        let t = callText(n[0])
        if t != "" and t in w.callAt:
          let i = w.res[w.callAt[t]].idx
          tested = true
          for x in result:
            let st = x.get(i)
            if st != nvSet: tested = false
            if st <= nvNil: nilTest = (nvNil - st).int
      if line > 0 and not tested and result.len > 0 and site(n.info) notin w.derefs:
        var since = c.info
        since.line = line.uint16
        var d = NilDeref(at: n.info, name: c.name.s, since: since, call: c.name.s)
        if nilTest >= 0:
          d.since = w.nils[nilTest][0]
          d.why = w.nils[nilTest][1]
        w.derefs[site(n.info)] = d
    for i in 1 ..< n.len: result = w.exec(n[i], result)
  of nkEmpty, nkNone, nkLiterals, nkNilLit, nkType, nkCommentStmt, nkPragma,
     nkTypeSection, nkConstSection, nkMacroDef, nkTemplateDef, nkMixinStmt,
     nkBindStmt, nkImportStmt, nkFromStmt, nkIncludeStmt, nkExportStmt:
    result = ps
  else:
    result = ps
    for i in 0 ..< n.safeLen: result = w.exec(n[i], result)

proc resultOf(s: PSym): PSym =
  if s.ast != nil and s.ast.len > resultPos and s.ast[resultPos].kind == nkSym:
    s.ast[resultPos].sym
  else: nil

proc check*(owner: PSym; body: PNode; nested: proc (n: PNode): PNode;
            nilFrom: proc (s: PSym): int): Found =
  ## The resources of `owner` that a path leaves without closing, those a
  ## path uses or closes again after closing them, the refs it dereferences
  ## while nil, and whether it returns nil.
  var w = Walker(owner: owner, nested: nested, nilFrom: nilFrom)
  var start = newSeq[St]()
  let res = if owner.kind in {skProc, skFunc, skConverter}: resultOf(owner) else: nil
  if res != nil and isRefType(res.typ):
    # the result is nil until it is set
    w.registerRef(res)
    start = @[start].put(w.idx(res), w.nilSite(owner.info, "the result, not set yet,"))[0]
  let outs = w.exec(body, @[start])
  for s in outs: w.exits.add (s, owner.info, true)
  if w.tooMany: return  # too many paths: the routine is not checked
  if res != nil and res.key in w.res:
    let i = w.idx(res)
    for (s, _, _) in w.exits:
      let st = s.get(i)
      if st <= nvNil:
        let line = w.nils[(nvNil - st).int][0].line.int
        if result.returnsNil == 0 or line < result.returnsNil: result.returnsNil = line
  var seen: HashSet[int]
  for (s, at, atEnd) in w.exits:
    for r in w.res.values:
      if s.get(r.idx) == stOpen and not seen.containsOrIncl(r.idx):
        result.leaks.add Leak(opened: r.opened, name: r.sym.name.s, what: r.what,
                              exit: at, atEnd: atEnd)
  for m in w.misuses.values: result.misuses.add m
  for d in w.derefs.values: result.nilDerefs.add d
