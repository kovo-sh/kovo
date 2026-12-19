/**
 * Principal provenance for static guard identity (structure only, zero target-app identifiers).
 *
 * A guard's member read is identity only when data flow proves it reads PRINCIPAL data: a request member the repository's
 * own auth code attaches from a credential verification / session lookup. `collectPrincipalPaths` indexes those request
 * member paths once per repo from the AST:
 *   - an assignment `R.p1..pk = V` (`=`, `??=`, `||=`, `&&=`) whose receiver `R` is the request handed to auth code (a
 *     parameter of next-style middleware, or a local bound to a parameter through request plumbing:
 *     `ctx.switchToHttp().getRequest()`) and whose value `V` data-flows from a credential call: a call to a callee the file
 *     declares or imports (never an ambient global such as `JSON.parse`) taking an argument derived from that request outside
 *     the caller-supplied selector planes. `V` is the call result (awaited or not, a member of it, a local bound from it) or
 *     a parameter of a callback handed to it (`verify(token, key, (err, decoded) => { req.auth = decoded })`);
 *   - an attach helper (`bind(data, req) { req.user = data.user }`) at a call site handing it such a request and such a value.
 * Either attach counts only when the function holding `V`'s verification call fails closed on THAT verification
 * (`failsClosed`): a catch with a dominating deny exit (throw / `next(err)` / 401-403 / `return false`) around a try block
 * holding the call, or a dominating `if` after the call whose condition tests `V` (the verified local, or the callback's
 * error / value parameter) and whose branch denies. A deny on anything else (`if (req.method === 'DELETE') return 403`) does
 * not make `req.locale = resolve(req.headers[..])` a verification. Attaches made inside library code (a framework strategy)
 * are invisible here, and a property name alone never proves a principal: a read whose request path no repo auth code
 * attaches proves nothing, the guard fails closed (`unknown`).
 *
 * Context carriers: a context factory handing the request on under a key (`() => ({ httpReq: req })`, `req` the request
 * handed to auth code itself) makes that key a request hop, whatever its name (`collectPrincipalPaths`); with no such
 * factory in the repo a context member is just a member path (fail closed). A hop is stripped only from a key read straight
 * off a context carrier (`getContext()`): a member chain read off the request itself (`req.httpReq.auth`, also after request
 * plumbing that already yields the request: `ctx.switchToHttp().getRequest().httpReq.auth`) or attached onto it
 * (`req.httpReq.auth = claims`) keeps its hop key, so a hop name never aliases two different request members.
 */

import ts from 'typescript-v6'
import { assertNever } from '../../../shared/run-status.ts'
import { parseTsSource } from './ts-parse-memo.ts'

/** Request grammar shared with the guard-body reader, so assignments and reads walk the request the same way. */
export interface RequestGrammar {
  /** Caller-supplied resource selector members (`params` / `query` / `body`): never credential input. */
  readonly selectorKeys: ReadonlySet<string>
  /** Cheap superset text gate: the file may bind a request (a next-style parameter or request plumbing). */
  readonly mayBindRequest: (text: string) => boolean
  /** Execution-context plumbing (`ctx.switchToHttp().getRequest()`, `ctx.getContext()`) and what it yields, else undefined. */
  readonly plumbingKind: (n: ts.Node) => Plumbing | undefined
  /** Next-style middleware signature: its parameters are the request the framework hands in. */
  readonly bindsNext: (fn: ts.SignatureDeclaration) => boolean
  /** A deny exit that survives a discarded result: a throw / `next(err)` / 401-403 response statement. */
  readonly isDenyExit: (st: ts.Statement) => boolean
}

/** Request member paths holding a verified principal, collected from the repo (`collectPrincipalPaths`). */
export interface PrincipalPathIndex {
  readonly kind: 'principal_paths'
  /** `pathKey`s of request member paths (request hops stripped) the repo attaches a verified principal at. */
  readonly paths: ReadonlySet<string>
  /** Context-carrier keys (`contextCarrierKeys`) holding the request itself, stripped from a plumbed read path before matching. */
  readonly requestHops: ReadonlySet<string>
}

/** What a plumbing call yields: the request itself (`getRequest()`, `switchToHttp()`) or a context carrier (`getContext()`). */
export type Plumbing = 'request' | 'context_carrier'
/** What the first key of a chain's path (or, for an empty path, the chain's value) is read off: its root, or a plumbing call. */
export type ChainHead = 'root' | Plumbing

const pathKey = (path: readonly string[]): string => JSON.stringify(path)
/** A request path; `viaContext`: its first key (or, for an empty path, the value) is read straight off a context carrier,
 * so only then can that key be a context carrier's request hop. */
interface RequestAt {
  readonly path: readonly string[]
  readonly viaContext: boolean
}
/** `at` extended by a member path read off it through `head`: the first key keeps `at`'s context unless `at` is a bare value
 * the path is read off through plumbing (then only a context-carrier call makes it a hop candidate). */
function extendAt(at: RequestAt, path: readonly string[], head: ChainHead): RequestAt {
  if (at.path.length > 0) return { path: [...at.path, ...path], viaContext: at.viaContext }
  switch (head) {
    case 'root':
      return { path, viaContext: at.viaContext }
    case 'request':
      return { path, viaContext: false }
    case 'context_carrier':
      return { path, viaContext: true }
    default:
      return assertNever(head, 'guard-principal-provenance: chain head')
  }
}
const stripHop = (hops: ReadonlySet<string>, at: RequestAt): readonly string[] =>
  at.viaContext && at.path.length > 0 && hops.has(at.path[0]!) ? at.path.slice(1) : at.path

/** The request member path (`['auth', 'role']`) starts with a member the repo attaches a verified principal at. */
function readsPrincipal(index: PrincipalPathIndex, at: RequestAt): boolean {
  const p = stripHop(index.requestHops, at)
  for (let k = 1; k <= p.length; k += 1) if (index.paths.has(pathKey(p.slice(0, k)))) return true
  return false
}

// ---- input origins (shared with the guard-body reader) ---------------------------------------------------------------------

/** What a guard / callee input holds: the request at a member path, principal data, or an object literal of origins. */
export type InputOrigin =
  | { readonly kind: 'request'; readonly path: readonly string[]; readonly viaContext: boolean }
  | { readonly kind: 'principal' }
  /** An object literal handed to a callee (`{ policy, user: request.user }`): each static member keeps its own origin. */
  | { readonly kind: 'carrier'; readonly members: ReadonlyMap<string, InputOrigin> }
const REQUEST_ROOT: InputOrigin = { kind: 'request', path: [], viaContext: false }
export const PRINCIPAL_DATA: InputOrigin = { kind: 'principal' }
/** Origin of member `path` read off a value of origin `o` (undefined: a carrier member nobody handed over); `head`: what the
 * path's first key is read off (`RequestChain.head`). */
export function deriveOrigin(
  index: PrincipalPathIndex,
  o: InputOrigin,
  path: readonly string[],
  head: ChainHead,
): InputOrigin | undefined {
  switch (o.kind) {
    case 'principal':
      return o
    case 'request': {
      const at = extendAt(o, path, head)
      return readsPrincipal(index, at) ? PRINCIPAL_DATA : { kind: 'request', ...at }
    }
    case 'carrier': {
      if (path.length === 0) return o
      const m = o.members.get(path[0]!)
      return m && deriveOrigin(index, m, path.slice(1), 'root')
    }
    default:
      return assertNever(o, 'guard-principal-provenance: input origin')
  }
}
/** A body's inputs when it is handed the request (guard / middleware parameters, a snippet's free names). */
export const requestInputs = (names: readonly string[]): ReadonlyMap<string, InputOrigin> =>
  new Map(names.map(n => [n, REQUEST_ROOT]))
/** Origin of an object literal handed to a callee: its static members' origins (spread / computed members drop out). */
export function carrierOrigin(
  e: ts.ObjectLiteralExpression,
  originOf: (x: ts.Expression) => InputOrigin | undefined,
): InputOrigin | undefined {
  const members = new Map<string, InputOrigin>()
  for (const q of e.properties) {
    if (!ts.isShorthandPropertyAssignment(q) && !ts.isPropertyAssignment(q)) continue
    const v = originOf(ts.isShorthandPropertyAssignment(q) ? q.name : q.initializer)
    if (v && (ts.isIdentifier(q.name) || ts.isStringLiteralLike(q.name)))
      members.set(q.name.text, v)
  }
  return members.size > 0 ? { kind: 'carrier', members } : undefined
}
/** Bind the names of `b` (a declaration / parameter, destructured or not) from a value of origin `o`. */
export function bindOrigin(
  index: PrincipalPathIndex,
  b: ts.BindingName,
  o: InputOrigin,
  set: (name: string, o: InputOrigin) => void,
): void {
  if (ts.isIdentifier(b)) return set(b.text, o)
  if (ts.isArrayBindingPattern(b))
    return void (o.kind === 'principal' && boundNames(b).forEach(n => set(n, o)))
  for (const el of b.elements) {
    const key = el.propertyName ?? el.name
    const sub = el.dotDotDotToken
      ? o
      : ts.isIdentifier(key) || ts.isStringLiteralLike(key)
        ? deriveOrigin(index, o, [key.text], 'root')
        : o.kind === 'principal'
          ? o
          : undefined
    if (sub) bindOrigin(index, el.name, sub, set)
  }
}

// ---- request member chains ---------------------------------------------------------------------------------------------

const isTransparent = (n: ts.Node): boolean =>
  ts.isParenthesizedExpression(n) ||
  ts.isNonNullExpression(n) ||
  ts.isAsExpression(n) ||
  ts.isSatisfiesExpression(n) ||
  ts.isTypeAssertionExpression(n) ||
  ts.isAwaitExpression(n)
function strip(expr: ts.Expression): ts.Expression {
  let e = expr
  while (isTransparent(e)) e = (e as ts.ParenthesizedExpression).expression
  return e
}
/** Static member key of an access (`a.b`, `a["b"]`), else undefined. */
function staticKey(n: ts.Node): string | undefined {
  if (ts.isPropertyAccessExpression(n)) return ts.isIdentifier(n.name) ? n.name.text : undefined
  return ts.isElementAccessExpression(n) && ts.isStringLiteralLike(n.argumentExpression)
    ? n.argumentExpression.text
    : undefined
}
/** A member / plumbing chain read off one identifier: `ctx.switchToHttp().getRequest().auth.role` = ctx + `['auth', 'role']`.
 * `plumbed`: some plumbing call was crossed (the root may be an execution context); `head`: what the first path key (or the
 * chain's value, for an empty path) is read off, so only a key read straight off `getContext()` can be a request hop. */
export interface RequestChain {
  readonly root: ts.Identifier
  readonly path: readonly string[]
  readonly plumbed: boolean
  readonly head: ChainHead
}

/** Decompose `expr` into a root identifier, its static member path, whether plumbing was crossed and the path's head. */
export function requestChain(expr: ts.Expression, g: RequestGrammar): RequestChain | undefined {
  const rev: string[] = []
  // `pending`: the expression being visited is the receiver of the innermost key seen so far (or the chain's value itself).
  let plumbed = false,
    head: ChainHead = 'root',
    pending = true
  for (let e = strip(expr); ;) {
    if (ts.isIdentifier(e)) return { root: e, path: rev.reverse(), plumbed, head }
    const key = staticKey(e)
    if (key !== undefined) {
      rev.push(key)
      head = 'root'
      pending = true
      e = strip((e as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression)
      continue
    }
    const kind = ts.isCallExpression(e) ? g.plumbingKind(e) : undefined
    if (!kind || !ts.isCallExpression(e)) return undefined
    plumbed = true
    if (pending) head = kind
    pending = false
    const c = e.expression
    if (ts.isPropertyAccessExpression(c) && e.arguments.length === 0) e = strip(c.expression) // `ctx.switchToHttp()`
    else if (e.arguments.length === 1) e = strip(e.arguments[0]!) // `GqlExecutionContext.create(ctx)`
    else return undefined
  }
}
/** Outermost member / plumbing chain expression that reads off `id` (its static path is `requestChain` of the result). */
export function chainTop(id: ts.Identifier, g: RequestGrammar): ts.Expression {
  let cur: ts.Expression = id
  for (let p = cur.parent; ; p = cur.parent) {
    const member =
      (ts.isPropertyAccessExpression(p) || ts.isElementAccessExpression(p)) &&
      p.expression === cur &&
      staticKey(p) !== undefined
    const plumbing =
      ts.isCallExpression(p) &&
      g.plumbingKind(p) !== undefined &&
      ((p.expression === cur && ts.isPropertyAccessExpression(cur) && p.arguments.length === 0) ||
        (p.arguments.length === 1 && p.arguments[0] === cur))
    if (!isTransparent(p) && !member && !plumbing) return cur
    cur = p as ts.Expression
  }
}

// ---- scope resolution (lexical, source order) ---------------------------------------------------------------------------

/** Destructuring path of `name` inside a binding: `[]` (the whole value), `['a', 'b']`, `'opaque'` (computed / array), or
 * undefined when the binding does not bind `name`. */
type BindingPath = readonly string[] | 'opaque' | undefined
function bindingPath(b: ts.BindingName, name: string): BindingPath {
  if (ts.isIdentifier(b)) return b.text === name ? [] : undefined
  for (const el of b.elements) {
    if (ts.isOmittedExpression(el)) continue
    const inner = bindingPath(el.name, name)
    if (inner === undefined) continue
    if (ts.isArrayBindingPattern(b) || inner === 'opaque') return 'opaque'
    if (el.dotDotDotToken) return inner
    const key = el.propertyName ?? el.name
    return ts.isIdentifier(key) || ts.isStringLiteralLike(key) ? [key.text, ...inner] : 'opaque'
  }
  return undefined
}
type Bound = Exclude<BindingPath, undefined>
type Binding =
  | {
      readonly kind: 'param'
      readonly owner: ts.SignatureDeclaration
      readonly index: number
      readonly path: Bound
    }
  | { readonly kind: 'local'; readonly init: ts.Expression; readonly path: Bound }
const statementsOf = (s: ts.Node): readonly ts.Statement[] | undefined =>
  ts.isBlock(s) ||
  ts.isSourceFile(s) ||
  ts.isModuleBlock(s) ||
  ts.isCaseClause(s) ||
  ts.isDefaultClause(s)
    ? s.statements
    : undefined
/** Declarations of a statement, a `for` head or a catch clause (`for (const x of ..)`, `catch (e)`). */
function declarationsOf(n: ts.Node): readonly ts.VariableDeclaration[] {
  if (ts.isVariableStatement(n)) return n.declarationList.declarations
  if (ts.isCatchClause(n)) return n.variableDeclaration ? [n.variableDeclaration] : []
  const init =
    ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n)
      ? n.initializer
      : undefined
  return init && ts.isVariableDeclarationList(init) ? init.declarations : []
}
/** The statement declares `name` as a function / class (a shadowing declaration with no data flow to follow). */
const declaresNamed = (st: ts.Statement, name: string): boolean =>
  (ts.isFunctionDeclaration(st) || ts.isClassDeclaration(st)) && st.name?.text === name
/** An assignment (`=`, `??=`, `||=`, `&&=`) rebinding `name` itself anywhere under `n`, nested callbacks included. */
function reassigns(n: ts.Node, name: string): boolean {
  if (ts.isBinaryExpression(n) && ASSIGN_OPS.has(n.operatorToken.kind)) {
    const left = strip(n.left)
    if (ts.isIdentifier(left) && left.text === name) return true
    // A destructuring assignment (`({ claims } = x)`, `[claims] = x`) naming `name` anywhere in its pattern: fail closed.
    const pattern = ts.isObjectLiteralExpression(left) || ts.isArrayLiteralExpression(left)
    if (pattern && anyIn(left, x => ts.isIdentifier(x) && x.text === name)) return true
  }
  return ts.forEachChild(n, c => reassigns(c, name) || undefined) ?? false
}
/**
 * Nearest enclosing binding of `name` visible at `from`: a parameter, or a local declared before it with an initializer it
 * still holds. The nearest scope declaring `name` decides: a declaration there with no initializer (`let claims;`), one
 * reassigned in that scope (`claims = req.headers[..]`), one declared at / after `from`, a destructured `for` / catch
 * variable or a function / class of that name shadows every outer binding, and resolution stops (undefined: fail closed).
 */
function findBinding(name: string, from: ts.Node): Binding | undefined {
  for (let s: ts.Node | undefined = from.parent; s; s = s.parent) {
    if (declarationsOf(s).some(d => bindingPath(d.name, name) !== undefined)) return undefined
    let local: Binding | undefined,
      shadowed = false
    for (const st of statementsOf(s) ?? []) {
      const before = st.end <= from.pos
      if (declaresNamed(st, name)) return undefined
      if (!ts.isVariableStatement(st)) continue
      const constant = (st.declarationList.flags & ts.NodeFlags.Const) !== 0
      for (const d of st.declarationList.declarations) {
        const path = bindingPath(d.name, name)
        if (path === undefined) continue
        if (!before || !d.initializer) return undefined
        shadowed = true
        local =
          constant || !reassigns(s, name) ? { kind: 'local', init: d.initializer, path } : undefined
      }
    }
    if (shadowed) return local
    if (!ts.isFunctionLike(s)) continue
    for (const [index, q] of s.parameters.entries()) {
      const path = bindingPath(q.name, name)
      if (path !== undefined) return { kind: 'param', owner: s, index, path }
    }
  }
  return undefined
}
/** Root of a callee chain (`a.b.c(..)` -> `a`, `this.svc.x` -> `this`). */
function calleeRoot(expr: ts.Expression): ts.Node {
  let e = strip(expr)
  while (
    ts.isPropertyAccessExpression(e) ||
    ts.isElementAccessExpression(e) ||
    ts.isCallExpression(e)
  )
    e = strip(e.expression)
  return e
}
const isNullish = (e: ts.Expression): boolean => {
  const s = strip(e)
  return s.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(s) && s.text === 'undefined')
}

// ---- repo auth assignments -----------------------------------------------------------------------------------------------

const ASSIGN_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsToken,
  ts.SyntaxKind.QuestionQuestionEqualsToken,
  ts.SyntaxKind.BarBarEqualsToken,
  ts.SyntaxKind.AmpersandAmpersandEqualsToken,
])

/** Per-file data-flow context: declared names (imports, declarations, parameters) and the cycle guard. */
interface FileFlow {
  readonly g: RequestGrammar
  readonly declared: ReadonlySet<string>
  readonly seen: Set<ts.Node>
}

/** Request path `id` holds when it is the request handed to auth code (middleware parameter or plumbing alias); `plumbed`:
 * the read crossed plumbing, so a parameter may be the execution context handed to a guard. */
function requestOrigin(id: ts.Identifier, f: FileFlow, plumbed = false): RequestAt | undefined {
  const b = findBinding(id.text, id)
  if (!b || b.path === 'opaque') return undefined
  if (b.kind === 'param')
    return plumbed || f.g.bindsNext(b.owner) ? { path: b.path, viaContext: false } : undefined
  if (f.seen.has(b.init)) return undefined
  f.seen.add(b.init)
  const chain = requestChain(b.init, f.g)
  const base = chain && requestOrigin(chain.root, f, plumbed || chain.plumbed)
  f.seen.delete(b.init)
  return base && chain
    ? extendAt(extendAt(base, chain.path, chain.head), b.path, 'root')
    : undefined
}
/** Request path the chain holds (its root the request handed to auth code), else undefined. */
function chainRequestAt(chain: RequestChain | undefined, f: FileFlow): RequestAt | undefined {
  const base = chain && requestOrigin(chain.root, f, chain.plumbed)
  return base && chain && extendAt(base, chain.path, chain.head)
}
/** The reference reads the request (or data derived from it / verified from it) outside the selector planes. */
function derivedRef(id: ts.Identifier, f: FileFlow): boolean {
  const origin = requestOrigin(id, f)
  if (origin) {
    const read = requestChain(chainTop(id, f.g), f.g)
    return ![...origin.path, ...(read?.root === id ? read.path : [])].some(k =>
      f.g.selectorKeys.has(k),
    )
  }
  const b = findBinding(id.text, id)
  if (!b || f.seen.has(id)) return false
  f.seen.add(id)
  const hit =
    b.kind === 'local'
      ? requestDerived(b.init, f) || verificationsOf(b.init, f) !== undefined
      : credentialCallOf(b.owner, f) !== undefined
  f.seen.delete(id)
  return hit
}
const isRef = (n: ts.Node): n is ts.Identifier =>
  ts.isIdentifier(n) &&
  !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n) &&
  !(ts.isPropertyAssignment(n.parent) && n.parent.name === n)
function requestDerived(expr: ts.Expression, f: FileFlow): boolean {
  let hit = false
  const walk = (n: ts.Node): void => {
    if (hit) return
    if (isRef(n) && derivedRef(n, f)) hit = true
    else ts.forEachChild(n, walk)
  }
  walk(expr)
  return hit
}
/** A call to a declared / imported callee (or a `this` member) that takes a request-derived argument. */
function isCredentialCall(call: ts.CallExpression, f: FileFlow): boolean {
  const root = calleeRoot(call.expression)
  const bound =
    root.kind === ts.SyntaxKind.ThisKeyword ||
    root.kind === ts.SyntaxKind.SuperKeyword ||
    (ts.isIdentifier(root) && f.declared.has(root.text))
  return bound && call.arguments.some(a => !ts.isFunctionLike(a) && requestDerived(a, f))
}
/** The credential call a callback is handed to (`verify(token, key, (err, decoded) => ..)`), else undefined. */
function credentialCallOf(
  owner: ts.SignatureDeclaration,
  f: FileFlow,
): ts.CallExpression | undefined {
  const call = owner.parent
  return (ts.isArrowFunction(owner) || ts.isFunctionExpression(owner)) &&
    ts.isCallExpression(call) &&
    call.arguments.some(a => a === owner) &&
    isCredentialCall(call, f)
    ? call
    : undefined
}
/** The credential verification a verified value flows from: a call's result, or a parameter of a callback handed to it. */
type Verification =
  | { readonly kind: 'result'; readonly call: ts.CallExpression }
  | {
      readonly kind: 'callback'
      readonly call: ts.CallExpression
      readonly fn: ts.SignatureDeclaration
    }
const callbackVerification = (
  owner: ts.SignatureDeclaration,
  f: FileFlow,
): readonly Verification[] | undefined => {
  const call = credentialCallOf(owner, f)
  return call && [{ kind: 'callback', call, fn: owner }]
}
/** Verifications `expr` data-flows from (its result, a member / local of it, or a callback parameter it hands over), else
 * undefined. Every non-nullish alternative of `a ?? b` / `c ? a : b` must be verified. */
function verificationsOf(expr: ts.Expression, f: FileFlow): readonly Verification[] | undefined {
  const e = strip(expr)
  if (ts.isPropertyAccessExpression(e) || ts.isElementAccessExpression(e))
    return verificationsOf(e.expression, f)
  if (ts.isCallExpression(e))
    return isCredentialCall(e, f) ? [{ kind: 'result', call: e }] : undefined
  const alts = ts.isConditionalExpression(e)
    ? [e.whenTrue, e.whenFalse]
    : ts.isBinaryExpression(e) &&
        (e.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
          e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
      ? [e.left, e.right]
      : undefined
  if (alts) {
    const out: Verification[] = []
    for (const a of alts.filter(x => !isNullish(x))) {
      const v = verificationsOf(a, f)
      if (!v) return undefined
      out.push(...v)
    }
    return out.length > 0 ? out : undefined
  }
  if (!ts.isIdentifier(e) || f.seen.has(e)) return undefined
  const b = findBinding(e.text, e)
  if (!b) return undefined
  f.seen.add(e)
  const hit = b.kind === 'local' ? verificationsOf(b.init, f) : callbackVerification(b.owner, f)
  f.seen.delete(e)
  return hit
}
/** Request member path a principal is attached at by this assignment, else undefined. */
function principalAssignment(n: ts.Node, f: FileFlow): RequestAt | undefined {
  if (!ts.isBinaryExpression(n) || !ASSIGN_OPS.has(n.operatorToken.kind)) return undefined
  const target = requestChain(n.left, f.g)
  if (!target || target.path.length === 0) return undefined
  const at = chainRequestAt(target, f)
  const vs = at && verificationsOf(n.right, f)
  return at && vs && failsClosed(vs, f) ? at : undefined
}

// ---- fail-closed auth code (the verification itself can deny the request) ---------------------------------------------

/** A deny exit statement: the grammar's throw / `next(err)` / 401-403, or a guard's `return false`. */
function isDeny(n: ts.Node, f: FileFlow): boolean {
  if (!ts.isThrowStatement(n) && !ts.isExpressionStatement(n) && !ts.isReturnStatement(n))
    return false
  const falsy =
    ts.isReturnStatement(n) &&
    !!n.expression &&
    strip(n.expression).kind === ts.SyntaxKind.FalseKeyword
  return falsy || f.g.isDenyExit(n)
}
function anyIn(root: ts.Node, pred: (n: ts.Node) => boolean): boolean {
  let hit = false
  const walk = (n: ts.Node): void => {
    if (hit) return
    if (pred(n)) hit = true
    else if (!ts.isFunctionLike(n) || n === root) ts.forEachChild(n, walk)
  }
  walk(root)
  return hit
}
/** `st` denies on every path through it: a deny exit, or a block whose first exit is a top-level deny. */
function deniesUnconditionally(st: ts.Statement, f: FileFlow): boolean {
  const sts = ts.isBlock(st) ? st.statements : [st]
  const at = sts.findIndex(s => isDeny(s, f))
  const exits = (n: ts.Node): boolean =>
    ts.isReturnStatement(n) || ts.isBreakStatement(n) || ts.isContinueStatement(n)
  return at >= 0 && !sts.slice(0, at).some(s => anyIn(s, exits))
}
/** Some statement of `sts` is an `if` whose condition tests the verification and whose branch denies unconditionally. */
const dominatingDeny = (
  sts: readonly ts.Statement[],
  tests: (cond: ts.Expression) => boolean,
  f: FileFlow,
): boolean =>
  sts.some(
    st =>
      ts.isIfStatement(st) && tests(st.expression) && deniesUnconditionally(st.thenStatement, f),
  )
/** The condition reads a value of verification `v` (its verified local / result, or its callback's parameters). */
const testsVerification = (cond: ts.Expression, v: Verification, f: FileFlow): boolean =>
  anyIn(
    cond,
    n =>
      isRef(n) && (verificationsOf(n, f) ?? []).some(w => w.kind === v.kind && w.call === v.call),
  )
/** In the function holding `call`: a try block holding it has a catch with a dominating deny, or a dominating `if` after it
 * tests `v` and denies. Statements outside that function (an outer caller, an unrelated deny) never count. */
function resultFailsClosed(call: ts.CallExpression, v: Verification, f: FileFlow): boolean {
  const tests = (cond: ts.Expression): boolean => testsVerification(cond, v, f)
  for (
    let cur: ts.Node = call, p = call.parent;
    p && !ts.isFunctionLike(p);
    cur = p, p = p.parent
  ) {
    if (ts.isTryStatement(p) && cur === p.tryBlock && p.catchClause)
      if (deniesUnconditionally(p.catchClause.block, f)) return true
    const sts = statementsOf(p)
    const at = sts ? sts.findIndex(st => st === cur) : -1
    if (sts && at >= 0 && dominatingDeny(sts.slice(at + 1), tests, f)) return true
  }
  return false
}
/** Every verification `V` flows from fails closed (`if (!claims) return 401` after `verify(..)`, a catch around it, or
 * `if (err || !decoded) return next(err)` at the top of its callback). */
function failsClosed(vs: readonly Verification[], f: FileFlow): boolean {
  return vs.every(v => {
    switch (v.kind) {
      case 'result':
        return resultFailsClosed(v.call, v, f)
      case 'callback': {
        const body = (v.fn as { readonly body?: ts.Node }).body
        const tests = (cond: ts.Expression): boolean => testsVerification(cond, v, f)
        return !!body && ts.isBlock(body) && dominatingDeny(body.statements, tests, f)
      }
      default:
        return assertNever(v, 'guard-principal-provenance: verification')
    }
  })
}

// ---- attach helpers (`bind(data, req) { req.user = data.user }`, called by auth code with a request and a verified value) ------

/** A function assigning (a member of) its parameter `value` onto its parameter `target` at `path`. */
interface AttachHelper {
  readonly target: number
  readonly value: number
  readonly path: readonly string[]
}
/** Name call sites use for `fn`: a function / method declaration, or a function bound to a variable / class field. */
function functionName(fn: ts.SignatureDeclaration): string | undefined {
  const holder = ts.isArrowFunction(fn) || ts.isFunctionExpression(fn) ? fn.parent : fn
  const name =
    ts.isFunctionDeclaration(holder) ||
    ts.isMethodDeclaration(holder) ||
    ts.isVariableDeclaration(holder) ||
    ts.isPropertyDeclaration(holder)
      ? holder.name
      : undefined
  return name && ts.isIdentifier(name) ? name.text : undefined
}
/** Index of the `fn` parameter whose value (or a member of it, also via a local) `expr` is. */
function valueParam(
  expr: ts.Expression,
  fn: ts.SignatureDeclaration,
  seen: Set<ts.Node>,
): number | undefined {
  let e = strip(expr)
  while (staticKey(e) !== undefined)
    e = strip((e as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression)
  const b = ts.isIdentifier(e) && !seen.has(e) ? findBinding(e.text, e) : undefined
  if (!b || b.path === 'opaque') return undefined
  if (b.kind === 'param') return b.owner === fn ? b.index : undefined
  seen.add(e)
  return valueParam(b.init, fn, seen)
}
/** The assignment attaches a parameter value onto another parameter of a named function: an attach helper. */
function attachHelper(
  n: ts.Node,
  f: FileFlow,
): { readonly name: string; readonly helper: AttachHelper } | undefined {
  if (!ts.isBinaryExpression(n) || !ASSIGN_OPS.has(n.operatorToken.kind)) return undefined
  const target = requestChain(n.left, f.g)
  if (!target || target.path.length === 0) return undefined
  const b = findBinding(target.root.text, target.root)
  if (b?.kind !== 'param' || b.path === 'opaque' || b.path.length > 0) return undefined
  const name = functionName(b.owner),
    value = valueParam(n.right, b.owner, new Set())
  return name && value !== undefined && value !== b.index
    ? { name, helper: { target: b.index, value, path: target.path } }
    : undefined
}
/** Request path an argument expression holds (the request handed to auth code, or a chain off it). */
const argRequestOrigin = (arg: ts.Expression, f: FileFlow): RequestAt | undefined =>
  chainRequestAt(requestChain(arg, f.g), f)
/** Paths attached by a call to a helper handing it a request and a credential-verified value. */
function helperCallPaths(
  n: ts.Node,
  helpers: ReadonlyMap<string, readonly AttachHelper[]>,
  f: FileFlow,
): RequestAt[] {
  if (!ts.isCallExpression(n)) return []
  const c = n.expression,
    name = ts.isIdentifier(c) ? c.text : ts.isPropertyAccessExpression(c) ? c.name.text : undefined
  return (helpers.get(name ?? '') ?? []).flatMap(h => {
    const req = n.arguments[h.target],
      value = n.arguments[h.value]
    if (!req || !value) return []
    const vs = verificationsOf(value, f)
    const base = vs && failsClosed(vs, f) ? argRequestOrigin(req, f) : undefined
    return base ? [extendAt(base, h.path, 'root')] : []
  })
}

const boundNames = (b: ts.BindingName): string[] =>
  ts.isIdentifier(b)
    ? [b.text]
    : b.elements.flatMap(el => (ts.isOmittedExpression(el) ? [] : boundNames(el.name)))

// ---- context carriers (`() => ({ httpReq: req })`: the key holds the request itself) ------------------------------------

/** The object literal is a context a factory hands out: returned by a function, or a member of a config handed to a call. */
function isContextPosition(o: ts.ObjectLiteralExpression): boolean {
  let cur: ts.Node = o
  while (ts.isParenthesizedExpression(cur.parent)) cur = cur.parent
  const p = cur.parent
  if (ts.isReturnStatement(p) || (ts.isArrowFunction(p) && p.body === cur)) return true
  if (!ts.isPropertyAssignment(p) || p.initializer !== cur) return false
  const config = p.parent
  return ts.isCallExpression(config.parent) && config.parent.arguments.some(a => a === config)
}
/** Keys of a context carrier whose value is the request handed to auth code itself (a next-style parameter or a plumbing
 * alias, never a member of it): `{ req }`, `{ httpReq: req }`, `{ r: ctx.switchToHttp().getRequest() }`. */
function contextCarrierKeys(n: ts.Node, f: FileFlow): string[] {
  if (!ts.isObjectLiteralExpression(n) || !isContextPosition(n)) return []
  return n.properties.flatMap(q => {
    if (!ts.isShorthandPropertyAssignment(q) && !ts.isPropertyAssignment(q)) return []
    const key = q.name
    if (!ts.isIdentifier(key) && !ts.isStringLiteralLike(key)) return []
    const chain = requestChain(ts.isShorthandPropertyAssignment(q) ? q.name : q.initializer, f.g)
    const origin = chain && chain.path.length === 0 && chainRequestAt(chain, f)
    // The request itself, never a context carrier (`{ c: ctx.getContext() }`) nor a member of the request.
    return origin && origin.path.length === 0 && !origin.viaContext ? [key.text] : []
  })
}

// ---- collection ------------------------------------------------------------------------------------------------------------

/** Identifier character: a cased letter, digit, `_` or `$`. */
const isIdentChar = (c: string | undefined): boolean =>
  !!c && (c.toLowerCase() !== c.toUpperCase() || (c >= '0' && c <= '9') || '_$'.includes(c))
/** Cheap superset gate before parsing: some assignment `=` (also `??=` / `||=` / `&&=`) has a member target (`x.p =`, `x[k] =`). */
function mayAssignMember(text: string): boolean {
  for (let at = text.indexOf('='); at >= 0; at = text.indexOf('=', at + 1)) {
    const next = text[at + 1],
      prev = text[at - 1]
    if (
      next === '=' ||
      next === '>' ||
      prev === '=' ||
      prev === '!' ||
      prev === '<' ||
      prev === '>'
    )
      continue
    let k = at - 1
    while (k >= 0 && (text[k] === '?' || text[k] === '|' || text[k] === '&')) k -= 1
    while (k >= 0 && text[k]!.trim() === '') k -= 1
    if (text[k] === ']') return true
    while (k >= 0 && isIdentChar(text[k])) k -= 1
    if (text[k] === '.') return true
  }
  return false
}
const DECLARATION_PARENTS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.VariableDeclaration,
  ts.SyntaxKind.FunctionDeclaration,
  ts.SyntaxKind.ClassDeclaration,
  ts.SyntaxKind.Parameter,
  ts.SyntaxKind.BindingElement,
  ts.SyntaxKind.ImportClause,
  ts.SyntaxKind.ImportSpecifier,
  ts.SyntaxKind.NamespaceImport,
  ts.SyntaxKind.ImportEqualsDeclaration,
  ts.SyntaxKind.EnumDeclaration,
  ts.SyntaxKind.FunctionExpression,
  ts.SyntaxKind.ClassExpression,
])
/** Every name the file declares or imports: a callee rooted elsewhere is an ambient global (`JSON`, `Buffer`). */
function declaredNames(sf: ts.SourceFile): Set<string> {
  const out = new Set<string>()
  const walk = (n: ts.Node): void => {
    if (
      ts.isIdentifier(n) &&
      DECLARATION_PARENTS.has(n.parent.kind) &&
      (n.parent as { readonly name?: ts.Node }).name === n
    )
      out.add(n.text)
    ts.forEachChild(n, walk)
  }
  walk(sf)
  return out
}

/**
 * Request member paths the repo's auth code attaches a verified principal at (see the module header). `texts` is the repo source index the guard verdicts are read against (bounded by the caller's file budget).
 */
export function collectPrincipalPaths(
  texts: readonly string[],
  g: RequestGrammar,
): PrincipalPathIndex {
  const raw: RequestAt[] = [],
    helpers = new Map<string, AttachHelper[]>(),
    hops = new Set<string>()
  for (const text of texts) {
    const assigns = mayAssignMember(text)
    if (!assigns && !g.mayBindRequest(text)) continue
    const sf = parseTsSource('principal-source.ts', text, true, ts.ScriptKind.TS)
    const f: FileFlow = { g, declared: declaredNames(sf), seen: new Set() }
    const walk = (n: ts.Node): void => {
      for (const key of contextCarrierKeys(n, f)) hops.add(key)
      const path = assigns ? principalAssignment(n, f) : undefined,
        h = path || !assigns ? undefined : attachHelper(n, f)
      if (path) raw.push(path)
      if (h) helpers.set(h.name, [...(helpers.get(h.name) ?? []), h.helper])
      ts.forEachChild(n, walk)
    }
    walk(sf)
  }
  // Second pass, only over files naming a helper: its call sites decide whether it attaches a verified principal.
  for (const text of helpers.size ? texts : []) {
    if (![...helpers.keys()].some(name => text.includes(name))) continue
    const sf = parseTsSource('principal-source.ts', text, true, ts.ScriptKind.TS)
    const f: FileFlow = { g, declared: declaredNames(sf), seen: new Set() }
    const walk = (n: ts.Node): void => {
      raw.push(...helperCallPaths(n, helpers, f))
      ts.forEachChild(n, walk)
    }
    walk(sf)
  }
  // A selector plane is what the client sent, whatever a parser attaches there (`req.body = await parse(req)`): never principal.
  const kept = raw
    .map(p => stripHop(hops, p))
    .filter(p => p.length > 0 && !p.some(k => g.selectorKeys.has(k)))
  return { kind: 'principal_paths', paths: new Set(kept.map(pathKey)), requestHops: hops }
}
