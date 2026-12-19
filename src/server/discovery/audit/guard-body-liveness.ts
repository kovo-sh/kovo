/**
 * Control-flow liveness for static guard / deny-signal analysis (language grammar only, zero target-app identifiers).
 *
 * Name-trust and CFG-blind text scans certify broken authorization as "protected":
 *   - a guard class named `*AdminGuard` whose `canActivate` unconditionally returns `true` (vacuous guard);
 *   - a deny / tenant check inside a constant-false branch (`if (false) { throw new ForbiddenException() }`);
 *   - a check placed after an unconditional `return` / `throw` in the same block (unreachable).
 * Every body is read from the TypeScript AST (`ts.createSourceFile`): live statements follow real control flow (constant
 * branches, abrupt completions), and comments, string and template text never reach a check, an exit, or an identity
 * read (identity is data flow from the guard's own parameters, never identifier vocabulary). `classifyGuardBody` returns a
 * tri-state verdict (`proven_enforced` | `vacuous` | `unknown`) and `collectVacuousGuardNames` / `collectGuardBodyVerdicts`
 * index it per guard class / factory / middleware. Only a body with a live deny exit behind an identity check is
 * `proven_enforced`; anything not understood (incl. a body with a syntax error) is `unknown`, which neither certifies a
 * guard nor suppresses a lead (C6-P1: a guard's name never certifies it).
 */

import ts from 'typescript-v6'
import { parseTsSource } from './ts-parse-memo.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { unparen } from './cam-guard-control-flow.ts'
import { DISCOVERY_PARSE_CEILINGS } from '../../run-safety-budgets.ts'
import { alwaysTrue, boolLeaves, constTruth, isLogical, returnTruth } from './guard-body-const-fold.ts'
import {
  bindOrigin, carrierOrigin, chainTop, collectPrincipalPaths, deriveOrigin, PRINCIPAL_DATA, requestChain, requestInputs,
  type InputOrigin, type Plumbing, type PrincipalPathIndex, type RequestGrammar,
} from './guard-principal-provenance.ts'

// ----------------------------------------------------------------------------------------------------------------
// Guard body verdicts (tri-state, C6-P1 "defang before delete")
// ----------------------------------------------------------------------------------------------------------------
//
// A guard is certified `proven_enforced` ONLY by its resolved live body: a reachable deny exit (`throw`, `return false|null`,
// a 401/403 response, `next(err)`, or a falsifiable identity check returned as the verdict) behind an identity read (see
// "identity data flow"). Its class / symbol name never certifies anything. A body that grants on every path (`return true`,
// `x || true`, `true && …`) is `vacuous`; anything else — an unknown call, no deny exit, an unresolved or ambiguous
// definition — is `unknown`. Only `proven_enforced` may restrict a route or suppress a lead.

// What a proven deny is ABOUT is read from the shape of its checks, never from vocabulary (C6-P1 / no-semantic-regex):
//   - privilege (`admin`): an identity-bearing check that partitions principals by a fixed value: a comparison or
//     membership test against a static constant (`x.role === "a"`, `roles.includes(Enum.X)`), a predicate call with a
//     static / bound argument or over the request's principal (`ability.can("a", "b")`, `svc.userHasX(ctx, flag)`,
//     `userIsX(request.user)`), or a predicate flag read off an identity value (`ctx.user?.isX`). A bare presence /
//     credential check (`!req.user`, `isValid(token)`, `req.isAuthenticated()`) is authentication only.
//   - tenant (`tenant`): an identity-bearing check bound to a caller-supplied resource selector (`req.params.x`,
//     `query` / `body`, or a local destructured from one) with identity outside that selector (`user.t !== req.params.t`).

const COMPARISON_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken, ts.SyntaxKind.LessThanToken, ts.SyntaxKind.LessThanEqualsToken,
  ts.SyntaxKind.GreaterThanToken, ts.SyntaxKind.GreaterThanEqualsToken,
])
const PREDICATE_PREFIXES = ['is', 'has', 'can'] as const
const PREDICATE_SEGMENTS = ['Is', 'Has', 'Can'] as const
/** Caller-supplied resource selector members (`req.params.id`, `request.query["x"]`, `body.x`). */
const SELECTOR_KEYS: ReadonlySet<string> = new Set(['params', 'query', 'body'])
/** Execution-context accessors yielding the invocation's static handler metadata (handler / class / transport type): never
 * the request, its arguments or a carrier of them. A partition of PLUMBING_METHODS, not a second wordlist. */
const HANDLER_METADATA_ACCESSORS = ['getHandler', 'getClass', 'getType'] as const
/** Request / execution-context plumbing that reads but never checks (`ctx.switchToHttp().getRequest()`, `ctx.getHandler()`). */
const PLUMBING_METHODS: ReadonlySet<string> = new Set([
  'switchToHttp', 'getRequest', 'getResponse', 'getContext', 'getArgs', 'getArgByIndex', ...HANDLER_METADATA_ACCESSORS,
])

// ---- lexical helpers (character classes, no regex) -----------------------------------------------------------------

const isUpper = (c: string | undefined): boolean => c !== undefined && c >= 'A' && c <= 'Z'
const isLowerOrDigit = (c: string | undefined): boolean => c !== undefined && ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
const isUpperOrUnderscore = (c: string | undefined): boolean => isUpper(c) || c === '_'
const isLetter = (c: string | undefined): boolean => isUpper(c) || (c !== undefined && c >= 'a' && c <= 'z')
/** `CONST_CASE` identifier (>= 2 chars). */
const isConstCase = (t: string): boolean =>
  t.length >= 2 && isUpper(t[0]) && [...t].every(c => isUpperOrUnderscore(c) || (c >= '0' && c <= '9'))

// ---- AST helpers -----------------------------------------------------------------------------------------------------

function visitAll(root: ts.Node, fn: (n: ts.Node) => boolean | void): void {
  const walk = (n: ts.Node): void => {
    if (fn(n) !== false) ts.forEachChild(n, walk)
  }
  walk(root)
}
/** Some node under `root` (outside `skip`ped subtrees) satisfies `pred`. */
function anyNode(root: ts.Node, pred: (n: ts.Node) => boolean, skip?: (n: ts.Node) => boolean): boolean {
  let hit = false
  visitAll(root, n => !hit && !skip?.(n) && !(hit = pred(n)))
  return hit
}
const isCallLike = (n: ts.Node): boolean => ts.isCallExpression(n) || ts.isNewExpression(n) || ts.isTaggedTemplateExpression(n)
const containsCall = (n: ts.Node): boolean => anyNode(n, isCallLike)
const isThis = (e: ts.Node): boolean => e.kind === ts.SyntaxKind.ThisKeyword
/** `a`, `this`, `a.b?.c`: a plain member chain (no calls, no element access). */
const isNameChain = (e: ts.Expression): boolean =>
  ts.isIdentifier(e) || isThis(e) || (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.name) && isNameChain(e.expression))
/** Last name segment of a callee (`f`, `a.b.f`). */
const lastName = (e: ts.Expression): string | undefined =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.name) ? e.name.text : undefined
/** Identifier reference (not the member name after a `.`). */
const isReference = (id: ts.Identifier): boolean => !(ts.isPropertyAccessExpression(id.parent) && id.parent.name === id)
const bindingIds = (b: ts.BindingName): ts.Identifier[] =>
  ts.isIdentifier(b) ? [b] : b.elements.flatMap(el => (ts.isOmittedExpression(el) ? [] : bindingIds(el.name)))
const boundNames = (b: ts.BindingName): string[] => bindingIds(b).map(id => id.text)

// ---- identity data flow (structure only, never identifier vocabulary) --------------------------------------------------
//
// Identity = a read of PRINCIPAL data off the body's OWN inputs (the request a guard / middleware is handed, a snippet's free
// names, what a caller hands a callee): a request member path the repo's auth code attaches from a credential verification
// (`PrincipalPathIndex`), read as a member, a bare operand or a tested / bound call. Anything else (headers, method,
// selectors, a decoded header, `this` state, an unattached `req.user`, an unresolved context member) fails closed.
type IdentityRead = (n: ts.Node) => boolean
type InputUse = 'selector' | 'read' | 'operand' | 'carry' | 'derive' | 'opaque'
const isTransparent = (n: ts.Node): boolean => ts.isParenthesizedExpression(n) || ts.isNonNullExpression(n)
  || ts.isAsExpression(n) || ts.isSatisfiesExpression(n) || ts.isTypeAssertionExpression(n) || ts.isAwaitExpression(n)
const isContainer = (n: ts.Node): boolean => ts.isShorthandPropertyAssignment(n) || ts.isPropertyAssignment(n)
  || ts.isObjectLiteralExpression(n) || ts.isArrayLiteralExpression(n) || ts.isSpreadElement(n) || ts.isSpreadAssignment(n)
/** `n` is the object of its parent access / call (`n.x`, `n[k]`, `n(..)`). */
const isChainHead = (n: ts.Node): boolean => (ts.isPropertyAccessExpression(n.parent) || ts.isElementAccessExpression(n.parent)
  || ts.isCallExpression(n.parent)) && n.parent.expression === n
/** The identifier names a declaration / property / label rather than referencing a value. */
const isDeclName = (id: ts.Identifier): boolean => !ts.isShorthandPropertyAssignment(id.parent)
  && ((id.parent as { readonly name?: ts.Node }).name === id || (ts.isBindingElement(id.parent) && id.parent.propertyName === id)
    || ts.isLabeledStatement(id.parent) || ts.isBreakOrContinueStatement(id.parent))
/** Result of a call fed by an input: tested (a read), bound to a local (`derive`), or discarded / returned (an effect). */
function callResultUse(call: ts.Node): InputUse {
  let cur = call
  while (isTransparent(cur.parent) || isChainHead(cur)) cur = cur.parent
  const p = cur.parent
  if (ts.isVariableDeclaration(p) && p.initializer === cur) return 'derive'
  const tested = (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken)
    || (ts.isBinaryExpression(p) && (COMPARISON_OPS.has(p.operatorToken.kind)
      || isLogical(p, ts.SyntaxKind.BarBarToken) || isLogical(p, ts.SyntaxKind.AmpersandAmpersandToken)))
    || ((ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && p.expression === cur)
    || (ts.isConditionalExpression(p) && p.condition === cur)
  return tested ? 'read' : 'opaque'
}
/** How an input reference is used: through a selector plane, read, as a bare operand, carried into a local, or opaque. */
function inputUse(id: ts.Identifier): InputUse {
  let cur: ts.Node = id, read = false
  for (let p = cur.parent; ; p = cur.parent) {
    if (isTransparent(p)) { cur = p; continue }
    const key = ts.isPropertyAccessExpression(p) && p.expression === cur ? p.name.text
      : !ts.isElementAccessExpression(p) || p.expression !== cur ? undefined
      : ts.isStringLiteralLike(p.argumentExpression) ? p.argumentExpression.text : ''
    if (key === undefined) break
    if (SELECTOR_KEYS.has(key)) return 'selector'
    const call = ts.isCallExpression(p.parent) && p.parent.expression === p ? p.parent : undefined
    if (!call) { read = true; cur = p; continue }
    if (!plumbingKind(call)) return read ? 'read' : callResultUse(call)
    cur = call
  }
  if (read) return 'read'
  for (let p = cur.parent; isTransparent(p) || isContainer(p) || (!!plumbingKind(p) && !isChainHead(cur)); p = cur.parent) cur = p
  const p = cur.parent
  if (ts.isCallExpression(p) && p.expression !== cur) return callResultUse(p)
  if (isCallLike(p) || ts.isDecorator(p)) return 'opaque'
  return ts.isVariableDeclaration(p) && p.initializer === cur ? 'carry' : 'operand'
}
/** Inputs of a snippet with no parameter list: the identifiers it references but never declares. */
function freeNames(block: ts.Block): string[] {
  const declared = new Set<string>(), used = new Set<string>()
  visitAll(block, n => void (ts.isIdentifier(n)
    && (isDeclName(n) ? declared.add(n.text) : isReference(n) && n.text !== 'undefined' && used.add(n.text))))
  return [...used].filter(u => !declared.has(u))
}
/** Shared with guard-principal-provenance.ts: repo auth assignments and guard reads walk the request alike. */
const REQUEST_GRAMMAR: RequestGrammar = {
  selectorKeys: SELECTOR_KEYS, plumbingKind, bindsNext: f => bindsNext(f), isDenyExit: st => isThrowingDeny(st),
  mayBindRequest: text => mayBindNext(text) || [...PLUMBING_METHODS].some(m => text.includes(m)),
}
/** Identity reads of a body, any reference to its inputs (principal or not), the origin of what it hands a delegate,
 * whether a declared name's binding carries a provenance (`binds`: a pure input read binding a local none reads it untracked),
 * and the body's lexical bindings (`scopes`: locals are matched by binding, never by name). */
interface IdentityFlow { readonly isRead: IdentityRead; readonly isInput: IdentityRead; readonly originOf: OriginOf
  readonly binds: (name: ts.Identifier) => boolean; readonly scopes: LexicalScopes }
/** An input no member read ever proves principal: a value of differing origins (`req.a ?? req.b`) or request text. */
const OPAQUE_INPUT: InputOrigin = { kind: 'carrier', members: new Map() }
const PASS_THROUGH_OPS = new Set([ts.SyntaxKind.QuestionQuestionToken, ts.SyntaxKind.BarBarToken, ts.SyntaxKind.AmpersandAmpersandToken])
/** The operands a `??` / `||` / `&&` / `?:` expression evaluates to (never a ternary's condition), else undefined. */
const valueOperands = (e: ts.Node): readonly ts.Node[] | undefined => ts.isConditionalExpression(e)
  ? [e.whenTrue, e.whenFalse] : ts.isBinaryExpression(e) && PASS_THROUGH_OPS.has(e.operatorToken.kind) ? [e.left, e.right] : undefined
const sameOrigin = (a: InputOrigin, b: InputOrigin): boolean => a === b || (a.kind === 'request' && b.kind === 'request'
  && a.viaContext === b.viaContext && a.path.length === b.path.length && a.path.every((k, i) => k === b.path[i]))
/** One origin of the input-bearing flows (constants pass nothing on), else opaque: the request picks among them. */
function mixOrigins(flows: readonly (InputOrigin | undefined)[]): InputOrigin | undefined {
  const ins = flows.filter((o): o is InputOrigin => o !== undefined)
  return ins.length === 0 ? undefined : ins.every(o => sameOrigin(o, ins[0]!)) ? ins[0] : OPAQUE_INPUT
}
const stripTransparent = (expr: ts.Expression): ts.Expression => {
  let e = expr
  while (isTransparent(e)) e = (e as ts.ParenthesizedExpression).expression
  return e
}
/** The node is consumed as a verdict (a condition, `!`, a returned / discarded value), not as a value passed on. */
const isVerdictPosition = (n: ts.Node): boolean => {
  const p = n.parent
  return (ts.isPrefixUnaryExpression(p) && p.operator === ts.SyntaxKind.ExclamationToken) || ts.isReturnStatement(p)
    || ts.isExpressionStatement(p) || (ts.isConditionalExpression(p) && p.condition === n)
    || ((ts.isIfStatement(p) || ts.isWhileStatement(p) || ts.isDoStatement(p)) && p.expression === n)
    || (ts.isForStatement(p) && p.condition === n)
}
type OriginOf = (e: ts.Expression) => InputOrigin | undefined

// ---- lexical def-use: scope frames and definition joins ----------------------------------------------------------------
//
// A local's provenance is the JOIN of every definition of ITS binding, resolved through nested block / function / catch /
// `for` frames (an inner declaration, parameter or catch binding shadows an outer one and never clobbers it): the declaration
// initializer and every `=` / `??=` / `||=` / `&&=` / destructuring / `for (x of ..)` / `++` write anywhere in the body,
// closures included (flow-insensitive). Definitions agreeing on one origin keep it, any disagreement is opaque, and a binding
// defined more than once keeps its origin only when every definition is straight-line in its frame (no branch, loop, catch or
// closure picks one): a merge never promotes request data or an unknown value to identity.

/** One definition: a fixed origin (an input, a constant, an unknown value), a declaration initializer, or an assignment's
 * right side (`keep`: a logical assignment, whose input-free right side passes nothing on, as with `??` / `||`). */
type BindingDef =
  | { readonly kind: 'fixed'; readonly site: ts.Node | undefined; readonly origin: InputOrigin | undefined }
  | { readonly kind: 'decl'; readonly site: ts.VariableDeclaration; readonly init: ts.Expression; readonly name: ts.Identifier }
  | { readonly kind: 'assign'; readonly site: ts.BinaryExpression; readonly keep: boolean }
interface Binding { readonly frame: ts.Node; readonly defs: BindingDef[] }
interface LexicalScopes {
  /** The binding an identifier (a reference or a declared name) resolves to through its enclosing frames. */
  readonly resolve: (id: ts.Identifier) => Binding | undefined
  /** Every binding, in declaration order. */
  readonly bindings: readonly Binding[]
  /** Identifiers only written (`x = ..`, destructuring and `for (x of ..)` targets): never a read of their binding. */
  readonly writeOnly: ReadonlySet<ts.Node>
}
const LOGICAL_ASSIGN_OPS = new Set([
  ts.SyntaxKind.QuestionQuestionEqualsToken, ts.SyntaxKind.BarBarEqualsToken, ts.SyntaxKind.AmpersandAmpersandEqualsToken,
])
const isAssignOp = (k: ts.SyntaxKind): boolean => k >= ts.SyntaxKind.FirstAssignment && k <= ts.SyntaxKind.LastAssignment
const isFunctionFrame = (n: ts.Node): boolean => ts.isFunctionLike(n) || ts.isClassStaticBlockDeclaration(n)
const isLexicalFrame = (n: ts.Node): boolean => isFunctionFrame(n) || ts.isBlock(n) || ts.isCaseBlock(n) || ts.isCatchClause(n)
  || ts.isForStatement(n) || ts.isForInStatement(n) || ts.isForOfStatement(n) || ts.isClassLike(n)
/** Identifiers a destructuring assignment target writes (`[a, { b: c = 1 }, ...d] = ..`); member targets write no local. */
function assignTargets(expr: ts.Expression): ts.Identifier[] {
  const e = stripTransparent(expr)
  if (ts.isIdentifier(e)) return [e]
  if (ts.isArrayLiteralExpression(e)) return e.elements.flatMap(assignTargets)
  if (ts.isSpreadElement(e)) return assignTargets(e.expression)
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.EqualsToken) return assignTargets(e.left)
  return ts.isObjectLiteralExpression(e) ? e.properties.flatMap(q => ts.isShorthandPropertyAssignment(q) ? [q.name]
    : ts.isPropertyAssignment(q) ? assignTargets(q.initializer) : ts.isSpreadAssignment(q) ? assignTargets(q.expression) : []) : []
}
/** The definition is reached on every pass through its frame: only blocks / statements / transparent wrappers lie between. */
function straightLine(site: ts.Node | undefined, frame: ts.Node): boolean {
  for (let p = site?.parent; p && p !== frame; p = p.parent) {
    if (!(ts.isBlock(p) || ts.isExpressionStatement(p) || ts.isLabeledStatement(p) || ts.isVariableStatement(p)
      || ts.isVariableDeclarationList(p) || isTransparent(p))) return false
  }
  return true
}
/** One pass over `block`: its bindings per frame (`inputs` live in the root frame), then every write joined to its binding. */
function lexicalScopes(block: ts.Block, inputs: ReadonlyMap<string, InputOrigin>): LexicalScopes {
  const frames = new Map<ts.Node, Map<string, Binding>>(), bindings: Binding[] = [], writeOnly = new Set<ts.Node>()
  const writes: Array<{ readonly target: ts.Identifier; readonly def: BindingDef }> = []
  const frameOf = (from: ts.Node, isFrame: (n: ts.Node) => boolean): ts.Node => {
    for (let p = from; p !== block; p = p.parent) if (isFrame(p)) return p
    return block
  }
  const declare = (frame: ts.Node, name: string, def: BindingDef): void => {
    const names = frames.get(frame) ?? new Map<string, Binding>()
    frames.set(frame, names)
    const b = names.get(name) ?? { frame, defs: [] }
    if (!names.has(name)) bindings.push(b)
    names.set(name, b)
    b.defs.push(def)
  }
  const unknown = (site: ts.Node): BindingDef => ({ kind: 'fixed', site, origin: OPAQUE_INPUT })
  const constant = (site: ts.Node): BindingDef => ({ kind: 'fixed', site, origin: undefined })
  const write = (target: ts.Identifier, def: BindingDef, only: boolean): void => {
    writes.push({ target, def })
    if (only) writeOnly.add(target)
  }
  for (const [name, origin] of inputs) declare(block, name, { kind: 'fixed', site: undefined, origin })
  visitAll(block, n => {
    if (ts.isVariableDeclaration(n) && ts.isCatchClause(n.parent))
      for (const id of bindingIds(n.name)) declare(n.parent, id.text, unknown(n))
    else if (ts.isVariableDeclaration(n) && ts.isVariableDeclarationList(n.parent)) {
      const list = n.parent, iterated = ts.isForInStatement(list.parent) || ts.isForOfStatement(list.parent)
      const frame = frameOf(list, (list.flags & ts.NodeFlags.BlockScoped) !== 0 ? isLexicalFrame : isFunctionFrame)
      for (const id of bindingIds(n.name)) declare(frame, id.text, n.initializer
        ? { kind: 'decl', site: n, init: n.initializer, name: id } : iterated ? unknown(n) : constant(n))
    } else if (ts.isParameter(n)) for (const id of bindingIds(n.name)) declare(n.parent, id.text, unknown(n))
    else if ((ts.isFunctionDeclaration(n) || ts.isClassDeclaration(n)) && n.name)
      declare(frameOf(n.parent, isLexicalFrame), n.name.text, constant(n))
    else if ((ts.isFunctionExpression(n) || ts.isClassExpression(n)) && n.name) declare(n, n.name.text, constant(n))
    else if (ts.isBinaryExpression(n) && isAssignOp(n.operatorToken.kind)) {
      const left = stripTransparent(n.left), op = n.operatorToken.kind, plain = op === ts.SyntaxKind.EqualsToken
      if (ts.isIdentifier(left))
        write(left, plain || LOGICAL_ASSIGN_OPS.has(op) ? { kind: 'assign', site: n, keep: !plain } : unknown(n), plain)
      else if (plain) for (const id of assignTargets(left)) write(id, unknown(n), true)
    } else if ((ts.isPrefixUnaryExpression(n) || ts.isPostfixUnaryExpression(n))
      && (n.operator === ts.SyntaxKind.PlusPlusToken || n.operator === ts.SyntaxKind.MinusMinusToken)) {
      const target = stripTransparent(n.operand)
      if (ts.isIdentifier(target)) write(target, unknown(n), false)
    } else if ((ts.isForInStatement(n) || ts.isForOfStatement(n)) && !ts.isVariableDeclarationList(n.initializer))
      for (const id of assignTargets(n.initializer)) write(id, unknown(n), true)
  })
  const resolve = (id: ts.Identifier): Binding | undefined => {
    for (let p = id.parent; ; p = p.parent) {
      const b = frames.get(p)?.get(id.text)
      if (b || p === block || !p.parent) return b
    }
  }
  for (const w of writes) resolve(w.target)?.defs.push(w.def)
  return { resolve, bindings, writeOnly }
}
/** Bindings `root` reads (references only: declared names and write-only targets read nothing). */
function readBindings(root: ts.Node, scopes: LexicalScopes, out = new Set<Binding>()): Set<Binding> {
  visitAll(root, n => {
    const b = ts.isIdentifier(n) && isReference(n) && !isDeclName(n) && !scopes.writeOnly.has(n) ? scopes.resolve(n) : undefined
    if (b) out.add(b)
  })
  return out
}
/** The declared name's binding when its declaration is its ONLY definition (never reassigned, redeclared or written to). */
function soleBinding(id: ts.Identifier, scopes: LexicalScopes): Binding | undefined {
  const b = scopes.resolve(id)
  return b?.defs.length === 1 ? b : undefined
}

/**
 * Identity reads of `block` with `inputs`. Locals bound by a member / plumbing chain off an input carry its origin
 * (`const req = ctx.switchToHttp().getRequest()`); locals bound from principal data alone are principal values. Each
 * reference resolves to its own lexical binding, whose provenance joins all its definitions (see "lexical def-use").
 * Provenance follows VALUE flow: a principal read passed through `??` / `||` / `&&` / `?:` beside other request data, or picked
 * by a request-data ternary condition (`req.headers.x ?? req.user.role`, `h ? 'a' : req.user.role`), is request-chosen data:
 * an opaque input, never identity, whether it is bound to a local or compared in place.
 */
function identityReads(block: ts.Block, inputs: ReadonlyMap<string, InputOrigin>, principals: PrincipalPathIndex): IdentityFlow {
  const scopes = lexicalScopes(block, inputs)
  const settled = new Map<Binding, InputOrigin | undefined | 'pending'>()
  const originAt = (id: ts.Identifier): InputOrigin | undefined => {
    const b = scopes.resolve(id)
    return b && bindingOrigin(b)
  }
  const isInputRef = (n: ts.Node): n is ts.Identifier => ts.isIdentifier(n) && isReference(n) && !isDeclName(n)
    && !scopes.writeOnly.has(n) && !isConstCase(n.text) && !(ts.isPropertyAccessExpression(n.parent) && isEnumMember(n.parent))
    && originAt(n) !== undefined
  const isPrincipalRead: IdentityRead = n => {
    if (!isInputRef(n)) return false
    const use = inputUse(n), o = originAt(n)!
    if (use === 'selector') return false
    if (o.kind === 'principal') return true
    const read = requestChain(chainTop(n, REQUEST_GRAMMAR), REQUEST_GRAMMAR)
    const at = read?.root === n ? deriveOrigin(principals, o, read.path, read.head) : deriveOrigin(principals, o, [], 'root')
    return (use === 'read' || use === 'operand' || use === 'derive') && at?.kind === 'principal'
  }
  const chainOrigin = (e: ts.Expression): InputOrigin | undefined => {
    const chain = requestChain(e, REQUEST_GRAMMAR)
    return chain && isInputRef(chain.root) ? deriveOrigin(principals, originAt(chain.root)!, chain.path, chain.head) : undefined
  }
  // Re-entry (a pass-through whose flow asks for a read inside itself) fails closed: opaque.
  const computing = new Set<ts.Node>()
  const valueFlow = (expr: ts.Expression): InputOrigin | undefined => {
    const e = stripTransparent(expr)
    if (computing.has(e)) return OPAQUE_INPUT
    computing.add(e)
    try { return flowOf(e) } finally { computing.delete(e) }
  }
  const flowOf = (e: ts.Expression): InputOrigin | undefined => {
    if (ts.isConditionalExpression(e)) {
      const c = valueFlow(e.condition)
      return c && c.kind !== 'principal' ? OPAQUE_INPUT : mixOrigins([c, valueFlow(e.whenTrue), valueFlow(e.whenFalse)])
    }
    if (ts.isBinaryExpression(e) && PASS_THROUGH_OPS.has(e.operatorToken.kind)) return mixOrigins([valueFlow(e.left), valueFlow(e.right)])
    if (ts.isBinaryExpression(e) && COMPARISON_OPS.has(e.operatorToken.kind)) {
      const sides = [valueFlow(e.left), valueFlow(e.right)]
      return sides.some(o => o?.kind === 'principal') ? PRINCIPAL_DATA : sides.some(o => o) ? OPAQUE_INPUT : undefined
    }
    if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
      const o = valueFlow(e.operand)
      return o?.kind === 'principal' ? o : o && OPAQUE_INPUT
    }
    const chained = chainOrigin(e)
    if (chained) return chained
    // Any other expression (a call, a template, a literal) over identity is principal-derived; over other input, opaque.
    return anyNode(e, isRead) ? PRINCIPAL_DATA : anyNode(e, isInputRef) ? OPAQUE_INPUT : undefined
  }
  /** The read's value reaches a value position (compared, bound, handed on) through a pass-through that mixes in request data. */
  const laundered = (n: ts.Identifier): boolean => {
    let cur: ts.Node = chainTop(n, REQUEST_GRAMMAR), top: ts.Expression | undefined
    for (let p = cur.parent; isTransparent(p) || !!valueOperands(p)?.includes(cur); p = cur.parent) {
      if (!isTransparent(p)) top = p as ts.Expression
      cur = p
    }
    return !!top && !isVerdictPosition(cur) && valueFlow(top)?.kind !== 'principal'
  }
  const isRead: IdentityRead = n => isPrincipalRead(n) && !laundered(n as ts.Identifier)
  const originOf = (expr: ts.Expression): InputOrigin | undefined => {
    const e = stripTransparent(expr)
    if (ts.isObjectLiteralExpression(e)) return carrierOrigin(e, originOf)
    return chainOrigin(e) ?? (anyNode(e, isRead) ? PRINCIPAL_DATA : undefined)
  }
  /** Names `name` binds from `init`: a non-principal chain origin destructures; principal / opaque data binds every name. */
  const bound = (name: ts.BindingName, init: ts.Expression): ReadonlyMap<string, InputOrigin> => {
    const out = new Map<string, InputOrigin>(), set = (x: string, v: InputOrigin): void => void out.set(x, v)
    const o = chainOrigin(init)
    if (o && o.kind !== 'principal') bindOrigin(principals, name, o, set)
    else {
      const passed = o ?? valueFlow(init)
      if (passed === OPAQUE_INPUT || passed?.kind === 'principal') for (const x of boundNames(name)) set(x, passed)
      else if (passed) bindOrigin(principals, name, passed, set)
    }
    return out
  }
  /** A destructuring default (`{ a: { b } = d }`) is a fallback the value passes through, as with `??`. */
  const defOrigin = (d: BindingDef): InputOrigin | undefined | 'keep' => {
    switch (d.kind) {
      case 'fixed':
        return d.origin
      case 'decl': {
        const flows = [bound(d.site.name, d.init).get(d.name.text)]
        for (let p = d.name.parent; p !== d.site; p = p.parent)
          if (ts.isBindingElement(p) && p.initializer) flows.push(valueFlow(p.initializer))
        return mixOrigins(flows)
      }
      case 'assign': {
        const o = chainOrigin(d.site.right) ?? valueFlow(d.site.right)
        return d.keep && o === undefined ? 'keep' : o
      }
      default:
        return assertNever(d, 'guard-body-liveness: binding definition')
    }
  }
  const bindingOrigin = (b: Binding): InputOrigin | undefined => {
    const memo = settled.get(b)
    if (memo === 'pending') return OPAQUE_INPUT // a definition reading its own binding: fail closed
    if (settled.has(b)) return memo
    settled.set(b, 'pending')
    const live = b.defs.flatMap(d => {
      const o = defOrigin(d)
      return o === 'keep' ? [] : [{ site: d.site, o }]
    })
    const first = live.find(v => v.o !== undefined)?.o
    const agree = !first || (live.every(v => v.o !== undefined && sameOrigin(v.o, first))
      && (live.length === 1 || live.every(v => straightLine(v.site, b.frame))))
    const o = agree ? first : OPAQUE_INPUT
    settled.set(b, o)
    return o
  }
  for (const b of scopes.bindings) bindingOrigin(b) // settle in declaration order, outside any pass-through re-entry
  return { isRead, isInput: isInputRef, originOf, binds: id => originAt(id) !== undefined, scopes }
}
const paramNames = (fn: ts.Node): string[] => (ts.isFunctionLike(fn) ? fn.parameters.flatMap(q => boundNames(q.name)) : [])
const hasIdentitySignal = (node: ts.Node, isId: IdentityRead, skip?: (n: ts.Node) => boolean): boolean => anyNode(node, isId, skip)

/** `next()` (no argument: continue) or `next(x)` (with argument: an error / skip, a deny exit). */
function isNextCall(expr: ts.Expression, withArg: boolean): boolean {
  const e = unparen(expr)
  return ts.isCallExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'next' && (e.arguments.length > 0) === withArg
}
/** First call of a call / member chain (`res.status(403)` in `res.status(403).json({})`). */
function leftmostCall(expr: ts.Expression): ts.CallExpression | undefined {
  let found: ts.CallExpression | undefined
  for (let e = unparen(expr); ;) {
    if (ts.isCallExpression(e)) found = e
    if (ts.isCallExpression(e) || ts.isPropertyAccessExpression(e)) e = e.expression
    else if (ts.isElementAccessExpression(e) || ts.isNonNullExpression(e)) e = e.expression
    else return found
  }
}
/** A client-error response exit: the chain's first call is a method on a name chain handed a literal 4xx status
 * (`res.status(403)`, `reply.code(401).send()`), read from the HTTP status grammar (its class digit), never a method
 * name; a symbolic status (`HttpStatus.X`) stays `unknown`. */
function isDenyResponse(expr: ts.Expression): boolean {
  const c = leftmostCall(expr), code = c?.arguments[0], status = code && ts.isNumericLiteral(code) ? Number(code.text) : NaN
  return !!c && ts.isPropertyAccessExpression(c.expression) && isNameChain(c.expression.expression) && status >= 400 && status < 500
}
/** A throw / `next(err)` / 401-403 response statement: a deny that survives a discarded result. */
function isThrowingDeny(st: ts.Statement): boolean {
  if (ts.isThrowStatement(st)) return true
  const e = ts.isExpressionStatement(st) || ts.isReturnStatement(st) ? st.expression : undefined
  return !!e && (isNextCall(e, true) || isDenyResponse(e))
}

// ---- live statements -------------------------------------------------------------------------------------------------

type LiveItem = { readonly cond: ts.Node } | { readonly stmt: ts.Statement }

/** The statement completes abruptly on every path: statements after it in the same list are unreachable. */
function abrupt(s: ts.Statement): boolean {
  if (ts.isReturnStatement(s) || ts.isThrowStatement(s) || ts.isBreakStatement(s) || ts.isContinueStatement(s)) return true
  if (ts.isBlock(s)) return s.statements.some(abrupt)
  if (ts.isIfStatement(s)) {
    const t = constTruth(s.expression)
    if (t === true) return abrupt(s.thenStatement)
    const otherwise = !!s.elseStatement && abrupt(s.elseStatement)
    return t === false ? otherwise : otherwise && abrupt(s.thenStatement)
  }
  if (ts.isTryStatement(s))
    return (!!s.finallyBlock && abrupt(s.finallyBlock)) || (abrupt(s.tryBlock) && (!s.catchClause || abrupt(s.catchClause.block)))
  return false
}
function liveItems(stmts: readonly ts.Statement[], out: LiveItem[] = []): LiveItem[] {
  for (const s of stmts) {
    visitLive(s, out)
    if (abrupt(s)) break
  }
  return out
}
/** Control headers record their condition and walk their live bodies; every other statement is one item. */
function visitLive(s: ts.Statement, out: LiveItem[]): void {
  if (ts.isBlock(s)) liveItems(s.statements, out)
  else if (ts.isIfStatement(s)) {
    const t = constTruth(s.expression)
    if (t === undefined) out.push({ cond: s.expression })
    if (t !== false) visitLive(s.thenStatement, out)
    if (t !== true && s.elseStatement) visitLive(s.elseStatement, out)
  } else if (ts.isWhileStatement(s) || ts.isDoStatement(s) || ts.isWithStatement(s)) {
    out.push({ cond: s.expression })
    if (!ts.isWhileStatement(s) || constTruth(s.expression) !== false) visitLive(s.statement, out)
  } else if (ts.isForStatement(s)) {
    for (const n of [s.initializer, s.condition, s.incrementor]) if (n) out.push({ cond: n })
    visitLive(s.statement, out)
  } else if (ts.isForInStatement(s) || ts.isForOfStatement(s)) {
    out.push({ cond: s.initializer }, { cond: s.expression })
    visitLive(s.statement, out)
  } else if (ts.isSwitchStatement(s)) {
    out.push({ cond: s.expression })
    for (const clause of s.caseBlock.clauses) {
      if (ts.isCaseClause(clause)) out.push({ cond: clause.expression })
      liveItems(clause.statements, out)
    }
  } else if (ts.isTryStatement(s)) {
    visitLive(s.tryBlock, out)
    if (s.catchClause) visitLive(s.catchClause.block, out)
    if (s.finallyBlock) visitLive(s.finallyBlock, out)
  } else if (ts.isLabeledStatement(s)) visitLive(s.statement, out)
  else if (!ts.isEmptyStatement(s) && !ts.isBreakStatement(s) && !ts.isContinueStatement(s)) out.push({ stmt: s })
}

// ---- statement shapes ------------------------------------------------------------------------------------------------

/** Declaration that is a pure property read (no call / function / grouping): `const { user } = request`. */
const isPureReadDecl = (st: ts.Statement): st is ts.VariableStatement =>
  ts.isVariableStatement(st) && st.declarationList.declarations.every(d => !!d.initializer
    && !anyNode(d, n => isCallLike(n) || ts.isFunctionLike(n) || ts.isClassLike(n) || ts.isParenthesizedExpression(n)))
/** Plumbing call kind: `getContext()` yields a context carrier, every other plumbing call the request / execution metadata. */
function plumbingKind(n: ts.Node): Plumbing | undefined {
  const callee = ts.isCallExpression(n) ? n.expression : undefined, name = callee && lastName(callee)
  if (!callee || !name) return undefined
  if (PLUMBING_METHODS.has(name)) return name === 'getContext' ? 'context_carrier' : 'request'
  const recv = ts.isPropertyAccessExpression(callee) ? lastName(callee.expression) : undefined
  return (name === 'create' && ts.isPropertyAccessExpression(callee) && ts.isIdentifier(callee.expression)
    && recv === 'GqlExecutionContext') || (ts.isCallExpression(n) && threadsContextOnly(n)) ? 'request' : undefined
}
/**
 * A metadata read off instance state that is handed only constants and handler-metadata accessors (`this.m.get(KEY,
 * ctx.getHandler())`, `this.m.x(KEY, [ctx.getHandler(), ctx.getClass()])`): it threads the execution context but is never
 * handed request data. A call handed the request itself (`ctx.switchToHttp().getRequest()`, `ctx.getArgs()`) is a delegate
 * that may decide: never plumbing (fail closed).
 */
function threadsContextOnly(call: ts.CallExpression): boolean {
  const callee = call.expression
  if (!ts.isPropertyAccessExpression(callee) || !isNameChain(callee.expression) || !anyNode(callee.expression, isThis)) return false
  const accessor = (a: ts.Expression): boolean => ts.isCallExpression(a) && plumbingKind(a) === 'request'
    && HANDLER_METADATA_ACCESSORS.some(m => m === lastName(a.expression))
  const accessors = (a: ts.Expression): boolean => {
    const u = unparen(a)
    return ts.isArrayLiteralExpression(u) ? u.elements.length > 0 && u.elements.every(accessor) : accessor(u)
  }
  return call.arguments.some(accessors) && call.arguments.every(a => accessors(a) || isStaticOperand(a))
}
/** Declaration whose every call is context plumbing (`const req = ctx.switchToHttp().getRequest()`). */
const isPlumbingDecl = (st: ts.Statement): boolean =>
  ts.isVariableStatement(st) && st.declarationList.declarations.every(d => !!d.initializer && containsCall(d.initializer)
    && !anyNode(d.initializer, n => (isCallLike(n) && !plumbingKind(n)) || ts.isFunctionLike(n)))
/** Distinctive callee names only (`assertAccessPolicy`, `require_team_role`): bare verbs (`check`, `validate`) never resolve. */
function isResolvableCallee(name: string): boolean {
  if (name.length < 6) return false
  for (let k = 1; k < name.length; k += 1) {
    if (isLowerOrDigit(name[k - 1]) && isUpper(name[k])) return true
    if (name[k] === '_' && (isLetter(name[k - 1]) || isLowerOrDigit(name[k - 1])) && isLetter(name[k + 1])) return true
  }
  return false
}
/** The WHOLE expression is one resolvable delegate call (`await this.svc.assertX(..)`, `helperX(..)`): its name and call. */
function delegateCallee(expr: ts.Expression): { readonly name: string; readonly call: ts.CallExpression } | undefined {
  const e = unparen(expr)
  if (!ts.isCallExpression(e)) return undefined
  const c = e.expression
  const viaThis = ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.name) && (isThis(c.expression)
    || (ts.isPropertyAccessExpression(c.expression) && ts.isIdentifier(c.expression.name) && isThis(c.expression.expression)))
  const name = ts.isIdentifier(c) ? c.text : viaThis ? c.name.text : undefined
  return name && isResolvableCallee(name) ? { name, call: e } : undefined
}

// ---- check subjects (privilege / tenant) -----------------------------------------------------------------------------

/** Static operand: string literal, number >= 2, `Enum.MEMBER`, `CONST_CASE`, or a non-empty array of them. */
function isStaticOperand(node: ts.Expression): boolean {
  const e = unparen(node)
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return true
  if (ts.isNumericLiteral(e)) return Math.abs(Number(e.text)) >= 2
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.MinusToken)
    return ts.isNumericLiteral(e.operand) && isStaticOperand(e.operand)
  if (ts.isIdentifier(e)) return isConstCase(e.text)
  if (ts.isPropertyAccessExpression(e)) return isEnumMember(e)
  return ts.isArrayLiteralExpression(e) && e.elements.length > 0 && e.elements.every(isStaticOperand)
}
const isEnumMember = (e: ts.PropertyAccessExpression): boolean =>
  ts.isIdentifier(e.name) && (isUpperOrUnderscore(e.name.text[0]) || e.name.text[0] === '$')
  && ((ts.isIdentifier(e.expression) && isUpper(e.expression.text[0]))
    || (ts.isPropertyAccessExpression(e.expression) && isEnumMember(e.expression)))
/** `is` / `has` / `can` predicate names (`isX`, `has_x`, and for calls also `can(..)` and `*IsX` / `*HasX` / `*CanX`). */
function isPredicateName(n: string, called: boolean): boolean {
  for (const p of PREDICATE_PREFIXES)
    if (n.startsWith(p) && ((called && n.length === p.length) || isUpperOrUnderscore(n[p.length]))) return true
  if (!called) return false
  for (let k = 1; k < n.length; k += 1)
    if (isLowerOrDigit(n[k - 1]) && PREDICATE_SEGMENTS.some(s => n.startsWith(s, k) && isUpperOrUnderscore(n[k + s.length]))) return true
  return false
}
/**
 * Arguments of a predicate call, with ONE object-literal argument (`fn({ userId, setting: flag })`) read as its property
 * values, so a named-options helper is judged like its positional twin. A spread / computed / method property hides what is
 * passed: `undefined` (never a privilege check).
 */
function objectArgValues(args: readonly ts.Expression[]): readonly ts.Expression[] | undefined {
  const only = args.length === 1 ? unparen(args[0]!) : undefined
  if (!only || !ts.isObjectLiteralExpression(only)) return args
  const values: ts.Expression[] = []
  for (const p of only.properties) {
    if (ts.isShorthandPropertyAssignment(p)) values.push(p.name)
    else if (ts.isPropertyAssignment(p) && !ts.isComputedPropertyName(p.name)) values.push(p.initializer)
    else return undefined
  }
  return values
}
/** A literal operand (`-1`, `0`, `"a"`, `Enum.X`): what a membership result is compared against (`perms.indexOf("a") < 0`). */
const isLiteralOperand = (e: ts.Expression): boolean => {
  const u = unparen(e)
  return ts.isNumericLiteral(u) || isStaticOperand(u)
    || (ts.isPrefixUnaryExpression(u) && u.operator === ts.SyntaxKind.MinusToken && ts.isNumericLiteral(u.operand))
}
/**
 * Membership shape (`roles.includes(Role.X)`, `[A, B].includes(user.tier)`, `perms.indexOf("a") < 0`): a method call relating an
 * identity-bearing value to a fixed one (identity receiver with a static argument, or a static receiver with an identity
 * argument) whose result is tested as a truth value, returned as the verdict, or compared against a literal. Read from its
 * shape, never the method name (`user.get("org") !== req.params.org` compares against request data: not membership).
 */
function isMembershipTest(c: ts.CallExpression, isId: IdentityRead): boolean {
  if (!ts.isPropertyAccessExpression(c.expression)) return false
  const recv = unparen(c.expression.expression)
  const staticRecv = (ts.isArrayLiteralExpression(recv) || ts.isIdentifier(recv)) && isStaticOperand(recv)
  if (!(staticRecv ? c.arguments.some(a => hasIdentitySignal(a, isId))
    : hasIdentitySignal(recv, isId) && c.arguments.some(isStaticOperand))) return false
  let cur: ts.Node = c
  while (isTransparent(cur.parent)) cur = cur.parent
  const p = cur.parent
  if (ts.isBinaryExpression(p) && COMPARISON_OPS.has(p.operatorToken.kind)) return isLiteralOperand(p.left === cur ? p.right : p.left)
  return ts.isReturnStatement(p) || callResultUse(c) === 'read'
}
function isPrivilegeCall(c: ts.CallExpression, isId: IdentityRead): boolean {
  const callee = c.expression, name = lastName(callee)
  if (!name) return false
  if (isMembershipTest(c, isId)) return true
  if (!isPredicateName(name, true)) return false
  // A bound privilege argument, or the principal read off the request / context (`fn(request.user)`); a lone local
  // credential (`isValid(token)`) or a no-arg probe (`req.isAuthenticated()`) is authentication only.
  const args = objectArgValues(c.arguments)
  const principal = (a: ts.Expression): boolean => ts.isPropertyAccessExpression(a) && isNameChain(a) && hasIdentitySignal(a, isId)
  return !!args && (args.length >= 2 || args.some(a => isStaticOperand(a) || principal(a)))
}
/** Predicate flag read (not called) off an identity value: `ctx.user?.isAdmin`. */
const isPredicateFlag = (e: ts.PropertyAccessExpression, isId: IdentityRead): boolean =>
  ts.isIdentifier(e.name) && isPredicateName(e.name.text, false) && !(ts.isCallExpression(e.parent) && e.parent.expression === e)
  && isNameChain(e.expression) && hasIdentitySignal(e.expression, isId)
/** Privilege shape of one identity-bearing check segment; see the section notes. */
const isPrivilegeCheck = (seg: ts.Node, isId: IdentityRead): boolean => anyNode(seg, n => {
  if (ts.isBinaryExpression(n)) {
    const op = n.operatorToken.kind
    if (COMPARISON_OPS.has(op)) return isStaticOperand(n.left) || isStaticOperand(n.right)
    return op === ts.SyntaxKind.InKeyword && isStaticOperand(n.left)
  }
  if (ts.isCallExpression(n)) return isPrivilegeCall(n, isId)
  return ts.isPropertyAccessExpression(n) && isPredicateFlag(n, isId)
})
/** Whole member chain containing a selector key (`req.params.id`, `request.query["x"]`), bounded by `seg`. */
function selectorChain(id: ts.Identifier, seg: ts.Node): ts.Node {
  let top: ts.Node = id
  const climbs = (n: ts.Node): boolean =>
    ts.isPropertyAccessExpression(n.parent) || (ts.isElementAccessExpression(n.parent) && n.parent.expression === n)
  while (top !== seg && climbs(top)) top = top.parent
  return top
}
/** The identifier references a binding in `set` (resolved lexically: a shadowing local of the same name is another binding). */
const refersTo = (n: ts.Identifier, set: ReadonlySet<Binding>, scopes: LexicalScopes): boolean => {
  const b = isReference(n) && !isDeclName(n) && !scopes.writeOnly.has(n) ? scopes.resolve(n) : undefined
  return !!b && set.has(b)
}
/**
 * Bindings of locals bound (in order) from a caller-supplied selector by a pure read (`const { orgId } = req.params`). A local
 * defined again anywhere (reassigned, redeclared, written in a closure) may hold anything: never a selector.
 */
function selectorLocals(reads: readonly ts.VariableStatement[], scopes: LexicalScopes): Set<Binding> {
  const tainted = new Set<Binding>()
  for (const d of reads.flatMap(r => r.declarationList.declarations)) {
    const fromSelector = anyNode(d.initializer!, n =>
      ts.isIdentifier(n) && (SELECTOR_KEYS.has(n.text) || refersTo(n, tainted, scopes)))
    if (!fromSelector) continue
    for (const id of bindingIds(d.name)) {
      const b = soleBinding(id, scopes)
      if (b) tainted.add(b)
    }
  }
  return tainted
}
/** Tenant shape: the segment binds a caller-supplied selector AND carries identity outside that selector. */
function isTenantCheck(seg: ts.Node, tainted: ReadonlySet<Binding>, scopes: LexicalScopes, isId: IdentityRead): boolean {
  const bound = new Set<ts.Node>()
  visitAll(seg, n => {
    if (!ts.isIdentifier(n)) return
    if (SELECTOR_KEYS.has(n.text)) bound.add(selectorChain(n, seg))
    else if (refersTo(n, tainted, scopes)) bound.add(n)
  })
  return bound.size > 0 && hasIdentitySignal(seg, isId, n => bound.has(n))
}
interface Check { readonly node: ts.Node; readonly segs: readonly ts.Node[] }
const exprCheck = (e: ts.Expression): Check => ({ node: e, segs: boolLeaves(e) })
function stmtCheck(st: ts.Statement): Check {
  if (ts.isExpressionStatement(st)) return { node: st, segs: boolLeaves(st.expression) }
  if (ts.isVariableStatement(st))
    return { node: st, segs: st.declarationList.declarations.flatMap(d => (d.initializer ? boolLeaves(d.initializer) : [])) }
  return { node: st, segs: [st] }
}
/** What the checks of a proven body are about, from their structure: `admin` (privilege) / `tenant` (selector binding). */
function checkSubjects(checks: readonly Check[], reads: readonly ts.VariableStatement[], isId: IdentityRead, scopes: LexicalScopes)
  : Pick<GuardBodyEvidence, 'admin' | 'tenant'> {
  const tainted = selectorLocals(reads, scopes)
  const segs = checks.flatMap(c => c.segs).filter(s => hasIdentitySignal(s, isId))
  return { admin: segs.some(s => isPrivilegeCheck(s, isId)), tenant: segs.some(seg => isTenantCheck(seg, tainted, scopes, isId)) }
}

// ---- body verdict ------------------------------------------------------------------------------------------------------

export type GuardBodyVerdict = 'proven_enforced' | 'vacuous' | 'unknown'
/** Body verdict plus what a proven deny is about (`admin`: role / privilege, `tenant`: tenant / ownership), read from the body. */
export interface GuardBodyEvidence { readonly verdict: GuardBodyVerdict; readonly admin: boolean; readonly tenant: boolean }
const UNKNOWN_EVIDENCE: GuardBodyEvidence = { verdict: 'unknown', admin: false, tenant: false }

type ReturnClass = 'grant' | 'deny' | 'check' | 'other'
/**
 * Classify one returned expression by constant folding over `||` / `&&`: an always-truthy value (`user || true`) grants; a
 * falsy literal or a 401/403 response denies; a falsifiable residual with an identity signal is a `check` (it can return
 * false = a deny exit); a residual reading neither an input nor a call is a benign read (`true && this.enabled` grants);
 * anything else is `other`: an unknown call, or request data not proven principal (`!!req.user` with no repo attach).
 */
function classifyReturn(expr: ts.Expression | undefined, isId: IdentityRead, isInput: IdentityRead): ReturnClass {
  if (!expr) return 'grant'
  const truth = returnTruth(expr)
  if (truth === true) return 'grant'
  if (truth === false || isDenyResponse(expr) || isNextCall(expr, true)) return 'deny'
  if (isNextCall(expr, false) || alwaysTrue(expr)) return 'grant'
  const residual = boolLeaves(expr).filter(l => returnTruth(l) !== true)
  if (residual.length === 0) return 'grant'
  if (residual.some(l => hasIdentitySignal(l, isId))) return needsIdentity(expr, true, isId) ? 'check' : 'other'
  return residual.some(l => containsCall(l) || hasIdentitySignal(l, isInput)) ? 'other' : 'grant'
}

/**
 * Reaching outcome `want` (truthiness) of `expr` constrains identity on every route. A leaf constrains it when it reads it
 * (either outcome); an operand taking its other outcome is a route the request may take. `!` flips the outcome, `a || b` /
 * `a ?? b` is truthy via either operand, `a && b` falsy via either, `c ? x : y` = `(c && x) || (!c && y)`:
 * `role === 'a' || req.headers.x` reaches truthy without identity (a request-chosen verdict).
 */
function needsIdentity(expr: ts.Expression, want: boolean, isId: IdentityRead): boolean {
  const e = stripTransparent(expr)
  const t = alwaysTrue(e) ? true : returnTruth(e)
  if (t !== undefined) return t !== want // the outcome is unreachable: nothing to bypass
  const n = (x: ts.Expression, w: boolean): boolean => needsIdentity(x, w, isId)
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) return n(e.operand, !want)
  if (ts.isConditionalExpression(e)) return (n(e.condition, true) || n(e.whenTrue, want)) && (n(e.condition, false) || n(e.whenFalse, want))
  if (isLogical(e, ts.SyntaxKind.BarBarToken)) return want ? n(e.left, true) && n(e.right, true) : n(e.left, false) || n(e.right, false)
  if (isLogical(e, ts.SyntaxKind.QuestionQuestionToken)) return want ? n(e.left, true) && n(e.right, true) : n(e.left, false)
  if (isLogical(e, ts.SyntaxKind.AmpersandAmpersandToken))
    return want ? n(e.left, true) || n(e.right, true) : n(e.left, false) && n(e.right, false)
  return hasIdentitySignal(e, isId)
}
/** The conditions a statement is reached under (a try block: for its catch, the block having thrown). */
type Route = readonly (ts.Expression | ts.Block)[]
/**
 * Conditions gating the body's deny exits by identity (control dependence, not co-occurrence): the identity-bearing
 * conditions a deny exit is reached under, or an earlier grant / exit (a route around it) is reached under.
 * `if (req.user.role === 'a') {}` or `this.audit(req.user)` beside `if (!req.headers.k) throw ..` gates nothing; empty: no
 * identity-gated deny exit.
 */
function identityGates(stmts: readonly ts.Statement[], isId: IdentityRead, isInput: IdentityRead): Set<ts.Node> {
  const gates = new Set<ts.Node>(), exits: (ts.Expression | ts.Block)[] = []
  const deny = (reach: Route): void => {
    for (const c of [...exits, ...reach]) if (hasIdentitySignal(c, isId)) gates.add(c)
  }
  const list = (ss: readonly ts.Statement[], reach: Route): void => {
    for (const s of ss) {
      stmt(s, reach)
      if (abrupt(s)) break
    }
  }
  const stmt = (s: ts.Statement, reach: Route): void => {
    const under = (node: Route[number]): Route => [...reach, node]
    if (ts.isBlock(s)) return list(s.statements, reach)
    if (ts.isLabeledStatement(s)) return stmt(s.statement, reach)
    if (ts.isIfStatement(s)) {
      const t = constTruth(s.expression)
      if (t !== false) stmt(s.thenStatement, t === true ? reach : under(s.expression))
      if (t !== true && s.elseStatement) stmt(s.elseStatement, t === false ? reach : under(s.expression))
      return
    }
    if (ts.isWhileStatement(s) || ts.isDoStatement(s))
      return ts.isWhileStatement(s) && constTruth(s.expression) === false ? undefined : stmt(s.statement, under(s.expression))
    if (ts.isForStatement(s)) return stmt(s.statement, s.condition ? under(s.condition) : reach)
    if (ts.isForInStatement(s) || ts.isForOfStatement(s)) return stmt(s.statement, under(s.expression))
    if (ts.isSwitchStatement(s)) return s.caseBlock.clauses.forEach(cl => list(cl.statements, under(s.expression)))
    if (ts.isTryStatement(s)) {
      stmt(s.tryBlock, reach)
      if (s.catchClause) stmt(s.catchClause.block, under(s.tryBlock))
      if (s.finallyBlock) stmt(s.finallyBlock, reach)
      return
    }
    if (isThrowingDeny(s)) return deny(reach)
    if (ts.isReturnStatement(s)) {
      const kind = classifyReturn(s.expression, isId, isInput)
      if (kind === 'deny') return deny(reach)
      const route = kind === 'check' ? under(s.expression!) : reach
      if (kind === 'check') deny(route)
      return void exits.push(...route)
    }
    const passes = ts.isExpressionStatement(s) && isNextCall(s.expression, false)
    if (passes || ts.isBreakStatement(s) || ts.isContinueStatement(s)) exits.push(...reach)
  }
  list(stmts, [])
  return gates
}

/**
 * A 1-hop delegate candidate. `verdict`: the caller returns the callee's result, or denies on the local it is bound to, so ANY
 * proven deny exit of the callee (a `return false` included) restricts. `throw`: the result is discarded (or bound and never
 * checked), so only a callee that denies by throwing / a 401-403 response restricts. `args` (each argument's origin) bind its parameters.
 */
interface DelegateCall { readonly name: string; readonly mode: 'verdict' | 'throw'; readonly args: readonly (InputOrigin | undefined)[] }
/** What a resolved callee body proves: its verdict and whether it denies by throwing. */
interface CalleeEvidence { readonly ev: GuardBodyEvidence; readonly throws: boolean }
const UNRESOLVED_CALLEE: CalleeEvidence = { ev: UNKNOWN_EVIDENCE, throws: false }
interface DetailedEvidence { readonly ev: GuardBodyEvidence; readonly calls: readonly DelegateCall[] }
const UNRESOLVED: DetailedEvidence = { ev: UNKNOWN_EVIDENCE, calls: [] }

/** Classify a resolved body; `inputs` are what it is handed (a guard's parameters / a snippet's free names: the request). */
function classifyStatements(block: ts.Block, inputs: ReadonlyMap<string, InputOrigin>, principals: PrincipalPathIndex): DetailedEvidence {
  const { isRead: isId, isInput, originOf, binds, scopes } = identityReads(block, inputs, principals)
  const delegate = (expr: ts.Expression, mode: DelegateCall['mode']): DelegateCall | undefined => {
    const d = delegateCallee(expr)
    return d && { name: d.name, mode, args: d.call.arguments.map(originOf) }
  }
  let grant = false, deny = false, unknown = false
  const checks: Check[] = [], reads: ts.VariableStatement[] = [], conds: ts.Node[] = [], calls: DelegateCall[] = []
  const bound: Array<{ readonly call: DelegateCall; readonly local: ts.Identifier }> = []
  for (const item of liveItems(block.statements)) {
    if ('cond' in item) {
      const c = item.cond
      checks.push(ts.isVariableDeclarationList(c) ? { node: c, segs: [c] } : exprCheck(c as ts.Expression))
      conds.push(c)
      if (containsCall(c)) unknown = true
      continue
    }
    const st = item.stmt
    const passes = (ts.isExpressionStatement(st) || ts.isReturnStatement(st)) && !!st.expression && isNextCall(st.expression, false)
    if (passes) { grant = true; continue }
    if (isThrowingDeny(st)) { deny = true; continue }
    if (ts.isReturnStatement(st)) {
      const kind = classifyReturn(st.expression, isId, isInput)
      if (kind === 'grant') grant = true
      else if (kind === 'deny') deny = true
      else {
        checks.push(exprCheck(st.expression!))
        if (kind === 'check') deny = true
        else unknown = true
        const call = delegate(st.expression!, 'verdict')
        if (call) calls.push(call)
      }
      continue
    }
    if (isPureReadDecl(st)) { reads.push(st); continue }
    if (isPlumbingDecl(st)) continue
    checks.push(stmtCheck(st))
    unknown = true // any other live statement (call, assignment, loop) may decide: never vacuous, never proven by itself
    const decls = ts.isVariableStatement(st) ? st.declarationList.declarations : undefined
    const one = decls?.length === 1 && ts.isIdentifier(decls[0]!.name) ? decls[0]! : undefined
    if (one?.initializer) {
      const call = delegate(one.initializer, 'throw')
      if (call) bound.push({ call, local: one.name as ts.Identifier })
    } else if (ts.isExpressionStatement(st)) {
      const call = delegate(st.expression, 'throw')
      if (call) calls.push(call)
    }
  }
  // A bound result decides only when the caller has a deny exit and some live condition reads that very binding back,
  // never reassigned (a shadowing local of the same name, or an overwritten result, is not the callee's verdict).
  const condBindings = new Set<Binding>()
  for (const c of conds) readBindings(c, scopes, condBindings)
  for (const b of bound) {
    const local = soleBinding(b.local, scopes)
    calls.push({ ...b.call, mode: deny && !!local && condBindings.has(local) ? 'verdict' : 'throw' })
  }
  // A pure read of an input binding a local no provenance (`const [r] = req.roles`) may decide: never vacuous.
  const untracked = reads.some(st => st.declarationList.declarations.some(d =>
    anyNode(d.initializer!, isInput) && bindingIds(d.name).some(x => !binds(x))))
  // Proven only by a deny exit identity gates; its subjects come from those gates and the locals they read back.
  const gates = identityGates(block.statements, isId, isInput)
  const gateBindings = new Set<Binding>()
  for (const g of gates) readBindings(g, scopes, gateBindings)
  const gatesLocal = (id: ts.Identifier): boolean => {
    const b = soleBinding(id, scopes)
    return !!b && gateBindings.has(b)
  }
  const gating = (c: Check): boolean => [...gates].some(g => g.pos <= c.node.pos && c.node.end <= g.end)
    || (ts.isVariableStatement(c.node) && c.node.declarationList.declarations.some(d => bindingIds(d.name).some(gatesLocal)))
  const ev: GuardBodyEvidence = gates.size > 0
    ? { verdict: 'proven_enforced', ...checkSubjects(checks.filter(gating), reads, isId, scopes) }
    : grant && !deny && !unknown && !untracked ? { verdict: 'vacuous', admin: false, tenant: false } : UNKNOWN_EVIDENCE
  return { ev, calls }
}
/** The body has a live throw / `next(err)` / 401-403 response statement (a deny that survives a discarded result). */
const deniesByThrowing = (stmts: readonly ts.Statement[]): boolean =>
  liveItems(stmts).some(s => 'stmt' in s && isThrowingDeny(s.stmt))

// ---- parsing -------------------------------------------------------------------------------------------------------------

interface ParsedSource { readonly sf: ts.SourceFile; readonly diagnostics: readonly ts.Diagnostic[] }
function parseSource(text: string): ParsedSource {
  const sf = parseTsSource('guard-source.ts', text, true, ts.ScriptKind.TS)
  const diagnostics = (sf as ts.SourceFile & { parseDiagnostics?: readonly ts.Diagnostic[] }).parseDiagnostics
  if (!Array.isArray(diagnostics)) throw new Error('guard-body-liveness: typescript SourceFile.parseDiagnostics is unavailable')
  return { sf, diagnostics }
}
/** A block that parsed cleanly and fits the body budget, else undefined (unresolved: fail closed). */
function resolvedBlock(p: ParsedSource, block: ts.Block | undefined): ts.Block | undefined {
  if (!block || block.end - block.getStart(p.sf) - 2 > MAX_GUARD_BODY_CHARS) return undefined
  return p.diagnostics.some(d => d.start !== undefined && d.start >= block.pos && d.start < block.end) ? undefined : block
}
const GUARD_BODY_HEAD = 'async function guardBody() {\n'

/** A body to classify: snippet source text (its free names are the request), or a resolved block with the inputs it is handed. */
export type GuardBodySource = string | { readonly block: ts.Block; readonly inputs: ReadonlyMap<string, InputOrigin> }
/** Tri-state verdict of one body against the repo's `principals` (see section header): dead code, comments, strings never count. */
export function classifyGuardBody(body: GuardBodySource, principals: PrincipalPathIndex): GuardBodyEvidence {
  if (typeof body !== 'string') return classifyStatements(body.block, body.inputs, principals).ev
  const p = parseSource(`${GUARD_BODY_HEAD}${body}\n}`)
  const fn = p.sf.statements.length === 1 ? p.sf.statements[0] : undefined
  const block = fn && ts.isFunctionDeclaration(fn) ? resolvedBlock(p, fn.body) : undefined
  return block ? classifyStatements(block, requestInputs(freeNames(block)), principals).ev : UNKNOWN_EVIDENCE
}

/** Name and block body of `function f() {}` / `const f = (..) => {}` / `const f = function () {}`. */
interface NamedBlockFunction { readonly name: string; readonly fn: ts.SignatureDeclaration; readonly body: ts.Block }
function namedBlockFunction(n: ts.Node): NamedBlockFunction | undefined {
  if (ts.isFunctionDeclaration(n)) return n.name && n.body ? { name: n.name.text, fn: n, body: n.body } : undefined
  const init = ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) ? n.initializer : undefined
  if (!init || !(ts.isArrowFunction(init) || ts.isFunctionExpression(init)) || !ts.isBlock(init.body)) return undefined
  return { name: (n as ts.VariableDeclaration & { name: ts.Identifier }).name.text, fn: init, body: init.body }
}
/** Callee definitions additionally include methods, class-field arrows and `name = function () {}` assignments. */
function calleeDefinition(n: ts.Node): NamedBlockFunction | undefined {
  const named = namedBlockFunction(n)
  if (named) return named
  if (ts.isMethodDeclaration(n)) return ts.isIdentifier(n.name) && n.body ? { name: n.name.text, fn: n, body: n.body } : undefined
  const [nameNode, init] = ts.isPropertyDeclaration(n) ? [n.name, n.initializer]
    : ts.isBinaryExpression(n) && n.operatorToken.kind === ts.SyntaxKind.EqualsToken ? [n.left, n.right] : [undefined, undefined]
  if (!nameNode || !ts.isIdentifier(nameNode) || !init) return undefined
  const fn = unparen(init)
  return (ts.isArrowFunction(fn) || ts.isFunctionExpression(fn)) && ts.isBlock(fn.body)
    ? { name: nameNode.text, fn, body: fn.body } : undefined
}

/** A 1-hop callee definition: its parsed, resolved body (classified per call site), or unresolved (fail closed). */
type CalleeDef =
  | { readonly kind: 'resolved'; readonly fn: ts.SignatureDeclaration; readonly body: ts.Block }
  | { readonly kind: 'unresolved' }
/** Bounded 1-hop callee bodies: every in-repo block-bodied method / arrow / function definition of each name in `names`. */
function collectCalleeDefs(files: readonly string[], names: ReadonlySet<string>): Map<string, CalleeDef[]> {
  const out = new Map<string, CalleeDef[]>()
  for (const text of files) {
    if (![...names].some(n => text.includes(n))) continue
    const p = parseSource(text)
    visitAll(p.sf, n => {
      const def = calleeDefinition(n)
      if (!def || !names.has(def.name)) return
      const body = resolvedBlock(p, def.body)
      out.set(def.name, [...(out.get(def.name) ?? []), body ? { kind: 'resolved', fn: def.fn, body } : { kind: 'unresolved' }])
    })
  }
  return out
}
/** A callee body classified like a guard body, its parameters bound to what this call site hands over (argument origins). */
function calleeEvidence(def: CalleeDef, call: DelegateCall, principals: PrincipalPathIndex): CalleeEvidence {
  if (def.kind === 'unresolved') return UNRESOLVED_CALLEE
  const inputs = new Map<string, InputOrigin>()
  def.fn.parameters.forEach((q, i) => {
    const o = call.args[i]
    if (o && !q.dotDotDotToken) bindOrigin(principals, q.name, o, (n, v) => void inputs.set(n, v))
  })
  return { ev: classifyGuardBody({ block: def.body, inputs }, principals), throws: deniesByThrowing(def.body.statements) }
}

/**
 * A guard body that is `unknown` (pure delegation, no inline deny) or `proven_enforced` without a privilege subject, upgraded
 * by ONE hop into a delegate call (`await this.policies.assertX(..)`, `return helperX(..)`): only when every in-repo definition
 * of the callee is `proven_enforced` by its OWN structure (a real deny exit over identity checks; its privilege subject comes
 * from structural role / permission comparisons in the callee body), and, for a discarded result, the callee denies by
 * throwing. Names never decide: missing, ambiguous, vacuous, unknown, or return-only callees of a discarded call leave the
 * caller as it was (C6-P1 fail closed).
 */
function withCalleeEvidence(
  d: DetailedEvidence, defs: ReadonlyMap<string, readonly CalleeDef[]>, principals: PrincipalPathIndex,
): GuardBodyEvidence {
  for (const call of d.calls) {
    const evs = (defs.get(call.name) ?? []).map(def => calleeEvidence(def, call, principals))
    if (evs.length === 0 || !evs.every(e => e.ev.verdict === 'proven_enforced' && (call.mode === 'verdict' || e.throws))) continue
    return {
      verdict: 'proven_enforced',
      admin: d.ev.admin || evs.every(e => e.ev.admin),
      tenant: d.ev.tenant || evs.every(e => e.ev.tenant),
    }
  }
  return d.ev
}
const needsCallee = (d: DetailedEvidence): boolean =>
  d.calls.length > 0 && (d.ev.verdict === 'unknown' || (d.ev.verdict === 'proven_enforced' && !d.ev.admin))

export const { vacuousGuardFiles: MAX_VACUOUS_GUARD_FILES, guardBodyChars: MAX_GUARD_BODY_CHARS } = DISCOVERY_PARSE_CEILINGS

const isIdentChar = (c: string | undefined): boolean => isLetter(c) || isLowerOrDigit(c) || c === '_' || c === '$'
/** Cheap superset gate before any lexing: some `next` token is followed by a binding delimiter (`(req, res, next)`, `{ next }`). */
function mayBindNext(text: string): boolean {
  for (let at = text.indexOf('next'); at >= 0; at = text.indexOf('next', at + 4)) {
    if (isIdentChar(text[at - 1]) || isIdentChar(text[at + 4])) continue
    let k = at + 4
    while (k < text.length && text[k]!.trim() === '') k += 1
    if (k < text.length && ')],:?=}/'.includes(text[k]!)) return true
  }
  return false
}
const bindsNext = (fn: ts.SignatureDeclaration): boolean => fn.parameters.some(q => boundNames(q.name).includes('next'))
/**
 * Middleware is recognized from structure alone, never from its name: a named function that binds a `next` parameter and
 * invokes that same `next` in its body (a nested function rebinding `next` shadows it). A helper that only declares `next`
 * gets no middleware verdict.
 */
function isNextMiddleware(def: NamedBlockFunction): boolean {
  if (!bindsNext(def.fn)) return false
  let hit = false
  visitAll(def.body, n => {
    if (hit || (ts.isFunctionLike(n) && bindsNext(n))) return false
    hit = ts.isCallExpression(n) && ts.isIdentifier(n.expression) && n.expression.text === 'next'
    return !hit
  })
  return hit
}

/**
 * Vacuous guard names (a `ReadonlySet`, unchanged for name-filter callers) carrying the full body-verdict map of every
 * resolved guard class / factory / next-style middleware in `verdicts`. A name absent from `verdicts` is unresolved
 * (`unknown`): it never restricts and never suppresses a lead.
 */
export type GuardVerdictIndex = ReadonlySet<string> & { readonly verdicts?: ReadonlyMap<string, GuardBodyEvidence> }

/** Guard classes (`canActivate`, also under every enclosing block-bodied factory) and `next`-calling middleware of one file. */
function scanGuardFile(text: string, principals: PrincipalPathIndex, note: (name: string, d: DetailedEvidence) => void): void {
  const guards = text.includes('canActivate'), middleware = mayBindNext(text)
  if (!guards && !middleware) return
  const p = parseSource(text)
  const evidence = (block: ts.Block | undefined): DetailedEvidence => {
    const live = resolvedBlock(p, block)
    return live ? classifyStatements(live, requestInputs(paramNames(live.parent)), principals) : UNRESOLVED
  }
  const factories: string[] = []
  const visit = (n: ts.Node): void => {
    const def = namedBlockFunction(n)
    if (def && middleware && isNextMiddleware(def)) note(def.name, evidence(def.body))
    if (guards && ts.isClassLike(n)) {
      for (const m of n.members) {
        if (!ts.isMethodDeclaration(m) || !ts.isIdentifier(m.name) || m.name.text !== 'canActivate') continue
        const d = evidence(m.body)
        if (n.name) note(n.name.text, d)
        for (const f of factories) note(f, d)
      }
    }
    if (def) factories.push(def.name)
    ts.forEachChild(n, visit)
    if (def) factories.pop()
  }
  visit(p.sf)
}

/** Texts of at most `MAX_VACUOUS_GUARD_FILES` files; `truncated`: some file was left unread (`guard_scan_truncated`). */
function boundedTexts(files: Iterable<SourceText>): { readonly texts: readonly string[]; readonly truncated: boolean } {
  const texts: string[] = []
  for (const f of files) {
    if (texts.length < MAX_VACUOUS_GUARD_FILES) { texts.push(f.content ?? f.text ?? ''); continue }
    console.warn(`[guard-body-liveness] guard_scan_truncated ${JSON.stringify({ capFiles: MAX_VACUOUS_GUARD_FILES })}`)
    return { texts, truncated: true }
  }
  return { texts, truncated: false }
}
type SourceText = { readonly content?: string; readonly text?: string }
/** Principal paths of a source index, read with the guard-body request grammar (see guard-principal-provenance.ts). */
export const collectGuardPrincipals = (texts: readonly string[]): PrincipalPathIndex => collectPrincipalPaths(texts, REQUEST_GRAMMAR)
/**
 * Body verdicts of guard classes (`canActivate`, incl. classes built inside a named guard factory, recorded under the
 * factory name too) and next-style middleware, read against the principal paths of the source index (`calleeFiles`, else
 * `files`). A name defined more than once resolves to `proven_enforced` / `vacuous` only when every definition agrees;
 * otherwise it is `unknown` (ambiguous names never certify). A `files` index cut at the scan ceiling may miss an attach or a
 * callee definition, so nothing is `proven_enforced` from it (fail closed to `unknown`).
 */
export function collectGuardBodyVerdicts(files: Iterable<SourceText>, calleeFiles?: Iterable<SourceText>): Map<string, GuardBodyEvidence> {
  const defs = new Map<string, DetailedEvidence[]>()
  const note = (name: string, d: DetailedEvidence): void => void defs.set(name, [...(defs.get(name) ?? []), d])
  const scanned = boundedTexts(files)
  // A caller-supplied index is the caller's already budgeted repo index, read whole (no second silent cut).
  const { texts: index, truncated } = calleeFiles
    ? { texts: Array.from(calleeFiles, f => f.content ?? f.text ?? ''), truncated: false } : scanned
  const principals = collectGuardPrincipals(index)
  for (const text of scanned.texts) scanGuardFile(text, principals, note)
  // 1-hop delegate resolution, only for the callee names some unresolved / subject-less guard body actually discards.
  const calleeNames = new Set([...defs.values()].flat().filter(needsCallee).flatMap(d => d.calls.map(c => c.name)))
  const callees = calleeNames.size ? collectCalleeDefs(index, calleeNames) : new Map<string, CalleeDef[]>()
  const out = new Map<string, GuardBodyEvidence>()
  for (const [name, ds] of defs) {
    const evs = ds.map(d => (needsCallee(d) ? withCalleeEvidence(d, callees, principals) : d.ev))
    const v = evs[0]!.verdict
    out.set(name, evs.every(e => e.verdict === v) && !(truncated && v === 'proven_enforced')
      ? { verdict: v, admin: evs.every(e => e.admin), tenant: evs.every(e => e.tenant) } : UNKNOWN_EVIDENCE)
  }
  return out
}

/**
 * Names of guard classes and next-style middleware whose live body is vacuous, carrying every resolved body verdict in
 * `.verdicts` (`GuardVerdictIndex`). Ambiguous names (differing verdicts) are never vacuous.
 */
export function collectVacuousGuardNames(files: Iterable<{ readonly content?: string; readonly text?: string }>): Set<string> & { readonly verdicts: ReadonlyMap<string, GuardBodyEvidence> } {
  const verdicts = collectGuardBodyVerdicts(files)
  return Object.assign(new Set([...verdicts].filter(([, e]) => e.verdict === 'vacuous').map(([n]) => n)), { verdicts })
}

/** The identifier sits in the callee chain of the label's outermost call (`UseGuards` / `router.use` in `x(guard)`). */
function isWrapperCallee(id: ts.Identifier): boolean {
  let cur: ts.Node = id
  while (ts.isPropertyAccessExpression(cur.parent)) cur = cur.parent
  const call = cur.parent
  if (!(ts.isCallExpression(call) || ts.isNewExpression(call)) || call.expression !== cur) return false
  for (let up = call.parent; up && !ts.isSourceFile(up); up = up.parent)
    if (ts.isCallExpression(up) || ts.isNewExpression(up)) return false
  return true
}

/**
 * True when a guard label (`UseGuards(AdminGuard)`, `requireAdmin`) references a known vacuous guard and nothing else that
 * may guard, read from the label's AST (string / comment text is never a reference). An identifier counts as a guard by
 * structure, never by name: one with a resolved body verdict, or any reference outside the outermost wrapper call's callee
 * chain (an unresolved argument may be a real guard: fail closed, the label is kept).
 */
export function isVacuousGuardLabel(label: string, vacuous: GuardVerdictIndex | undefined): boolean {
  if (!vacuous || vacuous.size === 0) return false
  const sf = ts.createSourceFile('guard-label.ts', label, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  let named = false, blocked = false
  visitAll(sf, n => {
    if (blocked) return false
    if (!ts.isIdentifier(n)) return true
    if (vacuous.has(n.text)) named = true
    else if (vacuous.verdicts?.has(n.text) || !isWrapperCallee(n)) blocked = true
    return true
  })
  return named && !blocked
}
