/** C21 privilege-tier lattice (split from `sink-callgraph-binder.ts`) plus caller-taint provenance
 * primitives (principal vs caller-input references). Also owns the weak-deny-gate excision
 * ({@link residualDenyText}) and builder-chain handler unwrap ({@link unwrapHandler}). */
import ts from 'typescript-v6'
/** Ordered privilege tiers (weakest first): `public < authenticated < tenant_member < tenant_admin_or_owner < step_up_mfa`. */
const TIER_RANK = {
  public: 0,
  authenticated: 1,
  tenant_member: 2,
  tenant_admin_or_owner: 3,
  step_up_mfa: 4,
} as const
export type PrivilegeTier = keyof typeof TIER_RANK
export const tierRank = (t: PrivilegeTier): number => TIER_RANK[t]
/** Caller role ladder (owned by the policy extractor): most privileged first; ranks `<= adminRank` are admin/owner. */
export interface RoleLadder {
  readonly roles: readonly string[]
  readonly adminRank: number
}
/** Structural guard evidence: `role` (ranked ONLY on the caller's {@link RoleLadder}), `identity_gate` (identity alone ->
 * `authenticated`), `resource_binding` (identity x resource -> `tenant_member`), `step_up` (`step_up_mfa`),
 * `capability_gate` (guard factory pinned to a fixed capability `Guard(Flag.X)` -> `tenant_admin_or_owner`). */
export type GuardEvidence =
  | { readonly kind: 'role'; readonly token: string }
  | { readonly kind: 'identity_gate' | 'resource_binding' | 'step_up' | 'capability_gate' }
const EVIDENCE_TIER: Readonly<Record<Exclude<GuardEvidence['kind'], 'role'>, PrivilegeTier>> = {
  identity_gate: 'authenticated',
  resource_binding: 'tenant_member',
  step_up: 'step_up_mfa',
  capability_gate: 'tenant_admin_or_owner',
}
const norm = (s: string): string => s.toLowerCase().split('_').join('').split('-').join('')
/** Strongest privilege tier evidenced by structural guard evidence (no second role vocabulary here). */
export function privilegeTierOf(
  evidence: readonly GuardEvidence[],
  ladder: RoleLadder,
): PrivilegeTier {
  let best: PrivilegeTier = 'public'
  const raise = (t: PrivilegeTier): void => {
    if (tierRank(t) > tierRank(best)) best = t
  }
  for (const ev of evidence) {
    if (ev.kind !== 'role') {
      raise(EVIDENCE_TIER[ev.kind])
      continue
    }
    const t = norm(ev.token)
    const rank = t ? ladder.roles.findIndex(k => t.includes(k)) : -1
    if (rank >= 0) raise(rank <= ladder.adminRank ? 'tenant_admin_or_owner' : 'tenant_member')
  }
  return best
}
export const isFn = (n: ts.Node): n is ts.FunctionLikeDeclaration =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)
export const stripTrivia = (e: ts.Expression): ts.Expression => {
  let cur = e
  while (ts.isParenthesizedExpression(cur) || ts.isAwaitExpression(cur) || ts.isAsExpression(cur))
    cur = cur.expression
  return cur
}
const isLiteralArg = (a: ts.Expression): boolean =>
  ts.isStringLiteralLike(a) || ts.isNumericLiteral(a) || ts.isTemplateExpression(a)
/** Lookup evidence: a literal arg is OPAQUE (no evidence); >= 2 references bind identity x resource, else identity. */
export function lookupCallEvidence(c: ts.CallExpression): GuardEvidence[] {
  if (c.arguments.some(isLiteralArg)) return []
  const refs = c.arguments.filter(a => !ts.isObjectLiteralExpression(a) && !isFn(a)).length
  return [{ kind: refs >= 2 ? 'resource_binding' : 'identity_gate' }]
}
const PRESENCE_OPS: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
])
/** Operand of a presence test: `!x` / `x == null` / `x === undefined` (else undefined). */
export function presenceOperand(cond: ts.Expression): ts.Expression | undefined {
  const c = stripTrivia(cond)
  if (ts.isPrefixUnaryExpression(c) && c.operator === ts.SyntaxKind.ExclamationToken)
    return stripTrivia(c.operand)
  if (!ts.isBinaryExpression(c) || !PRESENCE_OPS.has(c.operatorToken.kind)) return undefined
  const nullish = (x: ts.Expression): boolean =>
    x.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(x) && x.text === 'undefined')
  return nullish(c.right) ? stripTrivia(c.left) : nullish(c.left) ? stripTrivia(c.right) : undefined
}
/** A statement that denies: `throw`, or a `return` / block ending in one (incl. `return res.status(..)`). */
export const denies = (st: ts.Statement): boolean =>
  ts.isThrowStatement(st) ||
  ts.isReturnStatement(st) ||
  (ts.isBlock(st) && st.statements.some(x => ts.isThrowStatement(x) || ts.isReturnStatement(x)))
/** Caller-input containers on a request / procedure / action argument (`req.body.x`, `input.x`, `parsedInput.x`). */
const INPUT_SEGMENTS: ReadonlySet<string> = new Set(
  'body query params input parsedInput args headers cookies'.split(' '),
)
/** Access-chain segments of a reference (`ctx.user.id` -> `ctx user id`); undefined for non-references. */
export function accessSegments(e: ts.Expression): string[] | undefined {
  const segs: string[] = []
  let cur = stripTrivia(e)
  for (;;) {
    if (ts.isNonNullExpression(cur) || ts.isParenthesizedExpression(cur)) cur = cur.expression
    else if (ts.isPropertyAccessExpression(cur)) {
      segs.unshift(cur.name.text)
      cur = cur.expression
    } else if (ts.isElementAccessExpression(cur)) cur = cur.expression
    else break
  }
  if (ts.isIdentifier(cur)) return [cur.text, ...segs]
  return cur.kind === ts.SyntaxKind.ThisKeyword ? ['this', ...segs] : undefined
}
/** How a function binds each name it declares: `param`, or `local` (its own `var` / `let` / `const`, never nested fns'). */
type BindingKind = 'param' | 'local'
const BINDINGS = new WeakMap<ts.Node, ReadonlyMap<string, BindingKind>>()
function bindingsOf(fn: ts.FunctionLikeDeclaration): ReadonlyMap<string, BindingKind> {
  const hit = BINDINGS.get(fn)
  if (hit) return hit
  const out = new Map<string, BindingKind>()
  const bind = (n: ts.BindingName, kind: BindingKind): void => {
    if (ts.isIdentifier(n)) {
      if (!out.has(n.text)) out.set(n.text, kind)
    } else for (const el of n.elements) if (!ts.isOmittedExpression(el)) bind(el.name, kind)
  }
  for (const p of fn.parameters) bind(p.name, 'param')
  const visit = (x: ts.Node): void => {
    if (ts.isVariableDeclaration(x)) bind(x.name, 'local')
    if (!isFn(x)) ts.forEachChild(x, visit)
  }
  if (fn.body) ts.forEachChild(fn.body, visit)
  BINDINGS.set(fn, out)
  return out
}
/** Binding of a reference root in its innermost declaring function; `undefined` = module-level / imported / free. */
function rootBinding(a: ts.Expression): BindingKind | undefined {
  const root = accessSegments(a)?.[0]
  if (!root) return undefined
  for (let n: ts.Node | undefined = a.parent; n; n = n.parent) {
    const kind = isFn(n) ? bindingsOf(n).get(root) : undefined
    if (kind) return kind
  }
  return undefined
}
/** A reference rooted outside every enclosing function scope: a module-level / imported constant, never call data. */
function isNonLocalConstant(a: ts.Expression): boolean {
  const root = accessSegments(a)?.[0]
  return root !== undefined && root !== 'this' && rootBinding(a) === undefined
}
/** Roots a function reads caller input THROUGH (`req.body`, `req.params`): request envelopes, cached per function. */
const ENVELOPES = new WeakMap<ts.Node, ReadonlySet<string>>()
function envelopeRoots(n: ts.Node): ReadonlySet<string> {
  const scope = ts.findAncestor(n, isFn) ?? n.getSourceFile()
  const hit = ENVELOPES.get(scope)
  if (hit) return hit
  const out = new Set<string>()
  const visit = (x: ts.Node): void => {
    if (ts.isPropertyAccessExpression(x) && INPUT_SEGMENTS.has(x.name.text)) {
      const root = accessSegments(x.expression)?.[0]
      if (root) out.add(root)
    }
    ts.forEachChild(x, visit)
  }
  visit(scope)
  ENVELOPES.set(scope, out)
  return out
}
/**
 * A non-caller principal / context reference, purely by caller-taint provenance (never identifier vocabulary). Only with
 * caller taint known: a server-populated member of a request envelope the scope reads caller input through (`req.user.id`
 * beside `req.body`), or any function-local root outside `tainted` (`ctx.user.id`, `orgId` the caller never supplied).
 * Without taint the provenance is unknown and nothing is a principal (fail-closed); module-level constants never are.
 */
export function isPrincipalRef(a: ts.Expression, tainted?: ReadonlySet<string>): boolean {
  const segs = tainted && accessSegments(a)
  if (!segs || segs.some(s => INPUT_SEGMENTS.has(s))) return false
  const root = segs[0]!
  if (segs.length >= 3 && envelopeRoots(a).has(root)) return true
  return !tainted.has(root) && !isNonLocalConstant(a)
}
const keyOf = (el: ts.BindingElement): string | undefined => {
  const k = el.propertyName ?? el.name
  return ts.isIdentifier(k) || ts.isStringLiteral(k) ? k.text : undefined
}
const namesOf = (n: ts.BindingName): string[] =>
  ts.isIdentifier(n)
    ? [n.text]
    : n.elements.flatMap(e => (ts.isOmittedExpression(e) ? [] : namesOf(e.name)))
/**
 * Caller-tainted names an entry parameter binds. A destructured parameter that unpacks an input container
 * (`{ ctx, input }`) carries caller data only through those containers; its sibling bindings are framework context.
 * Any other parameter is caller data as a whole. Structural (the shared input-container slots), never parameter names.
 */
export function callerParamNames(p: ts.ParameterDeclaration): string[] {
  if (!ts.isObjectBindingPattern(p.name)) return namesOf(p.name)
  const inputs = p.name.elements.filter(el => INPUT_SEGMENTS.has(keyOf(el) ?? ''))
  return inputs.length > 0 ? inputs.flatMap(el => namesOf(el.name)) : namesOf(p.name)
}
/** A caller-input reference: rooted at a `tainted` name when known, else read through an input container (`input.x`). */
export function isCallerInputRef(a: ts.Expression, tainted?: ReadonlySet<string>): boolean {
  const segs = accessSegments(a)
  if (!segs || isPrincipalRef(a, tainted)) return false
  return tainted?.has(segs[0]!) === true || segs.some(s => INPUT_SEGMENTS.has(s))
}
/** Every deny gate under `root` with the {@link lookupCallEvidence} of the presence-tested local (else none). */
function denyGates(root: ts.Node): Array<{ gate: ts.IfStatement; evidence: GuardEvidence[] }> {
  const inits = new Map<string, ts.Expression>()
  const out: Array<{ gate: ts.IfStatement; evidence: GuardEvidence[] }> = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer)
      inits.set(n.name.text, stripTrivia(n.initializer))
    if (ts.isIfStatement(n) && denies(n.thenStatement)) {
      // Only presence of a LOOKED-UP ROW is interpretable; a decision call inside the condition is opaque policy.
      const op = presenceOperand(n.expression)
      const src = op && ts.isIdentifier(op) ? inits.get(op.text) : undefined
      out.push({
        gate: n,
        evidence: src && ts.isCallExpression(src) ? lookupCallEvidence(src) : [],
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(root)
  return out
}

/**
 * Residual handler text once every WEAK deny gate (`authenticated` / `tenant_member` tier: lookup evidence plus each
 * identifier / string literal ranked only on `ladder`) is excised; what survives stays a veto for the caller.
 */
export function residualDenyText(body: string, ladder: RoleLadder): string {
  const sf = ts.createSourceFile('deny.ts', body, ts.ScriptTarget.Latest, true)
  let out = '',
    at = 0
  for (const g of denyGates(sf)) {
    const roles: GuardEvidence[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isIdentifier(n) || ts.isStringLiteralLike(n))
        roles.push({ kind: 'role', token: n.text })
      ts.forEachChild(n, visit)
    }
    visit(g.gate)
    const tier = privilegeTierOf([...roles, ...g.evidence], ladder)
    const start = g.gate.getStart(sf)
    if (start < at || (tier !== 'authenticated' && tier !== 'tenant_member')) continue
    out += body.slice(at, start)
    at = g.gate.getEnd()
  }
  return out + body.slice(at)
}

/** Last function argument of a call / builder chain (`client.schema(s).action(async () => ...)` -> the arrow). */
export function unwrapHandler(e: ts.Node | undefined): ts.FunctionLikeDeclaration | undefined {
  let cur: ts.Node | undefined = e
  // Every step moves to a strict sub-node (expression / last argument / receiver), so AST depth bounds the walk.
  while (cur) {
    if (isFn(cur)) return cur
    if (ts.isParenthesizedExpression(cur) || ts.isAsExpression(cur) || ts.isAwaitExpression(cur)) {
      cur = cur.expression
      continue
    }
    if (!ts.isCallExpression(cur)) return undefined
    const fnArg = [...cur.arguments]
      .reverse()
      .find(
        (a): a is ts.ArrowFunction | ts.FunctionExpression =>
          ts.isArrowFunction(a) || ts.isFunctionExpression(a),
      )
    if (fnArg) return fnArg
    const last = cur.arguments[cur.arguments.length - 1]
    if (last && ts.isCallExpression(last)) {
      cur = last
      continue
    }
    cur = ts.isPropertyAccessExpression(cur.expression) ? cur.expression.expression : undefined
  }
  return undefined
}
