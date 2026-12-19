/**
 * Structural control-flow and binding primitives of the TS guard-anchor verifier (`cam-guard-role-operands.ts`,
 * `cam-guard-anchor-verifier.ts`, `layer: discovery`): parameter / destructuring bindings, pass-through exits
 * (`return next()`, `return true`, a continuation call statement), and which checks a pass-through of the same function
 * bypasses. Pure AST shape; no guard, role or attribute name is ever consulted.
 */
import ts from 'typescript-v6'

export const unparen = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ||
  ts.isAwaitExpression(e) ||
  ts.isAsExpression(e) ||
  ts.isNonNullExpression(e)
    ? unparen(e.expression)
    : e

const bindsName = (b: ts.BindingName, name: string): boolean =>
  ts.isIdentifier(b)
    ? b.text === name
    : b.elements.some(el => !ts.isOmittedExpression(el) && bindsName(el.name, name))

/** Default a destructured / parameter binding of `id` falls back to (`{ role = 'x' } = u`, `(r = 'x') =>`). */
export function bindingDefault(id: ts.Identifier, init?: ts.Expression): ts.Expression | undefined {
  const find = (b: ts.BindingName, own?: ts.Expression): ts.Expression | undefined =>
    ts.isIdentifier(b)
      ? b.text === id.text
        ? own
        : undefined
      : b.elements
          .map(el => (ts.isOmittedExpression(el) ? undefined : find(el.name, el.initializer)))
          .find(Boolean)
  if (init) return ts.isVariableDeclaration(init.parent) ? find(init.parent.name) : undefined
  for (let p: ts.Node | undefined = id.parent; p; p = p.parent) {
    const q = ts.isFunctionLike(p) ? p.parameters.find(x => bindsName(x.name, id.text)) : undefined
    if (q) return find(q.name, q.initializer)
  }
  return undefined
}

/** True when `id` names a parameter (or destructured parameter binding) of an enclosing function. */
export function isParamName(id: ts.Identifier): boolean {
  for (let p: ts.Node | undefined = id.parent; p; p = p.parent)
    if (ts.isFunctionLike(p) && p.parameters.some(q => bindsName(q.name, id.text))) return true
  return false
}

/** A `return` that passes the request through (`return true`, `return next()` of a parameter callback) never denies. */
export function isPassThroughReturn(r: ts.ReturnStatement): boolean {
  const e = r.expression && unparen(r.expression)
  if (!e) return false
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  return ts.isCallExpression(e) && ts.isIdentifier(e.expression) && isParamName(e.expression)
}

/** A pass-through: {@link isPassThroughReturn} or a continuation call statement (`next()`, `await next()`). */
const passesThrough = (n: ts.Node): boolean => {
  const c = ts.isExpressionStatement(n) ? unparen(n.expression) : undefined
  if (c) return ts.isCallExpression(c) && ts.isIdentifier(c.expression) && isParamName(c.expression)
  return ts.isReturnStatement(n) && isPassThroughReturn(n)
}
/**
 * True when some path through `node` (nested functions excluded) may leave it without a deny: a pass-through, or a
 * `break` / `continue` jump past the remaining statements. Fail closed: every jump counts, whatever its target.
 */
export function mayPassThrough(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (passesThrough(n) || ts.isBreakOrContinueStatement(n)) found = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}
const fnOf = (n: ts.Node): ts.Node | undefined => {
  for (let p = n.parent; p; p = p.parent) if (ts.isFunctionLike(p)) return p
  return undefined
}
/** `s` never completes normally: a `return` / `throw`, a block ending in one, or an `if` whose both arms never do. */
const exits = (s: ts.Statement | undefined): boolean =>
  !!s &&
  (ts.isReturnStatement(s) ||
    ts.isThrowStatement(s) ||
    (ts.isBlock(s) && exits(s.statements.at(-1))) ||
    (ts.isIfStatement(s) && exits(s.thenStatement) && exits(s.elseStatement)))
/**
 * Climbs `a` to the statement that heads its straight-line chain: enclosing expressions, and an `else if` arm whose
 * preceding arm never completes normally (every path past the chain then passed the arm's check).
 */
function chainHead(a: ts.Node): ts.Node {
  for (;;) {
    const up = a.parent
    if (ts.isBlock(up)) return a
    if (ts.isExpression(up) || ts.isExpressionStatement(up)) a = up
    else if (ts.isIfStatement(up) && up.elseStatement === a && exits(up.thenStatement)) a = up
    else return a
  }
}
const within = (p: ts.Node, n: ts.Node | undefined): boolean =>
  !!n && p.pos >= n.pos && p.end <= n.end
/**
 * Pass-through `p` runs only past check `s`: in an arm of `s` whose OTHER arm never passes through (that other arm is
 * then the deny branch), or after `s` in the same straight-line block chain. A pass-through inside the deny branch
 * itself (`if (role !== x) { if (owner) return next(); throw ... }`) or in an else-less `if` bypasses the check.
 */
function gatedBy(s: ts.Node, p: ts.Node): boolean {
  if (within(p, s)) {
    if (!ts.isIfStatement(s) || !s.elseStatement) return false
    const other = within(p, s.thenStatement)
      ? s.elseStatement
      : within(p, s.elseStatement)
        ? s.thenStatement
        : undefined
    return !!other && !mayPassThrough(other)
  }
  let a = chainHead(s)
  for (; ts.isBlock(a.parent); a = a.parent) if (within(p, a.parent)) return p.pos >= a.end
  return false
}
/**
 * Checks in `root` that a pass-through of the SAME function bypasses (`if (x) return next()` before the role check, a
 * sibling `else { next() }`, a check nested under a condition before a trailing `next()`): never credited.
 */
export function passThroughBypasses(root: ts.Node): (check: ts.Node) => boolean {
  const passes: ts.Node[] = []
  const walk = (n: ts.Node): void =>
    void (passesThrough(n) && passes.push(n), ts.forEachChild(n, walk))
  walk(root)
  return check => passes.some(p => fnOf(p) === fnOf(check) && !gatedBy(check, p))
}
