/**
 * Deny-exit dominance for the guard role-operand analysis (`cam-guard-role-operands.ts`, `layer: discovery`): whether a
 * branch always ends in a deny exit (throw, non-pass-through return, 401 / 403 status, `redirect(...)`), whether any
 * live deny exit exists, and dead (`if (false)`) conditions that never run.
 */
import ts from 'typescript-v6'
import { isPassThroughReturn, mayPassThrough, unparen } from './cam-guard-control-flow.ts'

const calleeName = (call: ts.CallExpression): string =>
  ts.isPropertyAccessExpression(call.expression)
    ? call.expression.name.text
    : ts.isIdentifier(call.expression)
      ? call.expression.text
      : ''

/** A deny exit: a 401 / 403 status literal or a `redirect(...)` inside `node` (nested functions excluded). */
function isDenyExpr(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (ts.isNumericLiteral(n) && (n.text === '401' || n.text === '403')) found = true
    else if (ts.isCallExpression(n) && calleeName(n) === 'redirect') found = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/** True when SOME live deny exit exists in `node` (vacuity check only; a guard branch must {@link alwaysDenies}). */
function hasLiveDenyExit(node: ts.Node): boolean {
  let found = false
  const walk = (n: ts.Node): void => {
    if (found || ts.isFunctionLike(n)) return
    if (ts.isIfStatement(n) && isFalsy(n.expression))
      return n.elseStatement ? walk(n.elseStatement) : undefined
    if (
      ts.isThrowStatement(n) ||
      (ts.isReturnStatement(n) && !isPassThroughReturn(n)) ||
      (ts.isExpressionStatement(n) && isDenyExpr(n))
    )
      found = true
    else ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}

/**
 * Deny-exit DOMINANCE: every path through `s` ends in a throw, a non-pass-through return or a 401/403/redirect. A block
 * denies only when one of its statements always denies AND no path through it may pass through first or after
 * ({@link mayPassThrough}: `return true`, `return next()`, `next()`, a loop jump), so an owner-or-admin branch
 * (`{ if (owner) return true; throw ... }`) never denies. Any other statement kind (loop, switch, try) fails closed.
 */
export function alwaysDenies(s: ts.Statement): boolean {
  if (ts.isBlock(s)) return s.statements.some(alwaysDenies) && !mayPassThrough(s)
  if (ts.isThrowStatement(s)) return true
  if (ts.isReturnStatement(s)) return !isPassThroughReturn(s)
  if (ts.isExpressionStatement(s)) return isDenyExpr(s)
  if (ts.isIfStatement(s))
    return isFalsy(s.expression)
      ? !!s.elseStatement && alwaysDenies(s.elseStatement)
      : !!s.elseStatement && alwaysDenies(s.thenStatement) && alwaysDenies(s.elseStatement)
  return false
}

/** A dead condition (`false`, `0`, `null`, `undefined`, `!true`): its branch never runs. */
export const isFalsy = (e: ts.Expression): boolean => {
  const x = unparen(e)
  return (
    x.kind === ts.SyntaxKind.FalseKeyword ||
    x.kind === ts.SyntaxKind.NullKeyword ||
    (ts.isNumericLiteral(x) && x.text === '0') ||
    (ts.isIdentifier(x) && x.text === 'undefined') ||
    (ts.isPrefixUnaryExpression(x) &&
      x.operator === ts.SyntaxKind.ExclamationToken &&
      x.operand.kind === ts.SyntaxKind.TrueKeyword)
  )
}

/** True when any live deny exit exists anywhere in a guard definition (nested middleware callbacks included). */
export function hasAnyDenyExit(node: ts.Node): boolean {
  if (hasLiveDenyExit(node)) return true
  let found = false
  const walk = (n: ts.Node): void => {
    if (found) return
    if (ts.isFunctionLike(n) && (n as ts.FunctionLikeDeclarationBase).body)
      found = hasLiveDenyExit((n as ts.FunctionLikeDeclarationBase).body!)
    ts.forEachChild(n, walk)
  }
  walk(node)
  return found
}
