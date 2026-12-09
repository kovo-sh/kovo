/**
 * Syntactic passthrough middleware (pure TS AST, no name tables): the body calls its `next` parameter, never throws,
 * carries no `401` / `403` literal, and every own `return` hands back the `next()` result or ends with an explicit
 * non-auth error status (`c.json(e, 429)`). Shared by the sink entry index's guard-chain identity checks.
 */
import ts from 'typescript'

const DENY_STATUS: ReadonlySet<string> = new Set(['401', '403'])

const isFnLike = (n: ts.Node): boolean =>
  ts.isFunctionDeclaration(n) ||
  ts.isFunctionExpression(n) ||
  ts.isArrowFunction(n) ||
  ts.isMethodDeclaration(n)

export function isPassthroughMiddlewareFn(fn: ts.FunctionLikeDeclaration): boolean {
  if (!fn.body) return false
  const p1 = fn.parameters[1]
  const next = p1 && ts.isIdentifier(p1.name) ? p1.name.text : 'next'
  const isNext = (e: ts.Expression | undefined, status = false): boolean => {
    let x = e
    while (x && (ts.isAwaitExpression(x) || ts.isParenthesizedExpression(x))) x = x.expression
    if (!x || !ts.isCallExpression(x)) return false
    if (ts.isIdentifier(x.expression) && x.expression.text === next) return true
    return (
      status &&
      x.arguments.some(a => ts.isNumericLiteral(a) && Number(a.text) >= 400 && Number(a.text) < 600)
    )
  }
  let calls = false
  let denies = false
  const visit = (n: ts.Node, own: boolean): void => {
    if (denies) return
    if (ts.isThrowStatement(n) || (ts.isNumericLiteral(n) && DENY_STATUS.has(n.text))) denies = true
    else if (own && ts.isReturnStatement(n) && !isNext(n.expression, true)) denies = true
    else if (ts.isCallExpression(n) && isNext(n)) calls = true
    ts.forEachChild(n, c => visit(c, own && !isFnLike(c)))
  }
  if (ts.isBlock(fn.body)) visit(fn.body, true)
  else if (!isNext(fn.body)) visit(fn.body, false)
  else calls = true
  return calls && !denies
}
