/**
 * Constant folding for guard-body liveness (language grammar only): static truthiness of literal conditions and returned
 * values, and `||` / `&&` chains folded over them. Split out of `guard-body-liveness.ts` (800-line cap); zero identifiers.
 */

import ts from 'typescript-v6'
import { unparen } from './cam-guard-control-flow.ts'

/** Static truthiness of a literal condition (`true`, `0`, `!false`, `null`, `""`), else undefined. */
export function constTruth(expr: ts.Expression): boolean | undefined {
  const e = unparen(expr)
  if (e.kind === ts.SyntaxKind.TrueKeyword) return true
  if (e.kind === ts.SyntaxKind.FalseKeyword || e.kind === ts.SyntaxKind.NullKeyword) return false
  if (ts.isIdentifier(e) && e.text === 'undefined') return false
  if (ts.isNumericLiteral(e)) return Number(e.text) !== 0
  if (ts.isStringLiteral(e) || ts.isNoSubstitutionTemplateLiteral(e)) return e.text.length > 0
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken) {
    const t = constTruth(e.operand)
    return t === undefined ? undefined : !t
  }
  return undefined
}
/** Truthiness of a returned value: a literal, or a literal wrapped in `Promise.resolve(..)` / `of(..)`. */
export function returnTruth(expr: ts.Expression): boolean | undefined {
  const lit = constTruth(expr)
  if (lit !== undefined) return lit
  const e = unparen(expr)
  if (!ts.isCallExpression(e) || e.arguments.length !== 1) return undefined
  const c = e.expression
  const wraps =
    (ts.isIdentifier(c) && c.text === 'of') ||
    (ts.isPropertyAccessExpression(c) &&
      c.name.text === 'resolve' &&
      ts.isIdentifier(c.expression) &&
      c.expression.text === 'Promise')
  return wraps ? constTruth(e.arguments[0]!) : undefined
}
export const isLogical = (e: ts.Expression, op: ts.SyntaxKind): e is ts.BinaryExpression =>
  ts.isBinaryExpression(e) && e.operatorToken.kind === op
/** Operands of a (nested) `||` / `&&` chain. */
export function boolLeaves(expr: ts.Expression): ts.Expression[] {
  const e = unparen(expr)
  return isLogical(e, ts.SyntaxKind.BarBarToken) ||
    isLogical(e, ts.SyntaxKind.AmpersandAmpersandToken)
    ? [...boolLeaves(e.left), ...boolLeaves(e.right)]
    : [e]
}
/** Constant folding over `||` / `&&`: `x || true`, `true && (y || true)`. */
export function alwaysTrue(expr: ts.Expression): boolean {
  const e = unparen(expr)
  if (isLogical(e, ts.SyntaxKind.BarBarToken)) return alwaysTrue(e.left) || alwaysTrue(e.right)
  if (isLogical(e, ts.SyntaxKind.AmpersandAmpersandToken))
    return alwaysTrue(e.left) && alwaysTrue(e.right)
  return returnTruth(e) === true
}
