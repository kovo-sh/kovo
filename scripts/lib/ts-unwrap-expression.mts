/**
 * The one expression-unwrap primitive for every `scripts/**` AST gate (QA bug hunt f3b5be6b6).
 *
 * TypeScript has five wrappers that erase to their operand at runtime: `(x)`, `x as T`, `x satisfies T`, `x!` and
 * `<T>x`. A gate that peels only some of them lets a banned callee or initializer through behind the others
 * (`(Date.now as any)()` was caught, `Date.now!()` / `(<any>Date.now)()` were not). Gates import these helpers
 * instead of writing a private unwrap loop; `scripts/check-no-private-ts-unwrap.mts` fails closed on a new one.
 * The TypeScript 7 (`typescript/ast`) twin lives in `./ts-unwrap-native-expression.mts`, so the many
 * `typescript-v6` gates spawned per merge-train ticket never load a second TypeScript package.
 */
import ts from 'typescript-v6'

/** A wrapper that erases to its `.expression` at runtime. */
export type TransparentExpressionWrapper =
  | ts.ParenthesizedExpression
  | ts.AsExpression
  | ts.SatisfiesExpression
  | ts.NonNullExpression
  | ts.TypeAssertion

export function isTransparentExpressionWrapper(
  node: ts.Node,
): node is TransparentExpressionWrapper {
  return (
    ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isSatisfiesExpression(node) ||
    ts.isNonNullExpression(node) ||
    ts.isTypeAssertionExpression(node)
  )
}

/**
 * Peels wrappers until `keep(wrapper)` holds and returns that wrapper (or the first non-wrapper). For gates whose
 * verdict reads one wrapper itself, e.g. a cast's target type; every other wrapper around it is still peeled.
 */
export function unwrapExpressionUntil(
  node: ts.Expression,
  keep: (wrapper: TransparentExpressionWrapper) => boolean,
): ts.Expression {
  let cur = node
  while (isTransparentExpressionWrapper(cur) && !keep(cur)) cur = cur.expression
  return cur
}

/** `x` of `(x)`, `x as T`, `x satisfies T`, `x!`, `<T>x`, nested in any order. */
export function unwrapExpression(node: ts.Expression): ts.Expression {
  return unwrapExpressionUntil(node, () => false)
}

/** Peels grouping parentheses only: for syntax-shape comparisons where a type wrapper is itself a difference. */
export function unwrapParentheses(node: ts.Expression): ts.Expression {
  return unwrapExpressionUntil(node, wrapper => !ts.isParenthesizedExpression(wrapper))
}
