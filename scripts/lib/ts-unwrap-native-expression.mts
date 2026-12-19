/**
 * The TypeScript 7 (`typescript/ast`) twin of `./ts-unwrap-expression.mts` (QA bug hunt f3b5be6b6): peels the same
 * five runtime-erased wrappers. A separate module so `typescript-v6` gates never pay the `typescript/ast` load.
 */
import {
  isAsExpression as isNativeAsExpression,
  isNonNullExpression as isNativeNonNullExpression,
  isParenthesizedExpression as isNativeParenthesizedExpression,
  isSatisfiesExpression as isNativeSatisfiesExpression,
  isTypeAssertion as isNativeTypeAssertion,
  type Expression as NativeExpression,
} from 'typescript/ast'

/** `unwrapExpression` (`./ts-unwrap-expression.mts`) over the TypeScript 7 (`typescript/ast`) node model. */
export function unwrapNativeExpression(node: NativeExpression): NativeExpression {
  let cur = node
  while (
    isNativeParenthesizedExpression(cur) ||
    isNativeAsExpression(cur) ||
    isNativeSatisfiesExpression(cur) ||
    isNativeNonNullExpression(cur) ||
    isNativeTypeAssertion(cur)
  )
    cur = cur.expression
  return cur
}
