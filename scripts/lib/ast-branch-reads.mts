/**
 * Branch reads shared by the absence rules: which arm of a condition holds a property, and what that arm yields.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

const UNSEEN_KINDS: ReadonlySet<string> = new Set(['unobserved', 'unrecorded'])

/** One structural rule: why `n` is a violation, or `null`. */
export type Rule = (n: ts.Node) => string | null

export function some(n: ts.Node, hit: (n: ts.Node) => boolean): boolean {
  return hit(n) || ts.forEachChild(n, c => some(c, hit) || undefined) === true
}
export const names = (n: ts.Node, id: string): boolean =>
  some(n, x => ts.isIdentifier(x) && x.text === id)

export const isNullish = (n: ts.Expression): boolean => {
  const e = unwrapExpression(n)
  return e.kind === ts.SyntaxKind.NullKeyword || (ts.isIdentifier(e) && e.text === 'undefined')
}
/** The member or variable name `e` reads (`x.requestHeaders`, `headers`). */
export function readName(e: ts.Expression): string {
  const x = unwrapExpression(e)
  if (ts.isPropertyAccessExpression(x)) return x.name.text
  return ts.isIdentifier(x) ? x.text : ''
}
export const propName = (p: ts.ObjectLiteralElementLike): string | null =>
  p.name && (ts.isIdentifier(p.name) || ts.isStringLiteral(p.name)) ? p.name.text : null

/** Whether `e` compares two operands with `===` / `==` (`true`), `!==` / `!=` (`false`), or neither (`null`). */
export function equality(
  e: ts.Expression,
): { readonly same: boolean; readonly of: ts.BinaryExpression } | null {
  if (!ts.isBinaryExpression(e)) return null
  switch (e.operatorToken.kind) {
    case ts.SyntaxKind.EqualsEqualsEqualsToken:
    case ts.SyntaxKind.EqualsEqualsToken:
      return { same: true, of: e }
    case ts.SyntaxKind.ExclamationEqualsEqualsToken:
    case ts.SyntaxKind.ExclamationEqualsToken:
      return { same: false, of: e }
    default:
      return null
  }
}
export const operands = (b: ts.BinaryExpression): readonly ts.Expression[] => [
  unwrapExpression(b.left),
  unwrapExpression(b.right),
]
const flip = (o: Outcome): Outcome => (o === 'then' ? 'else' : o === 'else' ? 'then' : null)

/** The branch of a condition on which a property holds (`null`: neither branch proves it). */
export type Outcome = 'then' | 'else' | null
/** `&&` proves its operands on the true branch, `||` disproves them on the false one. */
export function branchOf(cond: ts.Expression, leaf: (e: ts.Expression) => Outcome): Outcome {
  const e = unwrapExpression(cond)
  if (ts.isPrefixUnaryExpression(e) && e.operator === ts.SyntaxKind.ExclamationToken)
    return flip(branchOf(e.operand, leaf))
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind
    const sides = () => [branchOf(e.left, leaf), branchOf(e.right, leaf)]
    if (op === ts.SyntaxKind.AmpersandAmpersandToken)
      return sides().includes('then') ? 'then' : null
    if (op === ts.SyntaxKind.BarBarToken) return sides().includes('else') ? 'else' : null
  }
  return leaf(e)
}
/** A disjunct that alone reaches the true branch counts too: `x === null || y` still sends a null `x` there. */
export function reaches(cond: ts.Expression, leaf: (e: ts.Expression) => Outcome): Outcome {
  const e = unwrapExpression(cond)
  if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.BarBarToken)
    return reaches(e.left, leaf) === 'then' || reaches(e.right, leaf) === 'then' ? 'then' : null
  return branchOf(e, leaf)
}

/** `x === null`, `x === undefined`, `x.kind === 'unobserved'`: the branch on which the value was never seen. */
export function unseenLeaf(e: ts.Expression): Outcome {
  const eq = equality(e)
  if (eq === null) return null
  const sides = operands(eq.of)
  const unseen = sides.some(
    s => isNullish(s) || (ts.isStringLiteral(s) && UNSEEN_KINDS.has(s.text)),
  )
  return unseen ? (eq.same ? 'then' : 'else') : null
}
/** The values a statement returns directly (`return v`, or a block that is only that). */
export function returned(s: ts.Statement | undefined): readonly ts.Expression[] {
  if (s === undefined) return []
  if (ts.isReturnStatement(s)) return s.expression ? [s.expression] : []
  return ts.isBlock(s) && s.statements.length === 1 ? returned(s.statements[0]) : []
}
/** What `n` yields on the branch `pick` selects, when `n` is a ternary or an `if` (its `else` is not followed on). */
export function yields(
  n: ts.Node,
  pick: (cond: ts.Expression) => Outcome,
): readonly ts.Expression[] {
  if (ts.isConditionalExpression(n)) {
    const at = pick(n.condition)
    return at === null ? [] : [at === 'then' ? n.whenTrue : n.whenFalse]
  }
  if (!ts.isIfStatement(n)) return []
  const at = pick(n.expression)
  return at === null ? [] : returned(at === 'then' ? n.thenStatement : n.elseStatement)
}

export const isNullishFallback = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) &&
  (n.operatorToken.kind === ts.SyntaxKind.QuestionQuestionToken ||
    n.operatorToken.kind === ts.SyntaxKind.BarBarToken)

/** What a `case` runs: an empty clause falls through to the first following one that has a body. */
export const clauseBody = (n: ts.CaseClause): readonly ts.Node[] =>
  n.parent.clauses.slice(n.parent.clauses.indexOf(n)).find(c => c.statements.length > 0)
    ?.statements ?? []
export const testsArray = (n: ts.Node): boolean =>
  ts.isCallExpression(n) &&
  ts.isPropertyAccessExpression(n.expression) &&
  n.expression.name.text === 'isArray'
export const isEmptyArray = (e: ts.Expression): boolean => {
  const x = unwrapExpression(e)
  return ts.isArrayLiteralExpression(x) && x.elements.length === 0
}
/** A ternary that tests for an array and answers `[]` for anything else. */
export const nonArrayToEmpty = (n: ts.Node): n is ts.ConditionalExpression =>
  ts.isConditionalExpression(n) &&
  some(n.condition, testsArray) &&
  (isEmptyArray(n.whenTrue) || isEmptyArray(n.whenFalse))

/** A rule and the files (or directories) it judges. */
export interface ScopedRule {
  readonly id: string
  readonly roots: readonly string[]
  readonly rule: Rule
}
