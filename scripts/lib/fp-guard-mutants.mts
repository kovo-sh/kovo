/**
 * Deterministic single-site mutants of an FP-guard module, for the `scripts/mutate-fp-guards.mts` runner. Pure text and
 * AST in, splice descriptors out: this module never touches the filesystem.
 *
 * Operators (sites come from syntax alone, never from identifier names):
 *   - `equality-invert`      `a === b` <-> `a !== b` (and `==` <-> `!=`)
 *   - `if-negate`            `if (cond)` -> `if (!(cond))`
 *   - `drop-guard-return`    a `return …` directly under an `if` is dropped, so control falls through past the guard
 *   - `negation-flip`        `!x` -> `!!x`, and a bare `x` in a boolean position -> `!(x)`
 *   - `connector-flip`       `&&` <-> `||`
 *   - `relational-boundary`  `<` <-> `<=`, `>` <-> `>=`
 *   - `status-boundary`      an HTTP-status-range literal (100-599) in a comparison moves by one; next to `<`, `<=`, `>`
 *                            or `>=` it moves in the direction `relational-boundary` does not already cover
 *   - `predicate-quantifier` `.some(…)` <-> `.every(…)`
 *   - `null-guard-drop`      a null / undefined comparison joined by `&&` / `||` becomes that connector's neutral
 *                            element (`true && rest`, `false || rest`). It survives when no test feeds the guard a
 *                            null: the fail-open class `xs.some(x => x !== null && !x.ok)`, which skips unreadable `x`.
 */
import ts from 'typescript-v6'

/** A module of `export … from` statements only: importing it is importing the modules behind it. */
export function isReExportFacade(file: string, source: string): boolean {
  const { statements } = ts.createSourceFile(file, source, ts.ScriptTarget.Latest)
  return (
    statements.length > 0 &&
    statements.every(s => ts.isExportDeclaration(s) && s.moduleSpecifier !== undefined)
  )
}

export const OPERATORS = [
  'equality-invert',
  'if-negate',
  'drop-guard-return',
  'negation-flip',
  'connector-flip',
  'relational-boundary',
  'status-boundary',
  'predicate-quantifier',
  'null-guard-drop',
] as const
export type Operator = (typeof OPERATORS)[number]

export interface Mutant {
  readonly id: string
  readonly file: string
  readonly line: number
  readonly column: number
  readonly operator: Operator
  readonly start: number
  readonly end: number
  readonly original: string
  readonly replacement: string
}

const K = ts.SyntaxKind

const INVERTED_EQUALITY: ReadonlyMap<ts.SyntaxKind, string> = new Map([
  [K.EqualsEqualsEqualsToken, '!=='],
  [K.ExclamationEqualsEqualsToken, '==='],
  [K.EqualsEqualsToken, '!='],
  [K.ExclamationEqualsToken, '=='],
])
const FLIPPED_CONNECTOR: ReadonlyMap<ts.SyntaxKind, string> = new Map([
  [K.AmpersandAmpersandToken, '||'],
  [K.BarBarToken, '&&'],
])
const FLIPPED_BOUNDARY: ReadonlyMap<ts.SyntaxKind, string> = new Map([
  [K.LessThanToken, '<='],
  [K.LessThanEqualsToken, '<'],
  [K.GreaterThanToken, '>='],
  [K.GreaterThanEqualsToken, '>'],
])
const FLIPPED_QUANTIFIER: ReadonlyMap<string, string> = new Map([
  ['some', 'every'],
  ['every', 'some'],
])
const PREDICATE_METHODS: ReadonlySet<string> = new Set(['some', 'every', 'filter', 'find'])

/** A `return` that is an `if` branch itself or a statement of an `if` branch block (a guard clause). */
function isGuardReturn(node: ts.ReturnStatement): boolean {
  const parent = node.parent
  if (ts.isIfStatement(parent)) return true
  return ts.isBlock(parent) && ts.isIfStatement(parent.parent)
}

const isNegation = (node: ts.Node): node is ts.PrefixUnaryExpression =>
  ts.isPrefixUnaryExpression(node) && node.operator === K.ExclamationToken

const isNullish = (node: ts.Expression): boolean =>
  node.kind === K.NullKeyword || (ts.isIdentifier(node) && node.text === 'undefined')

/** The array method a call invokes (`xs.some(…)`, `xs?.some(…)`), or null. */
const methodName = (call: ts.CallExpression): ts.MemberName | null =>
  ts.isPropertyAccessExpression(call.expression) ? call.expression.name : null

/** A bare value read as a boolean: a ternary condition, a `&&` / `||` operand, or an array predicate's arrow body. */
function isBareBoolean(node: ts.Node): node is ts.Expression {
  const bare =
    (ts.isIdentifier(node) && !isNullish(node)) ||
    ts.isPropertyAccessExpression(node) ||
    ts.isElementAccessExpression(node) ||
    ts.isCallExpression(node)
  if (!bare) return false
  const parent = node.parent
  if (ts.isConditionalExpression(parent)) return parent.condition === node
  if (ts.isBinaryExpression(parent)) return FLIPPED_CONNECTOR.has(parent.operatorToken.kind)
  if (!ts.isArrowFunction(parent) || parent.body !== node) return false
  const call = parent.parent
  return (
    ts.isCallExpression(call) &&
    call.arguments[0] === parent &&
    PREDICATE_METHODS.has(methodName(call)?.text ?? '')
  )
}

/** The moved status literal, or null when `literal` is not an HTTP-status-range operand of comparison `cmp`. */
function movedStatus(cmp: ts.BinaryExpression, literal: ts.Expression): string | null {
  if (!ts.isNumericLiteral(literal)) return null
  const n = Number(literal.text)
  if (!Number.isInteger(n) || n < 100 || n > 599) return null
  const op = cmp.operatorToken.kind
  if (INVERTED_EQUALITY.has(op)) return String(n + 1)
  const literalOnRight = cmp.right === literal
  switch (op) {
    case K.LessThanToken: // `s < N` (N-1) / `N < s` (N+1)
    case K.GreaterThanEqualsToken: // `s >= N` (N-1) / `N >= s` (N+1)
      return String(literalOnRight ? n - 1 : n + 1)
    case K.GreaterThanToken:
    case K.LessThanEqualsToken:
      return String(literalOnRight ? n + 1 : n - 1)
    default:
      return null
  }
}

export function generateMutants(rel: string, text: string): Mutant[] {
  const kind = rel.endsWith('.tsx') ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, kind)
  const out: Mutant[] = []
  const add = (operator: Operator, node: ts.Node, replacement: string): void => {
    const start = node.getStart(sf)
    const end = node.getEnd()
    const pos = sf.getLineAndCharacterOfPosition(start)
    const [line, column] = [pos.line + 1, pos.character + 1]
    out.push({
      id: `${rel}:${line}:${column}:${operator}`,
      file: rel,
      line,
      column,
      operator,
      start,
      end,
      original: text.slice(start, end),
      replacement,
    })
  }
  const visitBinary = (node: ts.BinaryExpression): void => {
    const op = node.operatorToken
    const inverted = INVERTED_EQUALITY.get(op.kind)
    if (inverted !== undefined) add('equality-invert', op, inverted)
    const boundary = FLIPPED_BOUNDARY.get(op.kind)
    if (boundary !== undefined) add('relational-boundary', op, boundary)
    for (const side of [node.left, node.right]) {
      const moved = movedStatus(node, side)
      if (moved !== null) add('status-boundary', side, moved)
    }
    const connector = FLIPPED_CONNECTOR.get(op.kind)
    if (connector !== undefined) add('connector-flip', op, connector)
    const joined = node.parent
    if (
      inverted !== undefined &&
      (isNullish(node.left) || isNullish(node.right)) &&
      ts.isBinaryExpression(joined) &&
      FLIPPED_CONNECTOR.has(joined.operatorToken.kind)
    )
      add(
        'null-guard-drop',
        node,
        joined.operatorToken.kind === K.AmpersandAmpersandToken ? 'true' : 'false',
      )
  }
  const visit = (node: ts.Node): void => {
    if (ts.isBinaryExpression(node)) visitBinary(node)
    else if (ts.isIfStatement(node))
      add('if-negate', node.expression, `!(${node.expression.getText(sf)})`)
    else if (ts.isReturnStatement(node) && isGuardReturn(node)) add('drop-guard-return', node, '{}')
    else if (isNegation(node)) {
      // `if (!x)` is already `if-negate`'s site, and the inner `!` of `!!x` is the outer one's.
      if (!ts.isIfStatement(node.parent) && !isNegation(node.parent))
        add('negation-flip', node, `!${node.getText(sf)}`)
    } else if (ts.isCallExpression(node)) {
      const name = methodName(node)
      const flipped = name === null ? undefined : FLIPPED_QUANTIFIER.get(name.text)
      if (name !== null && flipped !== undefined) add('predicate-quantifier', name, flipped)
    }
    if (isBareBoolean(node)) add('negation-flip', node, `!(${node.getText(sf)})`)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out.sort(
    (a, b) => a.start - b.start || OPERATORS.indexOf(a.operator) - OPERATORS.indexOf(b.operator),
  )
}

export const applyMutant = (text: string, m: Mutant): string =>
  text.slice(0, m.start) + m.replacement + text.slice(m.end)

/** The mutant as a unified-diff hunk over the whole source lines it touches. */
export function mutantDiff(text: string, m: Mutant): string {
  const from = text.lastIndexOf('\n', m.start - 1) + 1
  const newline = text.indexOf('\n', m.end)
  const to = newline === -1 ? text.length : newline
  const before = text.slice(from, to).split('\n')
  const after = (text.slice(from, m.start) + m.replacement + text.slice(m.end, to)).split('\n')
  return [
    `@@ -${m.line},${before.length} +${m.line},${after.length} @@`,
    ...before.map(l => `-${l}`),
    ...after.map(l => `+${l}`),
  ].join('\n')
}
