/**
 * The option-shape check of the `--prove` preflight (`layer: verify`): reads the inline options of a `kovo.control` /
 * `kovo.probe` call off the script AST and judges them with the block's own check (`prove-block-option-shape.ts`), so a
 * malformed witness or readback arm costs no fork checkout. Only literals and inline functions are read: a variable, a
 * call, a spread or a computed key proves nothing here and stays the block's own run-time check.
 */
import type ts from 'typescript-v6'
import { blockOptionProblemOf, UNREAD_VALUE } from './prove-block-option-shape.ts'
import { compiler } from './ts-compiler.ts'

/** Stands for any function the script wrote inline: the shape check reads only that it is one. */
const INLINE_FUNCTION = (): void => {}

/** The own keys and values of an object literal, or `null` when a spread or a computed key hides some. */
function literalFieldsOf(
  literal: ts.ObjectLiteralExpression,
): ReadonlyMap<string, unknown> | null {
  const ts = compiler()
  const fields = new Map<string, unknown>()
  for (const p of literal.properties) {
    const { name } = p
    if (name === undefined || !(ts.isIdentifier(name) || ts.isStringLiteralLike(name))) return null
    const value = ts.isPropertyAssignment(p)
      ? literalValueOf(p.initializer)
      : ts.isMethodDeclaration(p)
        ? INLINE_FUNCTION
        : UNREAD_VALUE
    fields.set(name.text, value)
  }
  return fields
}

/** The value `e` always has, or `UNREAD_VALUE`. */
function literalValueOf(e: ts.Expression): unknown {
  const ts = compiler()
  if (ts.isParenthesizedExpression(e) || ts.isAsExpression(e) || ts.isSatisfiesExpression(e))
    return literalValueOf(e.expression)
  if (ts.isStringLiteralLike(e)) return e.text
  if (ts.isNumericLiteral(e)) return Number(e.text)
  if (ts.isArrowFunction(e) || ts.isFunctionExpression(e)) return INLINE_FUNCTION
  if (ts.isArrayLiteralExpression(e)) return e.elements.map(() => UNREAD_VALUE)
  if (ts.isObjectLiteralExpression(e)) {
    const fields = literalFieldsOf(e)
    return fields === null ? UNREAD_VALUE : Object.fromEntries(fields)
  }
  switch (e.kind) {
    case ts.SyntaxKind.NullKeyword:
      return null
    case ts.SyntaxKind.TrueKeyword:
      return true
    case ts.SyntaxKind.FalseKeyword:
      return false
    default:
      return UNREAD_VALUE
  }
}

/** The options argument: after the function, which a named control's slot string precedes. */
function optionsArgumentOf(
  block: 'control' | 'probe',
  args: readonly ts.Expression[],
): ts.Expression | undefined {
  const ts = compiler()
  if (args.some(a => ts.isSpreadElement(a))) return undefined
  const [first] = args
  if (block === 'probe') return args[1]
  if (first === undefined) return undefined
  if (ts.isStringLiteralLike(first)) return args[2]
  return literalValueOf(first) === INLINE_FUNCTION ? args[1] : undefined
}

/** Why the block always refuses the options `call` spells inline, or `null`. */
export function blockOptionErrorOf(
  block: 'control' | 'probe',
  call: ts.CallExpression,
): string | null {
  const options = optionsArgumentOf(block, call.arguments)
  if (options === undefined || !compiler().isObjectLiteralExpression(options)) return null
  const fields = [...(literalFieldsOf(options) ?? [])]
  const read = Object.fromEntries(fields.filter(([, value]) => value !== UNREAD_VALUE))
  const problem = blockOptionProblemOf(block, read)
  return problem === null ? null : `kovo.${block}: ${problem}`
}
