/**
 * `kovo.mint('mathChallenge', { template })` operand slots (`layer: verify`): expression languages that have no infix
 * `*` (helper / filter / prefix-call syntax) pass the WHOLE expression as a template carrying exactly one `{a}` and
 * one `{b}` slot. The host still mints both operands and owns `expected` (`a * b`, or `a + b` for a `+` challenge); it
 * only substitutes its own operands into the caller's syntax, so the `compute_expr` kernel adjudicates the same
 * `(expr, factors, operator, expected)` custody.
 */
import type { HostMintedExpressionChallenge } from '../../core/receipts/receipt-records.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const MATH_TEMPLATE_SLOTS = ['{a}', '{b}'] as const

/** The arithmetic a host challenge asks for: a product (the default) or a sum. */
export type MathChallengeOperator = HostMintedExpressionChallenge['operator']

export const MATH_TEMPLATE_USAGE =
  'kovo.mint("mathChallenge", { template?: string; openDelim?: string; closeDelim?: string; ' +
  'operator?: "*" | "+"; mode? }): ' +
  '`template` is the whole expression with exactly one host operand slot `{a}` and one `{b}` ' +
  '(e.g. a helper call over both slots); it replaces openDelim/closeDelim; ' +
  '`operator` is the arithmetic the target runs on them (default "*"; "+" when its syntax only adds)'

/** The host-rendered expression shape: `template === null` keeps the default infix `${openDelim}a*b${closeDelim}`. */
export interface MathExprShape {
  readonly template: string | null
  readonly openDelim: string
  readonly closeDelim: string
}

const misuse = (why: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.mint("mathChallenge"): ${why}`, MATH_TEMPLATE_USAGE)

/** Validated `template` mint option (`null` when absent); a malformed template fails closed as sandbox misuse. */
export function mathTemplateOptOf(
  mintOpts: Readonly<Record<string, unknown>> | undefined,
): string | null {
  if (mintOpts?.template === undefined) return null
  const template = mintOpts.template
  if (typeof template !== 'string') throw misuse('opts.template must be a string')
  const bad = MATH_TEMPLATE_SLOTS.filter(slot => template.split(slot).length !== 2)
  if (bad.length > 0)
    throw misuse(
      `opts.template must contain each operand slot exactly once (bad: ${bad.join(', ')})`,
    )
  if (mintOpts.openDelim !== undefined || mintOpts.closeDelim !== undefined)
    throw misuse('opts.template is the whole expression; drop openDelim / closeDelim')
  return template
}

/** Validated `operator` mint option (`'*'` when absent); any other value fails closed as sandbox misuse. */
export function mathOperatorOptOf(
  mintOpts: Readonly<Record<string, unknown>> | undefined,
): MathChallengeOperator {
  const operator = mintOpts?.operator
  if (operator === undefined) return '*'
  if (operator === '*' || operator === '+') return operator
  throw misuse('opts.operator must be "*" or "+"')
}

/** The host-stamped challenge operands and operator a rendered expression carries. */
interface MathExprOperands {
  readonly operandA: number
  readonly operandB: number
  readonly operator: MathChallengeOperator
}

/** Substitute the host-minted operands into `shape` (template slots, else the default delimited infix operator). */
export function renderMathExpr(shape: MathExprShape, c: MathExprOperands): string {
  const [a, b] = [String(c.operandA), String(c.operandB)]
  if (shape.template === null) return `${shape.openDelim}${a}${c.operator}${b}${shape.closeDelim}`
  return shape.template.replace('{a}', () => a).replace('{b}', () => b)
}
