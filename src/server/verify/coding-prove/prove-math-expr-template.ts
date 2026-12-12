/**
 * `kovo.mint('mathChallenge', { template })` operand slots (`layer: verify`): expression languages that have no infix
 * `*` (helper / filter / prefix-call syntax) pass the WHOLE expression as a template carrying exactly one `{a}` and
 * one `{b}` slot. The host still mints both factors and owns `expected = a * b`; it only substitutes its own operands
 * into the caller's syntax, so the `compute_expr` kernel adjudicates the same `(expr, factors, expected)` custody.
 */
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const MATH_TEMPLATE_SLOTS = ['{a}', '{b}'] as const

export const MATH_TEMPLATE_USAGE =
  'kovo.mint("mathChallenge", { template?: string; openDelim?: string; closeDelim?: string; mode? }): ' +
  '`template` is the whole expression with exactly one host operand slot `{a}` and one `{b}` ' +
  '(e.g. a helper call over both slots); it replaces openDelim/closeDelim'

/** The host-rendered expression shape: `template === null` keeps the default `${openDelim}a*b${closeDelim}`. */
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

/** Substitute the host-minted operands into `shape` (template slots, else the default delimited infix product). */
export function renderMathExpr(shape: MathExprShape, a: number, b: number): string {
  if (shape.template === null) return `${shape.openDelim}${a}*${b}${shape.closeDelim}`
  return shape.template.replace('{a}', () => String(a)).replace('{b}', () => String(b))
}
