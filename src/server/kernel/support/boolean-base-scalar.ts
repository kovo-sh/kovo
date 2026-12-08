/**
 * Fail-closed scalar base guard for boolean predicate pairs (clean-twin `query_differential` FP class).
 *
 * The boolean baseline must be a plain data literal, never a structured query-DSL filter clause that an
 * intentional search/filter endpoint legitimately evaluates (its baseline, tautology and contradiction
 * arms would all be documented DSL behavior). Every style rejects comparison/grouping/comment syntax and
 * whitespace-joined clause connectives; `numeric` additionally requires a finite numeric literal.
 */
export type BooleanBaseStyle = 'numeric' | 'single_quote' | 'double_quote'

const NUMERIC_BASE_RE = /^-?\d+(?:\.\d+)?$/
const CLAUSE_OPERATOR_RE = /[=<>();]|--|\/\*/
const CLAUSE_CONNECTIVE_RE = /(?:^|\s)(?:where|select|from|and|or|like|order\s+by)(?:\s|$)/i

/** Reject code when `baseValue` is a query-DSL clause (any style), else null. */
export function booleanBaseClauseRejection(baseValue: string): string | null {
  const base = baseValue.trim()
  return CLAUSE_OPERATOR_RE.test(base) || (/\s/.test(base) && CLAUSE_CONNECTIVE_RE.test(base)) ? 'boolean_base_query_clause' : null
}

/** Reject code when `baseValue` is not an admissible scalar literal for `style`, else null. */
export function booleanPairBaseValueRejection(baseValue: string, style: BooleanBaseStyle): string | null {
  if (style === 'numeric' && !NUMERIC_BASE_RE.test(baseValue.trim())) return 'boolean_base_not_numeric_literal'
  return booleanBaseClauseRejection(baseValue)
}
