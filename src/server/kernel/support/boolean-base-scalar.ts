/**
 * Fail-closed scalar base guard for boolean predicate pairs (clean-twin `query_differential` FP class): the
 * baseline is a data literal, never a query-DSL clause a search endpoint evaluates by design. Every style
 * rejects comparison/grouping/comment/negation syntax, symbolic connectives, and whitespace-joined word
 * connectives or field-scoped terms, and a whole-value SQL truth/null literal (a complete predicate on its own, e.g.
 * a `WHERE (<value>)` slot); `numeric` (unquoted) needs a number or bare identifier (ORDER BY column).
 */
export type BooleanBaseStyle = 'numeric' | 'single_quote' | 'double_quote'

const UNQUOTED_BASE_RE = /^(?:-?\d+(?:\.\d+)?|[a-z_][\w.]*)$/i
const CLAUSE_OPERATOR_RE = /[=<>();![\]{}]|&&|\|\||--|\/\*/
const CLAUSE_CONNECTIVE_RE =
  /(?:^|\s)(?:(?:where|select|from|and|or|not|in|like|order\s+by)(?:\s|$)|[+-]?[a-z_][\w.]*:\S)/i
// @syntactic-regex: ISO SQL <truth value> / NULL grammar tokens, each a complete standalone boolean predicate
const SQL_TRUTH_LITERALS: ReadonlySet<string> = new Set(['true', 'false', 'unknown', 'null'])

/** Query-DSL clause reject code (any style), else null; a whole-value SQL truth/null literal is a clause. */
export function booleanBaseClauseRejection(baseValue: string): string | null {
  const base = baseValue.trim()
  if (SQL_TRUTH_LITERALS.has(base.toLowerCase())) return 'boolean_base_query_clause'
  return CLAUSE_OPERATOR_RE.test(base) || (/\s/.test(base) && CLAUSE_CONNECTIVE_RE.test(base))
    ? 'boolean_base_query_clause'
    : null
}

/** Reject code unless `baseValue` is a scalar literal for `style`, else null. */
export function booleanPairBaseValueRejection(
  baseValue: string,
  style: BooleanBaseStyle,
): string | null {
  if (style === 'numeric' && !UNQUOTED_BASE_RE.test(baseValue.trim()))
    return 'boolean_base_not_numeric_literal'
  return booleanBaseClauseRejection(baseValue)
}
