/**
 * IR guard facts of the policy model extractor (`policy-model-extractor.ts`): structural PHP principal guards and the
 * Python inline-`if` arm grammar.
 */
import type { Expr, ParsedSyntaxFile, Stmt } from '../syntax/polyglot-ir.ts'
import { deniesOnMatch } from './policy-callee-guards.ts'
import {
  ifStatements,
  isPhpVar,
  PHP_VALUE_TESTS,
  phpLiteralArg,
  type IrGuardSite,
} from './policy-model-extractor-helpers.ts'

/**
 * The member a negated principal predicate reads (`!$cur->isAdministrator()`, `!$cur->admin`, `!$_SESSION['k']`,
 * `!accessible('k')`), when its arguments are all literal: an argument read from a value checks one entity, never a role.
 */
function phpPredicateMember(test: Expr): string | undefined {
  if (test.kind !== 'unary' || test.op !== '!') return undefined
  const e = test.operand
  if (e.kind === 'member' && isPhpVar(e.object)) return e.property
  if (e.kind === 'index' && isPhpVar(e.object) && e.index.kind === 'string')
    return /^\w+$/.test(e.index.value) ? e.index.value : undefined
  if (e.kind !== 'call' || !e.args.every(a => phpLiteralArg(a.value))) return undefined
  if (e.callee.kind === 'member' && isPhpVar(e.callee.object)) return e.callee.property
  const fn = e.callee.kind === 'ident' && !isPhpVar(e.callee) ? e.callee.name : ''
  return fn && !PHP_VALUE_TESTS.has(fn.toLowerCase()) && !fn.toLowerCase().startsWith('is_')
    ? fn
    : undefined
}
/** A consequent statement that leaves or hands off: `exit` (a value-less `throw`), `throw`, a non-`true` `return`, a call, bare `die`. */
const phpLeaves = (s: Stmt): boolean =>
  s.kind === 'throw' ||
  (s.kind === 'return' && !(s.value?.kind === 'bool' && s.value.value)) ||
  (s.kind === 'expr' &&
    (s.expr.kind === 'call'
      ? !isPhpVar(s.expr.callee)
      : s.expr.kind === 'ident' && /^(?:die|exit)$/i.test(s.expr.name)))
/** Structural PHP principal guards `if (!<predicate>) { <exit / call> }` by header line (advisory model; host-verified elsewhere). */
export function phpPrincipalGuards(sf: ParsedSyntaxFile): Map<number, IrGuardSite[]> {
  const out = new Map<number, IrGuardSite[]>()
  for (const s of ifStatements(sf, false)) {
    const member = phpPredicateMember(s.test)
    if (!member || !s.then.some(phpLeaves)) continue
    out.set(s.span.startLine, [
      ...(out.get(s.span.startLine) ?? []),
      { line: s.span.startLine, col: s.span.startCol, member },
    ])
  }
  return out
}
/** Python inline `if <cond>: <arm>` header (greedy: the arm follows the line's last `:`). */
const PY_INLINE_IF_RE = /^\s*(?:el)?if\b.*:\s*([^\s#].*)$/
/** A line with no IR (unparsed file, `Opaque` node) holding an inline `if` whose arm neither exits nor denies: fail closed. */
export const pyUnprovenInlineIf = (t: string): boolean => {
  const arm = PY_INLINE_IF_RE.exec(t)?.[1]
  return arm !== undefined && !/^(?:return|raise)\b/.test(arm) && !deniesOnMatch('', '', arm)
}
