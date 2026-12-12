/**
 * Rust structural guard facts read from the polyglot syntax IR (advisory policy model; host-verified elsewhere). Two
 * shapes, both IR-only (comments and string literals carry no IR, and a closure's `if` guards the closure, never the
 * handler around it, because the caller hands over the handler-level `if` statements only):
 *   - an early-exit predicate: `if !<place>.<member>(<const args>) { <always exits> }` (`if !user.is_server_owner() {
 *     return Err(..) }`); its roles come from the member name and the constant arguments, never from a value read;
 *   - a role `match`: arms that fall through grant, an arm that always exits denies, and every granting arm's pattern
 *     names a role (`Role::Admin | Role::Owner => {}`, `_ => return Err(..)`); a wildcard / binding grant fails closed.
 * Role words resolve through the extractor's shared role vocabulary (`tools`); this module adds none.
 */
import { alwaysExits } from '../syntax/flow.ts'
import type { Expr, Stmt } from '../syntax/polyglot-ir.ts'
import type { Guard } from './policy-model-types.ts'

type IfStmt = Extract<Stmt, { kind: 'if' }>
type ArmTest = Extract<Expr, { kind: 'binary' }> & {
  readonly right: Extract<Expr, { kind: 'opaque' }>
}

/** The extractor's role vocabulary (`policy-model-extractor.ts`): role words from names, literal lists and tiers. */
export interface RustGuardTools {
  readonly rolesInName: (name: string) => string[]
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
}

/** IR guards whose keyword (`if` / `match`) heads the live line at `line`; a masked (dead) line reads none. */
export type RustGuardsAt = (text: string, line: number) => Guard[]

interface Site {
  readonly col: number
  readonly keyword: 'if' | 'match'
  readonly kind: 'role_call' | 'role_comparison'
  readonly roles: readonly string[]
  readonly action: string | null
}

const never = (): boolean => false // no terminal-call vocabulary: only `return` forms prove an exit
const spanText = (source: string, e: Expr): string =>
  source.slice(e.span.startOffset, e.span.endOffset)

/** A runtime place: a binding (`user`, `self`) or a field read off one (`ctx.session.user`). */
const isPlace = (e: Expr): boolean =>
  e.kind === 'ident' || (e.kind === 'member' && isPlace(e.object))

/** A compile-time constant argument: a literal, or a `::` path (`Role::Admin`), optionally borrowed (`&Role::Admin`). */
function isConstArg(source: string, e: Expr): boolean {
  if (e.kind === 'string' || e.kind === 'number' || e.kind === 'bool') return true
  if (e.kind === 'unary' && e.op === '&') return isConstArg(source, e.operand)
  if (e.kind !== 'member') return false
  const access = source.slice(e.object.span.endOffset, e.span.endOffset).trimStart()
  return access.startsWith('::') && (e.object.kind === 'ident' || isConstArg(source, e.object))
}

/** `!<place>.<member>` / `!<place>.<member>(<const args>)` -> the member and its constant-argument text. */
function negatedPredicate(source: string, test: Expr): { member: string; argText: string } | null {
  if (test.kind !== 'unary' || test.op !== '!') return null
  const e = test.operand
  if (e.kind === 'member' && isPlace(e.object)) return { member: e.property, argText: '' }
  if (e.kind !== 'call' || e.callee.kind !== 'member' || !isPlace(e.callee.object)) return null
  if (!e.args.every(a => !a.spread && isConstArg(source, a.value))) return null
  return {
    member: e.callee.property,
    argText: e.args.map(a => spanText(source, a.value)).join(', '),
  }
}

/** A lowered `match` arm test: `subject == <opaque pattern>` (see `RUST_MATCH_DISPATCH`). */
const isArmTest = (e: Expr): e is ArmTest =>
  e.kind === 'binary' &&
  e.op === '==' &&
  e.right.kind === 'opaque' &&
  e.right.grammarType === 'match_pattern'

/** The `if` arm following `s` in the same lowered `match` (same subject node), else `null`. */
function nextArm(
  s: IfStmt & { readonly test: ArmTest },
): (IfStmt & { readonly test: ArmTest }) | null {
  const [next, ...rest] = s.otherwise
  if (next?.kind !== 'if' || rest.length > 0 || !isArmTest(next.test)) return null
  return next.test.left === s.test.left ? { ...next, test: next.test } : null
}

/** Roles a lowered role `match` requires, or `[]` when some granting arm names none / no arm denies. */
function matchRoles(
  source: string,
  head: IfStmt & { readonly test: ArmTest },
  tools: RustGuardTools,
): string[] {
  const roles: string[] = []
  let denies = false
  for (let arm: typeof head | null = head; arm !== null; arm = nextArm(arm)) {
    if (alwaysExits(arm.then, never)) {
      denies = true
      continue
    }
    const named = tools.rolesInArgs(spanText(source, arm.test.right))
    if (named.length === 0) return []
    roles.push(...named)
  }
  return denies ? roles : []
}

/**
 * Rust IR guard sites of one parsed `.rs` file (its decoded `source`) from its handler-level `if` statements (lowered `match` chains included);
 * `null` when the file has none, so the caller keeps its line grammar host unchanged.
 */
export function rustIrGuards(
  source: string,
  ifs: readonly IfStmt[],
  tools: RustGuardTools,
): RustGuardsAt | null {
  const sites = new Map<number, Site[]>()
  const add = (s: IfStmt, site: Site): void => {
    const line = s.span.startLine
    sites.set(line, [...(sites.get(line) ?? []), site])
  }
  // Arms after the first of a lowered `match`: only the chain head carries the match guard.
  const chained = new Set<Stmt>(ifs.flatMap(s => (isArmTest(s.test) ? s.otherwise : [])))
  for (const s of ifs) {
    const test = s.test
    if (isArmTest(test)) {
      if (chained.has(s)) continue
      const roles = matchRoles(source, { ...s, test }, tools)
      if (roles.length > 0)
        add(s, {
          col: s.span.startCol,
          keyword: 'match',
          kind: 'role_comparison',
          roles,
          action: null,
        })
      continue
    }
    const pred = negatedPredicate(source, test)
    if (pred === null || !alwaysExits(s.then, never)) continue
    const roles = tools.privRoles([
      ...tools.rolesInName(pred.member),
      ...tools.rolesInArgs(pred.argText),
    ])
    if (roles.length > 0)
      add(s, { col: s.span.startCol, keyword: 'if', kind: 'role_call', roles, action: pred.member })
  }
  if (sites.size === 0) return null
  return (text, line) =>
    (sites.get(line) ?? [])
      .filter(g => text.startsWith(g.keyword, g.col - 1))
      .map(g => ({
        kind: g.kind,
        roles: [...new Set(g.roles)],
        line,
        text: text.trim(),
        ...(g.action === null ? {} : { action: g.action }),
      }))
}
