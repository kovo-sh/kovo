/**
 * Rust structural guard facts read from the polyglot syntax IR (advisory policy model; host-verified elsewhere). Two
 * shapes, both IR-only (comments and string literals carry no IR, and a closure's `if` guards the closure, never the
 * handler around it, because the caller hands over the handler-level `if` statements only):
 *   - an early-exit predicate: `if !<place>.<member>(<const args>) { <always exits> }` (`if !user.is_server_owner() {
 *     return Err(..) }`), or its positive twin denying in `else` (`if user.admin { Ok(()) } else { Err(..) }`); its roles
 *     come from the member name and the constant arguments, never from a value read;
 *   - a role `match`: arms that fall through grant, an arm that always exits denies, and every granting arm's pattern
 *     is an all-privileged allow set (`Role::Admin | Role::Owner => {}`, `_ => return Err(..)`, see `allowSetRoles`);
 *     a wildcard / binding grant, or one arm granting a non-privileged role (`Role::Member => {}`), fails closed.
 * An arm exits when it `return`s or propagates an error with Rust's call-form early return `Err(..)?` (`?` on the `Err`
 * variant always returns it, see `exits`); `?` on any other value (`audit(&user)?`, `Ok(())?`) may fall through. An arm
 * whose final expression is an unterminated `Err(..)` exits too when its `if` is the function's tail expression (the
 * arm's value IS the returned `Result`, see `tailIfs`); `Err(..);`, a `let r = if ..` value or a block / `match` closed
 * by `;` discards it and proves nothing.
 * A handler's own `?`-propagated helper call (`is_admin(&view)?;`, `check_mod(&ctx).await?;`) is an unconditional call
 * statement: the shared callee resolver (`policy-callee-guards.ts`) credits it only with the helper's IR-verified guard
 * read here, so an ordinary `load_record(id).await?;` helper (no denying guard) never credits a role.
 * Role words resolve through the extractor's shared role vocabulary (`tools`); this module adds none.
 */
import { alwaysExits } from '../syntax/flow.ts'
import type { Expr, Stmt } from '../syntax/polyglot-ir.ts'
import type { Guard } from './policy-model-types.ts'
import { allowSetRoles } from './policy-role-sets.ts'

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

const never = (): boolean => false // no terminal-call vocabulary: only `return` / `Err(..)?` forms prove an exit

/** `Err(..)?` as a statement: `?` on the prelude `Err` variant always propagates it (Rust's call-form `return Err(..)`). */
const propagatesErr = (s: Stmt): boolean =>
  s.kind === 'expr' &&
  s.expr.kind === 'unary' &&
  s.expr.op === '?' &&
  s.expr.operand.kind === 'call' &&
  s.expr.operand.callee.kind === 'ident' &&
  s.expr.operand.callee.name === 'Err'

/** Control never falls through `ss`: a `return`, an `Err(..)?` propagation, or an `if` whose every arm exits. */
const exits = (ss: readonly Stmt[]): boolean =>
  alwaysExits(ss, never) ||
  ss.some(s => propagatesErr(s) || (s.kind === 'if' && exits(s.then) && exits(s.otherwise)))

/** Offset of the first character at or after `at` that is neither whitespace nor inside a comment. */
function significantAt(source: string, at: number): number {
  const past = (token: string, from: number, skip: number): number => {
    const k = source.indexOf(token, from)
    return k < 0 ? source.length : k + skip
  }
  let i = at
  while (i < source.length) {
    if (source[i]!.trim() === '') i += 1
    else if (source.startsWith('//', i)) i = past('\n', i, 0)
    else if (source.startsWith('/*', i)) i = past('*/', i + 2, 2)
    else break
  }
  return i
}
/**
 * The block-final expression ending at `end` is its function's returned value: only `}` closes follow, then the end of
 * the file or the next item. A value the closed block hands on instead fails closed: a `;` discard, a `,` / `)` / `.`
 * / `?` consumer, an `else` arm, or a further `match` arm (`Pat => ..`: its `=>` precedes any `{` / `;`). A statement
 * after a block whose value is not `()` does not type-check, so none follows here.
 */
function returnedAt(source: string, end: number): boolean {
  let i = significantAt(source, end)
  if (source[i] !== '}') return false
  do i = significantAt(source, i + 1)
  while (source[i] === '}')
  if (i >= source.length) return true
  if (';,).?'.includes(source[i]!) || source.startsWith('else', i)) return false
  const at = (token: string): number => {
    const k = source.indexOf(token, i)
    return k < 0 ? source.length : k
  }
  return at('=>') >= Math.min(at('{'), at(';'))
}

/**
 * The `if` statements whose value is their function's returned value: an outermost `if` closing the function body
 * (`returnedAt`), and the unterminated last statement of an arm of such an `if` (`else if` / lowered `match` arms).
 */
function tailIfs(source: string, ifs: readonly IfStmt[]): Set<IfStmt> {
  const parent = new Map<Stmt, IfStmt>()
  for (const p of ifs) for (const c of [...p.then, ...p.otherwise]) parent.set(c, p)
  const known = new Map<IfStmt, boolean>()
  const returned = (s: IfStmt): boolean => {
    const hit = known.get(s)
    if (hit !== undefined) return hit
    const p = parent.get(s)
    const ok =
      p === undefined
        ? returnedAt(source, s.span.endOffset)
        : (p.then.at(-1) === s || p.otherwise.at(-1) === s) &&
          source[significantAt(source, s.span.endOffset)] === '}' &&
          returned(p)
    known.set(s, ok)
    return ok
  }
  return new Set(ifs.filter(returned))
}

/** An arm's final expression is an unterminated `Err(..)` (no `;`): the arm evaluates to the `Err` variant. */
function endsInErr(source: string, ss: readonly Stmt[], armOfMatch: boolean): boolean {
  const last = ss.at(-1)
  if (last?.kind !== 'expr') return false
  const e = last.expr
  if (e.kind !== 'call' || e.callee.kind !== 'ident' || e.callee.name !== 'Err') return false
  const next = source[significantAt(source, e.span.endOffset)]
  return next === '}' || (armOfMatch && next === ',')
}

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

/**
 * `<place>.<member>` / `<place>.<member>(<const args>)`, optionally negated (`!`) -> the member, its constant-argument
 * text and the arm that runs when the predicate does NOT hold (`then` when negated, else `otherwise`).
 */
function predicate(
  source: string,
  test: Expr,
): { member: string; argText: string; denyArm: 'then' | 'otherwise' } | null {
  const negated = test.kind === 'unary' && test.op === '!'
  const e = negated ? test.operand : test
  const denyArm = negated ? 'then' : 'otherwise'
  if (e.kind === 'member' && isPlace(e.object)) return { member: e.property, argText: '', denyArm }
  if (e.kind !== 'call' || e.callee.kind !== 'member' || !isPlace(e.callee.object)) return null
  if (!e.args.every(a => !a.spread && isConstArg(source, a.value))) return null
  return {
    member: e.callee.property,
    argText: e.args.map(a => spanText(source, a.value)).join(', '),
    denyArm,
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

/**
 * Roles a lowered role `match` requires, or `[]` when some granting arm admits a non-privileged role / no arm denies;
 * `returned`: the `match` is its function's tail value, so an arm evaluating to `Err(..)` denies.
 */
function matchRoles(
  source: string,
  head: IfStmt & { readonly test: ArmTest },
  tools: RustGuardTools,
  returned: boolean,
): string[] {
  const roles: string[] = []
  let denies = false
  for (let arm: typeof head | null = head; arm !== null; arm = nextArm(arm)) {
    if (exits(arm.then) || (returned && endsInErr(source, arm.then, true))) {
      denies = true
      continue
    }
    const named = allowSetRoles(spanText(source, arm.test.right), tools)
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
  const elseIfs = new Set<Stmt>(ifs.flatMap(s => (s.otherwise.length === 1 ? s.otherwise : [])))
  const tail = tailIfs(source, ifs)
  for (const s of ifs) {
    const test = s.test
    if (isArmTest(test)) {
      if (chained.has(s)) continue
      const roles = matchRoles(source, { ...s, test }, tools, tail.has(s))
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
    const pred = predicate(source, test)
    // The positive twin only heads its own `if`: an `else if` arm runs after an earlier arm that may grant.
    if (pred === null || (pred.denyArm === 'otherwise' && elseIfs.has(s))) continue
    const deny = s[pred.denyArm]
    if (!exits(deny) && !(tail.has(s) && endsInErr(source, deny, false))) continue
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
