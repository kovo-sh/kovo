/**
 * Structural single-role deny verification of one polyglot definition body (`layer: discovery`; consumers
 * `cam-guard-polyglot-linkage.ts` and the syntax-IR parameter binder `cam-guard-param-bound-ir.ts`): each guard line of
 * a definition (extracted policy rules, or the IR-bound parameter checks) must be a single-role check with a live deny
 * exit or the predicate's own returned value, with no earlier non-denying exit (`bypassedBefore`) and no literal grant.
 */
import { isPrivilegedRole } from '../../core/auth/persona-rank.ts'
import {
  blockLines,
  chainOf,
  CONDITIONAL_HEAD_RE,
  CONNECTIVE_RE,
  declLineOf,
  declView,
  DENY_ONLY_RE,
  EXIT_RE,
  isDenyExit,
  isPositiveConjunctiveGrant,
  LITERAL_GRANT_RE,
  LITERAL_SET_RE,
  logicalLine,
  MODIFIER_RE,
  stripStrings,
  wordsOf,
} from './cam-guard-polyglot-grammar.ts'
import type { PolicyRule } from './policy-model-extractor.ts'
import type { Expr, Stmt } from '../syntax/polyglot-ir.ts'

const LANGUAGE_BY_EXT: Readonly<Record<string, PolicyRule['language']>> = {
  py: 'python',
  rb: 'ruby',
  go: 'go',
  php: 'php',
  rs: 'rust',
}
/** `Err(..)`: the prelude `Result` error variant (Rust grammar, never vocabulary). */
const isErr = (e: Expr | null): boolean =>
  e?.kind === 'call' && e.callee.kind === 'ident' && e.callee.name === 'Err'
const isTry = (e: Expr): e is Extract<Expr, { kind: 'unary' }> => e.kind === 'unary' && e.op === '?'
/** A statement that always propagates an `Err(..)`: `return Err(..)` or the call-form early return `Err(..)?`. */
const returnsErr = (s: Stmt): boolean =>
  s.kind === 'return' ? isErr(s.value) : s.kind === 'expr' && isTry(s.expr) && isErr(s.expr.operand)

/**
 * Rust denies by value, never by throw: an asserting callee denies its caller only when its top-level check at `line`
 * (never one inside a returned closure) is an `if` whose mismatch arm ends in `return Err(..)` / `Err(..)?` after
 * plain call statements only, AND the call site propagates that `Result` with `?` (`site`: the call line's IR
 * expressions). A discarded `Result` (`let _ = check(..)`, `check(..);`) or a `return Ok(..)` mismatch arm lets the
 * caller continue, so it fails closed.
 */
export function rustAssertionDenies(
  callee: readonly Stmt[],
  line: number,
  site: readonly Expr[],
  call: Expr,
): boolean {
  const check = callee.find(s => s.span.startLine === line)
  const arm = check?.kind === 'if' && check.otherwise.length === 0 ? check.then : []
  const last = arm.at(-1)
  const plain = arm.slice(0, -1).every(s => s.kind === 'expr' && !isTry(s.expr))
  return !!last && returnsErr(last) && plain && site.some(e => isTry(e) && e.operand === call)
}

type RustMatchArm = Extract<Stmt, { kind: 'if' }> & {
  readonly test: Extract<Expr, { kind: 'binary' }> & {
    readonly right: Extract<Expr, { kind: 'opaque' }>
  }
}

function isRustMatchArm(stmt: Stmt): stmt is RustMatchArm {
  if (stmt.kind !== 'if') return false
  const { test } = stmt
  return (
    test.kind === 'binary' &&
    test.op === '==' &&
    test.right.kind === 'opaque' &&
    test.right.grammarType === 'match_pattern'
  )
}

// @syntactic-regex: A qualified Rust path naming a unit variant, with its final identifier captured.
const RUST_VARIANT = /^(?:[A-Za-z_]\w*\s*::\s*)+([A-Za-z_]\w*)$/

type RustRoleMatch =
  | { readonly kind: 'other' }
  | { readonly kind: 'rejected' }
  | { readonly kind: 'verified'; readonly subject: Expr; readonly deny: Stmt }

/** Check an if-chain lowered from Rust `match`: empty privileged-variant arms and a final wildcard returning Err. */
export function checkRustRoleMatch(stmt: Stmt, source: string, role: string): RustRoleMatch {
  if (!isRustMatchArm(stmt)) return { kind: 'other' }
  const rejected = { kind: 'rejected' } as const
  const subject = stmt.test.left
  if (subject.kind !== 'member' || chainOf(subject.object) === null) return rejected
  const access = source.slice(subject.object.span.endOffset, subject.span.endOffset).trimStart()
  if (!access.startsWith('.')) return rejected

  let admitsRole = false
  let arm = stmt
  for (;;) {
    const { startOffset, endOffset } = arm.test.right.span
    const pattern = source.slice(startOffset, endOffset).trim()
    if (pattern === '_') {
      const [deny] = arm.then
      return arm.otherwise.length === 0 &&
        arm.then.length === 1 &&
        deny &&
        returnsErr(deny) &&
        admitsRole
        ? { kind: 'verified', subject, deny }
        : rejected
    }
    const [next] = arm.otherwise
    if (arm.then.length !== 0 || arm.otherwise.length !== 1 || !next || !isRustMatchArm(next))
      return rejected
    if (next.test.left !== subject) return rejected
    for (const alternative of pattern.split('|')) {
      const variant = RUST_VARIANT.exec(alternative.trim())?.[1]?.toLowerCase()
      if (variant === undefined || !isPrivilegedRole(variant)) return rejected
      admitsRole ||= variant === role
    }
    arm = next
  }
}

/** A Ruby predicate / bang method name without its `?` / `!` suffix. */
export const bareName = (s: string): string =>
  s.endsWith('?') || s.endsWith('!') ? s.slice(0, -1) : s
/** The policy language of a file's extension (`undefined`: no parameter-bound language). */
export const languageOf = (file: string): PolicyRule['language'] | undefined =>
  file.includes('.') ? LANGUAGE_BY_EXT[file.slice(file.lastIndexOf('.') + 1)] : undefined

export type DefinitionCheck =
  | { readonly kind: 'verified'; readonly roles: readonly string[]; readonly line: number }
  | {
      readonly kind: 'rejected'
      readonly reason: 'unreadable' | 'name_only' | 'disjunctive' | 'no_deny_exit'
    }

/** The guard lines a definition body is verified against: extracted rules, or parameter-bound role checks. */
export interface DefinitionGuards {
  readonly symbol: string
  readonly rules: readonly Pick<PolicyRule, 'line' | 'role' | 'language'>[]
}

/** A block-closing line (`end`, `}`): no statement runs after the predicate's value. */
const closesBlock = (t: string): boolean => t.startsWith('end') || t.startsWith('}')

/** True when a body conditional before `guard` exits without denying (`if x { next(); return }`): it bypasses it. */
export function bypassedBefore(
  lines: readonly string[],
  body: readonly number[],
  guard: number,
): boolean {
  return body.some(ln => {
    if (ln >= guard || !CONDITIONAL_HEAD_RE.test(stripStrings((lines[ln - 1] ?? '').trim())))
      return false
    const branch = blockLines(lines, ln)
    const text = branch.map(k => stripStrings(lines[k - 1] ?? '')).join('\n')
    return !branch.includes(guard) && EXIT_RE.test(text) && !DENY_ONLY_RE.test(text)
  })
}

/**
 * Structural single-role deny verification of one definition's body (see the linkage module doc); `asserted` lines are
 * forwarding statement calls whose callee already verified as a denying assertion.
 */
export function verifyDefinition(
  def: DefinitionGuards,
  lines: readonly string[],
  admits: (role: string) => boolean = isPrivilegedRole,
  asserted: ReadonlySet<number> = new Set(),
): DefinitionCheck {
  if (def.rules.length === 0) return { kind: 'rejected', reason: 'name_only' }
  const first = Math.min(...def.rules.map(r => r.line))
  // Rust visibility (`pub fn`) is declaration grammar: the head is read through the shared Rust declaration view.
  const heads = def.rules[0]!.language === 'rust' ? declView('.rs', lines) : lines
  const decl = declLineOf(heads, def.symbol, first)
  if (decl === null) return { kind: 'rejected', reason: 'name_only' }
  const body = blockLines(lines, decl)
  const last = body.at(-1) ?? decl
  const guards = def.rules.filter(r => r.line > decl && r.line <= last)
  const roles = [...new Set(guards.map(r => r.role).filter(admits))]
  if (roles.length === 0) return { kind: 'rejected', reason: 'name_only' }
  const guardLines = new Set(guards.map(r => r.line)),
    firstGuard = Math.min(...guardLines)
  const literalGrant = body.some(
    ln => !guardLines.has(ln) && LITERAL_GRANT_RE.test(stripStrings((lines[ln - 1] ?? '').trim())),
  )
  // An earlier branch that exits without denying (`if role == "agent" { next(...); return }`) bypasses the guard.
  if (literalGrant || bypassedBefore(lines, body, firstGuard))
    return { kind: 'rejected', reason: 'disjunctive' }
  for (const ln of guardLines) {
    const expr = logicalLine(lines, ln, last)
    const bare = stripStrings(expr)
    const positiveConj = isPositiveConjunctiveGrant(bare, def.rules[0]!.language)
    if ((CONNECTIVE_RE.test(bare) && !positiveConj) || LITERAL_SET_RE.test(expr))
      return { kind: 'rejected', reason: 'disjunctive' }
    if (asserted.has(ln)) continue
    if (CONDITIONAL_HEAD_RE.test(bare)) {
      const branch = blockLines(lines, ln).map(k => lines[k - 1] ?? '')
      if (!branch.some(s => isDenyExit(stripStrings(s))))
        return { kind: 'rejected', reason: 'no_deny_exit' }
    } else if (MODIFIER_RE.test(bare)) {
      if (!isDenyExit(bare.split(MODIFIER_RE)[0] ?? ''))
        return { kind: 'rejected', reason: 'no_deny_exit' }
    } else if (
      !(bare.startsWith('return') && wordsOf(bare)[0] === 'return') &&
      body.filter(k => k > ln).some(k => !closesBlock((lines[k - 1] ?? '').trim()))
    )
      return { kind: 'rejected', reason: 'no_deny_exit' } // neither a deny branch nor the predicate's returned value
  }
  return { kind: 'verified', roles, line: Math.min(...guardLines) }
}
