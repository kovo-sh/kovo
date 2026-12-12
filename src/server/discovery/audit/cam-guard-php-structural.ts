/**
 * Guard-anchor verification of structural PHP principal guards (`layer: discovery`; grammar in
 * `php-structural-guards.ts`): an anchored `if (!<principal predicate>) { <deny> }` verifies only when it dominates its
 * entrypoint scope, its receiver is session-traced (or a free predicate whose in-repo body reads the session), its
 * predicate reads literal arguments only (else `entity_binding_guard`), its consequent exits (natively, or through calls
 * whose every in-repo declaration always exits), and its enclosing request-parameter dispatch branches are selected
 * by the probed operation key's query (else `operation_unbound`). The role is the predicate member itself as an OPAQUE
 * token (`isAdministrator` -> `isadministrator`): a member name is never mapped onto a role vocabulary.
 *
 * Else-arm guards: `if (!<predicate>) { header('Location: ...'); } else { <protected body> }` denies without exiting
 * when (1) the `if` has exactly one plain braced `else` arm (no `elseif` chain), (2) its braced consequent issues an
 * HTTP redirect / deny status at its own top level (`header('Location: ...')`, `header('HTTP/1.1 403 ...')`) natively
 * or through a call whose every in-repo declaration does so at its body's top level, and (3) nothing operative follows
 * the `if` / `else` in its entrypoint scope: the next sibling statement (trailing declarations skipped) is a bare
 * leave (`break` / `continue` / `exit` / `die` / call-free `return`), or there is none and the guard sits in no dispatch
 * branch (it ends its file or function scope). A sibling statement after the `if` / `else`, or falling out of a dispatch
 * branch, runs for the denied principal too: the guard is `vacuous_guard`.
 */
import type { RepoPolicyContext } from './cam-guard-polyglot-linkage.ts'
import { opaqueRole } from './cam-guard-role-operands.ts'
import {
  phpBodyAlwaysExits,
  phpBodyReadsSession,
  phpDispatchAt,
  phpDispatchServes,
  phpGuardAtLine,
  phpSessionTraced,
  phpSessionVars,
  phpStructureOf,
  type PhpPrincipalGuard,
  type PhpStructure,
} from './php-structural-guards.ts'

export interface PhpStructuralHit {
  readonly roles: readonly string[]
  readonly line: number
  readonly pattern: string
  readonly symbol: string
  readonly crossFile: boolean
}

export type PhpStructuralOutcome =
  | { readonly kind: 'hits'; readonly hits: readonly PhpStructuralHit[] }
  | {
      readonly kind: 'rejected'
      readonly reason:
        | 'entity_binding_guard'
        | 'vacuous_guard'
        | 'no_role_guard_ast'
        | 'operation_unbound'
    }
  /** No structural principal guard heads the anchor line: the shared polyglot path decides. */
  | { readonly kind: 'not_structural' }

export interface PhpAnchorCtx {
  readonly policy: RepoPolicyContext
  readonly relPath: string
  readonly source: string
  readonly line: number
  readonly operationKey: string
}

const PHP_EXT_RE = /\.php$/i
const FUNCTION_HEAD_RE = /\bfunction\s+&?(\w+)\s*\(/

export const isPhpSource = (relPath: string): boolean => PHP_EXT_RE.test(relPath)

/** In-repo PHP declarations of function / method `name`, read through the run's policy index. */
function phpDeclarations(
  policy: RepoPolicyContext,
  name: string,
): { readonly source: string; readonly line: number }[] {
  return policy.declarationsOf(name).flatMap(d => {
    const ls = PHP_EXT_RE.test(d.file) ? policy.linesOf(d.file) : null
    return ls && FUNCTION_HEAD_RE.exec(ls[d.line - 1] ?? '')?.[1] === name
      ? [{ source: ls.join('\n'), line: d.line }]
      : []
  })
}

/** True when the guard's consequent always exits: natively, or via calls whose every in-repo declaration exits. */
function guardDenies(policy: RepoPolicyContext, g: PhpPrincipalGuard): boolean {
  switch (g.deny.kind) {
    case 'native':
      return true
    case 'none':
      return false
    case 'calls':
      return g.deny.callees.some(name => {
        const decls = phpDeclarations(policy, name)
        return decls.length > 0 && decls.every(d => phpBodyAlwaysExits(d.source, d.line))
      })
  }
}

type Placed = PhpStructure['placed'][number]
type Masked = PhpStructure['masked']

/** Offset of the bracket closing the one at `open` in masked code (strings and comments already blanked), else -1. */
function closeAt(code: string, open: number): number {
  let depth = 0
  for (let i = open; i < code.length; i += 1) {
    if ('([{'.includes(code[i]!)) depth += 1
    else if (')]}'.includes(code[i]!) && (depth -= 1) === 0) return i
  }
  return -1
}

const lineStart = (code: string, line: number): number =>
  code
    .split('\n')
    .slice(0, line - 1)
    .join('\n').length + (line > 1 ? 1 : 0)
const nextCode = (code: string, i: number): number => code.slice(i).search(/\S/) + i
const REDIRECT_HEADER_Y = /\\?header\s*\(\s*(['"])/y
const REDIRECT_VALUE_RE = /^\s*(?:Location\s*:|HTTP\/[\d.]+\s+(?:30[1278]|40[13])\b)/i
const LEAVE_STMT_RE =
  /^(?:(?:break|continue)\b[^;]*|(?:exit|die)\b(?:\s*\([^()]*\))?|return\b[^();]*);?$/
const DECL_HEAD_RE = /^(?:(?:abstract|final|readonly)\s+)*(?:function|class|interface|trait|enum)\b/

/** True when a statement at `depth` inside `[from, to)` is a literal redirect / deny-status `header(...)` call. */
function redirectsIn(
  m: Masked,
  placed: readonly Placed[],
  from: number,
  to: number,
  depth: number,
) {
  return placed.some(p => {
    if (p.span[0] < from || p.span[1] > to || p.frames.length !== depth) return false
    REDIRECT_HEADER_Y.lastIndex = p.span[0]
    const h = REDIRECT_HEADER_Y.exec(m.code)
    const lit = h ? m.lits.get(p.span[0] + h[0].length - 1) : undefined
    return lit !== undefined && REDIRECT_VALUE_RE.test(lit)
  })
}

/** True when the body declared at `line` of `source` redirects at its top level. */
function bodyRedirects(source: string, line: number): boolean {
  const s = phpStructureOf(source)
  const open = s.masked.code.indexOf('{', lineStart(s.masked.code, line))
  const close = open < 0 ? -1 : closeAt(s.masked.code, open)
  return close >= 0 && redirectsIn(s.masked, s.placed, open, close, 0)
}

/** True when the guard protects its body through its `else` arm and its consequent redirects (see module doc). */
function elseArmGuards(policy: RepoPolicyContext, s: PhpStructure, g: PhpPrincipalGuard): boolean {
  const { code } = s.masked
  const head = (p: Placed): { readonly condClose: number } | null => {
    const open = /^if\s*\(/.exec(code.slice(p.span[0], p.span[1]))
      ? code.indexOf('(', p.span[0])
      : -1
    const condClose = open < 0 ? -1 : closeAt(code, open)
    const text = code
      .slice(p.span[0], condClose + 1)
      .replace(/\s+/g, ' ')
      .trim()
    return condClose >= 0 && text === g.text ? { condClose } : null
  }
  const at = lineStart(code, g.line)
  const eol = code.indexOf('\n', at) < 0 ? code.length : code.indexOf('\n', at)
  const ifStmt = s.placed.find(p => p.span[0] >= at && p.span[0] <= eol && head(p))
  const condClose = ifStmt ? head(ifStmt)!.condClose : -1
  if (!ifStmt || condClose < 0) return false
  const thenOpen = nextCode(code, condClose + 1)
  const thenClose = code[thenOpen] === '{' ? closeAt(code, thenOpen) : -1
  const elseAt = thenClose < 0 ? -1 : nextCode(code, thenClose + 1)
  if (elseAt < 0 || !/^else\s*\{/.test(code.slice(elseAt))) return false
  if (closeAt(code, code.indexOf('{', elseAt)) + 1 !== ifStmt.span[1]) return false
  const depth = ifStmt.frames.length
  const redirects =
    redirectsIn(s.masked, s.placed, thenOpen, thenClose, depth + 1) ||
    (g.deny.kind === 'calls' &&
      g.deny.callees.some(name => {
        const decls = phpDeclarations(policy, name)
        return decls.length > 0 && decls.every(d => bodyRedirects(d.source, d.line))
      }))
  return redirects && nothingFollows(s, ifStmt, g.dispatch.length > 0)
}

/** True when the first operative sibling after `stmt` in its entrypoint scope is a bare leave (see module doc). */
function nothingFollows(s: PhpStructure, stmt: Placed, inDispatch: boolean): boolean {
  const { code } = s.masked
  const enclosing = s.placed
    .filter(p => p.span[0] <= stmt.span[0] && p.span[1] >= stmt.span[1] && p !== stmt)
    .sort((a, b) => a.span[1] - a.span[0] - (b.span[1] - b.span[0]))[0]
  const end = enclosing?.span[1] ?? code.length
  let skipUntil = -1
  for (const p of [...s.placed].sort((a, b) => a.span[0] - b.span[0])) {
    if (p.span[0] < stmt.span[1] || p.span[1] > end || p.span[0] < skipUntil) continue
    if (p.frames.length !== stmt.frames.length) continue
    const text = code.slice(p.span[0], p.span[1]).trim()
    if (DECL_HEAD_RE.test(text)) skipUntil = p.span[1]
    else return LEAVE_STMT_RE.test(text)
  }
  return !inDispatch
}

/** True when the predicate reads the session principal (see module doc). */
function principalTraced(ctx: PhpAnchorCtx, s: PhpStructure, g: PhpPrincipalGuard): boolean {
  const readFile = (rel: string): string | null => ctx.policy.linesOf(rel)?.join('\n') ?? null
  if (g.receiver !== null) return phpSessionTraced(g.receiver, ctx.relPath, s, readFile)
  const decls = phpDeclarations(ctx.policy, g.member)
  const vars = phpSessionVars(ctx.relPath, s, readFile)
  return decls.length === 1 && phpBodyReadsSession(decls[0]!.source, decls[0]!.line, vars)
}

/** Structural PHP principal guard verification of one anchor (see module doc). */
export function phpStructuralAnchorHits(ctx: PhpAnchorCtx): PhpStructuralOutcome {
  const s = phpStructureOf(ctx.source)
  const g = phpGuardAtLine(s, ctx.line)
  if (!g) return { kind: 'not_structural' }
  if (!g.literalArgs) return { kind: 'rejected', reason: 'entity_binding_guard' }
  if (!guardDenies(ctx.policy, g) && !elseArmGuards(ctx.policy, s, g))
    return { kind: 'rejected', reason: 'vacuous_guard' }
  if (!g.dominates || !principalTraced(ctx, s, g))
    return { kind: 'rejected', reason: 'no_role_guard_ast' }
  if (!phpDispatchServes(g.dispatch, ctx.operationKey))
    return { kind: 'rejected', reason: 'operation_unbound' }
  const role = opaqueRole(g.member)
  if (role === undefined) return { kind: 'rejected', reason: 'no_role_guard_ast' }
  const hit = {
    roles: [role],
    line: g.line,
    pattern: g.text,
    symbol: g.receiver ?? g.member,
    crossFile: false,
  }
  return { kind: 'hits', hits: [hit] }
}

/**
 * True when a polyglot guard at `line` of a PHP source sits in no request-parameter dispatch branch the probed
 * operation key does not select (a `mode=delete` guard never binds `mode=save`).
 */
export function phpGuardLineServes(source: string, line: number, operationKey: string): boolean {
  return phpDispatchServes(phpDispatchAt(phpStructureOf(source), line), operationKey)
}
