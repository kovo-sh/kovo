/**
 * Guard-anchor verification of structural PHP principal guards (`layer: discovery`; grammar in
 * `php-structural-guards.ts`): an anchored `if (!<principal predicate>) { <deny> }` verifies only when it dominates its
 * entrypoint scope, its receiver is session-traced (or a free predicate whose in-repo body reads the session), its
 * predicate reads literal arguments only (else `entity_binding_guard`), its consequent exits (natively, or through calls
 * whose every in-repo declaration always exits), and its enclosing request-parameter dispatch branches are selected
 * by the probed operation key's query (else `operation_unbound`). The role is the one the predicate's name attests
 * through the extractor's role ladder, else the predicate member itself as an OPAQUE capability token.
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
  /** Roles a predicate member name attests on the extractor's role ladder (`isAdministrator` -> `admin`). */
  readonly rolesOf: (member: string) => readonly string[]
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
  if (!guardDenies(ctx.policy, g)) return { kind: 'rejected', reason: 'vacuous_guard' }
  if (!g.dominates || !principalTraced(ctx, s, g))
    return { kind: 'rejected', reason: 'no_role_guard_ast' }
  if (!phpDispatchServes(g.dispatch, ctx.operationKey))
    return { kind: 'rejected', reason: 'operation_unbound' }
  const attested = ctx.rolesOf(g.member)
  const opaque = opaqueRole(g.member)
  const roles = attested.length > 0 ? attested : opaque === undefined ? [] : [opaque]
  if (roles.length === 0) return { kind: 'rejected', reason: 'no_role_guard_ast' }
  const hit = {
    roles,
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
