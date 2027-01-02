/**
 * The run's persona privilege order off the live role-denial ledger (`settlementPersonaOrder`, `ledgerWitnessesOf`), and
 * `kovo-run --premise '<METHOD> <path>' --as <persona>` (`layer: verify`): a read-only, zero-send query of what the host
 * already recorded about one operation. No premise ever binds from it: an allow the persona was never refused proves no
 * role boundary on the wire, so the answer names `effect_policy_open` (the Tier 2 review argues it from the source), and
 * only a canonical wire refusal confirms (`projector/wire-rbac-input.ts`).
 * The query takes no lease, gates nothing, mints nothing and never reaches the kernel.
 */
import {
  createPersonaRankPort,
  declaredPersonaRole,
  isDenialWitness,
} from '../../core/auth/persona-rank.ts'
import type { PersonaRankPort } from '../../core/auth/persona-rank.ts'
import type {
  RbacPremiseQuery,
  RbacPremiseQueryResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import { isRoleDenialWitness, type LiveRoleDenialWitness } from '../inline/role-denial-witness.ts'
import type { ProveRoleWitnessPort, ProveRoleWitnesses } from './prove-host-ports.ts'
import type { ProveRbacSettlementDeps } from './choreography/families/rbac.choreography.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { uncoveredNote } from '../../core/scope/uncovered-origins.ts'

/** The settlement inputs the query reads: run-scoped seams only (no send, liveness, anon-control or round seam). */
export type RbacPremiseQueryDeps = Pick<
  ProveRbacSettlementDeps,
  'personas' | 'personaInfoOf' | 'roleWitnesses' | 'onCounter'
>

/** Why no source guard anchor binds: the static source guard (AST) verifier is retired. */
const GUARD_VERIFIER_RETIRED = 'static_guard_verifier_retired'

/** The host's in-scope origins a query target resolves against (a relative path binds to `targetOrigin`). */
export interface RbacPremiseQueryScope {
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
  /** `ProveHostCore.uncoveredOrigins`: only the text of a refusal reads them. */
  readonly uncoveredOrigins: ReadonlySet<string>
}

/** A bound ledger's host-recorded witnesses; null when no live ledger backs this host (never a silent `[]` ledger). */
export function ledgerWitnessesOf(
  port: ProveRoleWitnessPort,
  filter: Parameters<ProveRoleWitnesses>[0],
): readonly LiveRoleDenialWitness[] | null {
  switch (port.kind) {
    case 'bound':
      return port.witnesses(filter)
    case 'unavailable':
      return null
    default:
      return assertNever(port, 'ProveRoleWitnessPort')
  }
}

/**
 * The settlement's persona privilege order: declared roles + the live ledger's ROLE plane (declared roles alone without
 * one). A `visibility_not_found` witness (ownership 404) never orders personas nor vetoes a real dominance pair. A round
 * on its own fork is ordered by the denials seen there; the live target's only veto.
 */
export function settlementPersonaOrder(
  deps: Pick<RbacPremiseQueryDeps, 'roleWitnesses' | 'personaInfoOf'>,
): PersonaRankPort {
  const witnesses = (ledgerWitnessesOf(deps.roleWitnesses, undefined) ?? []).filter(
    isRoleDenialWitness,
  )
  const { roleWitnesses: port } = deps
  const vetoWitnesses =
    port.kind === 'bound' ? port.vetoWitnesses(undefined).filter(isRoleDenialWitness) : []
  return createPersonaRankPort({
    witnesses,
    vetoWitnesses,
    roleOf: p => declaredPersonaRole(deps.personaInfoOf(p)),
    rawRoleOf: p => deps.personaInfoOf(p).role,
  })
}

type QueryError = Extract<RbacPremiseQueryResult, { ok: false }>

/** The query target URL within the host's scope (a repeated query key fails closed), or the error. */
function targetOf(scope: RbacPremiseQueryScope, target: string): URL | QueryError {
  const relative = target.startsWith('/') && !target.startsWith('//')
  const base = relative ? scope.targetOrigin : undefined
  const url = URL.canParse(target, base) ? new URL(target, base) : null
  if (url === null || (url.protocol !== 'http:' && url.protocol !== 'https:'))
    return {
      ok: false,
      error: 'invalid_target',
      hint: `'${target}' is neither an origin-relative /path nor an absolute http(s) URL`,
    }
  if (!scope.allowedOrigins.has(url.origin))
    return {
      ok: false,
      error: 'target_out_of_scope',
      hint:
        `${url.origin} is not an in-scope origin (${[...scope.allowedOrigins].join(', ')})` +
        uncoveredNote(url.origin, scope.uncoveredOrigins),
    }
  const keys = [...url.searchParams.keys()]
  const repeated = keys.find((k, i) => keys.indexOf(k) !== i)
  if (repeated !== undefined)
    return {
      ok: false,
      error: 'invalid_target',
      hint: `query parameter '${repeated}' repeats; name it once`,
    }
  return url
}

/** Answer one zero-send `--premise` query (module doc). Counters land under `coding_prove.premise_query.*`. */
export function queryRbacPremise(
  deps: RbacPremiseQueryDeps,
  scope: RbacPremiseQueryScope,
  query: RbacPremiseQuery,
): RbacPremiseQueryResult {
  const info = deps.personaInfoOf(query.persona)
  if (!deps.personas.some(p => p.id === info.id)) {
    const known = deps.personas.map(p => p.id).join(', ')
    return {
      ok: false,
      error: 'unknown_persona',
      hint: `--as ${query.persona} is not a configured persona (${known})`,
    }
  }
  const url = targetOf(scope, query.target)
  if ('ok' in url) return url
  const { tenant } = info
  const { origin } = url
  const witnesses = tenant ? ledgerWitnessesOf(deps.roleWitnesses, { origin, tenant }) : null
  deps.onCounter('coding_prove.premise_query.binds.none')
  return {
    ok: true,
    kind: 'operation',
    probe: {
      method: query.method.toUpperCase(),
      origin,
      path: `${url.pathname}${url.search}`,
      persona: info.id,
      tenant,
      role: info.role,
    },
    roleLedger: deps.roleWitnesses.kind === 'bound' ? 'bound' : 'unavailable',
    denialWitnessCount: (witnesses ?? []).filter(isDenialWitness).length,
    unresolved: EFFECT_POLICY_OPEN,
    namedAnchor: { status: 'not_named' },
    autoGuard: { status: 'unavailable', reason: GUARD_VERIFIER_RETIRED },
    binds: null,
  }
}
