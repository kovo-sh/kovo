/**
 * `kovo-run --premise '<METHOD> <path>' --as <persona>` (`layer: verify`): a read-only, zero-send query of the exact
 * `intra_tenant_rbac` premise cascade `settleProveIntraTenantRbac` runs (`prove-rbac-settlement.ts`), on a synthetic
 * probe view of the named operation:
 *   1. live-ledger denial witnesses (`ledgerWitnessesOf` + `resolveProbeLivePremise`),
 *   2. a named guard anchor (`--premise` names none) and host auto-resolution of a route guard never bind: the static
 *      source guard verifier is retired (`namedAnchor` is `not_named`, `autoGuard` is `unavailable`).
 * The query sends nothing: its deps type carries no `memberAlive` / `ensureAnonControl` seam, so a resolver miss that a
 * proof round would answer with one host-brokered liveness read (`missing_member_active_exchange`) is reported as is.
 * It takes no lease, gates nothing, mints nothing and never reaches the kernel; the settlement shares these helpers.
 */
import {
  createPersonaRankPort,
  declaredPersonaRole,
  isDenialWitness,
} from '../../core/auth/persona-rank.ts'
import type { PersonaRankPort, VerifiedSoftWitness } from '../../core/auth/persona-rank.ts'
import type {
  RbacPremiseQuery,
  RbacPremiseQueryResult,
  RbacPremiseSource,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../run-status.ts'
import type { LiveDynamicDenialWitness } from '../inline/live-dynamic-role-premises.ts'
import { isRoleDenialWitness } from '../inline/live-dynamic-role-premises-helpers.ts'
import { personaSoftDenial } from '../inline/live-dynamic-soft-denial-proof.ts'
import { wireKeyRecord } from '../wire-key-fold.ts'
import type {
  ProveRoleWitnessPort,
  ProveRoleWitnesses,
  SameOriginTranscript,
} from './prove-host-ports.ts'
import { resolveProbeLivePremise } from './prove-rbac-cutover-wiring.ts'
import type { ProveRbacSettlementDeps } from './prove-rbac-settlement.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** The settlement inputs the query reads: run-scoped seams only (no send, liveness, anon-control or round seam). */
export type RbacPremiseQueryDeps = Pick<
  ProveRbacSettlementDeps,
  | 'personas'
  | 'personaInfoOf'
  | 'credentialFingerprintOf'
  | 'roleWitnesses'
  | 'onCounter'
  | 'factLogSeqOf'
>

/** Why no source guard anchor binds: the static source guard (AST) verifier is retired. */
const GUARD_VERIFIER_RETIRED = 'static_guard_verifier_retired'

/**
 * The one premise route a named guard anchor points the worker at: the run's live wire-attested role-denial ledger (a
 * recorded same-tenant denial of the lower persona beside the privileged 2xx), inspected with the zero-send query.
 */
const LIVE_PREMISE_ADVICE =
  'prove the role premise on the wire instead: record the lower persona denied on the same operation beside the ' +
  "privileged persona's 2xx, then check it with kovo-run --premise '<METHOD> <path>' --as <persona>"

/** A worker-named `--guard-anchor` / `kovo.bind({ guardAnchor })` never binds: its advisory fallthrough stage + hint. */
export const RETIRED_GUARD_ANCHOR = {
  failedStage: 'guard_anchor_unavailable',
  hint: `static source guard anchors are not verified here (${GUARD_VERIFIER_RETIRED}); ${LIVE_PREMISE_ADVICE}`,
} as const

/** The host's in-scope origins a query target resolves against (a relative path binds to `targetOrigin`). */
export interface RbacPremiseQueryScope {
  readonly targetOrigin: string
  readonly allowedOrigins: ReadonlySet<string>
}

/** A bound ledger's host-recorded witnesses; null when no live ledger backs this host (never a silent `[]` ledger). */
export function ledgerWitnessesOf(
  port: ProveRoleWitnessPort,
  filter: Parameters<ProveRoleWitnesses>[0],
): {
  readonly list: readonly LiveDynamicDenialWitness[]
  readonly dispatchOrderOf: Extract<ProveRoleWitnessPort, { kind: 'bound' }>['dispatchOrderOf']
  readonly sameOriginExchanges: Extract<
    ProveRoleWitnessPort,
    { kind: 'bound' }
  >['sameOriginExchanges']
} | null {
  switch (port.kind) {
    case 'bound':
      return {
        list: port.witnesses(filter),
        dispatchOrderOf: port.dispatchOrderOf,
        sameOriginExchanges: port.sameOriginExchanges,
      }
    case 'unavailable':
      return null
    default:
      return assertNever(port, 'ProveRoleWitnessPort')
  }
}

/**
 * The settlement's persona privilege order: declared roles + the live ledger's ROLE plane (declared roles alone without
 * one). A `visibility_not_found` witness (ownership 404) never orders personas nor vetoes a real dominance pair. A
 * soft-200 ledger pair orders only once {@link verifiedSoftWitnesses} proves it; unproven it stays quarantined.
 */
export function settlementPersonaOrder(
  deps: Pick<RbacPremiseQueryDeps, 'roleWitnesses' | 'personaInfoOf'>,
): PersonaRankPort {
  const witnesses = (ledgerWitnessesOf(deps.roleWitnesses, undefined)?.list ?? []).filter(
    isRoleDenialWitness,
  )
  return createPersonaRankPort({
    witnesses,
    verifiedSoftWitnesses: verifiedSoftWitnesses(deps.roleWitnesses, witnesses),
    roleOf: p => declaredPersonaRole(deps.personaInfoOf(p)),
    rawRoleOf: p => deps.personaInfoOf(p).role,
  })
}

/**
 * DJ-SDR S2: every ledger soft-200 candidate the host proves over its origin's complete same-origin transcript
 * (`personaSoftDenial`, rank-free split predicates; both orientations, as the ledger emits each). Any candidate origin
 * whose transcript is `truncated` proves none at all (the persona order is run-wide, so one unverifiable reverse pair
 * could have vetoed any forward one: fail closed). Count and `pairs()` stay untouched: only the rank port reads these.
 */
function verifiedSoftWitnesses(
  port: ProveRoleWitnessPort,
  witnesses: readonly LiveDynamicDenialWitness[],
): readonly VerifiedSoftWitness[] {
  if (port.kind !== 'bound') return []
  // Only a soft-200 candidate is proved here (a witness `isDenialWitness` refuses for its status is never a soft one).
  const soft = witnesses.filter(w => w.softCorroboration !== undefined)
  const transcripts = new Map<string, Extract<SameOriginTranscript, { kind: 'complete' }>>()
  for (const w of soft) {
    if (transcripts.has(w.origin)) continue
    const t = port.sameOriginExchanges(w.origin)
    if (t.kind === 'truncated') return []
    transcripts.set(w.origin, t)
  }
  return soft.flatMap((w): VerifiedSoftWitness[] => {
    const t = transcripts.get(w.origin)
    const softVerified = t ? personaSoftDenial(w, t.exchanges, t.backfilled) : null
    return softVerified ? [{ ...w, softCorroboration: undefined, softVerified }] : []
  })
}

type QueryError = Extract<RbacPremiseQueryResult, { ok: false }>
const QUERY_ID = 'premise_query'
const COUNTER_ROOT = 'coding_prove.'

/** The query target URL within the host's scope + its query pairs (a repeated key fails closed), or the error. */
function targetOf(
  scope: RbacPremiseQueryScope,
  target: string,
): { readonly url: URL; readonly query: Readonly<Record<string, string>> } | QueryError {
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
      hint: `${url.origin} is not an in-scope origin (${[...scope.allowedOrigins].join(', ')})`,
    }
  // A synthetic probe carries no raw wire query: a repeated key has no single lossless value to resolve against.
  const query = wireKeyRecord<string>()
  for (const [k, v] of url.searchParams) {
    if (Object.hasOwn(query, k))
      return {
        ok: false,
        error: 'invalid_target',
        hint: `query parameter '${k}' repeats; name it once`,
      }
    query[k] = v
  }
  return { url, query }
}

/** The synthetic probe view: the named operation as a hypothetical 2xx of `persona` (never sent, never recorded). */
function syntheticProbe(
  deps: RbacPremiseQueryDeps,
  method: string,
  { url, query }: { readonly url: URL; readonly query: Readonly<Record<string, string>> },
  persona: { readonly id: string; readonly tenant: string | null; readonly role: string | null },
): RecordedProveExchange {
  const pathAndQuery = `${url.pathname}${url.search}`
  return {
    exchangeId: QUERY_ID,
    seq: 0,
    origin: url.origin,
    method,
    path: url.pathname,
    pathAndQuery,
    query,
    rawRequestUrl: url.href,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: persona.id,
    actorTenant: persona.tenant,
    actorRole: persona.role,
    credentialFingerprint: deps.credentialFingerprintOf(persona.id),
    usedHandles: [],
  }
}

/**
 * Answer one zero-send `--premise` query: run the settlement's premise cascade for `query` on a synthetic probe view
 * (read-only), naming each source's outcome; `binds` is the source the settlement would bind. Counters land under
 * `coding_prove.premise_query.*`, never in the proof-round counters.
 */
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
  const target = targetOf(scope, query.target)
  if ('ok' in target) return target
  const onCounter = (name: string, delta?: number) =>
    deps.onCounter(
      `${COUNTER_ROOT}${QUERY_ID}.${name.startsWith(COUNTER_ROOT) ? name.slice(COUNTER_ROOT.length) : name}`,
      delta,
    )
  // The synthetic probe is never recorded: it sits after every ledger witness (a real probe's fact-log order).
  const factLogSeqOf = (id: string) => (id === QUERY_ID ? null : deps.factLogSeqOf(id))
  const q = { ...deps, onCounter, factLogSeqOf }
  const probe = syntheticProbe(q, query.method.toUpperCase(), target, info)
  const tenant = probe.actorTenant
  const ledger = tenant
    ? ledgerWitnessesOf(q.roleWitnesses, { origin: probe.origin, tenant })
    : null
  let denialWitnessCount = 0
  let unresolved: string | null = null
  let live = false
  if (ledger !== null && tenant) {
    denialWitnessCount = ledger.list.filter(isDenialWitness).length
    const order = settlementPersonaOrder(q)
    const resolved = resolveProbeLivePremise(
      probe,
      [probe],
      { witnesses: ledger.list, sameOriginExchanges: ledger.sameOriginExchanges },
      tenant,
      q,
      order.outranks,
    )
    unresolved = resolved.unresolved
    live = resolved.premise !== null
  }
  const binds: RbacPremiseSource | null = live ? 'live_witness' : null
  onCounter(`binds.${binds ?? 'none'}`)
  return {
    ok: true,
    kind: 'operation',
    probe: {
      method: probe.method,
      origin: probe.origin,
      path: probe.pathAndQuery,
      persona: info.id,
      tenant,
      role: info.role,
    },
    roleLedger: q.roleWitnesses.kind === 'bound' ? 'bound' : 'unavailable',
    denialWitnessCount,
    unresolved,
    namedAnchor: { status: 'not_named' },
    autoGuard: { status: 'unavailable', reason: GUARD_VERIFIER_RETIRED },
    binds,
  }
}
