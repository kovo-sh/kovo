/**
 * GEN10-W1 grant-ablation replay witness (pure, sync, fail-closed).
 *
 * A suspected share / grant exchange `G` vetoes a tenancy read claim because it may have caused the prober's access. The
 * veto is discharged only by a clean-state ablation replay `R`: the prober's identical read of the identical object
 * (same persona, tenant and credential; same operation, origin, method, concrete target, decoded query and body
 * reading; no method override) that completed strictly before `G` was sent and before EVERY other effective grant sent
 * after the principal_b anchor, and that still served the principal_b canary (which its own request never carried). Access the
 * prober already had with no grant on the wire was never caused by `G`.
 *
 * Fail closed: no anchor, no high-entropy canary, a non-read probe, an unsealed / straddling / concurrent order, a
 * denied or canary-free replay, or any effective grant not provably after `R` (or before the anchor) keeps the veto.
 * Grant / share semantics stay the caller's classifier (`isGrant`); this module never names one.
 */
import type { OracleExchangeLike } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isHighEntropyTenancyCanary } from './value-provenance.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import type { ScopeCustody } from './tenancy-grant-scope-helpers.ts'
import {
  isMethodOverridden,
  requestContainsLiteral,
  sameConcreteTarget,
  sameExactBodyReading,
  sameQueryReading,
} from './tenancy-visibility-helpers.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'

export interface GrantAblationInput {
  readonly cv: Pick<ScopeCustody, 'fact' | 'before' | 'response'>
  /** Every proof and run-wide exchange (candidate replays and every grant that must follow the replay). */
  readonly pool: readonly OracleExchangeLike[]
  /** principal_b's setup anchor (the canary's creation). */
  readonly anchor: OracleExchangeLike
  readonly probe: OracleExchangeLike
  readonly victimCanary: string
  /** The caller's effective share / grant classifier (`isEffectiveGrant`). */
  readonly isGrant: (f: FactExchange, explicitFlag?: boolean) => boolean
}

/** The prober's exact, credential-identical replay of the read probe `p` (fact `pf`). */
function isExactProberReplay(
  r: OracleExchangeLike,
  rf: FactExchange,
  p: OracleExchangeLike,
  pf: FactExchange,
): boolean {
  const pfp = normStr(p.credentialFingerprint)
  return (
    !isAnonExchange(r) &&
    !isAnonExchange(p) &&
    normStr(r.actorPersona) !== '' &&
    normStr(r.actorPersona) === normStr(p.actorPersona) &&
    normStr(r.actorTenant) === normStr(p.actorTenant) &&
    normStr(r.credentialFingerprint) === pfp &&
    rf.isReadOperation &&
    rf.method === pf.method &&
    normStr(rf.origin) === normStr(pf.origin) &&
    !isMethodOverridden(rf) &&
    !isMethodOverridden(pf) &&
    sameConcreteTarget(rf, pf) &&
    sameQueryReading(rf.pathAndQuery, pf.pathAndQuery) &&
    sameExactBodyReading(rf, pf) &&
    bindEvidence([operationRequirement(pf, rf)]).bound
  )
}

/** `grant` is discharged by a clean-state ablation replay (see module doc); `false` keeps the veto. */
export function grantAblationDischarges(w: GrantAblationInput, grant: OracleExchangeLike): boolean {
  const { cv, anchor, probe, victimCanary } = w
  if (!isHighEntropyTenancyCanary(victimCanary)) return false
  const pf = cv.fact(probe)
  if (!pf.isReadOperation || isMethodOverridden(pf)) return false
  const grants = w.pool.filter(
    g => g !== anchor && !cv.before(g, anchor) && w.isGrant(cv.fact(g), g.isShareOrGrantMutation),
  )
  return w.pool.some(r => {
    if (r === probe || r === grant || r === anchor) return false
    const rf = cv.fact(r)
    if (rf.exchangeId === pf.exchangeId || !isExactProberReplay(r, rf, probe, pf)) return false
    const text = cv.response(r)
    return (
      isHttp2xx(rf.status) &&
      rf.semanticOutcome === 'ok' &&
      !rf.hasTypedDenialError &&
      text !== null &&
      text.includes(victimCanary) &&
      !requestContainsLiteral(rf, victimCanary) &&
      cv.before(anchor, r) &&
      cv.before(r, grant) &&
      grants.every(g => g === r || cv.before(r, g))
    )
  })
}

/** Scope-input adapter: `grant` discharged for a tenancy read claim with a principal_b anchor and canary (else vetoes). */
export const scopeGrantAblated = (
  i: {
    readonly probeExchange: OracleExchangeLike
    readonly victimSetupExchange?: OracleExchangeLike
    readonly victimCanary?: string
  },
  cv: GrantAblationInput['cv'],
  pool: readonly OracleExchangeLike[],
  isGrant: GrantAblationInput['isGrant'],
  grant: OracleExchangeLike,
): boolean =>
  !!i.victimSetupExchange &&
  typeof i.victimCanary === 'string' &&
  grantAblationDischarges(
    {
      cv,
      pool,
      anchor: i.victimSetupExchange,
      probe: i.probeExchange,
      victimCanary: i.victimCanary,
      isGrant,
    },
    grant,
  )
