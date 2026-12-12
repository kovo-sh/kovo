/**
 * TENANCY-VISIBILITY-WIRE-CONTROL (R3-05 kernel, pure, fail-closed): the round's own PRE-probe wire controls decide
 * whether the victim anchor was private BEFORE any lexical visibility read. A lexical anchor audience value is refuted
 * (returned as strippable `pk` pairs for `isShareOrGrantFact`) only when, on the probe's exact concrete target and
 * strictly inside `(anchor, probe)`:
 *  - a credential-free anonymous control got a typed auth denial (`401/403`): the object was not public, AND
 *  - the attacker itself (probe persona + tenant, the probe's exact credentials) got `403` / not-found on a request that
 *    differs from the probe only in non-credential, non-volatile headers or body: the object was not readable to the
 *    attacker on its own request plane (anon denial alone cannot rule out an authenticated-wide audience; B10a),
 *  - both controls bind to the probe's decoded operation (`bindEvidence`, C-BIND-2) and to the probed object itself
 *    (`sameConcreteObject`, BH90: a body-addressed control must send the probe's exact body),
 * no control is method-overridden (a write-verb denial is no read witness), every non-owner exchange on that target is
 * a denial / not-found, no named-tenant (victim, attacker, or third) mutation may have committed
 * between the latest such controls and the probe, and the anchor never names the attacker. Only enum audience values under
 * affirmative ('pos') visibility keys are refutable; booleans, public-ish tokens, share/grant keys, explicit share
 * mutations, and share path segments keep the lexical veto (0 FP).
 */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isAuthDenied, isNotFoundOutcome } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { pk } from './tenancy-server-defaults.ts'
import {
  boundedContains,
  canonicalBodyText,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  isNamedTenant,
  isShareOrGrantFact,
  normStr,
  oracleFactId,
  safeSerialize,
  sameConcreteObject,
  sameConcreteTarget,
  stableJson,
  wireRefutableVisibilityPair,
  type OracleExchangeLike,
} from './tenancy-visibility.ts'

export interface AnchorWireControlQuery {
  readonly graph: EvidenceFactGraph
  readonly pool: readonly OracleExchangeLike[]
  readonly anchor: FactExchange
  readonly probe: FactExchange
  readonly victimTenant: string
  readonly victimPersona: string
  /** BH90: probed object id (`null` = no wire attestation); a body-addressed control binds by the probe's exact body. */
  readonly victimId: string | null
}

const cred = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
const isAnonFact = (f: FactExchange): boolean => !isNamedTenant(normStr(f.tenant))
const latestSeq = (fs: readonly FactExchange[]): number => Math.max(...fs.map(f => f.seq))

/** Enum audience pairs refuted by pre-probe wire denials, or `null` (no attestation: the lexical veto decides). */
export function wireDeniedVisibilityPairs(q: AnchorWireControlQuery): ReadonlySet<string> | null {
  const { anchor, probe } = q
  const vt = normStr(q.victimTenant),
    vp = normStr(q.victimPersona),
    at = normStr(probe.tenant),
    ap = normStr(probe.actorPersona)
  const vid = q.victimId
  if (!vid || !isNamedTenant(vt) || !isNamedTenant(at) || !ap || ap === vp || cred(probe) === '[]')
    return null
  const seen = new Set<string>(),
    facts: FactExchange[] = []
  for (const x of q.pool) {
    const f = q.graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === probe.exchangeId || seen.has(f.exchangeId)) continue
    seen.add(f.exchangeId)
    facts.push(f)
  }
  const onTarget = facts.filter(f => f.seq > anchor.seq && sameConcreteTarget(f, probe))
  // C-BIND-2: each pre-probe control must be the probe's decoded operation, not merely the same path. R3-05 review: a
  // method-override control witnesses a write verb, whose denial says nothing about the object's read audience. BH90: a
  // control must address the probed object itself; a body-addressed denial for another id says nothing about its audience.
  const pre = onTarget.filter(
    f =>
      f.seq < probe.seq &&
      !isMethodOverridden(f) &&
      sameConcreteObject(f, probe, [vid]) &&
      bindEvidence([operationRequirement(probe, f)]).bound,
  )
  const anonDenied = pre.filter(f => isAnonFact(f) && cred(f) === '[]' && isAuthDenied(f))
  const selfDenied = pre.filter(
    f =>
      !isAnonFact(f) &&
      normStr(f.tenant) === at &&
      normStr(f.actorPersona) === ap &&
      cred(f) === cred(probe) &&
      (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
      (!nonCredHeadersMatch(f, probe) ||
        canonicalBodyText(f.requestJson ?? f.requestBody) !==
          canonicalBodyText(probe.requestJson ?? probe.requestBody)),
  )
  if (anonDenied.length === 0 || selfDenied.length === 0) return null
  // Every non-owner exchange on the target (before or after the probe) must be a denial / not-found.
  if (onTarget.some(f => normStr(f.actorPersona) !== vp && !isDeniedOrNotFoundFact(f))) return null
  // A named-tenant mutation after the controls (the victim publishing / sharing, or the attacker moving its own
  // membership / context: R3-05 review) may have changed what the probe may read.
  const from = Math.min(latestSeq(anonDenied), latestSeq(selfDenied))
  if (
    facts.some(
      f =>
        f.seq > from &&
        f.seq < probe.seq &&
        !f.isReadOperation &&
        mutationMayHaveCommitted(f) &&
        isNamedTenant(normStr(f.tenant)),
    )
  )
    return null
  const anchorText = safeSerialize([
    anchor.pathAndQuery,
    anchor.requestHeaders,
    anchor.requestBody,
    anchor.requestJson,
    anchor.responseJson,
  ]).toLowerCase()
  if ([at, ap].some(s => boundedContains(anchorText, s))) return null
  const out = new Set<string>()
  const walk = (n: unknown, d: number): void => {
    if (d > 8 || !n || typeof n !== 'object') return
    for (const [k, v] of Object.entries(n)) {
      if (!Array.isArray(n) && wireRefutableVisibilityPair(k, v)) out.add(pk(k, v))
      else walk(v, d + 1)
    }
  }
  walk(anchor.requestJson, 0)
  walk(anchor.responseJson, 0)
  return out.size > 0 ? out : null
}

/** Anchor publicness veto: wire-refuted pairs (when `wireOn`) join the C26 `team` strip, then the lexical scan decides. */
export function anchorPublicOrShared(
  q: AnchorWireControlQuery & { readonly canary: string },
  wireOn: boolean,
  team: ReadonlySet<string> | null,
  peer: boolean,
  isShareOrGrantMutation: boolean | undefined,
): boolean {
  const wire = wireOn ? wireDeniedVisibilityPairs(q) : null
  const refuted = wire ? new Set([...(team ?? []), ...wire]) : team
  const scope = peer ? [] : [q.victimTenant]
  return isShareOrGrantFact(
    q.anchor,
    isShareOrGrantMutation,
    true,
    q.victimId,
    refuted,
    q.canary,
    scope,
  )
}
