/**
 * V10-W7 cross-tenant secondary-FK write oracle, Stage 3 (C95-S4 strangler split of `tenancy-secondary-fk.ts`):
 * `settleSecondaryFkControls` settles the publicness controls (anon leak / public veto), the same-operation anonymous
 * refusal control and the intervening share / mutation window, then confirms. Also the shared tenancy publicness and
 * anonymous state-refusal helpers (`hasPublicVeto`, `anyPublicVeto`, `anonStateRefusal`, `NEVER_INERT`) and the readers
 * only Stage 3 and outside callers need (`dataPayloadMayContainCanary`, `hasEmptyReqBody`, the `seq` window folds).
 */
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { foldPlacementForVeto } from '../evidence-view/seal.ts'
import { hasPublicAccessVeto, isHttp2xx, publicVetoCode } from '../fact-graph/predicates.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type {
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
} from '../fact-graph/types.ts'
import {
  anonArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
} from '../support/anon-replay-refusal.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
  TenancyCanaryMode,
} from '../support/tenancy-types.ts'
import {
  isMethodOverridden,
  sameBasePath,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
} from '../support/tenancy-window-soundness.ts'
import { foldStatus, foldTranscriptEntryOutcome } from '../support/typed-outcome.ts'
import { isAnonExchange } from '../support/tenant-identity.ts'
import { findOwnerSentCapability } from '../support/owner-sent-capability.ts'
import { citationOf } from '../support/kernel-citations.ts'
import { hostMinted } from '../support/tenancy-host-minted.ts'
import { isRefusedExchange } from '../support/canonical-refusal.ts'
import { boundarySideOf, onOwnerSide } from '../support/tenant-boundary-relation.ts'
import type { TenancyCanaryVerdict } from './tenancy-canary-primitives.ts'
import { sealFactTranscript, sealedRequestBody } from './tenancy-location-id.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  servedCustodyMayHold,
} from './tenancy-visibility.ts'
import { sealedBareGet } from '../support/bare-object-action-get.ts'
import { attachRecordsOf, objectReadbackCarries } from '../support/secondary-fk-leaf.ts'
import { stripErrorSubtrees } from '../support/tenancy-response-leaf-primitives.ts'
import { transcriptWriteHeld } from '../support/write-held.ts'
import {
  dataPayloadContainsCanary,
  emptyEvidence,
  hasUnambiguousBody,
  mediaEssence,
  rawResponseContainsCanary,
  sealedBefore,
  seqWindowPlacement,
  sequenced,
  targetsExactObject,
  type SecondaryFkStageRejected,
} from './tenancy-secondary-fk-primitives.ts'
import {
  smallIntFkResponseShown,
  type VerifiedSecondaryFkReadback,
} from './tenancy-secondary-fk-readback.ts'

/** A held public veto: `public_route_or_anon_canary_leak` for a sighting, else the reason no sighting was decided. */
interface HeldPublicVeto {
  readonly code: 'public_route_or_anon_canary_leak' | AbsentRefusalUndecidableReason
  readonly reason: string
}
const publicSighting = (reason: string): HeldPublicVeto => ({
  code: 'public_route_or_anon_canary_leak',
  reason,
})
export function hasPublicVeto(
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  allAnon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  victimCanary: string,
  victimId: string,
  stateRefused: AnonRefused,
): HeldPublicVeto | null {
  const seen = new Set<string>(),
    inert = new Set<string>()
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (seen.has(ak)) continue
    seen.add(ak)
    const af = graph.exchangesById.get(ak)
    if (!af) continue
    if (mode !== 'read' && stateRefused(anon, af)) {
      inert.add(af.exchangeId)
      continue
    }
    if (mode === 'read' && isHttp2xx(af.status) && rawResponseContainsCanary(anon, victimCanary))
      return publicSighting(`anon 2xx ${anon.exchangeId} leaked canary`)
    if (
      mode !== 'read' &&
      isHttp2xx(af.status) &&
      af.semanticOutcome === 'ok' &&
      !af.hasTypedDenialError &&
      af.operationKey === pf.operationKey
    ) {
      return publicSighting(`anon ${anon.exchangeId} succeeded on overlapping op`)
    }
  }
  // P1: a state-refused anon replay's soft refusal page is no public sighting; every other veto fact stays.
  const view = inert.size
    ? { ...graph, publicVetoes: graph.publicVetoes.filter(v => !inert.has(v.exchangeId)) }
    : graph
  const veto = hasPublicAccessVeto(view, {
    probeExchangeId: pf.exchangeId,
    targetObjectId: victimId,
  })
  if (veto.ok) return null
  const code = publicVetoCode(veto, 'public_route_or_anon_canary_leak')
  return { code, reason: `public access veto (${veto.rejectedBy})` }
}
/** `hasPublicVeto` over each bound victim id: a sighting of any id wins, else the first undecided one. */
export const anyPublicVeto = (
  graph: EvidenceFactGraph,
  mode: TenancyCanaryMode,
  input: TenancyCanaryInput,
  anon: readonly TenancyCanaryExchange[],
  pf: FactExchange,
  ids: readonly string[],
  inert: AnonRefused,
): HeldPublicVeto | null => {
  const held = ids.flatMap(
    id => hasPublicVeto(graph, mode, anon, pf, input.victimCanary, id, inert) ?? [],
  )
  return held.find(v => v.code === 'public_route_or_anon_canary_leak') ?? held[0] ?? null
}
/** P1: `anon` (with its sequenced fact `af`) is a write / delete replay the state witness proves inert. */
export type AnonRefused = (anon: TenancyCanaryExchange, af: FactExchange) => boolean
export const NEVER_INERT: AnonRefused = () => false
/** RFC 9110 §15.3.3: accepted for processing that has not completed (the replay may still land). */
const HTTP_ACCEPTED = 202
/**
 * P1: the GEN10-W1 state witness (`anonStateRefused`, read only through the canonical `anonReplayRefusal` `state` scope)
 * judged outside E1, for the public veto, the denied-control search and the probe-window mutation scan: a
 * credential-free same-object write / delete replay the owner's post-anon anchor repeat proves changed nothing. Sealed
 * host order puts the anon replay after the anchor, and (E1's windows) write: after the probe (a later probe could
 * overwrite a landed anon token, so the readback's `M` would prove nothing); delete: before the probe. The anon
 * response may serve neither the victim nor the probe's mutation canary (no echo of the object). Read, baseline or an
 * unsequenced arm: never inert.
 * R3-05: only a replay OF THE PROBE is waived: the probe's concrete target under the probe's decoded operation on the
 * probe's origin (E1's C-BIND-2D binding; a parent-collection listing or any other public sighting keeps its veto).
 * Only a refusal is waived: a `202 Accepted` (RFC 9110: processing not completed, so no earlier readback can prove the
 * replay inert) or a bodiless `2xx` (a plain success, no refusal page) keeps its veto.
 */
export function anonStateRefusal(
  graph: EvidenceFactGraph,
  input: TenancyCanaryInput,
  mode: TenancyCanaryMode,
  isBaseline: boolean,
  anchor: TenancyCanaryExchange,
  pf: FactExchange,
  exchanges: readonly TenancyCanaryExchange[],
): AnonRefused {
  const factOf = (x: TenancyCanaryExchange): FactExchange | null =>
    oracleFactId(x) === x.exchangeId ? null : (graph.exchangesById.get(oracleFactId(x)) ?? null)
  const anchorFact = factOf(anchor),
    { victimCanary: canary, mutationCanary: mutation } = input
  if ((mode !== 'write' && mode !== 'delete') || isBaseline || !anchorFact) return NEVER_INERT
  const before = (a: FactExchange, b: FactExchange): boolean =>
    sealedBefore(
      sealFactTranscript([a, b].map(f => ({ ...f, status: f.status ?? 0 }))),
      a.exchangeId,
      b.exchangeId,
    )
  const echoes = (x: TenancyCanaryExchange, t: string): boolean =>
    servedCustodyMayHold(x, t) ?? rawResponseContainsCanary(x, t)
  return (anon, af) =>
    factOf(anon) === af &&
    sameConcreteTarget(af, pf) &&
    bindEvidence([operationRequirement(pf, af)]).bound &&
    af.status !== HTTP_ACCEPTED &&
    !(isHttp2xx(af.status) && !af.isSubstantive) &&
    !echoes(anon, canary) &&
    !(mutation !== undefined && echoes(anon, mutation)) &&
    before(anchorFact, af) &&
    (mode === 'write' ? before(pf, af) : before(af, pf)) &&
    isAnonReplayRefused(
      anonArmOf(anon, af, graph),
      {
        kind: 'state',
        witness: {
          mode,
          victimCanary: canary,
          anchor,
          anchorFact,
          probeFact: pf,
          anon,
          anonFact: af,
          exchanges,
          factOf,
          before,
          mayServe: rawResponseContainsCanary,
          serves: dataPayloadContainsCanary,
        },
      },
      rawResponseContainsCanary(anon, canary),
    )
}

const ANON_AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })
/** `302 Found` / `303 See Other`: the only statuses an anonymous login / SSO bounce control may carry. */
const HTTP_FOUND = 302,
  HTTP_SEE_OTHER = 303
/**
 * Anonymous same-operation control that is a login / SSO bounce: a non-substantive `302` / `303` whose `Location` the
 * one typed-outcome auth-redirect classifier folds to `auth_sink`. A `404` / `410` never controls here: the probe is a
 * write, so no owner read of that exact operation can prove the target was live when the anonymous replay ran.
 */
function isAnonLoginBounce(f: FactExchange): boolean {
  if (!f.isAnonymous) return false
  const { status, method, pathAndQuery, responseHeaders } = f
  const o = foldTranscriptEntryOutcome({
    origin: f.origin,
    step: { status, method, pathAndQuery, responseHeaders },
  })
  if (o.kind !== 'redirect' || o.redirect !== 'auth_sink' || f.isSubstantive) return false
  return o.status === HTTP_FOUND || o.status === HTTP_SEE_OTHER
}

/** C60: the sealed request body is observed and blank (an unobservable body is never empty). */
export function hasEmptyReqBody(f: FactExchange): boolean {
  const v = sealFactTranscript([f]),
    b = v && sealedRequestBody(v, f)
  return !!b && !b.text.trim() && b.json == null
}
/** Veto polarity of {@link dataPayloadContainsCanary}: an unobservable non-JSON response may carry it. */
export const dataPayloadMayContainCanary = (
  ex: TenancyCanaryExchange,
  fact: FactExchange,
  canary: string,
): boolean =>
  fact.responseJson === undefined
    ? rawResponseContainsCanary(ex, canary)
    : dataPayloadContainsCanary(ex, fact, canary)
/** The request path without query or fragment (exact: no trailing-slash folding). */
const rawPath = (f: FactExchange): string => f.pathAndQuery.split(/[?#]/, 1)[0] ?? ''
/** Veto polarity: `cand` may lie between `start` and `end` (only a sealed placement outside the window excludes it). */
export const isBetweenSeq = (
  cand: TenancyCanaryExchange,
  start: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
): boolean => foldPlacementForVeto(seqWindowPlacement(cand, start, end))
/** Credit polarity: placed inside the window, or an unsequenced `cand` (legacy leniency; never a mixed-stamp arm). */
export function creditsBetweenSeq(
  cand: TenancyCanaryExchange,
  start: TenancyCanaryExchange,
  end: TenancyCanaryExchange,
): boolean {
  const p = seqWindowPlacement(cand, start, end)
  return p === 'inside' || (p === 'unplaced' && !sequenced(cand))
}
/** Stage 3: settle the publicness, anonymous-control and intervening-window controls, then confirm. */
export function settleSecondaryFkControls(
  verified: Exclude<VerifiedSecondaryFkReadback, SecondaryFkStageRejected>,
): TenancyCanaryVerdict {
  const mode: TenancyCanaryMode = 'secondary_fk_write'
  const { claim: c, baselines } = verified
  const isVictimReadback = verified.kind === 'victim_readback'
  const { input, fail, fkField, victimFkId, victimTenant, attackerTenant, mutationCanary, ev } = c
  const relation = c.relation
  const { transcript, pending, graph, view, anchorKey, probeKey, beforeKey, afterKey } = c
  // K1: a small-int FK id leaks on its whole-token response plane (`smallIntFkResponseShown`; `403` never shows `3`).
  const fkShown = (ex: TenancyCanaryExchange, f: FactExchange): boolean =>
    verified.idPlane === 'small_int_fk'
      ? smallIntFkResponseShown(view, f, victimFkId)
      : dataPayloadMayContainCanary(ex, f, victimFkId)
  const order = c.order
  const { anchorFact, probeFact, beforeFact, afterFact } = c
  const allAnon = [...(input.anonExchanges ?? []), ...transcript.filter(isAnonExchange)]
  if (!allAnon.some(a => !isStaleGenerationEvidence(a)))
    return fail('missing_publicness_control', 'anon control required', {
      ...ev,
      antiReflectionPassed: true,
    })
  const pubVeto = hasPublicVeto(
    graph,
    mode,
    allAnon,
    probeFact,
    victimFkId,
    victimFkId,
    NEVER_INERT,
  )
  if (pubVeto)
    return fail(pubVeto.code, pubVeto.reason, {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  if (
    isVictimReadback &&
    allAnon.some(a => {
      const af = graph.exchangesById.get(oracleFactId(a))
      return Boolean(af && isHttp2xx(af.status) && rawResponseContainsCanary(a, mutationCanary))
    })
  )
    return fail('public_route_or_anon_canary_leak', 'anon leaked mutationCanary', {
      ...ev,
      antiReflectionPassed: true,
      publicVetoPassed: false,
    })
  const evPub: Partial<TenancyCanaryEvidence> = {
    ...ev,
    antiReflectionPassed: true,
    publicVetoPassed: true,
  }
  let anonControlId: string | null = null
  for (const anon of allAnon) {
    const ak = oracleFactId(anon)
    if (ak === probeKey || !isAnonExchange(anon) || isStaleGenerationEvidence(anon)) continue
    const af = graph.exchangesById.get(ak)
    if (!af || !order.before(anchorFact, af) || !order.before(probeFact, af)) continue
    if (
      af.origin !== probeFact.origin ||
      af.transport !== probeFact.transport ||
      af.operationKey !== probeFact.operationKey ||
      !sameBasePath(af.pathAndQuery, probeFact.pathAndQuery)
    )
      continue
    // QA 4c9322568 (n21): an anon denial binds the probe's single decoded query & body reading, never a dup-key alias.
    if (!sameQueryReading(af.pathAndQuery, probeFact.pathAndQuery)) continue
    if (!hasUnambiguousBody(view, af) || !hasUnambiguousBody(view, probeFact)) continue
    if (
      af.transport === 'rest'
        ? !sameConcreteTarget(af, probeFact) || !sameBodyReading(af, probeFact)
        : mediaEssence(af) === null || mediaEssence(af) !== mediaEssence(probeFact)
    )
      continue
    // DJ-K1: the canonical anonymous refusal (credential-free, not overridden, canary-free data payload); the login
    // bounce stays a secondary-FK extra under the same identity and leak bars.
    const arm = anonArmOf(anon, af, graph),
      leaks = fkShown(anon, af)
    if (
      isAnonReplayRefused(arm, ANON_AUTH_DENIED, leaks) ||
      (!leaks && isCredentialFreeAnon(arm) && !isMethodOverridden(af) && isAnonLoginBounce(af))
    ) {
      anonControlId = anon.exchangeId
      break
    }
  }
  if (!anonControlId)
    return fail('missing_same_operation_anon_control', 'anon 401/403/login bounce required', evPub)
  const excluded = new Set([
    anchorKey,
    beforeKey,
    probeKey,
    afterKey,
    ...baselines.map(oracleFactId),
  ])
  // W5-2: the bare-`GET` shared-mount witness reads this round's sealed facts in custody order.
  const sealed = (x: TenancyCanaryExchange) => graph.exchangesById.get(oracleFactId(x)) ?? null
  const mount = {
    pool: pending,
    owner: victimTenant,
    probe: input.probeExchange,
    victimCanary: input.victimCanary,
    fact: sealed,
    before: (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean => {
      const fa = sealed(a),
        fb = sealed(b)
      return fa !== null && fb !== null && order.before(fa, fb)
    },
  }
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    if (excluded.has(ek)) continue
    excluded.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    // EP-PROBE-ISO P0-3: an undeclared bare `GET` action on the probe route is an in-window grant too.
    if (
      order.mayLieIn(ef, null, afterFact) &&
      (isEffectiveGrant(ef, ex.isShareOrGrantMutation) || sealedBareGet(ex, ef, mount))
    ) {
      const grant = fail('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
      const cite = { exchangeIds: [ex.exchangeId], scope: 'in_window', role: 'grant' } as const
      return ex.exchangeId ? { ...grant, citations: cite } : grant
    }
    if (
      order.mayLieIn(ef, beforeFact, afterFact) &&
      !ef.isReadOperation &&
      (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef))
    ) {
      return fail('intervening_mutation', `mutation ${ex.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      })
    }
  }
  // DJ6-S3 (R3-05 P0 cad31cdcf42c parity with `derived_copy`): an owner-SENT capability (any request plane of a
  // principal_b-side hop, round or run-wide) the prober's probe or its own readback presents is a key principal_b chose
  // (invite code, share token): veto. Exempt: the FK id, the host mints and principal_b route values.
  const ownerSide = (x: TenancyCanaryExchange): boolean =>
    onOwnerSide(relation, boundarySideOf(relation, x))
  const priorG = buildOracleFactGraph(input.priorRunGrants ?? []).exchangesById
  const owned = findOwnerSentCapability(
    [
      ...pending.filter(ownerSide).map(x => [x, graph.exchangesById.get(oracleFactId(x))] as const),
      ...(input.priorRunGrants ?? [])
        .filter(ownerSide)
        .map(x => [x, priorG.get(oracleFactId(x))] as const),
    ],
    [victimFkId, probeFact.origin, ...hostMinted(input.hostMintLedger)],
    isVictimReadback ? [probeFact] : [probeFact, beforeFact, afterFact],
  )
  if (owned?.kind === 'unsealed')
    return fail('intervening_share_or_grant', `owner request ${owned.exchangeId} unsealed`, {
      ...evPub,
      interveningShareFree: false,
    })
  if (owned?.kind === 'presented')
    return {
      ...fail('intervening_share_or_grant', `victim-issued handle ${owned.exchangeId}`, {
        ...evPub,
        interveningShareFree: false,
      }),
      citations: citationOf('grant', owned.exchangeId),
    }
  // DJ6-S3 strict peer FK soundness: a same-tenant peer attach (owner-side only, Stage 2) also needs the prober's
  // refused direct read of the FK object, and no third same-tenant principal served the FK object before the probe.
  if (relation.kind === 'same_tenant_peer') {
    for (const ex of pending) {
      const f = graph.exchangesById.get(oracleFactId(ex))
      if (
        f &&
        boundarySideOf(relation, ex) === 'owner_tenant_other' &&
        isHttp2xx(f.status) &&
        !order.before(probeFact, f) &&
        fkShown(ex, f)
      )
        return fail('shared_tenant_resource', `${ex.exchangeId} served the FK object`, evPub)
    }
    // P0 1a2d221da257: the refusal discriminates the prober from principal_b only beside principal_b's own fresh,
    // successful read of the SAME read (origin, exact path, decoded operation) serving the FK object; a route that refuses
    // every principal (unknown sub-resource, owner 404 on it) is no isolation witness. A prober 2xx there contradicts it.
    const recs = pending.flatMap(ex => {
      const f = graph.exchangesById.get(oracleFactId(ex))
      return f ? [{ ex, f }] : []
    })
    const sameRead = (a: FactExchange, b: FactExchange): boolean =>
      b.isReadOperation &&
      a.origin === b.origin &&
      rawPath(a) === rawPath(b) &&
      bindEvidence([operationRequirement(a, b)]).bound
    const ownerServed = (o: { ex: TenancyCanaryExchange; f: FactExchange }): boolean =>
      boundarySideOf(relation, o.ex) === 'owner' &&
      !isStaleGenerationEvidence(o.ex) &&
      isHttp2xx(o.f.status) &&
      !o.f.hasTypedDenialError &&
      o.f.semanticOutcome === 'ok' &&
      o.f.isSubstantive &&
      dataPayloadContainsCanary(o.ex, o.f, victimFkId)
    const refused = recs.some(
      ({ ex, f }) =>
        boundarySideOf(relation, ex) === 'prober' &&
        !isStaleGenerationEvidence(ex) &&
        f.isReadOperation &&
        isRefusedExchange(f) &&
        ['forbidden', 'not_found'].includes(foldStatus(f.status).kind) &&
        f.origin === probeFact.origin &&
        targetsExactObject(ex, victimFkId, f, true) &&
        order.before(anchorFact, f) &&
        !rawResponseContainsCanary(ex, mutationCanary) &&
        recs.some(o => ownerServed(o) && sameRead(f, o.f)) &&
        !recs.some(
          p =>
            boundarySideOf(relation, p.ex) === 'prober' &&
            isHttp2xx(p.f.status) &&
            sameRead(f, p.f),
        ),
    )
    if (!refused)
      return fail(
        'missing_direct_read_denied_control',
        'prober direct FK-object read refused',
        evPub,
      )
  }
  // `c60-dc536a9fe8`: the reader's later reads of the target must still show the mutation, on a leg that credited it.
  const beforeData = stripErrorSubtrees(beforeFact.responseJson)
  const legs = [
    (data: unknown): boolean =>
      isVictimReadback && objectReadbackCarries(data, beforeData, victimFkId, mutationCanary),
    (data: unknown): boolean =>
      attachRecordsOf(data, beforeData, c.fkLeafPath, victimFkId, mutationCanary).length > 0,
  ].filter(shows => shows(stripErrorSubtrees(afterFact.responseJson)))
  const witnessArms = c.witness
    ? [...c.witness.ownWrites.map(w => w.exchange), c.witness.controlAfterRead]
    : []
  const held = transcriptWriteHeld({
    exchanges: graph.exchanges,
    probe: probeFact,
    before: beforeFact,
    readback: afterFact,
    targetId: victimFkId,
    // The own-FK control creates add rows beside the probe's: they never explain its record's absence.
    controls: [...allAnon, ...witnessArms].map(x => graph.exchangesById.get(oracleFactId(x))),
    stillShown: later => legs.some(shows => shows(stripErrorSubtrees(later.responseJson))),
  })
  if (!held)
    return fail(
      'secondary_fk_not_persisted_in_object',
      'write did not hold over later reads of the readback target',
      evPub,
    )
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode,
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason: `Confirmed ${relation.kind === 'same_tenant_peer' ? 'peer' : 'cross-tenant'} secondary_fk_write (${attackerTenant} -> ${victimTenant}.${fkField}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({
      ...evPub,
      controlExchangeId: anonControlId,
      interveningShareFree: true,
    }),
  }
}
