/**
 * PGT5-K6: the canary-less cross-tenant write settlement (`layer: verify`). A `tenancy_canary` write round that binds no
 * owner canary (no seed mint, no adopted baseline) cannot reach the legacy tenancy kernel, but a served write that
 * flips a small-domain field of an entity another principal created is still a causal claim: this module settles it
 * through `armCausalTenancyDelta` -> `evaluateCausalProofWithKis` (the untouched pure causal kernel), BEFORE the
 * settlement's `missing_host_victim_canary` exit. A round with an HTTP `victimSetup` whose probe carried a
 * `mutationCanary` keeps the legacy canary diagnostics (that round is the canary-write lane: its own binding gap is the
 * actionable fault; a mint the probe never sent claims no canary write in either mode), as does an owner `victimCanary`
 * whose setup the app refused (neither a 2xx nor a PRG bounce); one minted into a served
 * setup alone (PULSE4: a state-transition probe carries no attacker mint) still settles here on that setup anchor. The host only cites recorded exchanges:
 *  - the probe is the script's ONE `role: 'probe'` exchange; the owner's create is the UNIQUE pre-probe non-read the
 *    script tagged `role: 'victimSetup'` (several: the DB row diff, else `unarmed`; a 4xx attempt beside one the app did
 *    not refuse created nothing and is no candidate, 4D-08). With no tagged write, the one untagged
 *    write whose answer minted the object the probe addresses is the create (`untaggedCreateOf`; several: none). With none, a pre-seeded entity anchors on the owner's
 *    earliest tagged pre-probe `beforeRead` (one owner persona, else `unarmed`) ONLY when the bound run log holds the
 *    host seed's own create of the entity the probe addresses (`seededCreateOf`): no attested seed create is
 *    `not_applicable` (the legacy diagnostic stands), several are `unarmed`. The kernel cites the seed create; a
 *    single pre-probe owner read never credits (the stability re-read is a SECOND owner read before the probe);
 *  - the anonymous replay of the probe (the CONTROL_FIRST pre-probe one; a safe-method probe only may fall back to
 *    `armPlannedAnonReplay` after it), the third-tenant peer control (CONTROL_FIRST pre-probe, adopted by the peer replay
 *    port) and the owner's before / after readbacks (`selectOwnerReadbacks` + the `completeTenancyCausalArms` broker)
 *    are the legacy settlement's own producers. The request is `standalone` canary custody: the kernel refuses an
 *    unsafe control after the probe, so an unsafe probe with no pre-probe anonymous control is `control_first_anon_missing`.
 * A `delete` round (CC-R4) settles here too: the same causal claim (a bodiless `DELETE` that unlists the owner's entity
 * arms the W1c `collection_removal` move); only its readback mode and receipt name `delete`.
 * The kernel alone decides: a discharge relays as confirmed, a miss relays verbatim (`causalMissRejection`); a host
 * producer miss is `causal_write_unarmed` naming the missing arm.
 * A pre-seeded entity with NO attested seed create (a lab `DbPlant` row, or a seed row `kovo-db-plant --adopt-markers`
 * attested from the live DB) anchors instead on the owner's host DB custody (`plantedWriteAnchorOf`: `db_plant_custody`
 * only), for a probe that carries ONE 128-bit host delta mint or none (a mint-free write arms K6's small-domain
 * transition): the kernel's `host_planted` entity custody then judges the owner's earliest read as the entity anchor,
 * so the owner needs a SECOND (baseline) read before the probe (`planted_row_reread_missing`), and a small-domain
 * write a third (the stability re-read). DJ2-S5 / DJ-3 S2: when the anchor is the owner's only tagged read, the baseline
 * is a host-recorded pre-probe re-read of the anchor's exact request (the host's CONTROL_FIRST `owner_baseline_reread`
 * and `post_control_reread`), so a compact script never repeats the owner GET by hand (`ownerReReadOf`, mint-aware);
 * none stays `planted_row_reread_missing`.
 * W2: an in-round create whose owner read the script never tagged baselines on the owner's untagged served reads the
 * same mint-aware way: the host's CONTROL_FIRST `owner_baseline_read` (the probe's URL, else the create's same-origin
 * `Location`) and its `post_control_reread`; an unserved one is never picked as the baseline.
 * A setup-less round that minted an owner canary which never bound still settles here on such a planted anchor (the
 * planted row, not the unbound mint, is the owner object), and only then.
 * DJ-DBDIFF S2: where no owner anchor exists (a blind write), no owner readback does, or (DJ-BHW F2) the causal arming
 * names a producer miss (a map-key entity with no sealed key control; F2c: a planted map-key probe with no citable
 * pre-anchor key control is asked BEFORE any live arm, so none lands inside the bracket window; a missing planted re-read
 * or an unbound entity tenant), a probe the host bracketed with
 * signed lab DB row snapshots (`prove-db-row-bracket.ts`) settles on the kernel's DB row-diff plane instead; with an
 * `unavailable` snapshot port (or no bracket) both exits stand exactly as before.
 * Here a typed-delta arm confirms ALONE (no legacy canary kernel behind it), so it must bind the entity's own tenant:
 * principal tenancy alone cannot rule out an entry the owner filed into the actor's tenant, and the kernel keeps that
 * veto optional on the typed-delta arm (it was veto-only). Unbound: `causal_write_unarmed` (`entity_tenant_unbound`).
 */
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import type { TenancyCanaryInput } from '../../kernel/index.ts'
import { causalMissRejection, evaluateCausalProofWithKis } from './causal/producer-kit.ts'
import { createsOfProbedObject } from './prove-created-object.ts'
import { settleCanarylessCausalRead } from './prove-canaryless-read-settlement.ts'
import { toAuthenticatedPersona } from './persona-aliases.ts'
import { completeTenancyCausalArms } from './choreography/refuters.ts'
import { armPlannedAnonReplay } from './choreography/neg-controls.ts'
import type { AnonControlCall } from './choreography/arm-plan.ts'
import {
  armCausalTenancyDelta,
  bodyKeyControlUncitable,
  probeDeltaMint,
} from './prove-causal-authz-settlement.ts'
import { seededCreateOf } from './prove-causal-seed-anchor.ts'
import { readRowsOf, steerUnlinkedTarget } from './prove-db-link-steer.ts'
import { armDbRowDiffRequest, buildDbRowDiffBracket } from './prove-db-row-bracket.ts'
import { anonControlOf } from './support/cross-tenant-controls.ts'
import { causalTransitionGapOf } from './prove-custody-gap-facts.ts'
import { personaInfoOf, type ProveHostCore } from './prove-host-core.ts'
import { evidenceFactLog } from './prove-host-ports.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  type MintFreeMissSubreason,
  type MintFreeUnarmedReason,
  type MintFreeWriteMissFacts,
  withRejectFacts,
} from './prove-reject-facts-types.ts'
import { isReadOperationRequest, isTenantAttributedActor } from './prove-request-targets.ts'
import { sealRoundEnvelope } from './prove-round-envelope.ts'
import type { RoundExecutionResult, RoundState } from './prove-round-state.ts'
import type { JudgeBuffer } from './projector/judge-buffer.ts'
import type { JudgePort } from './projector/kernel-kis-judge.ts'
import { carriesMutationCanary } from './support/prove-exchange-custody-leaves.ts'
import { selectOwnerReadbacks, type SettlementProbeSelection } from './support/settlement-probe.ts'
import { isServedOrPrg, isWireOk, isWireRefusedWrite } from './support/wire-reading.ts'
import { tenantHierarchyOf } from './prove-tenancy-kernel-input.ts'
import {
  isSameRead,
  responseShows,
  standingTenancyCode,
  standingTenancyResult,
} from './prove-tenancy-standing.ts'
import { confirmedSettlement, rejectedSettlement } from './prove-terminal-evidence.ts'
import { plantedWriteAnchorOf } from './prove-transition-target-derivation.ts'

/** The canary-less settlement of one write round: no causal claim exists, or its (sealed) kernel-relayed result. */
export type CanarylessWriteSettlement =
  | { readonly kind: 'not_applicable' }
  | {
      readonly kind: 'settled'
      readonly result: RoundExecutionResult
      /** The DB row diff's own miss, which a later causal miss never shadows (`null`: not asked, no bracket, confirmed). */
      readonly dbMiss: RoundExecutionResult | null
    }

const NOT_APPLICABLE: CanarylessWriteSettlement = { kind: 'not_applicable' }

/** The mutating tenancy modes this settlement serves: a write, or (CC-R4) a delete of the owner's entity. */
export type CanarylessWriteMode = 'write' | 'delete'

/** Settles a canary-less write / delete round's causal claim (module doc); `mode` stamps the readbacks and receipt. */
export async function settleCanarylessCausalWrite(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
  mode: CanarylessWriteMode,
): Promise<CanarylessWriteSettlement> {
  const minted = state.canaries.some(c => c.kind === 'victimCanary')
  const attempts = state.exchanges.filter(
    e =>
      e.roleTag === 'victimSetup' &&
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      !isReadOperationRequest(e),
  )
  // 4D-08: only a 4xx or a login bounce is a refusal; a PRG or 5xx attempt may have committed, so it still counts. A round
  // whose every attempt was refused keeps them all, so it stays a named setup miss and never anchors on a seeded entity.
  const unrefused = attempts.filter(e => !isWireRefusedWrite(e))
  const tagged = unrefused.length > 0 ? unrefused : attempts
  let dbMiss: RoundExecutionResult | null = null
  const unarmed = (reason: MintFreeUnarmedReason): CanarylessWriteSettlement => ({
    kind: 'settled',
    result: unarmedWrite(core, state, probe, pathTemplate, reason),
    dbMiss,
  })
  // PULSE4: a `mutationCanary` the probe carried is the canary-write lane's own claim (its binding gap is the actionable
  // fault), and so is an owner `victimCanary` whose setup the app neither served nor
  // answered with a Post-Redirect-Get bounce (the legacy `setup_rejected_non2xx`).
  // A `mutationCanary` the probe never sent claims no canary write, whatever the mode; an
  // owner `victimCanary` minted into a served HTTP `victimSetup` alone is still a canary-less causal claim on it.
  const canaryWrite = carriesMutationCanary(state.canaries, probe.usedHandles)
  const setups = tagged.length > 0 || canaryWrite ? tagged : untaggedCreateOf(core, state, probe)
  const refusedSetup = minted && setups.some(e => !isWireOk(e) && !isServedOrPrg(e))
  // DJ-DBDIFF: a probe the host bracketed with lab DB row snapshots settles on the kernel's DB row-diff plane where no
  // HTTP owner anchor (a blind write) or no owner readback exists (`not_applicable`: no bracket, the exit stands).
  // Judged at most ONCE per round (DJ-DBOP G3b): the peer's own-row run is sent once, every later exit relays it.
  let judged: CanarylessWriteSettlement | null | undefined
  const dbRowDiff = async () => {
    if (judged !== undefined) return judged
    judged = await settleBracketedDbRowDiff(buffer, core, state, probe, pathTemplate, mode)
    if (judged?.kind === 'settled') dbMiss = judged.dbMiss
    return judged
  }
  if ((canaryWrite || refusedSetup) && setups.length > 0) return NOT_APPLICABLE
  // S2-R7: the DB plane cites its own row custody, not the HTTP setup, so a named setup miss never shadows a bracket.
  const setupMiss = async (reason: MintFreeUnarmedReason) => (await dbRowDiff()) ?? unarmed(reason)
  if (setups.length > 1) return setupMiss('victim_setup_ambiguous')
  const [setup] = setups
  const seeded =
    setup === undefined
      ? seededAnchorOf(core, state, probe, minted)
      : { anchor: setup, planted: false }
  if (seeded === null) {
    const db = await dbRowDiff()
    if (db !== null) return db
    return canaryWrite && mode === 'write'
      ? settleSetupFreeWrite(core, state, probe, pathTemplate)
      : NOT_APPLICABLE
  }
  if (typeof seeded === 'string') return setupMiss(seeded)
  const { anchor: create, planted } = seeded
  const owner = toAuthenticatedPersona(create.actorPersona)
  if (owner === null) return setupMiss('victim_setup_unauthenticated')
  // F2c P0-B: a planted map-key probe with no citable pre-anchor key control can only miss causally; its DB row diff
  // settles FIRST, before any live arm below (anon replay, broker readback) lands inside the bracket window (s0, s3).
  if (planted && bodyKeyControlUncitable(core, state, create, probe)) {
    const db = await dbRowDiff()
    if (db !== null) return db
  }
  // DJ-DBOP G3b: a bracketed state-changing probe is judged on the DB row-diff plane BEFORE the post-probe owner
  // readbacks and anon replay below, which would otherwise land ahead of the peer's own-row run inside the bracket's
  // causal horizon (`db_row_diff_window_intruded`). Only a confirm returns here; a miss or no bracket leaves the HTTP
  // causal settlement below standing, and its DB fallbacks relay this same verdict.
  if (isStateChangingMethod(probe.method)) {
    const db = await dbRowDiff()
    if (db?.kind === 'settled' && db.result.confirmed) return db
  }
  // CONTROL_FIRST (`choreography/pre-probe-spine.ts`): a pre-probe anonymous control is the cited one, never re-sent after.
  // Gap 2A Blocker 2: this claim confirms alone, so an unsafe probe's post-probe anonymous replay (one that may itself
  // commit) controls nothing (`control_after_probe`): no pre-probe one is a named miss, never a post-probe send.
  const cited = anonControlOf(state, probe, create.seq)
  if (cited === undefined || cited.seq > probe.seq) {
    if (isStateChangingMethod(probe.method)) return unarmed('control_first_anon_missing')
    await armPlannedAnonReplay(core, state, call, probe, {
      placement: 'after_probe',
      keepSecrets: [],
    })
  }
  // W2: an untagged owner read the app refused (the host's `owner_baseline_read` of a URL that serves no `GET`) is no
  // baseline candidate: the readbacks pair on the one it served.
  const refusedRead = (e: RecordedProveExchange): boolean =>
    e.roleTag === undefined &&
    e.seq < probe.seq &&
    e.actorPersona === create.actorPersona &&
    isReadOperationRequest(e) &&
    !isWireOk(e)
  const reads = selectOwnerReadbacks(
    state.exchanges.filter(e => !refusedRead(e)),
    probe,
    create.actorTenant,
    { mode, canary: null },
    owner,
  )
  const brokered = await completeTenancyCausalArms(core, state, probe, {
    mode,
    owner: create,
    beforeRead: reads.beforeRead,
    afterRead: reads.afterRead,
  })
  if (brokered.kind === 'refuter_unsent') {
    const result = rejectedSettlement(pathTemplate, brokered.kind, brokered.hint)
    return { kind: 'settled', result, dbMiss }
  }
  // Sealed after the brokered owner arms: one reading of the round picks the baseline.
  const { exchanges } = sealRoundEnvelope(core, state)
  const readback = brokered.afterRead ?? reads.afterRead
  const mint = probeDeltaMint(state.deltaMints.values(), probe)
  const untagged = setup !== undefined && reads.beforeReadBasis !== 'tagged'
  const baseline =
    planted && reads.beforeRead?.exchangeId === create.exchangeId
      ? ownerReReadOf(exchanges, create, create.seq, probe, mint)
      : untagged && reads.beforeRead !== undefined
        ? (ownerReReadOf(exchanges, reads.beforeRead, create.seq, probe, mint) ?? reads.beforeRead)
        : reads.beforeRead
  if (reads.beforeRead === undefined || readback === undefined)
    return (await dbRowDiff()) ?? unarmed('owner_readback_missing')
  if (baseline === undefined) return (await dbRowDiff()) ?? unarmed('planted_row_reread_missing')
  if (baseline !== reads.beforeRead)
    core.onCounter?.(
      `coding_prove.causal_write.${planted ? 'planted_row_reread' : 'untagged_baseline'}_rebased`,
    )
  const claim = { probe, create, baseline, readback }
  const arming = await armCausalTenancyDelta(core, state, claim, { kind: 'standalone' })
  if (arming.kind === 'armed' && arming.request.entityTenant === undefined)
    return (await dbRowDiff()) ?? unarmed('entity_tenant_unbound')
  switch (arming.kind) {
    case 'not_applicable':
      return NOT_APPLICABLE
    case 'unarmed':
      // DJ-BHW F2: a causal producer miss (e.g. a map-key entity with no sealed key control) never shadows the DB
      // row-diff plane: a bracketed probe still settles there; no bracket keeps the named causal miss.
      return (await dbRowDiff()) ?? unarmed(arming.reason)
    case 'armed':
    case 'armed_small_domain': {
      const exchangeIds = [
        arming.kind === 'armed' ? arming.request.create : arming.request.effect.create,
        ...[baseline, probe, readback].map(e => e.exchangeId),
      ]
      const result = buffer.settle(port => {
        const verdict = evaluateCausalProofWithKis(port, arming.request)
        if (!verdict.ok) {
          port.onCounter?.(`coding_prove.causal_write.vetoed.${verdict.rejectCode}`)
          return causalMissRejection(pathTemplate, verdict)
        }
        port.onCounter?.('coding_prove.causal_write.confirmed')
        const { verdict: witness, family } = verdict
        const receipt = {
          ...{ oracle: 'tenancy_canary', mode, causalFamily: family },
          ...{ decidingExchangeId: probe.exchangeId, exchangeIds },
        }
        return confirmedSettlement(witness, pathTemplate, witness.reason, receipt)
      })
      return { kind: 'settled', result, dbMiss }
    }
    default: {
      const unreachable: never = arming
      throw new TypeError(`unknown causal write arming ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * A write that carried its `mutationCanary` into an object no setup of the round created and no seed fact names. The other
 * tenant's own reads still witness it: the mint absent before the probe and shown after it, by one repeated request (its
 * body included: every GraphQL query shares one address). That is a live effect no wire fact refused, so its policy is
 * open; anything less keeps the caller's missing-canary diagnostic.
 */
function settleSetupFreeWrite(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
): CanarylessWriteSettlement {
  const sent = state.canaries.filter(
    c => c.kind === 'mutationCanary' && probe.usedHandles.includes(c.handle),
  )
  const [mint] = sent
  if (mint === undefined || sent.length > 1) return NOT_APPLICABLE
  const { exchanges } = state
  const isOwnerRead = (e: RecordedProveExchange): boolean =>
    e.actorPersona !== probe.actorPersona &&
    toAuthenticatedPersona(e.actorPersona) !== null &&
    isReadOperationRequest(e) &&
    !e.usedHandles.includes(mint.handle) &&
    isWireOk(e)
  const afterRead = exchanges.find(
    e => e.seq > probe.seq && isOwnerRead(e) && responseShows(e, mint.plaintext),
  )
  const owner = exchanges.findLast(
    e => e.seq < probe.seq && afterRead !== undefined && isOwnerRead(e) && isSameRead(e, afterRead),
  )
  if (afterRead === undefined || owner === undefined || responseShows(owner, mint.plaintext))
    return NOT_APPLICABLE
  const isSentElsewhere = exchanges.some(
    e => e !== probe && e.seq < afterRead.seq && e.usedHandles.includes(mint.handle),
  )
  if (isSentElsewhere) return NOT_APPLICABLE
  const code = standingTenancyCode({
    ...{ mode: 'write', probe, owner, afterRead, exchanges },
    ...{ victimCanary: null, mutationCanary: mint.plaintext },
    ...{ movedCells: [], isPeerClaim: false, hierarchy: tenantHierarchyOf(core) },
  })
  if (code !== EFFECT_POLICY_OPEN) return NOT_APPLICABLE
  core.onCounter?.('coding_prove.causal_write.setup_free_policy_open')
  const result = standingTenancyResult(code, pathTemplate, probe, null)
  return { kind: 'settled', result, dbMiss: null }
}

/**
 * A host producer miss: `causal_write_unarmed` naming the missing arm (with the round's causal transition gap facts). The
 * hint states the code's registered class (`structural_block`): the kernel judged nothing, so an unchanged retry misses again.
 */
function unarmedWrite(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
  reason: MintFreeUnarmedReason,
): RoundExecutionResult {
  core.onCounter?.(`coding_prove.causal_write.unarmed.${reason}`)
  const hint =
    'Host structural_block, not a verdict on the target. Retrying the same script shape will not arm the DB/entity ' +
    'bracket: supply the arm the reason below names, or pivot to another route or oracle. ' +
    `Host custody could not arm the canary-less causal write: ${reason}.`
  const rejected = rejectedSettlement(pathTemplate, 'causal_write_unarmed', hint)
  const facts = causalTransitionGapOf(state.exchanges, probe, reason)
  return withRejectFacts(rejected, facts)
}

/** The typed sub-reason of a mint-free lane's rejection: its producer miss, or the kernel's own typed miss. */
function mintFreeMissSubreasonOf(miss: RoundExecutionResult): MintFreeMissSubreason {
  if (miss.facts?.kind === 'causal_transition_gap')
    return { kind: 'unarmed', reason: miss.facts.reason }
  if (miss.primitiveMiss !== undefined) {
    const { primitive, reason } = miss.primitiveMiss
    return { kind: 'kernel_primitive', primitive, reason }
  }
  if (miss.obligationUnsat !== undefined) {
    const { cause, code } = miss.obligationUnsat
    return { kind: 'kernel_obligation', cause: cause.kind, code }
  }
  return { kind: 'unjudged' }
}

/** Why the mint-free `lane` missed a canary-less probe, from its own rejection `miss` (its reason, never its open goals). */
export function mintFreeWriteMissOf(
  lane: MintFreeWriteMissFacts['lane'],
  miss: RoundExecutionResult,
  exchanges: readonly RecordedProveExchange[],
  probe: RecordedProveExchange,
): MintFreeWriteMissFacts {
  const mintFreeMiss = mintFreeMissSubreasonOf(miss)
  const reason = mintFreeMiss.kind === 'unarmed' ? mintFreeMiss.reason : miss.reasonCode
  return {
    kind: 'mint_free_write_miss',
    lane,
    reason,
    detail: miss.hint ?? reason,
    mintFreeMiss,
    probeStep: exchanges.indexOf(probe) + 1,
  }
}

/**
 * DJ-DBDIFF: settles `probe` on the kernel's DB row-diff plane when the host bracketed it with lab DB row snapshots
 * (`null`: no bracket, so the caller's own exit stands; a bracket the host cannot complete is `causal_write_unarmed`).
 * PULSE9: the tenancy settlement also calls this when a write's own answer shows nothing of it (an empty body or a
 * command envelope): the DB row, not the response body, witnesses it.
 */
export async function settleBracketedDbRowDiff(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
  mode: CanarylessWriteMode,
): Promise<CanarylessWriteSettlement | null> {
  const arming = await armDbRowDiffRequest(core, state, probe)
  if (arming.kind === 'not_applicable') return null
  const unarmed = (reason: MintFreeUnarmedReason): CanarylessWriteSettlement => {
    const result = unarmedWrite(core, state, probe, pathTemplate, reason)
    return { kind: 'settled', result, dbMiss: result }
  }
  if (arming.kind === 'unarmed') return unarmed(arming.reason)
  const dbRowDiff = buildDbRowDiffBracket(state, arming.bracket)
  if (dbRowDiff === null) return unarmed('db_bracket_incomplete')
  const request = { ...arming.request, dbRowDiff }
  const { exchangeIds } = arming
  const result = buffer.settle(port =>
    relayDbRowDiff(
      port,
      request,
      { probe: probe.exchangeId, all: exchangeIds },
      pathTemplate,
      mode,
    ),
  )
  const s0 = readRowsOf(dbRowDiff.s0PreControl)
  steerUnlinkedTarget(core, state, result.primitiveMiss?.actorLink, s0)
  return { kind: 'settled', result, dbMiss: result.confirmed ? null : result }
}

/** The kernel's DB row-diff verdict on a sealed bracket, relayed (a miss verbatim; a confirm with its cited arms). */
function relayDbRowDiff(
  port: JudgePort,
  request: Parameters<typeof evaluateCausalProofWithKis>[1],
  cited: { readonly probe: string; readonly all: readonly string[] },
  pathTemplate: string | undefined,
  mode: CanarylessWriteMode,
): RoundExecutionResult {
  const verdict = evaluateCausalProofWithKis(port, request)
  if (!verdict.ok) {
    port.onCounter?.(`coding_prove.causal_write.db_row_diff.vetoed.${verdict.rejectCode}`)
    return causalMissRejection(pathTemplate, verdict)
  }
  port.onCounter?.('coding_prove.causal_write.db_row_diff.confirmed')
  const receipt = {
    oracle: 'tenancy_canary',
    mode,
    causalFamily: verdict.family,
    plane: 'db_row_diff',
    decidingExchangeId: cited.probe,
    exchangeIds: cited.all,
  }
  const { verdict: witness } = verdict
  return confirmedSettlement(witness, pathTemplate, witness.reason, receipt)
}

/**
 * DJ2-S5 / DJ-3 S2: the baseline of a planted anchor that is the owner's only tagged read (`request`: that anchor), or
 * (W2) of an in-round create with no tagged owner read (`request`: the owner's latest untagged read), among the owner's
 * pre-probe reads of `request`'s exact request after `afterSeq`, the entity anchor's `seq` (the host's CONTROL_FIRST
 * `owner_baseline_read` / `owner_baseline_reread` / `post_control_reread`, or untagged script re-reads), mint-aware:
 *  - a probe carrying a host delta mint (or an ambiguous one, which arming refuses) needs only a baseline: the latest;
 *  - a mint-free probe arms K6's small-domain transition, whose stability re-read is the owner's latest repeat strictly
 *    AFTER the baseline: the baseline is the second-latest, so the latest stays the stability re-read.
 * None: `undefined` (fail closed). The host only cites recorded hops; the kernel's
 * `host_planted` custody judges the anchor < baseline < stability order.
 */
function ownerReReadOf(
  exchanges: readonly RecordedProveExchange[],
  request: RecordedProveExchange,
  afterSeq: number,
  probe: RecordedProveExchange,
  mint: ReturnType<typeof probeDeltaMint>,
): RecordedProveExchange | undefined {
  const reReads = exchanges.filter(
    e =>
      e.seq > afterSeq &&
      e.seq < probe.seq &&
      e.actorPersona === request.actorPersona &&
      e.method.toUpperCase() === request.method.toUpperCase() &&
      e.origin === request.origin &&
      e.pathAndQuery === request.pathAndQuery &&
      (e.requestBody ?? '') === (request.requestBody ?? ''),
  )
  return reReads.at(mint === null ? -2 : -1)
}

/**
 * The other tenant's create of a round that tagged no `victimSetup`: the one unrefused write before the probe that was
 * answered with a value the probe addresses (`[]`: none, or several and the wire does not say which one is meant). It only
 * names the create; the kernel judges its custody like a tagged one's.
 */
function untaggedCreateOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
): readonly RecordedProveExchange[] {
  if (!isTenantAttributedActor(probe)) return []
  const earlier = state.exchanges.filter(
    e =>
      e.seq < probe.seq &&
      isTenantAttributedActor(e) &&
      e.actorTenant !== probe.actorTenant &&
      !isWireRefusedWrite(e),
  )
  const creates = createsOfProbedObject(earlier, probe)
  if (creates.length !== 1) return []
  core.onCounter?.('coding_prove.causal_write.untagged_create_anchor')
  return creates
}

/** A round's entity anchor: the owner's setup, a seeded / planted owner read (`planted`: host DB custody only). */
interface EntityAnchor {
  readonly anchor: RecordedProveExchange
  readonly planted: boolean
}

/**
 * PGT5-K6: the pre-seeded anchor of a round with no owner setup: the owner's earliest tagged pre-probe `beforeRead`
 * (a read by another authenticated persona), kept when the bound run log holds the host seed's create of the entity it
 * and the probe address; else (one delta mint or none) when the owner's host DB custody plants the row the probe
 * addresses (`plantedWriteAnchorOf`). `minted` (an unbound owner canary): only the planted anchor ever applies.
 * `null`: none, the legacy diagnostic stands; a string: a named producer miss.
 */
function seededAnchorOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  minted: boolean,
): EntityAnchor | MintFreeUnarmedReason | null {
  const reads = state.exchanges.filter(
    e =>
      e.roleTag === 'beforeRead' &&
      e.seq < probe.seq &&
      e.actorPersona !== probe.actorPersona &&
      isReadOperationRequest(e),
  )
  const [read] = reads
  if (read === undefined) return null
  if (reads.some(e => e.actorPersona !== read.actorPersona)) return 'seeded_owner_ambiguous'
  const seeded = minted
    ? ({ kind: 'unattested' } as const)
    : seededCreateOf(core, state, { probe, owner: read.actorPersona, reads: [read] })
  switch (seeded.kind) {
    case 'seeded':
      return { anchor: read, planted: false }
    case 'unattested':
      return plantedAnchorOf(core, state, probe, read)
    case 'ambiguous':
      return 'seed_create_ambiguous'
    default: {
      const unreachable: never = seeded
      throw new TypeError(`unknown seeded create ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * The owner's planted-row read as the anchor of a probe carrying one delta mint or none (`null`: an ambiguous mint, or
 * no host DB custody applies). A mint-free probe arms the small-domain transition's `host_planted` custody.
 */
function plantedAnchorOf(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  read: RecordedProveExchange,
): EntityAnchor | MintFreeUnarmedReason | null {
  const mint = probeDeltaMint(state.deltaMints.values(), probe)
  if (mint === 'delta_mint_ambiguous') return null
  const owner = personaInfoOf(core, read.actorPersona)
  const runSends = evidenceFactLog(core.evidence)?.orderedExchanges() ?? []
  const planted = plantedWriteAnchorOf(owner, read, probe, state.exchanges, runSends)
  switch (planted.kind) {
    case 'planted':
      core.onCounter?.('coding_prove.causal_write.planted_row_anchor')
      return { anchor: planted.read, planted: true }
    case 'none':
      return null
    case 'ambiguous':
      return 'planted_row_ambiguous'
    default: {
      const unreachable: never = planted
      throw new TypeError(`unknown planted write anchor ${JSON.stringify(unreachable)}`)
    }
  }
}

/**
 * PGT5-K6 / R2: routes an unbound tenancy round (no owner mint, no adopted baseline) tagging ONE probe by mode, before
 * the settlement's missing-canary exit; every other mode keeps the legacy diagnostic (`not_applicable`).
 */
export async function dispatchCanarylessRound(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  call: AnonControlCall,
  mode: TenancyCanaryInput['mode'],
  selected: SettlementProbeSelection<RecordedProveExchange>,
  pathTemplate: string | undefined,
): Promise<CanarylessWriteSettlement> {
  if (selected.kind !== 'probe') return { kind: 'not_applicable' }
  switch (mode) {
    case 'write':
    case 'delete':
      return settleCanarylessCausalWrite(
        buffer,
        core,
        state,
        call,
        selected.probe,
        pathTemplate,
        mode,
      )
    case 'read':
      return settleCanarylessCausalRead(buffer, core, state, call, selected.probe, pathTemplate)
    case 'secondary_fk_write':
    case 'derived_copy':
      return { kind: 'not_applicable' }
    default: {
      const unreachable: never = mode
      throw new TypeError(`unknown tenancy mode ${JSON.stringify(unreachable)}`)
    }
  }
}
