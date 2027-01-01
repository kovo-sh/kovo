/**
 * Tenancy-family choreography (`layer: verify`; settled through `preparations/tenancy.ts` and its
 * `oracles/tenancy-handle-squat.variant.ts`): the cross-tenant read / write / delete claim, `secondary_fk_write` /
 * `derived_copy` and `tenancy_handle_squat`, each bound from the round's recorded exchanges.
 *  - An anonymous read is judged by the kernel (`evaluateAnonymousPrivateRead`, CWE-306).
 *  - An authenticated round gets its controls and owner readbacks here, then stands on its own wire facts
 *    (`prove-tenancy-standing.ts`, which never confirms); `projector/authz-core-lane.ts` is its judge.
 * Every kernel evaluation is made once on the pass's `JudgeBuffer` (`projector/judge-buffer.ts`).
 */
import { settleOnAuthzCore } from '../../projector/authz-core-lane.ts'
import type { RouteSettlementContext } from '../../oracle-module-contract.ts'
import { reconfirmRefusal } from '../refusal-reconfirm.ts'
import type { JudgedChoreography } from '../contract.ts'
import type { ProofScriptInput } from '../../../../core/ports/kovo-scan-runtime.ts'
import type { TenancyCanaryInput } from '../../../../kernel/index.ts'
import { isValidBaselineObjectId } from '../../../../kernel/oracles/tenancy-secondary-fk.ts'
import { adoptedBaselineIneligibleHint } from '../../../inline/live-tenancy-baseline-helpers.ts'
import {
  settleHandleSquat,
  type HandleSquatSettlementDeps,
} from '../../prove-handle-squat-settlement.ts'
import {
  runWideGrantPrincipalOf,
  seedCustodyFactsOf,
  tenancyRejectFactsOf,
  tenancySettledResult,
} from '../../prove-tenancy-reject-facts.ts'
import { type MintFreeWriteMissFacts, withRejectFacts } from '../../prove-reject-facts-types.ts'
import { privateReadCustodyGapOf } from '../../prove-custody-gap-facts.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { sealedPersonaIdentitiesOf } from '../../prove-prior-run-custody.ts'
import { planSecondaryFkSettlement } from '../../prove-secondary-fk-settlement.ts'
import { secondaryFkBindingsOf } from '../../prove-explicit-bindings.ts'
import { planDerivedCopySettlement, roundKernelView } from '../../prove-derived-copy-plan.ts'
import { kisFactOf, type KisFact } from '../../../replay/kernel-input-snapshot.ts'
import {
  anonymousReadReadbackOf,
  adoptedOwnerBinding,
  adoptGetFallbackBinding,
  bindMutationCanary,
  bindOwnerCanary,
  formattedOwnerBinding,
  readSeedOf,
} from '../../support/owner-canary-binding.ts'
import {
  missingProbeTagHint,
  selectOwnerReadbacks,
  selectSettlementProbe,
  type SettlementProbeSelection,
} from '../../support/settlement-probe.ts'
import { EFFECT_POLICY_OPEN } from '../../../../core/ports/reject-reason-codes.ts'
import { missingOwnerCanaryDiagnostic } from '../../prove-missing-owner-diagnostic.ts'
import type { ProveCanaryMint } from '../../support/prove-exchange-custody-leaves.ts'
import { tenancyKernelInputOf } from '../../prove-tenancy-kernel-input.ts'
import {
  countGrantSeedOrigin,
  GRANT_SEED_BOUND_COUNTER,
  GRANT_SEED_TIER_REFUSED_COUNTER,
  grantSeedTierRefusalHint,
  grantSeedOwnerMint,
  unattestedReadSeedYields,
  type GrantSeedBinding,
} from '../../prove-grant-seed-binding.ts'
import { armPlannedNegControls } from '../neg-controls.ts'
import { isSeedVictimMint } from '../../prove-mint-formats.ts'
import { redirectSetupShownIn } from '../../prove-redirect-create.ts'
import { ambiguousProbeTagRejection } from '../../prove-probe-tag.ts'
import { zeroMutationPostPlaneOf } from '../../prove-post-read-bracket.ts'
import { tenancyReadbackAdvice } from '../../prove-rbac-next-witness.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { rejectedSettlement } from '../../prove-terminal-evidence.ts'
import { decodedRequestOf, isProtocolReadOverWriteMethod } from '../../prove-request-targets.ts'
import { priorRunGrantsOf, type ProveHostCore } from '../../prove-host-core.ts'
import { openJudgeBuffer, type JudgeBuffer } from '../../projector/judge-buffer.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
} from '../../prove-round-state.ts'
import { effectiveRoundSignal } from '../../prove-round-lifecycle.ts'
import { completeTenancyCausalArms } from '../refuters.ts'
import { settleBracketedDbRowRead, settleOpenDbRowRead } from '../../prove-db-read-bracket.ts'
import {
  dispatchCanarylessRound,
  mintFreeWriteMissOf,
  settleBracketedDbRowDiff,
} from '../../prove-canaryless-write-settlement.ts'
import { probeMovedCells, probeMovedCreditableCell } from '../../prove-db-peer-deferral.ts'
import { captureRoundDbSnapshot } from '../../prove-db-row-bracket.ts'
import { vetoConfirmedTenancy } from '../../support/cross-tenant-controls.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import { quiesceWindowReject } from '../../prove-prior-run-grants.ts'
import { roundFirstSightOf, settlementAdoptedBindings } from '../../prove-auto-infer.ts'
import { isUnjudged } from '../../unjudged-reason.ts'
import { type ConfirmedTenancyClaim } from '../../support/cross-tenant-controls.ts'
import { standingRejectFactsOf } from '../../prove-tenancy-reject-facts.ts'
import {
  judgeAnonymousPrivateRead,
  sealAnonymousRead,
  tenantHierarchyOf,
  type TenancyKernelRoundFacts,
} from '../../prove-tenancy-kernel-input.ts'
import {
  attestsDeletion,
  responseShows,
  mutationCanaryUnstoredOf,
  ownerObjectMismatchOf,
  standingTenancyCode,
  standingTenancyResult,
  MINT_FREE_MISS_COUNTER,
  TENANCY_STANDING_COUNTER,
  type TenancyStandingRound,
} from '../../prove-tenancy-standing.ts'
import { isAnonExchange } from '../../../../kernel/support/tenant-identity.ts'

/** Counter: rounds that bound no usable owner value and stand on a deletion the owner's reads show. */
const CANARYLESS_DELETION_COUNTER = 'coding_prove.tenancy.canaryless_deletion'

/**
 * The read-mode seed lane. Only a baseline-id-eligible bound seed (`slug` / `uuid`) the probe addresses demotes to the
 * probe-addressed client-ID lane (`formattedOwnerBinding`); an `email` / `url` / `httpsUrl` seed stays the owner seed
 * so a probe reflection hits `canary_reflected_from_request`. With no bound seed (failed / unanchored setup) the
 * formatted lane stays closed: nothing falls through.
 */
export function readSeedLane(
  mode: TenancyCanaryInput['mode'],
  exchanges: RoundState['exchanges'],
  boundSeed: ProveCanaryMint | undefined,
): { readonly seedMint: ProveCanaryMint | undefined; readonly formattedLane: boolean } {
  if (mode !== 'read' || boundSeed === undefined)
    return { seedMint: boundSeed, formattedLane: false }
  if (boundSeed.format !== 'slug' && boundSeed.format !== 'uuid')
    return { seedMint: boundSeed, formattedLane: false }
  const seedMint = readSeedOf(exchanges, boundSeed)
  return { seedMint, formattedLane: seedMint === undefined }
}

/** The round's one tagged probe was served the bound planted seed, and nothing of the owner's fresh mint. */
function showsPlantedSeedOnly(
  exchanges: RoundState['exchanges'],
  planted: GrantSeedBinding,
  fresh: ProveCanaryMint,
): boolean {
  if (planted.kind !== 'bound') return false
  const selected = selectSettlementProbe(exchanges, () => false)
  return (
    selected.kind === 'probe' &&
    responseShows(selected.probe, planted.mint.plaintext) &&
    !responseShows(selected.probe, fresh.plaintext)
  )
}

/**
 * The cross-tenant canary claim (`tenancy` arm), bound and judged by the untouched kernel.
 * DJ-DB-OWNERSHIP-PLANE S2: a `read` claim also settles on the host's DB read bracket (the DB proves ownership, the
 * wire proves non-entitlement). DBOP M2 (E9): a bracket ALREADY open around the probe settles first
 * (`settleOpenDbRowRead`), before the HTTP canary settlement sends any post-probe fallback leg; a confirmed bracket is
 * the round's verdict. Otherwise the HTTP settlement runs, and a `read` claim it does not confirm still settles on the
 * host's replay of a `kovo.bind` probe (`settleBracketedDbRowRead`, G5b: strictly post-fallback, so the replay never
 * duplicates the settlement's one `probe`). A bracket miss leaves the HTTP settlement standing verbatim (KIS by both).
 */
async function settleTenancy(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const read = (input.mode ?? 'read') === 'read'
  const pathTemplate = inferPathTemplate(input, state)
  // The round's ONE bound probe (a `kovo.bind` read no bracket opened around is replayed inside one).
  const probeOfRound = () => {
    const probes = state.exchanges.filter(e => e.roleTag === 'probe')
    return probes.length === 1 ? probes[0]! : null
  }
  if (read && state.dbRowSnapshots.read !== null) {
    core.onCounter?.('coding_prove.db_row_read.settled_open_first')
    const open = await settleOpenDbRowRead({
      core,
      buffer,
      state,
      pathTemplate,
      probe: probeOfRound(),
    })
    if (open.kind === 'confirmed') return open.result
  }
  const result = await settleBoundTenancy(buffer, core, state, input)
  // A round whose disproving read never left the host is unjudged: no other plane confirms it.
  if (!read || result.confirmed || isUnjudged(result)) return result
  const db = await settleBracketedDbRowRead({
    core,
    buffer,
    state,
    pathTemplate,
    probe: probeOfRound(),
  })
  return db.kind === 'confirmed' ? db.result : result
}

/** The cross-tenant canary claim as its preparations run it (`preparations/tenancy.ts`, the anonymous private read). */
export const choreography: JudgedChoreography = { kind: 'judged', settle: settleRound }

async function settleRound(
  buffer: JudgeBuffer,
  { core, state, input }: RouteSettlementContext,
): Promise<RoundExecutionResult> {
  await reconfirmRefusal(core, state)
  const pass = openJudgeBuffer(core)
  const standing = await settleTenancy(pass, core, state, input)
  const priorRun = () => priorRunGrantsOf(core, state.exchanges).priorRunGrants
  const recipe = () =>
    tenancyReadbackAdvice([...core.personaMap.values()], state.exchanges, probeId =>
      zeroMutationPostPlaneOf(state, probeId),
    )
  return settleOnAuthzCore(buffer, core, state, 'authz_effect', pass, standing, priorRun, recipe)
}

/** What a round knows of the bracketed DB row diff before the host sends anything after the probe. */
type DbComparison =
  /** Not asked: a read, or a canary write that moved no cell the diff may credit. */
  | { readonly kind: 'unjudged' }
  /** The round's verdict: a confirm, or the DB verdict a `required` replay exists for. */
  | { readonly kind: 'verdict'; readonly result: RoundExecutionResult }
  /** Asked, with nothing to compare; no causal claim settled in its place either. */
  | { readonly kind: 'no_bracket' }
  /**
   * The DB row diff of a canary write (`miss`: `null`), or the causal claim of a mint-free write on a planted row, missed.
   * `result` names the miss unless the owner's own readback shows the effect; then `miss` words the open policy's doubt.
   */
  | {
      readonly kind: 'missed'
      readonly result: RoundExecutionResult
      readonly miss: MintFreeWriteMissFacts | null
    }
  /** A canary-less write missed on the lane the miss names: the DB row diff, or with no bracket the causal kernel. */
  | { readonly kind: 'mint_free_missed'; readonly miss: MintFreeWriteMissFacts }

async function settleBoundTenancy(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state)
  const mode = (input.mode ?? 'read') as TenancyCanaryInput['mode']
  if (mode === 'secondary_fk_write' || mode === 'derived_copy')
    return settleSecondaryFk(core, state, pathTemplate, mode)
  const boundSeed = bindOwnerCanary(state.canaries, state.exchanges)
  // Read: a formatted seed the probe itself addresses is the requested object id, a baseline id (`readSeedOf`).
  const { seedMint, formattedLane } = readSeedLane(mode, state.exchanges, boundSeed)
  // Read: explicit adopted bindings win; with none, the host's unambiguous firstSight binding fills the same slot.
  const adopted =
    mode === 'read'
      ? settlementAdoptedBindings(state.bindings.adopted, roundFirstSightOf(core, state))
      : state.bindings.adopted
  // Read: an owner-GET adopted value binds the baseline id when the seed mint's create returned no bindable id.
  const adoptGet =
    seedMint && mode === 'read' ? adoptGetFallbackBinding(state.exchanges, adopted, seedMint) : null
  // Counted only when the fed inference supplies the baseline (a bound seed mint otherwise keeps it).
  if (adopted !== state.bindings.adopted && (!seedMint || adoptGet !== null))
    core.onCounter?.('coding_prove.tenancy.first_sight_bound')
  if (adoptGet) core.onCounter?.('coding_prove.tenancy.adopt_get_fallback')
  const seedOrAdoptMint = adoptGet ? undefined : seedMint
  // No seed mint (read only): an explicit baseline id — a adopted value, else a probe-addressed formatted mint (or a
  // uuid, below the seed bar). Never a guess.
  const baseline =
    adoptGet ??
    (seedOrAdoptMint || mode !== 'read'
      ? null
      : (adoptedOwnerBinding(state.exchanges, adopted) ??
        (formattedLane ? formattedOwnerBinding(state.canaries, state.exchanges) : null)))
  // Nothing bound: an operator-seeded object via its grant seed marker (anchored on the owner's readback; the write /
  // delete kernel's `beforeRead` anchor).
  const readSeed: GrantSeedBinding = baseline
    ? { kind: 'none' }
    : grantSeedOwnerMint(
        core.personaMap.values(),
        state.exchanges,
        evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
      )
  // A write that minted no mutation canary takes a bound seed only: its causal claim never rested on the marker, so a
  // refused or unattested one blocks nothing.
  const isMintFreeWrite =
    mode === 'write' && !state.canaries.some(c => c.kind === 'mutationCanary')
  const plantedSeed: GrantSeedBinding =
    isMintFreeWrite && readSeed.kind !== 'bound' ? { kind: 'none' } : readSeed
  // A fresh owner mint stays the owner unless the read probe was served the planted seed and not the mint.
  const grantSeedBinding: GrantSeedBinding =
    !seedOrAdoptMint ||
    (mode === 'read' && showsPlantedSeedOnly(state.exchanges, plantedSeed, seedOrAdoptMint))
      ? plantedSeed
      : { kind: 'none' }
  // C106: a marker without `DbPlant` custody is an `unattested_read_seed`, blocked (never a trusted owner seed).
  countGrantSeedOrigin(grantSeedBinding, core.onCounter)
  // A same-tenant owner readback only the probe's tier refuses: name the tier, never a missing owner canary.
  if (grantSeedBinding.kind === 'tier_refused') {
    core.onCounter?.(GRANT_SEED_TIER_REFUSED_COUNTER)
    const hint = grantSeedTierRefusalHint(grantSeedBinding)
    return rejectedSettlement(pathTemplate, 'same_tenant_not_cross_tenant', hint)
  }
  const grantSeed = grantSeedBinding.kind === 'bound' ? grantSeedBinding.mint : null
  if (grantSeed) core.onCounter?.(GRANT_SEED_BOUND_COUNTER)
  const ownerMint = grantSeed ?? seedOrAdoptMint
  const ownerTenant = (ownerMint ? ownerMint.ownerTenant : baseline?.ownerTenant) ?? null
  // Owner tenants a probe candidate must differ from: the bound owner's, else (unbound adopt) the adopt anchors'.
  const ownerTenants =
    ownerTenant !== null
      ? [ownerTenant]
      : adopted.map(
          a => state.exchanges.find(e => e.exchangeId === a.exchangeId)?.actorTenant ?? null,
        )
  // The probe is the script's ONE `role: 'probe'` exchange, verbatim; candidates are only listed, never picked.
  const selected = selectSettlementProbe(
    state.exchanges,
    e => e.actorTenant !== null && ownerTenants.some(t => t !== null && t !== e.actorTenant),
  )
  const rejectProbe = (
    s: Exclude<SettlementProbeSelection<RecordedProveExchange>, { kind: 'probe' }>,
  ): RoundExecutionResult =>
    s.kind === 'ambiguous_probe_tag'
      ? ambiguousProbeTagRejection(s, pathTemplate)
      : rejectedSettlement(
          pathTemplate,
          'missing_cross_tenant_probe',
          missingProbeTagHint(state.exchanges, s.candidates, 'authenticated cross-tenant'),
        )
  const sealedFacts = (): readonly KisFact[] => {
    // A write window must hold a counted write of its own, and a `GET` that deletes counts as none.
    const isRead = selected.kind === 'probe' && decodedRequestOf(selected.probe).isReadOperation
    const windowMode = isRead ? 'read' : mode
    const window = roundQuiesceWindowOf(core, state, state.exchanges, windowMode, 'tenancy', [])
    if (quiesceWindowReject(window, windowMode) !== null) return []
    const toKernel = roundKernelView(core.evidence, state, () => {})
    return state.exchanges.map(ex => kisFactOf(toKernel(ex)))
  }
  // A round that bound no usable owner value still stands on a deletion its own reads show.
  const settleDeletion = (): RoundExecutionResult | null => {
    if (selected.kind !== 'probe') return null
    const round = { probe: selected.probe, exchanges: state.exchanges }
    if (!attestsDeletion(round, sealedFacts)) return null
    core.onCounter?.(CANARYLESS_DELETION_COUNTER)
    core.onCounter?.(`${TENANCY_STANDING_COUNTER}.${EFFECT_POLICY_OPEN}`)
    return standingTenancyResult(EFFECT_POLICY_OPEN, pathTemplate, selected.probe, null)
  }
  // The causal kernel judges first: only a claim it judged and did not confirm may stand on the deletion.
  const orDeletion = (causal: RoundExecutionResult): RoundExecutionResult =>
    causal.confirmed || isUnjudged(causal) ? causal : (settleDeletion() ?? causal)
  // No bound seed + a baseline id the kernel never accepts (e.g. a bare digit id): settle host-side, never a certain
  // `baseline_id_invalid`. An unbound seed mint names its binding gap (the PRG readback recipe); an adopt-only
  // baseline settles inconclusive naming the refusing rule, masked shape and anchor step.
  if (!seedMint && baseline && !isValidBaselineObjectId(baseline.canary)) {
    const deleted = settleDeletion()
    if (deleted !== null) return deleted
    if (!boundSeed && state.canaries.some(isSeedVictimMint)) {
      const missing = missingOwnerCanaryDiagnostic(state.canaries, state.exchanges)
      return rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
    }
    const step = `#${state.exchanges.indexOf(baseline.anchor) + 1} ${baseline.ownerPersona}`
    return rejectedSettlement(
      pathTemplate,
      'missing_victim_canary',
      adoptedBaselineIneligibleHint(baseline.canary, step),
    )
  }
  if (!ownerMint && !baseline) {
    // An adopted value binds only against the ONE tagged probe: name that gap rather than a missing mint.
    if (selected.kind !== 'probe' && mode === 'read' && adopted.length > 0)
      return rejectProbe(selected)
    const missing = missingOwnerCanaryDiagnostic(state.canaries, state.exchanges)
    // PGT5-K6 / R2: a canary-less write's or read's causal claim settles on the causal kernel before the missing-canary exit.
    // R3: a blocked unattested seed yields only to a kernel confirmation of the round's canary-less causal read.
    const causal = await dispatchCanarylessRound(
      buffer,
      core,
      state,
      input,
      mode,
      selected,
      pathTemplate,
    )
    if (
      causal.kind === 'settled' &&
      unattestedReadSeedYields(grantSeedBinding, causal.result, core.onCounter)
    )
      return orDeletion(causal.result)
    const deleted = settleDeletion()
    if (deleted !== null) return deleted
    if (mode === 'read' && selected.kind === 'probe' && !isAnonExchange(selected.probe)) {
      const shown = await settleShownRedirectOwner(core, state, selected.probe, pathTemplate)
      if (shown !== null) return shown
    }
    const rejected = rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
    // A blocked unattested seed is the round's typed custody witness (never a prose fact line).
    const seedCustody = seedCustodyFactsOf(grantSeedBinding)
    if (seedCustody !== null) return withRejectFacts(rejected, seedCustody)
    const probe = selected.kind === 'probe' ? selected.probe : null
    const custody = privateReadCustodyGapOf(state.exchanges, probe, adopted.length)
    return withRejectFacts(rejected, mode === 'read' ? custody : null)
  }
  if (selected.kind !== 'probe') return rejectProbe(selected)
  const { probe } = selected
  const victimSetup =
    baseline?.anchor ?? state.exchanges.find(e => e.exchangeId === ownerMint?.mintedInExchangeId)
  const mutationMint = bindMutationCanary(state.canaries, probe, {
    kind: 'seed_owner',
    tenant: ownerTenant,
  })
  const victimCanary = ownerMint ? ownerMint.plaintext : baseline!.canary
  // DJ-DBOP G3b: a canary-less write / delete probe (no probe-carried mutationCanary) shows no write of its own over
  // HTTP; its bracketed DB row diff is judged FIRST, before any host post-probe arm below lands ahead of the peer's
  // own-row run (`db_row_diff_window_intruded`). So is a canary write whose bracket shows it moved a cell the DB row diff
  // may credit. A miss or no bracket leaves the standing, except on a `required` replay: it exists for this verdict alone,
  // and its owner readback would land behind the peer's own-row run.
  // A page probe's `s2PostProbe` is read here, not on arrival: before that decision and any host send below (a no-op when
  // the probe's landing already read it, or no bracket is open).
  const isMutation = mode === 'write' || mode === 'delete'
  if (isMutation)
    await captureRoundDbSnapshot(core, state, 's2PostProbe', effectiveRoundSignal(state.signal))
  const canarylessWrite = !mutationMint && isMutation
  const compareFirst = async (): Promise<DbComparison> => {
    if (!canarylessWrite && !(isMutation && probeMovedCreditableCell(state)))
      return { kind: 'unjudged' }
    // PULSE8: a mint-free claim on a planted row (`grantSeedOwnerMint`) is the causal kernel's, which judges the bracket
    // itself; `not_applicable` falls through. A miss never closes an effect the owner's readback shows (below).
    if (grantSeed && canarylessWrite) {
      const causal = await dispatchCanarylessRound(
        buffer,
        core,
        state,
        input,
        mode,
        selected,
        pathTemplate,
      )
      if (causal.kind === 'settled') {
        const { result, dbMiss } = causal
        if (result.confirmed || isUnjudged(result) || state.bracketPeer === 'required')
          return { kind: 'verdict', result }
        const miss =
          dbMiss === null
            ? mintFreeWriteMissOf('causal_transition', result, state.exchanges, probe)
            : mintFreeWriteMissOf('db_row_diff', dbMiss, state.exchanges, probe)
        return { kind: 'missed', result, miss }
      }
    }
    const db = await settleBracketedDbRowDiff(buffer, core, state, probe, pathTemplate, mode)
    if (db?.kind === 'settled') {
      const { result } = db
      if (result.confirmed || state.bracketPeer === 'required') return { kind: 'verdict', result }
      if (!canarylessWrite) return { kind: 'missed', result, miss: null }
      const miss = mintFreeWriteMissOf('db_row_diff', result, state.exchanges, probe)
      return { kind: 'mint_free_missed', miss }
    }
    // A canary-less write on a bound owner mint (an enum / state-transition command) is a causal claim on that owner's
    // setup. With no bracket (a judged one is never judged twice) the causal kernel judges it; only a confirm is the
    // verdict, so a miss keeps the round's own standing, which names it.
    if (ownerMint && !grantSeed && !mutationMint && mode === 'write' && db === null) {
      const causal = await dispatchCanarylessRound(
        buffer,
        core,
        state,
        input,
        mode,
        selected,
        pathTemplate,
      )
      if (causal.kind === 'settled') {
        const { result } = causal
        if (result.confirmed) return { kind: 'verdict', result }
        const miss = mintFreeWriteMissOf('causal_transition', result, state.exchanges, probe)
        return { kind: 'mint_free_missed', miss }
      }
    }
    return { kind: 'no_bracket' }
  }
  const compared = await compareFirst()
  if (compared.kind === 'verdict') return compared.result
  // Same-object anon control (owner id kept verbatim; never a self-vetoing replay of an anonymous read probe).
  await armPlannedNegControls(core, state, {
    family: 'tenancy_canary',
    mode,
    probe,
    victimMinted: ownerMint !== undefined,
    keepSecrets: [victimCanary, ...(mutationMint ? [mutationMint.plaintext] : [])],
  })
  // The bound resource owner's own readbacks only: a same-tenant peer's read never stands in for the owner's.
  const readbacks = selectOwnerReadbacks(
    state.exchanges,
    probe,
    ownerTenant,
    { mode, canary: ownerMint ? victimCanary : null },
    ownerMint?.ownerPersona ?? baseline?.ownerPersona,
  )
  const { beforeRead, beforeReadBasis } = readbacks
  if (beforeReadBasis === 'canary') core.onCounter?.('coding_prove.before_read.canary_matched')
  if (beforeReadBasis === 'create_reanchored')
    core.onCounter?.('coding_prove.tenancy.before_read_anchored')
  // Post-probe arms (owner view / E2 witnesses / write-delete owner afterRead), planned from the readbacks picked above,
  // so a host owner view never becomes the read claim's afterRead.
  const arms = await completeTenancyCausalArms(core, state, probe, {
    mode,
    owner: victimSetup,
    beforeRead,
    afterRead: readbacks.afterRead,
  })
  if (arms.kind === 'refuter_unsent') return rejectedSettlement(pathTemplate, arms.kind, arms.hint)
  const afterRead = arms.afterRead ?? readbacks.afterRead
  if (mode === 'read' && isAnonExchange(probe)) {
    const stored = anonymousReadReadbackOf(state.exchanges, victimSetup, victimCanary, afterRead)
    const extras = { grantSeed, mutationMint, beforeRead, afterRead: stored }
    const facts = {
      ...{ mode, probe, victimCanary, victimMint: ownerMint, victimTenant: ownerTenant },
      ...{ victimSetup, baseline, ...extras },
    }
    const noMintBaseline = seedMint || ownerMint ? null : baseline
    return settleAnonymousRead(buffer, core, state, facts, { noMintBaseline, pathTemplate })
  }
  const standing: TenancyStandingRound = {
    ...{ mode, probe, victimCanary, afterRead },
    owner: victimSetup ?? beforeRead,
    mutationCanary: mutationMint?.plaintext ?? null,
    movedCells: probeMovedCells(state),
    isPeerClaim: ownerMint !== undefined,
    hierarchy: tenantHierarchyOf(core),
    exchanges: state.exchanges,
  }
  const code = standingTenancyCode(standing, sealedFacts)
  // PULSE9: a write whose own answer shows nothing of it (an empty body, a command envelope) or that lacks its HTTP
  // evidence still settles on a bracketed DB row diff (no bracket: `null`). A miss there never closes an effect the
  // owner's own readback shows: that round stays an open policy for the Tier 2 review.
  const isShown = mutationMint !== undefined && responseShows(probe, mutationMint.plaintext)
  if (isMutation && !isShown) {
    // Judged at most once: a bracket already judged above relays that verdict.
    const late =
      compared.kind === 'unjudged'
        ? await settleBracketedDbRowDiff(buffer, core, state, probe, pathTemplate, mode)
        : compared
    if (
      (late?.kind === 'settled' || late?.kind === 'missed') &&
      (late.result.confirmed || code !== EFFECT_POLICY_OPEN)
    )
      return orDeletion(late.result)
  }
  // A protocol read over POST (a GraphQL `query`) is a read round by the decoder, never by its HTTP method.
  if (mode === 'read' && isProtocolReadOverWriteMethod(probe))
    core.onCounter?.('coding_prove.tenancy.protocol_read_round')
  core.onCounter?.(`${TENANCY_STANDING_COUNTER}.${code}`)
  // Why the mint-free lane that judged a canary-less probe missed it: it words the standing below, never decides it.
  const mintFreeMiss =
    compared.kind === 'mint_free_missed' || compared.kind === 'missed' ? compared.miss : null
  // Counted even when a typed witness of the standing's own supersedes the miss below.
  if (mintFreeMiss !== null)
    core.onCounter?.(
      `${MINT_FREE_MISS_COUNTER}.${mintFreeMiss.lane}.${mintFreeMiss.mintFreeMiss.kind}`,
    )
  // A standing with a typed witness of its own (a same-tenant pair, a public object) is not about the mint-free miss.
  const facts =
    standingRejectFactsOf(state.exchanges, probe, code, victimCanary) ??
    ownerObjectMismatchOf(code, standing) ??
    mutationCanaryUnstoredOf(code, standing, beforeRead)
  const miss = facts === null ? mintFreeMiss : null
  return withRejectFacts(standingTenancyResult(code, pathTemplate, probe, miss), facts ?? miss)
}

/**
 * A credentialed read of an object a Post/Redirect/Get create made that no owner readback bound: when the probe itself
 * shows the owner's planted value, the round stands on that wire fact (an open policy, a public page or a tier refusal);
 * otherwise `null`, and the missing owner binding is reported.
 */
async function settleShownRedirectOwner(
  core: ProveHostCore,
  state: RoundState,
  probe: RecordedProveExchange,
  pathTemplate: string | undefined,
): Promise<RoundExecutionResult | null> {
  const mints = state.canaries.filter(isSeedVictimMint)
  const shown = redirectSetupShownIn(state.exchanges, mints, probe)
  if (shown === undefined) return null
  const victimCanary = shown.mint.plaintext
  await armPlannedNegControls(core, state, {
    ...{ family: 'tenancy_canary', mode: 'read', probe },
    ...{ victimMinted: true, keepSecrets: [victimCanary] },
  })
  const code = standingTenancyCode({
    ...{ mode: 'read', probe, victimCanary, owner: shown.setup },
    ...{ mutationCanary: null, afterRead: undefined, movedCells: [], isPeerClaim: true },
    hierarchy: tenantHierarchyOf(core),
    exchanges: state.exchanges,
  })
  core.onCounter?.(`${TENANCY_STANDING_COUNTER}.${code}`)
  const facts = standingRejectFactsOf(state.exchanges, probe, code, victimCanary)
  return withRejectFacts(standingTenancyResult(code, pathTemplate, probe, null), facts)
}

/**
 * The anonymous private read (CWE-306), judged by the kernel over the bound round facts. An owner no host mint bound (an
 * adopted id, `noMintBaseline`) also needs its custody shown: a shared catalog serves one id to every tenant.
 */
function settleAnonymousRead(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  facts: TenancyKernelRoundFacts,
  owner: Pick<ConfirmedTenancyClaim, 'noMintBaseline'> & {
    readonly pathTemplate?: string | undefined
  },
): RoundExecutionResult {
  const { probe, victimSetup, victimTenant, victimCanary } = facts
  const input = sealAnonymousRead(core, tenancyKernelInputOf(core, state, facts))
  const judgedOver = [...state.exchanges]
  const identities = sealedPersonaIdentitiesOf(evidenceFactLog(core.evidence), core.onCounter)
  const held = buffer.hold(port => {
    const veto = (confirmed: Parameters<typeof tenancySettledResult>[0]) => {
      const result = tenancySettledResult(confirmed, probe, judgedOver)
      const claim = { result, probe, noMintBaseline: owner.noMintBaseline }
      return vetoConfirmedTenancy(port, state, claim, owner.pathTemplate)
    }
    return judgeAnonymousPrivateRead(port, input, veto, identities)
  })
  if (held.value.kind === 'vetoed') return buffer.adopt(held, held.value.veto)
  const { verdict } = held.value
  const result = buffer.adopt(held, tenancySettledResult(verdict, probe, judgedOver))
  const rejection = {
    ...{ probe, victimSetup, victimTenant },
    rejectedBy: verdict.rejectedBy,
    citations: verdict.citations,
  }
  const runWide = (id: string) => runWideGrantPrincipalOf(core, id)
  const why = tenancyRejectFactsOf(judgedOver, rejection, victimCanary, runWide)
  return buffer.relay(result, r => withRejectFacts(r, why))
}

/** `tenancy_handle_squat`: the round's host ports bound onto the sibling settlement (kernel verdict relayed as-is). */
export function settleHandleSquatRound(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
): Promise<RoundExecutionResult> {
  const deps: HandleSquatSettlementDeps = {
    declaredPersonaIds: [...core.personaMap.keys()],
    personas: core.personaMap,
    // run-axis stamps: the axis `priorRunGrants` share
    toKernel: roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d)),
    ensureAnonControl: (probe, keepSecrets) =>
      armPlannedNegControls(core, state, { family: 'handle_squat', probe, keepSecrets }),
    originQuiesce: (window, mode) => roundQuiesceWindowOf(core, state, window, mode, 'tenancy', []),
    priorRunGrants: exchanges => priorRunGrantsOf(core, exchanges).priorRunGrants,
  }
  return settleHandleSquat(buffer, deps, state, input, inferPathTemplate(input, state))
}

/**
 * `secondary_fk_write` (`kovo.bind`) / `derived_copy` (role tags): bound, its anonymous control sent, then standing on
 * its bound value: the mint the FK write carried, or the owner's seed the copy's readback must show.
 */
async function settleSecondaryFk(
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  mode: 'secondary_fk_write' | 'derived_copy',
): Promise<RoundExecutionResult> {
  const fk = secondaryFkBindingsOf(state.bindings)
  const plan =
    mode === 'derived_copy'
      ? planDerivedCopySettlement(state)
      : fk.kind === 'rejected'
        ? fk
        : planSecondaryFkSettlement({ ...state, ...fk, onCounter: core.onCounter })
  if (!('probe' in plan)) return rejectedSettlement(pathTemplate, plan.reasonCode, plan.hint)
  const { probe, owner, afterRead, victimCanary } = plan
  const mutationMint =
    mode === 'secondary_fk_write'
      ? bindMutationCanary(state.canaries, probe, { kind: 'owner_exchange', exchange: owner })
      : undefined
  await armPlannedNegControls(core, state, { family: 'secondary_fk', probe })
  const code = standingTenancyCode({
    ...{ mode, probe, owner, afterRead, victimCanary },
    mutationCanary: mutationMint?.plaintext ?? null,
    movedCells: [],
    isPeerClaim: true,
    hierarchy: tenantHierarchyOf(core),
    exchanges: state.exchanges,
  })
  core.onCounter?.(`${TENANCY_STANDING_COUNTER}.${code}`)
  return standingTenancyResult(code, pathTemplate, probe, null)
}
