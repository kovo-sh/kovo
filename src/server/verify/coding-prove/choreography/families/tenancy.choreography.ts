/**
 * Tenancy-family choreography (`layer: verify`; settled through `preparations/tenancy.ts` and its
 * `oracles/tenancy-handle-squat.variant.ts`): the cross-tenant canary read / write / delete claim, `secondary_fk_write`
 * / `derived_copy` and `tenancy_handle_squat`, each bound from the round's recorded exchanges and judged by the
 * untouched confirmation kernel. Every kernel evaluation is made once on the pass's `JudgeBuffer`
 * (`projector/judge-buffer.ts`): the host re-arms from its verdict, the custody builder commits its effects.
 */
import { settleOnAuthzCore } from '../../projector/authz-core-lane.ts'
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
import { tenancySetupGapOf } from '../../../leads/reject-codes/tenancy.ts'
import { withRejectFacts } from '../../prove-reject-facts-types.ts'
import { privateReadCustodyGapOf } from '../../prove-custody-gap-facts.ts'
import { evidenceFactLog } from '../../prove-host-ports.ts'
import { planSecondaryFkSettlement } from '../../prove-secondary-fk-settlement.ts'
import { secondaryFkBindingsOf } from '../../prove-explicit-bindings.ts'
import { planDerivedCopySettlement, roundKernelView } from '../../prove-derived-copy-plan.ts'
import {
  adoptedOwnerBinding,
  adoptGetFallbackBinding,
  bindMutationCanary,
  bindOwnerCanary,
  formattedOwnerBinding,
  readSeedOf,
} from '../../support/owner-canary-binding.ts'
import {
  missingProbeTagHint,
  RECORDED_AFTER_READ,
  selectOwnerReadbacks,
  selectSettlementProbe,
  type SettledAfterRead,
  type SettlementProbeSelection,
} from '../../support/settlement-probe.ts'
import {
  replayProbeOnBaselineJar,
  type JarReplayOutcome,
  replayAfterReadOnBeforeJar,
} from '../../prove-jar-snapshot-replay.ts'
import { missingOwnerCanaryDiagnostic } from '../../prove-missing-owner-diagnostic.ts'
import type { ProveCanaryMint } from '../../support/prove-exchange-custody-leaves.ts'
import {
  judgeTenancyCanary,
  sealTenancyCanary,
  tenancyBindingLedgerOf,
  tenancyKernelInputOf,
} from '../../prove-tenancy-kernel-input.ts'
import {
  countGrantSeedOrigin,
  GRANT_SEED_BOUND_COUNTER,
  GRANT_SEED_TIER_REFUSED_COUNTER,
  grantSeedTierRefusalHint,
  grantSeedOwnerMint,
  unattestedReadSeedYields,
  type GrantSeedBinding,
} from '../../prove-grant-seed-binding.ts'
import {
  armAbsentAnonRefusalPair,
  armPlannedNegControls,
  armThirdTenantDenialControl,
} from '../neg-controls.ts'
import { smallIntPathControlPremiseOf } from '../../prove-tenancy-path-int-control.ts'
import { isSeedVictimMint } from '../../prove-mint-formats.ts'
import { ambiguousProbeTagRejection } from '../../prove-probe-tag.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'
import { rejectedSettlement, withObligationUnsat } from '../../prove-terminal-evidence.ts'
import { isProtocolReadOverWriteMethod } from '../../prove-request-targets.ts'
import { priorRunGrantsOf, type ProveHostCore } from '../../prove-host-core.ts'
import type { JudgeBuffer } from '../../projector/judge-buffer.ts'
import {
  inferPathTemplate,
  type RoundExecutionResult,
  type RoundState,
  type TenancyRearmKind,
} from '../../prove-round-state.ts'
import { sealRoundEnvelope } from '../../prove-round-envelope.ts'
import { completeTenancyCausalArms } from '../refuters.ts'
import { settleBracketedDbRowRead, settleOpenDbRowRead } from '../../prove-db-read-bracket.ts'
import {
  dispatchCanarylessRound,
  isCommandEnvelopeWriteMiss,
  settleBracketedDbRowDiff,
} from '../../prove-canaryless-write-settlement.ts'
import { vetoConfirmedTenancy } from '../../support/cross-tenant-controls.ts'
import {
  type RejectionArmPolicy,
  armerCounterSinkOf,
  isReplayableReadProbe,
  RESETTLED_POLICY,
  type ArmerCounterSink,
} from '../../support/prove-armer-helpers.ts'
import { drainPrgFlash } from '../../prove-prg-flash-drain.ts'
import { roundHopCredentialCustody } from '../../prove-prior-run-grants.ts'
import { roundQuiesceWindowOf } from '../../prove-quiet-window.ts'
import { roundFirstSightOf, settlementAdoptedBindings } from '../../prove-auto-infer.ts'
import { isUnjudged } from '../../unjudged-reason.ts'
import { assertNever } from '../../../../run-status.ts'
import { recordPrgDisjointWitness, type PrgWitnessClaim } from '../../prove-prg-disjoint-witness.ts'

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
  armPolicy: RejectionArmPolicy,
  settledAfterRead: SettledAfterRead = RECORDED_AFTER_READ,
): Promise<RoundExecutionResult> {
  const read = (input.mode ?? 'read') === 'read'
  const pathTemplate = inferPathTemplate(input, state)
  // The round's ONE bound probe (a `kovo.bind` read no bracket opened around is replayed inside one).
  const probeOfRound = () => {
    const probes = state.exchanges.filter(e => e.roleTag === 'probe')
    return probes.length === 1 ? probes[0]! : null
  }
  // A jar-replayed re-settlement re-judges the HTTP canary claim only: its first settlement already ran the DB legs.
  const firstSettlement = settledAfterRead.kind === 'recorded'
  if (read && firstSettlement && state.dbRowSnapshots.read !== null) {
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
  const result = await settleTenancyCanary(buffer, core, state, input, armPolicy, settledAfterRead)
  // A round whose disproving read never left the host is unjudged: no other plane confirms it.
  if (!read || !firstSettlement || result.confirmed || isUnjudged(result)) return result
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
export const choreography: JudgedChoreography = {
  kind: 'judged',
  settle: async (buffer, { core, state, input, usedPlaintexts }) => {
    await reconfirmRefusal(core, state)
    const policy = { kind: 'enabled', usedPlaintexts } as const
    const standing = await settleTenancy(buffer, core, state, input, policy)
    return settleOnAuthzCore(buffer, core, state, 'authz_effect', standing)
  },
}

async function settleTenancyCanary(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  input: ProofScriptInput,
  armPolicy: RejectionArmPolicy,
  settledAfterRead: SettledAfterRead,
): Promise<RoundExecutionResult> {
  const pathTemplate = inferPathTemplate(input, state)
  const mode = (input.mode ?? 'read') as TenancyCanaryInput['mode']
  if (mode === 'secondary_fk_write' || mode === 'derived_copy')
    return settleSecondaryFk(buffer, core, state, pathTemplate, mode)
  // Read: a PRG create whose owner echoes all sit in a flash slot gets the host's one bare owner re-read before binding.
  await drainPrgFlash(core, state, mode)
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
  // Read, delete, or a write whose probe carries a minted mutation canary, nothing bound: an operator-seeded object via its
  // grant seed marker (anchored on the owner's readback; the write / delete kernel's `beforeRead` anchor).
  const grantSeedMode = mode !== 'write' || state.canaries.some(c => c.kind === 'mutationCanary')
  const grantSeedBinding: GrantSeedBinding =
    seedOrAdoptMint || baseline || !grantSeedMode
      ? { kind: 'none' }
      : grantSeedOwnerMint(
          core.personaMap.values(),
          state.exchanges,
          evidenceFactLog(core.evidence)?.orderedExchanges() ?? [],
        )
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
  // No bound seed + a baseline id the kernel never accepts (e.g. a bare digit id): settle host-side, never a certain
  // `baseline_id_invalid`. An unbound seed mint names its binding gap (the PRG readback recipe); an adopt-only
  // baseline settles inconclusive naming the refusing rule, masked shape and anchor step.
  if (!seedMint && baseline && !isValidBaselineObjectId(baseline.canary)) {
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
  const ownerMint = seedOrAdoptMint ?? grantSeed ?? undefined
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
      return causal.result
    const rejected = rejectedSettlement(pathTemplate, missing.reasonCode, missing.hint)
    // A blocked unattested seed is the round's typed custody witness (never a prose fact line).
    const seedCustody = seedCustodyFactsOf(grantSeedBinding)
    if (seedCustody !== null) return withRejectFacts(rejected, seedCustody)
    const probe = selected.kind === 'probe' ? selected.probe : null
    const custody = privateReadCustodyGapOf(state.exchanges, probe, adopted.length)
    return withRejectFacts(rejected, mode === 'read' ? custody : null)
  }
  if (selected.kind !== 'probe') return rejectProbe(selected)
  // A peer read re-settled on the host's replay of its probe under the baseline jar judges that replay.
  const probe =
    settledAfterRead.kind === 'probe_jar_replayed' ? settledAfterRead.exchange : selected.probe
  const victimSetup =
    baseline?.anchor ?? state.exchanges.find(e => e.exchangeId === ownerMint?.mintedInExchangeId)
  const mutationMint = bindMutationCanary(state.canaries, probe, {
    kind: 'seed_owner',
    tenant: ownerTenant,
  })
  const victimCanary = ownerMint ? ownerMint.plaintext : baseline!.canary
  // PULSE8: an adopted `DbPlant` seed owner (`grantSeedOwnerMint`) with no probe-carried mutationCanary is a canary-less
  // write / delete claim: the causal kernel (its DB row-diff plane) judges it before the legacy kernel would refuse the
  // absent canary, so no spurious `mutation_canary_missing_or_weak` KIS reject is written; `not_applicable` falls through.
  if (grantSeed && !mutationMint && (mode === 'write' || mode === 'delete')) {
    const causal = await dispatchCanarylessRound(
      buffer,
      core,
      state,
      input,
      mode,
      selected,
      pathTemplate,
    )
    if (causal.kind === 'settled') return causal.result
  }
  // DJ-DBOP G3b: a canary-less write / delete probe (no probe-carried mutationCanary) can only be an HTTP host gap on
  // the legacy kernel (`missing_mutation_canary`); its bracketed DB row diff is judged FIRST, before any host post-probe
  // arm below lands ahead of the peer's own-row run (`db_row_diff_window_intruded`). Only a confirm returns here: a
  // miss or no bracket leaves the legacy settlement (and its refusals) standing verbatim.
  const canarylessWrite = !mutationMint && (mode === 'write' || mode === 'delete')
  if (canarylessWrite) {
    const db = await settleBracketedDbRowDiff(buffer, core, state, probe, pathTemplate, mode)
    if (db?.kind === 'settled' && db.result.confirmed) return db.result
  }
  // Same-object anon control (owner id kept verbatim; never a self-vetoing replay of an anonymous read probe).
  // A jar-replayed re-settlement judges the arms its first settlement already sent: it sends none of its own.
  const armsDue = settledAfterRead.kind === 'recorded'
  // recall-d35ee7d47c: a peer read whose baseline and probe drift on jar cookies alone gets its probe re-sent under the
  // baseline jar right after the probe, ahead of every post-probe arm (the armer re-settles on it, never before).
  const attackerBaseline = state.exchanges.find(e => e.roleTag === 'attackerBaseline')
  const probeJarReplay: JarReplayOutcome = armsDue
    ? await jarReplayOnce(
        core,
        state,
        'probe_jar',
        probe,
        { mode, earlier: attackerBaseline, later: probe },
        () => replayProbeOnBaselineJar(core, state, { mode, attackerBaseline, probe }),
      )
    : { kind: 'ineligible', reason: 'resettlement' }
  if (armsDue)
    await armPlannedNegControls(core, state, {
      family: 'tenancy_canary',
      mode,
      probe,
      victimMinted: ownerMint !== undefined,
      keepSecrets: [victimCanary, ...(mutationMint ? [mutationMint.plaintext] : [])],
    })
  if (armsDue) await armAbsentAnonRefusalPair(core, state, probe, [victimCanary])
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
  const arms = armsDue
    ? await completeTenancyCausalArms(core, state, probe, {
        mode,
        owner: victimSetup,
        beforeRead,
        afterRead: readbacks.afterRead,
      })
    : ({ kind: 'completed', afterRead: null } as const)
  if (arms.kind === 'refuter_unsent') return rejectedSettlement(pathTemplate, arms.kind, arms.hint)
  const afterRead =
    settledAfterRead.kind === 'jar_replayed'
      ? settledAfterRead.exchange
      : (arms.afterRead ?? readbacks.afterRead)
  // Strictly after the owner readbacks: a write control the app answers `2xx` never lands in their before / after window.
  if (armsDue)
    await armPlannedNegControls(core, state, {
      family: 'tenancy_unissued_id',
      probe,
      premise: smallIntPathControlPremiseOf(mode, victimSetup, probe, {
        victimCanary,
        baselineId: baseline?.canary ?? null,
      }),
    })
  // The bound round facts -> the kernel's input (the one assembly seam: `prove-tenancy-kernel-input.ts`).
  const bound = {
    mode,
    probe,
    victimCanary,
    victimMint: ownerMint,
    victimTenant: ownerTenant,
    victimSetup,
    baseline,
  }
  const extras = { grantSeed, mutationMint, beforeRead, afterRead }
  const kernelInput = tenancyKernelInputOf(core, state, { ...bound, ...extras })
  const sealed = sealTenancyCanary(core, kernelInput)
  const judgedOver = [...state.exchanges]
  // CT-A no-mint baseline custody: a confirmed verdict is re-judged inside its one evaluation, before that evaluation is
  // accounted for (the veto never confirms).
  const noMintBaseline = seedMint || ownerMint ? null : baseline
  const held = buffer.hold(port =>
    judgeTenancyCanary(port, sealed, confirmed =>
      vetoConfirmedTenancy(
        port,
        state,
        { result: tenancySettledResult(confirmed, probe, judgedOver), probe, noMintBaseline },
        pathTemplate,
      ),
    ),
  )
  if (held.value.kind === 'vetoed') return buffer.adopt(held, held.value.veto)
  const { verdict } = held.value

  // Host-missing write evidence (no bound mutation mint / no owner afterRead) never let the kernel judge the claim: when
  // the kernel's FIRST rejection is exactly that absent input, settle the registered `inconclusive` host gap, never the
  // kernel's `refuted` weak/invalid-evidence code. Earlier-stage kernel refutations (tenant, anchor) keep precedence.
  const setupGap = tenancySetupGapOf({
    rejectedBy: verdict.rejectedBy,
    subReason: verdict.subReason ?? null,
    mutationCanarySupplied: mutationMint !== undefined,
    afterReadSupplied: afterRead !== undefined,
    probeBodyBinary: probe.binaryCustody !== undefined,
  })
  const hostGap =
    setupGap === 'missing_mutation_canary'
      ? rejectedSettlement(
          pathTemplate,
          'missing_mutation_canary',
          `${mode} mode needs kovo.mint('mutationCanary') carried by the cross-tenant probe write (kovo.diff probe arm)`,
        )
      : setupGap === 'missing_after_readback'
        ? // W0C: relays the kernel's missing `readback` control, so the host's fresh persistence read discharges it.
          withObligationUnsat(
            rejectedSettlement(
              pathTemplate,
              'missing_after_readback',
              `${mode} mode needs the victim owner's readback of the object after the probe: kovo.bind({ afterRead: res })`,
            ),
            verdict.obligationUnsat,
          )
        : null
  const result = buffer.adopt(held, hostGap ?? tenancySettledResult(verdict, probe, judgedOver))
  // Host auto-armers (B10a third-tenant control, P38 PRG witness): the kernel re-judges.
  // An armer never confirms by itself.
  const rejection = {
    rejectedBy: verdict.rejectedBy,
    mode,
    probe,
    victimMint: seedOrAdoptMint,
    victimSetup,
    beforeRead,
    afterRead,
    probeJarReplay,
    victimTenant: ownerTenant,
    citations: verdict.citations,
  }
  const resettle: TenancyResettle = (p, a) => settleTenancy(buffer, core, state, input, p, a)
  const armed = await autoArmTenancyRejection(core, state, rejection, armPolicy, resettle)
  if (armed.kind === 'settled') return armed.result
  // PULSE9: an empty / command-envelope write response the HTTP canary kernel cannot read still settles on a bracketed
  // DB row diff (no bracket: `null`, the legacy rejection stands).
  if (
    (mode === 'write' || mode === 'delete') &&
    !canarylessWrite &&
    !result.confirmed &&
    (isCommandEnvelopeWriteMiss(verdict.rejectedBy) || hostGap !== null)
  ) {
    const db = await settleBracketedDbRowDiff(buffer, core, state, probe, pathTemplate, mode)
    if (db?.kind === 'settled') return db.result
  }
  // A protocol read over POST (a GraphQL `query`) is a read round by the decoder, never by its HTTP method.
  if (!result.confirmed && mode === 'read' && isProtocolReadOverWriteMethod(probe))
    core.onCounter?.('coding_prove.tenancy.protocol_read_round')
  const runWide = (id: string) => runWideGrantPrincipalOf(core, id)
  const facts = hostGap
    ? null
    : tenancyRejectFactsOf(state.exchanges, rejection, victimCanary, runWide)
  return buffer.relay(result, r => withRejectFacts(r, facts))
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
    // run-axis stamps: the axis `priorRunGrants` share
    toKernel: roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d)),
    ensureAnonControl: async (probe, keepSecrets) => {
      await armPlannedNegControls(core, state, { family: 'handle_squat', probe, keepSecrets })
      await armAbsentAnonRefusalPair(core, state, probe, keepSecrets)
    },
    originQuiesce: (window, mode) => roundQuiesceWindowOf(core, state, window, mode, 'tenancy', []),
    priorRunGrants: exchanges => priorRunGrantsOf(core, exchanges).priorRunGrants,
  }
  return settleHandleSquat(buffer, deps, state, input, inferPathTemplate(input, state))
}

/** `secondary_fk_write` (`kovo.bind`) / `derived_copy` (role tags) bound, then the untouched kernel judges. */
async function settleSecondaryFk(
  buffer: JudgeBuffer,
  core: ProveHostCore,
  state: RoundState,
  pathTemplate: string | undefined,
  mode: 'secondary_fk_write' | 'derived_copy',
): Promise<RoundExecutionResult> {
  const fk = secondaryFkBindingsOf(state.bindings)
  const fkPlan =
    mode === 'derived_copy'
      ? planDerivedCopySettlement({
          ...state,
          toKernel: roundKernelView(core.evidence, state, (n, d) => core.onCounter?.(n, d)),
        })
      : fk.kind === 'rejected'
        ? fk
        : planSecondaryFkSettlement({
            ...state,
            ...fk,
            onCounter: core.onCounter,
            credentialCustodyOf: ex => roundHopCredentialCustody(core.evidence, ex),
          })
  if (!('probe' in fkPlan)) return rejectedSettlement(pathTemplate, fkPlan.reasonCode, fkPlan.hint)
  // Canary-blank post-probe anon replay, the small-int FK unissued-id control (kernel leg c), then the
  // `own_fk_differential` attach witness (pmr-ffcab819c9df), all after `afterRead`.
  const { probe, fkControl, ownFkControl } = fkPlan
  await armPlannedNegControls(core, state, {
    family: 'secondary_fk',
    probe,
    fkControl,
    ownFkControl,
  })
  await armAbsentAnonRefusalPair(core, state, probe, [])
  const quiesce = roundQuiesceWindowOf(core, state, fkPlan.window, mode, 'tenancy', [])
  const kernelInput = fkPlan.kernelInput(
    priorRunGrantsOf(core, state.exchanges).priorRunGrants,
    quiesce,
  )
  // The plan's bound owner seed / readback hops (their kernel exchanges, resolved back to the round's records).
  const hop = (id: string | undefined) => state.exchanges.find(e => e.exchangeId === id)
  const bindingLedger = tenancyBindingLedgerOf(core, state, sealRoundEnvelope(core, state), {
    victimCanary: kernelInput.victimCanary,
    probe,
    victimSetup: hop(kernelInput.victimSetupExchange?.exchangeId),
    beforeRead: hop(kernelInput.beforeReadExchange?.exchangeId),
    afterRead: hop(kernelInput.afterReadExchange?.exchangeId),
  })
  const sealed = sealTenancyCanary(core, { ...kernelInput, bindingLedger })
  const exchanges = [...state.exchanges]
  return buffer.settle(port =>
    tenancySettledResult(judgeTenancyCanary(port, sealed, () => null).verdict, probe, exchanges),
  )
}

/*
 * Tenancy rejection-armer obligation (`layer: verify`, C105 W0 + C104b Change 1; the `tenancy` route settlement's
 * auto-armer): routes a tenancy settlement's kernel rejection to the ONE host armer that can supply the missing wire
 * fact, then lets the untouched kernel judge again.
 *
 * - `collection_audience_unscoped` (B10a): a listing read whose owner FK the kernel binds only beside a NAMED
 *   third-tenant denial of the probe's exact request plane, strictly after the probe. The host arms that control
 *   (`armThirdTenantDenialControl`, anchored at the probe's host seq so only a post-probe denial counts): a principal of
 *   a tenant that is neither the resource owner's nor the prober's (host persona custody) replays the probe's exact read
 *   once, recorded on the round as `role: 'control'`; the round is then re-settled ONCE with `RESETTLED_POLICY` (no
 *   further arming). The kernel still re-checks the whole witness (`scopesAudience`: own credential, 403 / not-found,
 *   identical non-credential headers and sealed body, host order) and `outsiderServedListing` still vetoes, so a third
 *   tenant served the listing never scopes it (0 FP). Counts `coding_prove.tenancy.third_tenant_control_brokered` once
 *   the replay is sent, then exactly one `coding_prove.tenancy.third_tenant_control.<outcome>` terminal counter.
 * - `victim_object_binding_missing` (P38): a read whose owner create answered Post/Redirect/Get gets the two-create
 *   injectivity witness once (`prove-prg-disjoint-witness.ts`) and, when it was fully recorded, ONE re-settlement with
 *   `RESETTLED_POLICY`; only a confirmed one replaces the round's verdict. Exactly one
 *   `coding_prove.tenancy.prg_witness.<outcome>` terminal counter.
 * - `readback_operation_mismatch` (recall-074ad9ed52): owner readbacks that differ on session-jar cookies alone. The host
 *   re-sends the `afterRead` once under the jar its `beforeRead` presented (`prove-jar-snapshot-replay.ts`) and re-settles
 *   ONCE with that replay in the readback slot; only a confirmed one replaces the round's verdict. The original
 *   `afterRead` stays on the transcript. Exactly one `coding_prove.tenancy.jar_replay.<outcome>` terminal counter.
 *
 * Every armer sends in-pass, at most once per (claim, probe, kind) of a round (`RoundState.tenancyRearms`): a later pass
 * or a universal sibling finds the B10a control and the P38 witness hops on the transcript its own settlement already
 * judged, so it keeps that verdict (`coding_prove.tenancy.rearm_spent.<kind>`); a jar replay stands in for another hop,
 * so the one recorded replay is judged again with no new send.
 *
 * Any other rejection, and every settlement under `RESETTLED_POLICY`, keeps the round's own verdict.
 */

const BROKERED_COUNTER = 'coding_prove.tenancy.third_tenant_control_brokered'
const PRG_WITNESS_COUNTER_PREFIX = 'coding_prove.tenancy.prg_witness'
const JAR_REPLAY_COUNTER_PREFIX = 'coding_prove.tenancy.jar_replay'
const REARM_SPENT_COUNTER_PREFIX = 'coding_prove.tenancy.rearm_spent'
const AUDIENCE_COUNTER_PREFIX = 'coding_prove.tenancy.third_tenant_control'

/** A rejected tenancy settlement's kernel code and the custody facts its armers read. */
export interface TenancyRejectionClaim extends PrgWitnessClaim {
  readonly rejectedBy: string | null
  readonly probe: RecordedProveExchange
  /** The owner's pre-probe readback the write / delete kernel anchors on (`undefined`: none recorded). */
  readonly beforeRead: RecordedProveExchange | undefined
  /** The owner's post-probe readback the kernel judged (`undefined`: none). */
  readonly afterRead: RecordedProveExchange | undefined
  /** The host's replay of a peer read's probe under its `attackerBaseline` jar, sent right after the probe. */
  readonly probeJarReplay: JarReplayOutcome
  /** Host-custodied tenant of the bound resource owner (`null`: unattested, never armed). */
  readonly victimTenant: string | null
}

/** Re-settles the SAME round (its brokered control or witness included) under `policy`. */
export type TenancyResettle = (
  policy: RejectionArmPolicy,
  afterRead: SettledAfterRead,
) => Promise<RoundExecutionResult>

/** The armer's verdict: a replacement settlement, or the round keeps its own. */
export type TenancyAutoArm =
  | { readonly kind: 'settled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'kept' }

const KEPT: TenancyAutoArm = Object.freeze({ kind: 'kept' })

/** Why no B10a control was brokered (the `ineligible` counter suffix). */
type AudienceControlIneligible =
  | 'non_read_mode'
  | 'unreplayable_probe'
  | 'victim_tenant_unattested'
  | 'control_already_recorded'
  | 'prober_tenant_unattested'
  | 'no_foreign_tenant_persona'
  | 'control_first_peer_missing'
  | 'replay_failed'
  | 'peer_placeholder_unfilled'

type AudienceControlOutcome =
  | { readonly kind: 'resettled'; readonly result: RoundExecutionResult }
  | { readonly kind: 'outsider_served' }
  | { readonly kind: 'ineligible'; readonly reason: AudienceControlIneligible }

/**
 * The (claim, probe, kind) identity of one re-arm: `probe` as that kind's evidence is anchored to it, then the bound
 * facts its arm reads. A B10a denial and a jar replay count only for the probe exchange they follow, so a re-sent probe
 * arms its own; the P38 witness is anchored on the owner's create, so any re-send of the probe's operation shares it.
 */
const rearmKeyOf = (
  kind: TenancyRearmKind,
  probe: readonly string[],
  claim: readonly (string | null | undefined)[],
): string => JSON.stringify([kind, probe, claim.map(c => c ?? null)])

/** The probe's operation as its persona sent it: what a host re-send of the same probe repeats. */
const probeOperation = (p: RecordedProveExchange): readonly string[] => [
  p.actorPersona,
  p.method.toUpperCase(),
  p.origin,
  p.pathAndQuery,
]

/** Spends the round's one re-arm of `key`; `false` (counted): an earlier settlement of the round already sent it. */
function spendRearm(
  core: ProveHostCore,
  state: RoundState,
  kind: 'third_tenant_control' | 'prg_witness',
  key: string,
): boolean {
  const { sent } = state.tenancyRearms
  if (sent.has(key)) {
    core.onCounter?.(`${REARM_SPENT_COUNTER_PREFIX}.${kind}`)
    return false
  }
  sent.add(key)
  return true
}

/** The round's one jar replay of `later` under `earlier`'s jar for `probe`: sent on first demand, then held. */
export async function jarReplayOnce(
  core: ProveHostCore,
  state: RoundState,
  kind: 'after_read_jar' | 'probe_jar',
  probe: RecordedProveExchange,
  arms: {
    readonly mode: string
    readonly earlier: RecordedProveExchange | undefined
    readonly later: RecordedProveExchange | undefined
  },
  send: () => Promise<JarReplayOutcome>,
): Promise<JarReplayOutcome> {
  const { jarReplays } = state.tenancyRearms
  const { mode, earlier, later } = arms
  const key = rearmKeyOf(kind, [probe.exchangeId], [mode, earlier?.exchangeId, later?.exchangeId])
  const held = jarReplays.get(key)
  if (held !== undefined) {
    if (held.kind === 'replayed') core.onCounter?.(`${REARM_SPENT_COUNTER_PREFIX}.${kind}`)
    return held
  }
  const replay = await send()
  jarReplays.set(key, replay)
  return replay
}

/** Routes a tenancy rejection to its host armer (see the module doc); `RESETTLED_POLICY` never arms. */
export async function autoArmTenancyRejection(
  core: ProveHostCore,
  state: RoundState,
  claim: TenancyRejectionClaim,
  policy: RejectionArmPolicy,
  settle: TenancyResettle,
): Promise<TenancyAutoArm> {
  if (policy.kind === 'resettled') return KEPT
  const onCounter = armerCounterSinkOf(core)
  const { mode, probe, beforeRead, afterRead } = claim
  switch (claim.rejectedBy) {
    case 'collection_audience_unscoped': {
      const key = rearmKeyOf('third_tenant_control', [probe.exchangeId], [mode, claim.victimTenant])
      if (!spendRearm(core, state, 'third_tenant_control', key)) return KEPT
      const outcome = await audienceControlOutcome(core, state, claim, settle)
      const suffix = outcome.kind === 'ineligible' ? `ineligible.${outcome.reason}` : outcome.kind
      onCounter(`${AUDIENCE_COUNTER_PREFIX}.${suffix}`)
      return outcome.kind === 'resettled' ? { kind: 'settled', result: outcome.result } : KEPT
    }
    case 'victim_object_binding_missing': {
      const key = rearmKeyOf('prg_witness', probeOperation(probe), [
        mode,
        claim.victimSetup?.exchangeId,
      ])
      if (!spendRearm(core, state, 'prg_witness', key)) return KEPT
      const witness = await recordPrgDisjointWitness(core, state, claim, policy)
      if (witness.kind === 'ineligible') {
        onCounter(`${PRG_WITNESS_COUNTER_PREFIX}.ineligible.${witness.reason}`)
        return KEPT
      }
      const result = await settle(RESETTLED_POLICY, RECORDED_AFTER_READ)
      onCounter(`${PRG_WITNESS_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_unbound'}`)
      return result.confirmed ? { kind: 'settled', result } : KEPT
    }
    case 'readback_operation_mismatch': {
      const arms = { mode, earlier: beforeRead, later: afterRead }
      const send = () => replayAfterReadOnBeforeJar(core, state, claim)
      const replay = await jarReplayOnce(core, state, 'after_read_jar', probe, arms, send)
      return jarReplayed(replay, 'jar_replayed', onCounter, settle)
    }
    case 'missing_attacker_baseline_control':
      return jarReplayed(claim.probeJarReplay, 'probe_jar_replayed', onCounter, settle)
    default:
      return KEPT
  }
}

/** Re-settles the round on the host's jar-ablation replay (`slot`: the hop it stands in for); the kernel judges it. */
async function jarReplayed(
  replay: JarReplayOutcome,
  slot: Exclude<SettledAfterRead['kind'], 'recorded'>,
  onCounter: ArmerCounterSink,
  settle: TenancyResettle,
): Promise<TenancyAutoArm> {
  if (replay.kind === 'ineligible') {
    onCounter(`${JAR_REPLAY_COUNTER_PREFIX}.ineligible.${replay.reason}`)
    return KEPT
  }
  const result = await settle(RESETTLED_POLICY, { kind: slot, exchange: replay.exchange })
  onCounter(`${JAR_REPLAY_COUNTER_PREFIX}.${result.confirmed ? 'recovered' : 'still_rejected'}`)
  return result.confirmed ? { kind: 'settled', result } : KEPT
}

async function audienceControlOutcome(
  core: ProveHostCore,
  state: RoundState,
  claim: TenancyRejectionClaim,
  settle: TenancyResettle,
): Promise<AudienceControlOutcome> {
  const onCounter = armerCounterSinkOf(core)
  const ineligible = (reason: AudienceControlIneligible) =>
    ({ kind: 'ineligible', reason }) as const
  const { probe } = claim
  if (claim.mode !== 'read') return ineligible('non_read_mode')
  if (!isReplayableReadProbe(probe)) return ineligible('unreplayable_probe')
  if (claim.victimTenant === null || claim.victimTenant === '')
    return ineligible('victim_tenant_unattested')
  const recorded = [...state.exchanges]
  const control = await armThirdTenantDenialControl(core, state, {
    ownerTenantId: claim.victimTenant,
    proberPersona: probe.actorPersona,
    probe,
    // B10a credits only a strictly post-probe denial: an earlier one is never reused as the control.
    anchorSeq: probe.seq,
    recorded,
  })
  const replayed = (exchangeId: string): boolean => !recorded.some(e => e.exchangeId === exchangeId)
  if (control.ok) {
    // A post-probe denial the kernel already saw and still refused: re-settling cannot change the verdict.
    if (control.source === 'recorded') return ineligible('control_already_recorded')
    onCounter(BROKERED_COUNTER)
    return { kind: 'resettled', result: await settle(RESETTLED_POLICY, RECORDED_AFTER_READ) }
  }
  switch (control.reason) {
    case 'peer_not_denied':
      if (replayed(control.exchangeId)) onCounter(BROKERED_COUNTER)
      // A third tenant served the probed listing: an all-authenticated audience, never scoped (the rejection stands).
      return { kind: 'outsider_served' }
    case 'prober_tenant_unattested':
    case 'no_foreign_tenant_persona':
    case 'control_first_peer_missing':
    case 'replay_failed':
    case 'peer_placeholder_unfilled':
      return ineligible(control.reason)
    default:
      return assertNever(control)
  }
}
