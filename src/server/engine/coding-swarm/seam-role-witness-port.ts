/**
 * The seam's RBAC premise + KIS ports (extracted from `seam-kernel-port.ts`, C62-CORE a):
 *
 *   - `createRoleWitnessPort`  -> the run's live role-denial ledger bound as the prove host's `getRoleDenialWitnesses`.
 *                                 `bound` exposes the host-recorded same-tenant denial witnesses; a seam without
 *                                 a ledger is explicitly `unavailable` (no silent empty-ledger fallback). C105 W0: the
 *                                 ledger may also hold Phase-0 captures (`backfillRoleDenialLedgerFromPhase0`, bound to
 *                                 attested fingerprint + auth generation) whose ids the round's fact log never holds, so
 *                                 the prove host's fact-log merge refuses them (`unsequenced`); `dispatchOrderOf` stays
 *                                 the ledger's own order and never vouches for a backfilled hop's host position.
 *                                 DJ-SDR S2: `sameOriginExchanges` is the ledger's complete per-origin veto transcript
 *                                 (backfilled hops named veto-only; a cut body or dropped hop reads `truncated`).
 *   - `seamKernelSnapshotPort` -> the run's KIS store as the prove host's kernel-snapshot tap (every family the port
 *                                 exposes), bounded by the caller's registered `KIS_RUN_STORAGE_CEILING_BYTES`
 *                                 (`run-safety-budgets.ts`), plus the run's emit-time `VerifyResultLinkage` ledger
 *                                 (decisive probe exchange -> `KisSnapshotId`; once the ceiling clips, an unlinked
 *                                 probe links as `storage_ceiling_clipped`).
 *   - `reportPreflightRefusal` -> one 0-send static refusal -> `coding_prove.preflight_refused` (never a verdict row).
 *   - `reportSeamVerdict`      -> one final verdict -> `v9.option7.verify_result` + its linkage record.
 */
import { defineContract, invariant, tokenFact } from '../../core/contracts/index.ts'
import type { ProveKernelSnapshotPort } from '../../verify/coding-prove/prove-host-core.ts'
import type {
  ProveForkRoleWitnessPort,
  ProveRoleWitnessPort,
  SameOriginTranscript,
} from '../../verify/coding-prove/prove-host-ports.ts'
import {
  liveKernelKisTaps,
  persistV11Kis,
  type KernelVerdictLinkage,
  type KisSnapshotId,
  type LiveKernelKisTaps,
  type PreKernelStage,
  type V11KisSink,
  type VerifyResultLinkage,
} from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  captureKernelDirectSnapshot,
  type HostGapRound,
  type RejectedRoundGap,
} from '../../verify/replay/kis-host-gap-capsule.ts'
import {
  captureCausalProofSnapshot,
  type KernelInputSnapshotV1,
} from '../../verify/replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot } from '../../verify/replay/kis-extended-capsules.ts'
import { kisTextMemo } from '../../verify/replay/kis-text-work.ts'
import { liveKisSink, resolvedOpIdOf } from '../../verify/replay/live-kis-sink.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRoleDenialLedger } from '../live-role-denial-ledger.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { assertNever } from './seam-contracts.ts'
import type { HostConfirmedProofReceipt } from './seam-host-receipt.ts'
import { targetRouteFieldsOf, type VerdictTargetRoute } from './seam-verdict-target-route.ts'
import type { VerifySettlementSource } from './swarm-floor.ts'

/** The ledger surface the role-witness port reads (the run's `LiveRoleDenialLedger`). */
type RoleWitnessLedger = Pick<
  LiveRoleDenialLedger,
  'witnesses' | 'dispatchOrderOf' | 'sameOriginExchanges'
>

export function createRoleWitnessPort(ledger: RoleWitnessLedger | null): ProveRoleWitnessPort {
  if (!ledger) return { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' }
  return {
    kind: 'bound',
    witnesses: filter => ledger.witnesses(filter),
    dispatchOrderOf: ex => ledger.dispatchOrderOf(ex),
    sameOriginExchanges: origin => ledger.sameOriginExchanges(origin),
  }
}

/** A fork's transcript plus the live target's, whose hops only veto (`backfilled`); either one cut: `truncated`. */
function withCanonicalVetoes(
  fork: SameOriginTranscript,
  canonical: SameOriginTranscript,
): SameOriginTranscript {
  if (fork.kind === 'truncated' || canonical.kind === 'truncated') return { kind: 'truncated' }
  return {
    kind: 'complete',
    exchanges: Object.freeze([...canonical.exchanges, ...fork.exchanges]),
    backfilled: new Set([...canonical.exchanges.map(e => e.exchangeId), ...fork.backfilled]),
  }
}

/**
 * The role witnesses of one proof round's own fork: every credited denial was refused on that fork
 * (`LiveRoleDenialLedger.forks`). The live target still vetoes ({@link withCanonicalVetoes}).
 */
export function createForkRoleWitnessPort(
  ledger: LiveRoleDenialLedger | null,
): ProveForkRoleWitnessPort {
  if (!ledger) return { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' }
  return {
    kind: 'bound',
    open: forkId => {
      const fork = ledger.forks.open(forkId)
      return {
        witnesses: createRoleWitnessPort({
          witnesses: filter => fork.witnesses(filter),
          dispatchOrderOf: ex => fork.dispatchOrderOf(ex),
          sameOriginExchanges: origin =>
            withCanonicalVetoes(
              fork.sameOriginExchanges(origin),
              ledger.sameOriginExchanges(origin),
            ),
        }),
        close: () => ledger.forks.close(forkId),
      }
    },
  }
}

/** The run's emit-time verdict -> KIS linkage (read once per final verdict). */
export interface SeamKisLinkage {
  linkOf(probeExchangeId: string | null): KernelVerdictLinkage
}

/** The prove host's KIS tap, the verdict linkage it feeds, and the round-close capture of a host-rejected round. */
export interface SeamKernelSnapshots {
  readonly port: ProveKernelSnapshotPort
  readonly linkage: SeamKisLinkage
  /**
   * Seal the standing rejection of one settled proof as a non-codec capsule (`kernel_direct`: a codec-less kernel judged
   * it; `kernel_capsule_lost`: a kernel judged it, but its capsule was not saved; `host_gap`: none did), unless a kernel
   * capsule already holds the round; and the round's open claim (`effect_policy_open`) whatever holds it. Called once per
   * final verdict, never from inside a settlement arm.
   */
  readonly captureHostGap: (round: RejectedRoundGap) => void
}

/** What the run holds of the kernel evaluations on one exchange, or on one round's exchanges. */
type RoundKernelCustody =
  /** The store kept a capsule of it. */
  | { readonly kind: 'capsule'; readonly kisId: KisSnapshotId }
  /** A kernel oracle with no capsule codec judged it. */
  | { readonly kind: 'kernel_direct' }
  /** A kernel oracle judged it, and its capsule was not saved. */
  | { readonly kind: 'kernel_capsule_lost' }
  /** No kernel oracle judged it. */
  | { readonly kind: 'host_gap' }

function custodyRank({ kind }: RoundKernelCustody): number {
  switch (kind) {
    case 'capsule':
      return 3
    case 'kernel_direct':
      return 2
    case 'kernel_capsule_lost':
      return 1
    case 'host_gap':
      return 0
    default:
      return assertNever(kind, 'RoundKernelCustody')
  }
}

/** How a rejected round with no capsule of its own is sealed. */
const NON_CODEC_CAPTURES = {
  kernel_direct: captureKernelDirectSnapshot,
  kernel_capsule_lost: captureKernelCapsuleLostSnapshot,
  host_gap: captureHostGapSnapshot,
} satisfies Record<Exclude<RoundKernelCustody['kind'], 'capsule'>, typeof captureHostGapSnapshot>

/** The stronger custody of two evaluations; the later one on a tie (the latest capsule is the linked one). */
const strongerCustody = (a: RoundKernelCustody, b: RoundKernelCustody): RoundKernelCustody =>
  custodyRank(b) >= custodyRank(a) ? b : a

/**
 * The run's KIS store as the prove host's kernel-snapshot tap: each host kernel evaluation the port exposes (confirmed
 * AND rejected) persists the same secret-free capsule (`liveKisSink`), so the lead tap's `premise_gap` admission
 * replays a rejection and `scripts/check-kis-flips.mts` replays every capsule offline. Write-only: the tap never
 * reads or alters a verdict. Every persisted capsule is read back and compared with its live verdict
 * (`kis-live-parity.ts`, counted as `kis.parity.*`), and its store-minted `KisSnapshotId` is indexed by its decisive
 * probe exchange (latest evaluation wins), bounded by `ceilingBytes` of persisted capsule JSON per run.
 */
export function seamKernelSnapshotPort(
  seam: V9Option7ExecutionSeam,
  runId: string,
  bump: (name: string) => void,
  ceilingBytes: number,
): SeamKernelSnapshots {
  // Every probe a kernel evaluation judged. Run-scoped: owned by the run's kernel port and released with it, one entry
  // per evaluated probe. An absent probe was never judged.
  const custodyByProbe = new Map<string, RoundKernelCustody>()
  const custodyOf = (probe: string): RoundKernelCustody =>
    custodyByProbe.get(probe) ?? { kind: 'host_gap' }
  const recordCustody = (probe: string, custody: RoundKernelCustody): void =>
    void custodyByProbe.set(probe, strongerCustody(custodyOf(probe), custody))
  // Capsules whose own verdict is an open policy: the source review already has that round.
  const openPolicyCapsules = new Set<KisSnapshotId>()
  // c111 W0-B: content-addressed bodies already stored for the run (each counted once; bounded by `ceilingBytes`).
  const storedDigests = new Set<string>()
  // Every proof redacts the run's whole history again: the text-only part of it is done once per run.
  const texts = kisTextMemo()
  let persistedBytes = 0
  let clipped = 0
  const linkage: SeamKisLinkage = {
    linkOf: probe => {
      if (probe === null) return { kind: 'uncaptured', reason: 'no_decisive_probe' }
      const custody = custodyOf(probe)
      if (custody.kind === 'capsule') return { kind: 'linked', kisId: custody.kisId }
      // Once the ceiling clipped a capsule, an unlinked probe is never claimed as a plain capture gap.
      return {
        kind: 'uncaptured',
        reason: clipped > 0 ? 'storage_ceiling_clipped' : 'no_snapshot_for_probe',
      }
    },
  }
  const personas = seam.swarmRuntime?.personas
  if (!personas)
    return {
      port: { kind: 'unavailable', reason: 'seam_personas_absent' },
      linkage,
      captureHostGap: () => bump('kis.host_gap.personas_absent'),
    }
  const clip = (incomingBytes: number): void => {
    bump('kis.run_storage_ceiling_clipped')
    if (++clipped === 1) {
      const detail = { ceilingBytes, persistedBytes, incomingBytes }
      seam.storage.event(
        runId,
        'kis.run_storage_ceiling_clipped',
        'KIS run storage ceiling reached',
        detail,
      )
    }
  }
  /** `linked`: the capsule is the one its probe's verdict links to. `opIdOf`: the operation that capsule is stored under. */
  const getSink = (linked: boolean, opIdOf: () => string | null): V11KisSink | undefined => {
    if (persistedBytes >= ceilingBytes) {
      clip(0)
      return undefined
    }
    const sink = liveKisSink(seam.storage, runId, opIdOf(), texts)
    if (!sink) return undefined
    const store = sink.store
    let savedReason: string | null = null
    return {
      ...sink,
      onResult: result => {
        if (result.saved) {
          const { probe, parity } = result.readBack
          if (savedReason === EFFECT_POLICY_OPEN) openPolicyCapsules.add(result.snapshotId)
          if (probe === null) bump('kis.snapshot_probe_unreadable')
          else if (linked) recordCustody(probe, { kind: 'capsule', kisId: result.snapshotId })
          bump('kis.parity.evaluated')
          bump(`kis.parity.${parity.kind}`)
        }
        sink.onResult(result)
      },
      store: {
        readKisExchange: (id, sha256) => store.readKisExchange(id, sha256),
        insertKernelInputSnapshot: insert => {
          // Admit the capsule's FULL persisted bytes (snapshot JSON + bodies new to the run) before writing: the run
          // never overshoots its ceiling, however many externalized bodies one capsule carries.
          const fresh = insert.exchanges.filter(e => !storedDigests.has(e.sha256))
          const incomingBytes = fresh.reduce(
            (n, e) => n + Buffer.byteLength(e.body, 'utf8'),
            Buffer.byteLength(insert.snapshotJson, 'utf8'),
          )
          if (persistedBytes + incomingBytes > ceilingBytes) {
            clip(incomingBytes)
            return { refused: 'run_storage_ceiling_clipped', incomingBytes }
          }
          const row = store.insertKernelInputSnapshot(insert)
          if ('refused' in row) return row
          savedReason = insert.reasonCode
          persistedBytes += incomingBytes
          for (const e of fresh) storedDigests.add(e.sha256)
          return row
        },
      },
    }
  }
  /** The sink of a kernel evaluation: a capsule it fails to save still leaves the probe judged. */
  const getKernelSink = (opIdOf: () => string | null): V11KisSink | undefined => {
    const sink = getSink(true, opIdOf)
    if (!sink) return undefined
    return {
      ...sink,
      onResult: result => {
        if (!result.saved) {
          if (result.probe === null) bump('kis.kernel_capsule_lost.probe_unknown')
          else recordCustody(result.probe, { kind: 'kernel_capsule_lost' })
        }
        sink.onResult(result)
      },
    }
  }
  /** The taps of one evaluation, stored under the operation its capsule's probe names. */
  const tapsOf = (capture: () => KernelInputSnapshotV1): LiveKernelKisTaps =>
    liveKernelKisTaps(() => getKernelSink(() => resolvedOpIdOf(capture, texts)), personas)
  const port: ProveKernelSnapshotPort = {
    kind: 'bound',
    // The tenancy kernel names its own operation (`operationKey`), which the capture stores.
    onTenancyCanaryEvaluated: liveKernelKisTaps(() => getKernelSink(() => null), personas)
      .onTenancyCanaryEvaluated,
    onProjectorSettled: s => tapsOf(() => s).onProjectorSettled(s),
    onCausalProofEvaluated: (r, v) =>
      tapsOf(() => captureCausalProofSnapshot(r, v)).onCausalProofEvaluated(r, v),
    onScenarioOracleEvaluated: e =>
      tapsOf(() => captureScenarioSnapshot(e)).onScenarioOracleEvaluated(e),
    onDirectKernelEvaluated: probeIds => {
      for (const id of probeIds) recordCustody(id, { kind: 'kernel_direct' })
    },
  }
  const captureHostGap = (round: RejectedRoundGap): void => {
    // A kernel may judge a round on another of its exchanges than the decisive probe: that round is no host gap either.
    const custodies = (round.claims.transcript ?? []).map(custodyOf)
    const { kind } = custodies.reduce(strongerCustody, { kind: 'host_gap' })
    // Counts every round a kernel judged (never a host gap), whether its capsule is the kernel's own or sealed below.
    if (kind !== 'host_gap') bump('kis.host_gap.kernel_sealed')
    const { openClaim, custody: sealed, ...rejected } = round
    const seal = (custody: keyof typeof NON_CODEC_CAPTURES, gap: HostGapRound): void => {
      // The verdict links to the capsule of the claim it was attributed to, never to another candidate's.
      const captureGap = NON_CODEC_CAPTURES[custody]
      const kisSink = getSink(gap.oracle === rejected.oracle, () =>
        resolvedOpIdOf(() => captureGap(gap), texts),
      )
      const result = persistV11Kis({ kisSink, personas }, gap.oracle, ps =>
        captureGap(gap, { ...sealed, opId: kisSink?.opId ?? null, personas: ps }),
      )
      bump(`kis.${custody}.${result?.saved ? 'captured' : 'not_persisted'}`)
    }
    if (kind !== 'capsule') seal(kind, rejected)
    if (openClaim === null) return
    // A capsule of another claim never stands in for the open one: no kernel judged that policy, and its review needs it.
    const isSealed =
      (kind !== 'capsule' && openClaim === rejected.oracle) ||
      custodies.some(c => c.kind === 'capsule' && openPolicyCapsules.has(c.kisId))
    if (!isSealed)
      seal('host_gap', { ...rejected, oracle: openClaim, reasonCode: EFFECT_POLICY_OPEN })
  }
  return { port, linkage, captureHostGap }
}

/** How a final verdict reached settlement: through a kernel evaluation, or refused before any oracle ran. */
export type SeamVerdictPath =
  | { readonly kind: 'kernel'; readonly probeExchangeId: string | null }
  | { readonly kind: 'pre_kernel'; readonly stage: PreKernelStage }

const PRE_KERNEL_NEVER_CONFIRMED = defineContract(
  'engine.seam.pre_kernel_never_confirmed',
  'soundness',
)
const PRE_KERNEL_STAGES: readonly PreKernelStage[] = ['oracle_unroutable', 'seam_fact_log_absent']

/**
 * Emit-time linkage of one final verdict. FP firewall: a pre-kernel path carrying a confirmed verdict is a `soundness`
 * breach and throws (fail closed: no `pre_kernel_reject` record can ever carry a confirmation).
 */
export function verifyResultLinkageOf(
  confirmed: boolean,
  path: SeamVerdictPath,
  kis: SeamKisLinkage,
): VerifyResultLinkage {
  switch (path.kind) {
    case 'kernel':
      return kis.linkOf(path.probeExchangeId)
    case 'pre_kernel':
      invariant(PRE_KERNEL_NEVER_CONFIRMED, !confirmed, {
        stage: tokenFact(PRE_KERNEL_STAGES, path.stage),
      })
      return { kind: 'pre_kernel_reject', stage: path.stage }
    default:
      return assertNever(path, 'SeamVerdictPath')
  }
}

/** Counter and event kind of a proof script the host refused before any request. */
const PREFLIGHT_REFUSED = 'coding_prove.preflight_refused'

/** The seam surface one verdict report writes to (`seam.onEvent` + the bridge counter sink). */
export interface SeamVerdictSink {
  readonly seam: Pick<V9Option7ExecutionSeam, 'onEvent'>
  readonly kis: SeamKisLinkage
  bump(name: string): void
}

/**
 * One static preflight refusal (`ProofScriptOutcome.preflightRefused`: no round ran, zero requests sent) -> its own
 * `coding_prove.preflight_refused` event + counter, never a `v9.option7.verify_result` row: live-round readers count
 * only proofs that reached the wire. Codes only.
 */
export function reportPreflightRefusal(
  sink: Pick<SeamVerdictSink, 'seam' | 'bump'>,
  source: VerifySettlementSource,
  v: { readonly oracle: string; readonly reasonCode: string; readonly failedStage: string },
): void {
  const { oracle: oracleId, reasonCode, failedStage } = v
  sink.bump(PREFLIGHT_REFUSED)
  sink.seam.onEvent?.(PREFLIGHT_REFUSED, `${oracleId} ${reasonCode}`, {
    source,
    oracleId,
    failedStage,
    reasonCode,
  })
}

/**
 * One final seam verdict -> the run's structured verdict event (`v9.option7.verify_result`, the same secret-free
 * stream), so run forensics / recall / coverage readers see every prove-host settlement, followed by
 * its `v9.option7.verify_result_linkage` record (the verdict + its `VerifyResultLinkage`, the offline replay's join).
 * Codes and ids only (never request / response material); neither event alters the verdict. `source` tags the caller
 * (`agent_prove`: an agent proof script); `target` stamps the
 * fact-log-sealed route (`targetMethod` + query-stripped `targetPath`, else the named gap) on both events.
 */
export function reportSeamVerdict(
  sink: SeamVerdictSink,
  mode: HostConfirmedProofReceipt['settlement'],
  source: VerifySettlementSource,
  v: {
    readonly confirmed: boolean
    readonly oracle: string
    readonly reasonCode: string | null
    readonly failedStage: string
    readonly findingId: string | null
    /** A rejected two-round proof's `rejectionFacts.witness.kind`; `null`: confirmed or no witness. */
    readonly witnessKind: string | null
  },
  path: SeamVerdictPath,
  target: VerdictTargetRoute,
): void {
  const route = targetRouteFieldsOf(target)
  const linkage = verifyResultLinkageOf(v.confirmed, path, sink.kis)
  const outcome = v.confirmed ? 'confirmed' : 'rejected'
  sink.seam.onEvent?.(
    'v9.option7.verify_result',
    `${v.oracle} ${outcome}`,
    v.confirmed
      ? {
          verified: true,
          outcome,
          mode,
          source,
          oracleId: v.oracle,
          findingId: v.findingId,
          ...route,
        }
      : {
          verified: false,
          outcome,
          mode,
          source,
          oracleId: v.oracle,
          failedStage: v.failedStage,
          rejectedBy: v.reasonCode ?? 'kernel_rejected',
          reason: v.reasonCode ?? 'kernel_rejected',
          witnessKind: v.witnessKind,
          ...route,
        },
  )
  const detail = {
    verified: v.confirmed,
    outcome,
    mode,
    source,
    oracleId: v.oracle,
    linkage,
    ...route,
  }
  sink.seam.onEvent?.('v9.option7.verify_result_linkage', `${v.oracle} ${linkage.kind}`, detail)
  // Final-verdict tally (the verify layer's `coding_prove.reject.witness_kind.*` counts rejected-round diagnostics).
  if (!v.confirmed) sink.bump(`coding_prove.verify_result.witness_kind.${v.witnessKind ?? 'none'}`)
  if (linkage.kind === 'linked') sink.bump('kis.verify_result_linked_count')
  else sink.bump(`kis.verify_result_${linkage.kind}_count`)
}
