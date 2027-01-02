/**
 * The seam's RBAC premise + KIS ports (extracted from `seam-kernel-port.ts`, C62-CORE a):
 *
 *   - `createRoleWitnessPort`  -> the run's live role-denial ledger bound as the prove host's `getRoleDenialWitnesses`.
 *                                 `bound` exposes the host-recorded same-tenant denial witnesses; a seam without
 *                                 a ledger is explicitly `unavailable` (no silent empty-ledger fallback). Phase-0
 *                                 captures never pair: they join the transcript only (`backfillVetoTranscriptFromPhase0`).
 *                                 DJ-SDR S2: `sameOriginExchanges` is the ledger's complete per-origin veto transcript
 *                                 (backfilled hops named veto-only; a cut body or dropped hop reads `truncated`).
 *   - `seamKernelSnapshotPort` -> the run's KIS store as the prove host's kernel-snapshot tap (every family the port
 *                                 exposes), bounded by the caller's registered `KIS_RUN_STORAGE_CEILING_BYTES`
 *                                 (`run-safety-budgets.ts`), plus the run's emit-time `VerifyResultLinkage` ledger
 *                                 (verdict on a probe exchange -> the `SnapshotId` of an evaluation of its own outcome;
 *                                 once the ceiling clips, an unlinked probe links as `storage_ceiling_clipped`).
 *   - `reportPreflightRefusal` -> one 0-send static refusal -> `coding_prove.preflight_refused` (never a verdict row).
 *   - `seamVerdictPathOf`      -> whether a final verdict was judged by a kernel, or its round failed before one ran.
 *   - `reportSeamVerdict`      -> one final verdict -> `v9.option7.verify_result` + its linkage record.
 */
import { defineContract, invariant, tokenFact } from '../../core/contracts/index.ts'
import {
  createEvaluationLedger,
  mintEvaluationId,
  type EvaluationCustody,
  type EvaluationId,
  type SnapshotId,
} from '../../verify/coding-prove/prove-evaluation-identity.ts'
import type { ProveRejectionFacts } from '../../verify/coding-prove/prove-rejection-facts.ts'
import type { ProveKernelSnapshotPort } from '../../verify/coding-prove/prove-host-core.ts'
import { isAuthzClaim } from '../../verify/coding-prove/prove-oracle-routing.ts'
import type {
  ProveForkRoleWitnessPort,
  ProveRoleWitnessPort,
  SameOriginTranscript,
} from '../../verify/coding-prove/prove-host-ports.ts'
import {
  liveKernelKisTaps,
  persistV11Kis,
  type KernelVerdictLinkage,
  type PreKernelStage,
  type V11KisSink,
  type VerifyResultLinkage,
} from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import {
  captureHostGapSnapshot,
  captureKernelCapsuleLostSnapshot,
  captureKernelDirectSnapshot,
  claimHeldBy,
  type HostGapRound,
  type RejectedRoundGap,
} from '../../verify/replay/kis-host-gap-capsule.ts'
import { createKisSaveThread, type KisOperation } from '../../verify/replay/kis-save-thread.ts'
import { liveKisSink } from '../../verify/replay/live-kis-sink.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRoleDenialLedger } from '../live-role-denial-ledger.ts'
import type {
  ProofScriptErrorClass,
  ProofScriptOutcome,
} from '../../core/ports/kovo-scan-runtime.ts'
import { EFFECT_POLICY_OPEN } from '../../core/ports/reject-reason-codes.ts'
import { recordSealedDeliveries } from '../../storage/repos/sealed-delivery-facts.ts'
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
    vetoWitnesses: () => [],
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
 * (`LiveRoleDenialLedger.forks`). The live target still vetoes, by its denials (`vetoWitnesses`) and its transcript
 * ({@link withCanonicalVetoes}).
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
        witnesses: {
          kind: 'bound',
          witnesses: filter => fork.witnesses(filter),
          vetoWitnesses: filter => ledger.witnesses(filter),
          dispatchOrderOf: ex => fork.dispatchOrderOf(ex),
          sameOriginExchanges: origin =>
            withCanonicalVetoes(
              fork.sameOriginExchanges(origin),
              ledger.sameOriginExchanges(origin),
            ),
        },
        close: () => ledger.forks.close(forkId),
      }
    },
  }
}

/** The run's emit-time verdict -> KIS linkage (read once per final verdict). */
export interface SeamKisLinkage {
  /** `proofExchanges`: the verdict's own exchanges, read where no kernel judged the probe itself. */
  linkOf(
    probeExchangeId: string | null,
    confirmed: boolean,
    proofExchanges: readonly string[],
  ): KernelVerdictLinkage
  /**
   * Whether the run can attest that no kernel evaluation judged any of `exchangeIds`. `false` once any evaluation of the
   * run went unfiled (no store or persona roster, a clipped capsule, an unread probe): it may have judged one of them.
   */
  isUnjudged(exchangeIds: readonly string[]): boolean
}

/** The prove host's KIS tap, the verdict linkage it feeds, and the round-close capture of a host-rejected round. */
export interface SeamKernelSnapshots {
  readonly port: ProveKernelSnapshotPort
  readonly linkage: SeamKisLinkage
  /**
   * Seal the standing rejection of one settled proof as a non-codec capsule (`kernel_direct`: a codec-less kernel judged
   * it; `kernel_capsule_lost`: a kernel judged it, but its capsule was not saved; `host_gap`: none did), unless a kernel
   * capsule already holds the round; and every open claim of the round (`effect_policy_open`) whatever holds it, its AuthZ
   * ones in one capsule (`sealedClaims`) that also stands for a sibling's mere attempt defect. Called once per final
   * verdict, never from inside a settlement arm. Resolves once its capsules are saved.
   */
  readonly captureHostGap: (round: RejectedRoundGap) => Promise<void>
  /**
   * Every kernel evaluation tapped so far is saved, read back and in {@link linkage}. Awaited before a verdict settles:
   * throws the run's `soundness` breach (`KisSaveThread.drain`).
   */
  readonly saved: () => Promise<void>
  /** The run's last save has landed and its save thread is ended. */
  readonly close: () => Promise<void>
}

/** What the run holds of the kernel evaluations on one exchange, or on one round's exchanges. */
type RoundKernelCustody =
  | EvaluationCustody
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
 * (`kis-live-parity.ts`, counted as `kis.parity.*`), and its store-minted `SnapshotId` is bound to the `EvaluationId`
 * it was judged under (`prove-evaluation-identity.ts`), bounded by `ceilingBytes` of persisted capsule JSON per run.
 */
export function seamKernelSnapshotPort(
  seam: V9Option7ExecutionSeam,
  runId: string,
  bump: (name: string) => void,
  ceilingBytes: number,
): SeamKernelSnapshots {
  const evaluations = createEvaluationLedger()
  /** The strongest custody of any evaluation of `probe`; `host_gap`: it was never judged. */
  const custodyOf = (probe: string): RoundKernelCustody =>
    evaluations
      .evaluationsOn(probe)
      .reduce<RoundKernelCustody>(strongerCustody, { kind: 'host_gap' })
  // Capsules whose own verdict is an open policy, by the claim they hold: the source review already has that claim of the
  // round.
  const openPolicyCapsules = new Map<SnapshotId, string>()
  // c111 W0-B: content-addressed bodies already stored for the run (each counted once; bounded by `ceilingBytes`).
  const storedDigests = new Set<string>()
  // Every proof saves the run's whole history again: the run's own thread does it.
  const saves = createKisSaveThread(seam.hostRuntime)
  let persistedBytes = 0
  let clipped = 0
  const personas = seam.swarmRuntime?.personas
  /** Whether some evaluation of the run may be missing from `evaluations`. */
  let hasUnfiled = !personas
  const linkage: SeamKisLinkage = {
    linkOf: (probe, confirmed, proofExchanges) => {
      if (probe === null) return { kind: 'uncaptured', reason: 'no_decisive_probe' }
      const snapshot = evaluations.snapshotOf(probe, confirmed, proofExchanges)
      if (snapshot.kind === 'bound') return { kind: 'linked', kisId: snapshot.snapshotId }
      if (snapshot.kind === 'verdict_mismatch')
        return { kind: 'uncaptured', reason: 'snapshot_verdict_mismatch' }
      if (snapshot.kind === 'without_codec')
        return { kind: 'uncaptured', reason: 'kernel_without_codec' }
      // Once the ceiling clipped a capsule, an unlinked probe is never claimed as a plain capture gap.
      return {
        kind: 'uncaptured',
        reason: clipped > 0 ? 'storage_ceiling_clipped' : 'no_snapshot_for_probe',
      }
    },
    isUnjudged: ids => !hasUnfiled && ids.every(id => evaluations.evaluationsOn(id).length === 0),
  }
  if (!personas)
    return {
      port: { kind: 'unavailable', reason: 'seam_personas_absent' },
      linkage,
      captureHostGap: async () => bump('kis.host_gap.personas_absent'),
      saved: saves.drain,
      close: saves.close,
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
  /** `evaluationId`: the evaluation the capsule is bound to; `null`: a side capsule no verdict links to. */
  const getSink = (evaluationId: EvaluationId | null): V11KisSink | undefined => {
    if (persistedBytes >= ceilingBytes) {
      clip(0)
      return undefined
    }
    const sink = liveKisSink(seam.storage, runId)
    if (!sink) return undefined
    const store = sink.store
    let saved: {
      readonly oracle: string
      readonly reasonCode: string | null
      readonly confirmed: boolean
    } | null = null
    return {
      ...sink,
      onResult: result => {
        if (result.saved) {
          const { probe, parity } = result.readBack
          const { snapshotId } = result
          if (saved?.reasonCode === EFFECT_POLICY_OPEN)
            openPolicyCapsules.set(snapshotId, claimHeldBy(saved.oracle))
          if (probe === null) {
            hasUnfiled = true
            bump('kis.snapshot_probe_unreadable')
          } else if (evaluationId !== null) {
            const confirmed = saved?.confirmed === true
            evaluations.bindEvaluation(evaluationId, [probe], {
              kind: 'capsule',
              snapshotId,
              confirmed,
            })
            bump('kis.evaluation_linked')
          }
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
          const { oracle, reasonCode, outcome } = insert
          saved = { oracle, reasonCode, confirmed: outcome === 'confirmed' }
          persistedBytes += incomingBytes
          for (const e of fresh) storedDigests.add(e.sha256)
          return row
        },
      },
    }
  }
  /** The sink of a kernel evaluation: a capsule it fails to save still leaves the probe judged. */
  const getKernelSink = (evaluationId: EvaluationId): V11KisSink | undefined => {
    const sink = getSink(evaluationId)
    if (!sink) {
      hasUnfiled = true
      return undefined
    }
    return {
      ...sink,
      onResult: result => {
        if (!result.saved) {
          if (result.probe === null) {
            hasUnfiled = true
            bump('kis.kernel_capsule_lost.probe_unknown')
          } else
            evaluations.bindEvaluation(evaluationId, [result.probe], {
              kind: 'kernel_capsule_lost',
            })
        }
        sink.onResult(result)
      },
    }
  }
  const tapsUnder = (operation: KisOperation) =>
    liveKernelKisTaps({ saves, kisSink: getKernelSink, personas, operation })
  const port: ProveKernelSnapshotPort = {
    kind: 'bound',
    ...tapsUnder('probe'),
    // The tenancy kernel names its own operation (`operationKey`), which the capture stores.
    onTenancyCanaryEvaluated: tapsUnder('captured').onTenancyCanaryEvaluated,
    onDirectKernelEvaluated: (probeIds, evaluationId) =>
      evaluations.bindEvaluation(evaluationId, probeIds, { kind: 'kernel_direct' }),
  }
  const captureHostGap = async (round: RejectedRoundGap): Promise<void> => {
    // The round's own evaluations are still being saved: what holds it is known once they landed.
    await saves.drain()
    // A kernel may judge a round on another of its exchanges than the decisive probe: that round is no host gap either.
    const custodies = (round.claims.transcript ?? []).map(custodyOf)
    const { kind } = custodies.reduce<RoundKernelCustody>(strongerCustody, { kind: 'host_gap' })
    // Counts every round a kernel judged (never a host gap), whether its capsule is the kernel's own or sealed below.
    if (kind !== 'host_gap') bump('kis.host_gap.kernel_sealed')
    const { openClaims, scopedVetoes, custody: sealed, deliveries, rejection, ...rejected } = round
    for (const { kind: veto } of scopedVetoes) {
      bump('kis.host_gap.scoped_veto_applied')
      bump(`kis.host_gap.scoped_veto_applied.${veto}`)
    }
    // Before the capsule, so whoever reviews its lead finds them.
    recordSealedDeliveries(seam.storage, runId, deliveries)
    /** `isLinked`: the round's verdict rests on this capsule, never on one of another candidate's claim. */
    const seal = async (
      custody: keyof typeof NON_CODEC_CAPTURES,
      gap: HostGapRound,
      isLinked: boolean,
      sealedClaims: readonly string[] = [],
    ): Promise<void> => {
      const captureGap = NON_CODEC_CAPTURES[custody]
      const kisSink = (id: EvaluationId) => getSink(isLinked ? id : null)
      const ctx = { saves, kisSink, personas, operation: 'probe' } as const
      const result = await persistV11Kis(ctx, mintEvaluationId(), gap.oracle, ps =>
        captureGap(gap, { ...sealed, personas: ps, sealedClaims }),
      )
      bump(`kis.${custody}.${result?.saved ? 'captured' : 'not_persisted'}`)
    }
    const isOwnOpen =
      rejected.reasonCode === EFFECT_POLICY_OPEN && openClaims.includes(rejected.oracle)
    // A round some kernel judged keeps that judgment apart from its open claims.
    const isDefectFolded = kind === 'host_gap' && rejection === 'folds_into_open_claim'
    const isOwnSealed = kind !== 'capsule' && !isDefectFolded && !(kind === 'host_gap' && isOwnOpen)
    if (isOwnSealed) await seal(kind, rejected, true)
    // A capsule of another claim never stands in for an open one: no kernel judged that policy, and its review needs it.
    // Every evaluation counts, not the strongest alone: two cores may each leave a claim of one probe open.
    const heldOpen = new Set(
      (round.claims.transcript ?? []).flatMap(evaluations.evaluationsOn).flatMap(c => {
        const claim = c.kind === 'capsule' ? openPolicyCapsules.get(c.snapshotId) : undefined
        return claim === undefined ? [] : [claim]
      }),
    )
    if (isOwnSealed && isOwnOpen) heldOpen.add(rejected.oracle)
    const unheld = openClaims.filter(oracle => !heldOpen.has(oracle))
    // One probe is one effect: its AuthZ claims share one capsule that names them all. Every other family keeps its own.
    const authz = unheld.filter(isAuthzClaim)
    const own = authz.includes(rejected.oracle) ? rejected.oracle : authz[0]
    const capsules = unheld.filter(oracle => oracle === own || !authz.includes(oracle))
    for (const oracle of capsules) {
      const claims = oracle === own ? authz : []
      const isLinked = oracle === rejected.oracle || (isDefectFolded && oracle === own)
      const gap = { ...rejected, oracle, reasonCode: EFFECT_POLICY_OPEN }
      await seal('host_gap', gap, isLinked, claims)
    }
    const siblings = authz.filter(oracle => oracle !== own)
    const folded = isDefectFolded ? [...siblings, rejected.oracle] : siblings
    folded.forEach(() => bump('coding_prove.universal.authz_kis_cross_oracle_deduped'))
  }
  return { port, linkage, captureHostGap, saved: saves.drain, close: saves.close }
}

/** How a final verdict reached settlement: through a kernel evaluation, or refused before any oracle ran. */
export type SeamVerdictPath =
  | {
      readonly kind: 'kernel'
      readonly probeExchangeId: string | null
      /** The exchanges the verdict rests on: a confirmation's cited ones, a rejected round's own. */
      readonly proofExchanges: readonly string[]
    }
  | { readonly kind: 'pre_kernel'; readonly stage: PreKernelStage }

const PRE_KERNEL_NEVER_CONFIRMED = defineContract(
  'engine.seam.pre_kernel_never_confirmed',
  'soundness',
)
const PRE_KERNEL_STAGES: readonly PreKernelStage[] = [
  'oracle_unroutable',
  'seam_fact_log_absent',
  'script_error',
  'transport_error',
  'timeout_aborted_inflight',
]

function preKernelStageOf(errorClass: ProofScriptErrorClass): PreKernelStage {
  switch (errorClass) {
    case 'script_error':
      return 'script_error'
    case 'http_error':
      return 'transport_error'
    case 'sandbox_timeout':
      return 'timeout_aborted_inflight'
    default:
      return assertNever(errorClass, 'ProofScriptErrorClass')
  }
}

/**
 * How one routable proof's final verdict reached settlement. A rejection whose round failed (`errorClass`) before any
 * kernel evaluation is `pre_kernel`. A Round 2 failure is not: the kernel confirmed Round 1. Nor is one on an exchange a
 * kernel judged, or one the run cannot attest was unjudged.
 */
export function seamVerdictPathOf(
  outcome: Pick<ProofScriptOutcome, 'confirmed' | 'errorClass' | 'round' | 'timeline'>,
  judged: Extract<SeamVerdictPath, { readonly kind: 'kernel' }>,
  kis: SeamKisLinkage,
): SeamVerdictPath {
  const { confirmed, errorClass, round, timeline = [] } = outcome
  const { probeExchangeId, proofExchanges } = judged
  if (confirmed || errorClass === undefined || round !== 1) return judged
  const ids = [...timeline.map(x => x.exchangeId), ...proofExchanges]
  return kis.isUnjudged(probeExchangeId === null ? ids : [...ids, probeExchangeId])
    ? { kind: 'pre_kernel', stage: preKernelStageOf(errorClass) }
    : judged
}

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
      return kis.linkOf(path.probeExchangeId, confirmed, path.proofExchanges)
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

/** The closed codes a verdict event says of a rejection: never its message, path or any other script or target text. */
export interface RejectTelemetry {
  /** `rejectionFacts.witness.kind`; `null`: confirmed or no witness. */
  readonly witnessKind: string | null
  /** The typed fact's own `kind`; `null`: the witness carries none. */
  readonly factKind: string | null
  /** How the round failed before a verdict; `null`: it settled. */
  readonly errorClass: ProofScriptErrorClass | null
  /** The 1-based script line that threw; `null`: none attributed. */
  readonly errorLine: number | null
}

export function rejectTelemetryOf(o: ProofScriptOutcome): RejectTelemetry {
  if (o.confirmed) return { witnessKind: null, factKind: null, errorClass: null, errorLine: null }
  const witness = (o.rejectionFacts as ProveRejectionFacts | undefined)?.witness ?? null
  const fact = witness !== null && 'fact' in witness ? witness.fact : null
  return {
    witnessKind: witness?.kind ?? null,
    factKind: fact?.kind ?? null,
    errorClass: o.errorClass ?? null,
    errorLine: o.errorLine ?? null,
  }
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
    readonly reject: RejectTelemetry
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
          ...v.reject,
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
  if (!v.confirmed)
    sink.bump(`coding_prove.verify_result.witness_kind.${v.reject.witnessKind ?? 'none'}`)
  if (linkage.kind === 'linked') sink.bump('kis.verify_result_linked_count')
  else sink.bump(`kis.verify_result_${linkage.kind}_count`)
}
