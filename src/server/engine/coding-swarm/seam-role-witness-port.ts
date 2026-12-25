/**
 * The seam's RBAC premise + KIS ports (extracted from `seam-kernel-port.ts`, C62-CORE a):
 *
 *   - `createRoleWitnessPort`  -> the run's live role-denial ledger bound as the prove host's `getRoleDenialWitnesses`.
 *                                 `bound` exposes BOTH host-recorded same-tenant denial witnesses and the ledger's
 *                                 attested custody-anchored alive probe target per `(credKey, origin)`; a seam without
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
 *   - `reportSeamVerdict`      -> one final verdict -> `v9.option7.verify_result` + its linkage record.
 */
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../../store.ts'
import type { ProveKernelSnapshotPort } from '../../verify/coding-prove/prove-host-core.ts'
import type {
  ProveForkRoleWitnessPort,
  ProveRoleWitnessPort,
  SameOriginTranscript,
} from '../../verify/coding-prove/prove-host-ports.ts'
import {
  kisSnapshotIdOf,
  liveKernelKisTaps,
  persistV11Kis,
  type KernelVerdictLinkage,
  type KisSnapshotId,
  type PreKernelStage,
  type V11KisSink,
  type VerifyResultLinkage,
} from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import {
  captureHostGapSnapshot,
  type HostGapRound,
} from '../../verify/replay/kis-host-gap-capsule.ts'
import { liveKisSink } from '../../verify/replay/live-kis-sink.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../../verify/replay/kernel-input-snapshot.ts'
import { kisInsertExchangeResolver } from '../../verify/replay/kis-v3-store-codec.ts'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
} from '../../verify/leads/reject-lattice.ts'
import { newRoleWitnessAttempts } from '../../verify/coding-prove/choreography/role-witness-attempts.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRoleDenialLedger } from '../live-role-denial-ledger.ts'
import { assertNever } from './seam-contracts.ts'
import type { HostConfirmedProofReceipt } from './seam-host-receipt.ts'
import { targetRouteFieldsOf, type VerdictTargetRoute } from './seam-verdict-target-route.ts'
import type { VerifySettlementSource } from './swarm-floor.ts'

/** The ledger surface the role-witness port reads (the run's `LiveRoleDenialLedger`). */
type RoleWitnessLedger = Pick<
  LiveRoleDenialLedger,
  'witnesses' | 'aliveProbeTarget' | 'dispatchOrderOf' | 'sameOriginExchanges'
>

export function createRoleWitnessPort(ledger: RoleWitnessLedger | null): ProveRoleWitnessPort {
  if (!ledger) return { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' }
  return {
    kind: 'bound',
    witnesses: filter => ledger.witnesses(filter),
    aliveProbeTarget: (credKey, origin) => ledger.aliveProbeTarget(credKey, origin),
    dispatchOrderOf: ex => ledger.dispatchOrderOf(ex),
    sameOriginExchanges: origin => ledger.sameOriginExchanges(origin),
    attempts: newRoleWitnessAttempts(),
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
 * (`LiveRoleDenialLedger.forks`). The live target still vetoes ({@link withCanonicalVetoes}) and names a self read to
 * send when the fork has seen none; the answer that counts is the fork's.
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
          aliveProbeTarget: (credKey, origin) =>
            fork.aliveProbeTarget(credKey, origin) ?? ledger.aliveProbeTarget(credKey, origin),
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

/**
 * The just-persisted capsule, read through the single KIS reader over the insert's own content-addressed bodies; `null`
 * when unreadable or citing no decisive probe (`claims.probe`).
 */
function persistedCapsuleOf(
  insert: KernelInputSnapshotInsert,
  row: KernelInputSnapshotRow,
): KernelInputSnapshotV1 | null {
  const read = readKernelInputSnapshot(
    row.snapshotJson,
    kisInsertExchangeResolver(insert.exchanges),
  )
  return read.ok && read.snapshot.claims.probe ? read.snapshot : null
}

/** The prove host's KIS tap, the verdict linkage it feeds, and the round-close capture of a host-rejected round. */
export interface SeamKernelSnapshots {
  readonly port: ProveKernelSnapshotPort
  readonly linkage: SeamKisLinkage
  /**
   * Seal the standing rejection of one settled proof as a `custody: 'host_gap'` capsule, unless a kernel capsule
   * already holds the round, or a codec-less kernel judged it and its reject class can carry no review lead. Called
   * once per final verdict, never from inside a settlement arm.
   */
  readonly captureHostGap: (round: HostGapRound) => void
}

/**
 * The run's KIS store as the prove host's kernel-snapshot tap: each host kernel evaluation the port exposes (confirmed
 * AND rejected) persists the same secret-free capsule (`liveKisSink`), so the lead tap's `premise_gap` admission
 * replays a rejection and `scripts/check-kis-flips.mts` replays every capsule offline. Write-only: the tap never
 * reads or alters a verdict. Every persisted capsule's store-minted `KisSnapshotId` is indexed by its decisive probe exchange
 * (latest evaluation wins), bounded by `ceilingBytes` of persisted capsule JSON per run.
 */
export function seamKernelSnapshotPort(
  seam: V9Option7ExecutionSeam,
  runId: string,
  bump: (name: string) => void,
  ceilingBytes: number,
): SeamKernelSnapshots {
  // Run-scoped: owned by the run's kernel port and released with it; entries bounded by `ceilingBytes`.
  const byProbe = new Map<string, KisSnapshotId>()
  // Probes a codec-less kernel evaluation judged (one per evaluation, released with the port). No kernel capsule exists
  // for them: `captureHostGap` seals their round only when its rejection can still carry a review lead.
  const directEvaluatedProbes = new Set<string>()
  // c111 W0-B: content-addressed bodies already stored for the run (each counted once; bounded by `ceilingBytes`).
  const storedDigests = new Set<string>()
  let persistedBytes = 0
  let clipped = 0
  const linkage: SeamKisLinkage = {
    linkOf: probe => {
      if (probe === null) return { kind: 'uncaptured', reason: 'no_decisive_probe' }
      const linked = byProbe.get(probe)
      if (linked) return { kind: 'linked', kisId: linked }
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
  const getSink = (): V11KisSink | undefined => {
    const sink = liveKisSink(seam.storage, runId)
    if (!sink) return undefined
    if (persistedBytes >= ceilingBytes) {
      clip(0)
      return undefined
    }
    const store = sink.store
    return {
      ...sink,
      store: {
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
          persistedBytes += incomingBytes
          for (const e of fresh) storedDigests.add(e.sha256)
          const capsule = persistedCapsuleOf(insert, row)
          if (capsule === null) bump('kis.snapshot_probe_unreadable')
          else byProbe.set(capsule.claims.probe, kisSnapshotIdOf(row))
          return row
        },
      },
    }
  }
  const taps = liveKernelKisTaps(getSink, personas)
  const port: ProveKernelSnapshotPort = {
    kind: 'bound',
    onRbacKernel: taps.onRbacKernel,
    onTenancyCanaryEvaluated: taps.onTenancyCanaryEvaluated,
    onProjectorSettled: taps.onProjectorSettled,
    onCausalProofEvaluated: taps.onCausalProofEvaluated,
    onScenarioOracleEvaluated: taps.onScenarioOracleEvaluated,
    onDirectKernelEvaluated: probeIds => {
      for (const id of probeIds) directEvaluatedProbes.add(id)
    },
  }
  const captureHostGap = (round: HostGapRound): void => {
    // A kernel may judge a round on another of its exchanges than the decisive probe: that round is no host gap either.
    const judgedIn = (probes: { has(id: string): boolean }): boolean =>
      round.claims.transcript?.some(id => probes.has(id)) ?? false
    // A codec-less kernel left no capsule: a rejection the lead selector may admit (a premise gap, a custody block)
    // keeps its wire facts here, or the lead would vanish without a drop reason.
    const leadless = isHardDropRejectClass(classifyKernelRejectCode(round.reasonCode))
    if (judgedIn(byProbe) || (leadless && judgedIn(directEvaluatedProbes)))
      return bump('kis.host_gap.kernel_sealed')
    persistV11Kis({ kisSink: getSink(), personas }, round.oracle, ps =>
      captureHostGapSnapshot(round, { personas: ps }),
    )
    bump(byProbe.has(round.claims.probe) ? 'kis.host_gap.captured' : 'kis.host_gap.not_persisted')
  }
  return { port, linkage, captureHostGap }
}

/** How a final verdict reached settlement: through a kernel evaluation, or refused before any oracle ran. */
export type SeamVerdictPath =
  | { readonly kind: 'kernel'; readonly probeExchangeId: string | null }
  | { readonly kind: 'pre_kernel'; readonly stage: PreKernelStage }

/**
 * Emit-time linkage of one final verdict. FP firewall: a pre-kernel path carrying a confirmed verdict is a seam
 * invariant breach and throws (fail closed: no `pre_kernel_reject` record can ever carry a confirmation).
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
      if (confirmed)
        throw new Error(`pre_kernel_reject (${path.stage}) cannot carry a confirmed verdict`)
      return { kind: 'pre_kernel_reject', stage: path.stage }
    default:
      return assertNever(path, 'SeamVerdictPath')
  }
}

/** The seam surface one verdict report writes to (`seam.onEvent` + the bridge counter sink). */
export interface SeamVerdictSink {
  readonly seam: Pick<V9Option7ExecutionSeam, 'onEvent'>
  readonly kis: SeamKisLinkage
  bump(name: string): void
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
