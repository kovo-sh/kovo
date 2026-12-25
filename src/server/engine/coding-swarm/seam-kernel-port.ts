/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c). Every `CodingProveHost` /
 * kernel confirmation settles ONCE and persists via `FindingSink` (`persistHostConfirmedReceipt`), never re-settled:
 *
 *   - `prove`          -> the shared single-hop primitive (`settleSingleHopProve`, hosted runtime parity) over the seam
 *                         fact log and the port's bound confirmation kernel; a kernel confirmation persists as a
 *                         `single_hop` host receipt. No fact log => `seam_fact_log_absent`; an unbound sink or a
 *                         receipt the sink refuses downgrades the verdict (fail closed, never a silent confirm).
 *   - `runProofScript` -> `CodingProveHost` over the seam's single-hop broker send. Host-minted boolean pairs and
 *                         expression challenges carry per-exchange custody stamps into the run fact log; a 2-round
 *                         confirmation persists as a `two_round` host receipt (with its `--parent-receipt` lineage)
 *                         under the canonical route oracle and the EXACT host-settled class (`sqli_error`, `nosqli`,
 *                         `cmdi`, ...), else the route's kernel vulnClass (an exact-id kernel class outside the route
 *                         table under its own id), relaying the sink's calibration. A sink refusal downgrades the
 *                         outcome. An unroutable oracle stays the host's rejection (`kernel.script_unroutable`).
 *   - RBAC premises    -> the run's live wire-attested role-denial ledger (`createRoleWitnessPort`), judged inside the
 *                         host round by the untouched kernel. The static source guard-anchor verifier is retired: every
 *                         named anchor fails closed (advisory only).
 *   - Rejected rounds  -> the run's lead tap (structured codes + host exchange ids only), never only a counter.
 *   - Source leads     -> `postSourceLead` hands each worker `kovo-board lead` / child final reply to the run's
 *                         durable board (`swarmRuntime.persistSwarmLead`) at emission time; a seam without a swarm
 *                         runtime or a refused write is counted + evented (`coding_swarm.source_lead.*`), never silent.
 *   - KIS              -> every host RBAC kernel evaluation persists its Kernel-Input Snapshot (`liveKisSink`, the
 *                         secret-free capsule): the lead tap's `premise_gap` admission replays it.
 *   - Verdict events   -> every final `prove` / `runProofScript` verdict emits ONE `v9.option7.verify_result` event
 *                         + its `VerifyResultLinkage` record (decisive probe -> KIS capsule id, or a pre-kernel stage).
 *   - `kovo.ws`        -> the seam's brokered WebSocket transport (`seam.v9WebSocketTransport`); a seam without one
 *                         leaves `kovo.ws` failing closed (`coding_prove.ws.unavailable`).
 *   - Prove artifacts -> a host-confirmed script that the FindingSink persisted is stored as the finding's versioned
 *                         `PersistedProveArtifact` (no minted values) via `swarmRuntime.persistProveArtifact`.
 *   - `runExploreScript` -> one zero-custody `kovo.round === 0` round (never settled itself); each admitted planted
 *                         owner readback it lists settles as a tracked two-round proof (`prove-explore-auto-matrix.ts`)
 *                         unless the admission is `off` (an agent's own round: rows dropped, nothing swept);
 *                         explore + proof rounds' kernel-confirmed auto refused-then-done rows persist via FindingSink.
 *   - Teardown         -> explore and proof rounds alike run under `roundCancelOf` and are joined by `drainProofs`.
 *   - Round custody   -> the prove host's origin quiesce port is the run broker's (`seam.v9ProveRoundBroker`, C47-MWPI
 *                         W1-S3a): a proof round's first hop on an origin acquires its `EXCLUSIVE_PROVE` lease, every
 *                         hop carrying the round's `leaseToken` re-enters it on the broker (`workerId` + token), and
 *                         round end releases the lease (retiring in-flight writes as uncertain) and the round's broker
 *                         session jar (`releaseRoundSessionJar`).
 */
import type { ProveStatementJournalPort } from '../../verify/coding-prove/prove-statement-probe.ts'
import type {
  ExploreScriptOutcome,
  KernelExploreInput,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  ProveHopRequest,
  RuntimeHttpResponse,
  RuntimeProveInput,
  RuntimeProveResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { accountHostSideConfirmations } from '../../core/ports/host-side-confirmations.ts'
import {
  createCodingProveHost,
  resolveOracleRoute,
  type CodingProvePersonaInfo,
} from '../../verify/coding-prove/index.ts'
import {
  autoMatrixPreKernelStageOf,
  withoutExploreAutoMatrix,
} from '../../core/ports/explore-auto-matrix.ts'
import { settleExploreAutoMatrix } from '../../verify/coding-prove/prove-explore-auto-matrix.ts'
import { persistAutoRefusedThenDone } from '../../verify/coding-prove/prove-auto-refused-then-done.ts'
import type { CodingProveHostOptions } from '../../verify/coding-prove/prove-host.ts'
import {
  buildPersistedProveArtifact,
  type PersistedProveArtifact,
} from '../../verify/coding-prove/prove-artifact.ts'
import { settleSingleHopProve } from '../../verify/coding-prove/prove-single-hop.ts'
import { receiptExchangeIdsOf } from '../../verify/coding-prove/prove-receipt-probe.ts'
import { seamCredentialVaultPort } from './seam-credential-vault.ts'
import { personaPrivilegeLookup } from '../../verify/coding-prove/prove-persona-privilege.ts'
import {
  bindRecordedEvidence,
  createProveHostKernel,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { ProveExchangeStamper } from '../../verify/coding-prove/prove-exchange-custody.ts'
import type {
  ProveDbSnapshotPort,
  ProvePlaneCapturePort,
  ProveForkUniversePort,
  ProveFsSentinelPort,
} from '../../verify/coding-prove/prove-host-ports.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { V9QuiesceHold } from '../live-egress.ts'
import { KIS_RUN_STORAGE_CEILING_BYTES } from '../../run-safety-budgets.ts'
import {
  createForkRoleWitnessPort,
  createRoleWitnessPort,
  reportSeamVerdict,
  seamKernelSnapshotPort,
} from './seam-role-witness-port.ts'
import { verdictTargetRouteOf } from './seam-verdict-target-route.ts'
import type { VerifySettlementSource } from './swarm-floor.ts'
import { isUniversalProveOracle } from '../../verify/coding-prove/kovo-run-grammar.ts'
import {
  calibrationFieldOf,
  hostReceiptTargetOf,
  isHostSettledIdentity,
  type HostConfirmedProofReceipt,
} from './seam-host-receipt.ts'
import { assertNever, horizonEngineBounds, resolveRunTimeHorizon } from './seam-contracts.ts'
import { publishHostConfirmedProof, type HostReceiptRef } from './shared-plane-receipts.ts'
import { roundCancelOf } from './seam-worker-identity.ts'
import { createSeamRoundCustody } from './seam-round-custody.ts'
import { seamLogsPort } from './seam-logs-port.ts'
import { recordingForkUniverse } from './refused-write-lead.ts'
import { persistSourceLead, recordSeamEvent } from './seam-run-events.ts'
import { refusedExploreOutcome } from '../../verify/coding-prove/prove-explore-refused.ts'

export { createSeamRoundCustody, type SeamRoundCustody } from './seam-round-custody.ts'

/**
 * Where the run's `kovo.mint('fsSentinel')` plants: `mounted_lab` hands the containerized target's lab mount port
 * (`labFsSentinelPortOf`: read-only mount -> `mounted_lab_read_only`, none -> `unavailable`); `host_local_tmp`
 * declares the target host-colocated (an in-process / loopback fixture sharing the host filesystem).
 */
export type SeamFsSentinelBinding =
  | { readonly kind: 'mounted_lab'; readonly port: ProveFsSentinelPort }
  | { readonly kind: 'host_local_tmp'; readonly reason: string }

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /**
     * The run's declared FS sentinel binding (live sessions: the run's lab mount; in-process cells: theirs). A seam
     * that declares none fails closed `unavailable` (`seam_fs_sentinel_undeclared`), never a host temp dir.
     */
    readonly v9FsSentinel?: SeamFsSentinelBinding
  }
}

/** The prove host's sentinel port for the seam's declared binding (undeclared: counted + `unavailable`, fail closed). */
export function seamFsSentinelPort(
  binding: SeamFsSentinelBinding | undefined,
  bump: (name: string) => void,
): ProveFsSentinelPort {
  if (binding === undefined) {
    bump('kernel.fs_sentinel_undeclared')
    return { kind: 'unavailable', reason: 'seam_fs_sentinel_undeclared' }
  }
  switch (binding.kind) {
    case 'mounted_lab':
      bump(`kernel.fs_sentinel_${binding.port.kind}`)
      return binding.port
    case 'host_local_tmp':
      bump('kernel.fs_sentinel_host_local_tmp')
      return { kind: 'host_local_tmp', reason: binding.reason }
    default:
      return assertNever(binding, 'SeamFsSentinelBinding')
  }
}

declare module '../index.ts' {
  interface V9Option7ExecutionSeam {
    /**
     * DJ-DBDIFF: the run's lab DB row snapshot port (live sessions: the run's lab DBs; in-process cells and seams
     * without a lab: `unavailable`, so no probe is ever bracketed).
     */
    readonly v9DbSnapshot: ProveDbSnapshotPort
    /** P8B-1: the run's lab ext SMTP / HTTP-sink capture planes (`LabRunner.extPlaneCapturesFor`; else `unavailable`). */
    readonly v9PlaneCaptures: ProvePlaneCapturePort
    /** P5C: the run's lab fork universe (`LabRunner.forkPortFor`; else `unavailable`). */
    readonly v9ForkUniverse: ProveForkUniversePort
    /** Council 2 M2: the run's DB statement journals (`LabRunner.statementLogsFor`; else `unavailable`). */
    readonly v9StatementJournal: ProveStatementJournalPort
  }
}

/** The prove host's DB snapshot port for the seam's declared one (undeclared: counted + `unavailable`, fail closed). */
function seamDbSnapshotPort(
  seam: Pick<V9Option7ExecutionSeam, 'v9DbSnapshot'>,
  bump: (name: string) => void,
): ProveDbSnapshotPort {
  // A required member: only an untyped (cast) seam omits it, which fails closed like `seamLogsPort`.
  const port: ProveDbSnapshotPort | undefined = seam.v9DbSnapshot
  if (port === undefined) {
    bump('kernel.db_snapshot_undeclared')
    return { kind: 'unavailable', reason: 'seam_db_snapshot_undeclared' }
  }
  bump(`kernel.db_snapshot_${port.kind}`)
  return port
}

/** The prove host's plane capture port for the seam's declared one (undeclared: counted + `unavailable`, fail closed). */
function seamPlaneCapturePort(
  seam: Pick<V9Option7ExecutionSeam, 'v9PlaneCaptures'>,
  bump: (name: string) => void,
): ProvePlaneCapturePort {
  const port: ProvePlaneCapturePort | undefined = seam.v9PlaneCaptures
  if (port === undefined) bump('kernel.plane_captures_undeclared')
  else bump(`kernel.plane_captures_${port.kind}`)
  return port ?? { kind: 'unavailable', reason: 'seam_plane_captures_undeclared' }
}

/** The prove host's statement journals for the seam's declared ones (undeclared: counted + `unavailable`, fail closed). */
function seamStatementJournalPort(
  seam: Pick<V9Option7ExecutionSeam, 'v9StatementJournal'>,
  bump: (name: string) => void,
): ProveStatementJournalPort {
  const port: ProveStatementJournalPort | undefined = seam.v9StatementJournal
  bump(
    port === undefined
      ? 'kernel.statement_journal_undeclared'
      : `kernel.statement_journal_${port.kind}`,
  )
  return port ?? { kind: 'unavailable', reason: 'seam_statement_journal_undeclared' }
}

/** The prove host's fork universe for the seam's declared one (undeclared: counted + `unavailable`, fail closed). */
function seamForkUniversePort(
  seam: Pick<V9Option7ExecutionSeam, 'v9ForkUniverse'>,
  bump: (name: string) => void,
) {
  const port: ProveForkUniversePort | undefined = seam.v9ForkUniverse
  bump(port === undefined ? 'kernel.fork_universe_undeclared' : `kernel.fork_universe_${port.kind}`)
  return port ?? ({ kind: 'unavailable', reason: 'seam_fork_universe_undeclared' } as const)
}

/** A live read of the bridge's counter sink: `live` while the bridge state carries one, else the named absence. */
export type SeamLiveCounters =
  | { readonly kind: 'live'; readonly counters: Readonly<Record<string, number>> }
  | { readonly kind: 'unavailable'; readonly reason: 'seam_kernel_state_counters_unbound' }

/** Prove-host send: single-hop + the round's abort signal + the exchange's host custody stamper + its held lease. */
export type SeamProveSend = (
  persona: string,
  req: ProveHopRequest,
  signal: AbortSignal,
  custody?: ProveExchangeStamper,
  hold?: V9QuiesceHold,
) => Promise<RuntimeHttpResponse>

export type SeamKernelPort = KovoScanRuntime['kernel'] & {
  /** Read-only live view of the bridge's counters (`kernel.*`, `llm.*`, `broker.*`, `coverage.*`) mid-run. */
  liveCounters(): SeamLiveCounters
  /** Bridge close: refuse new rounds, then await every in-flight one, explore or proof (no confirm lands after the report). */
  drainProofs(): Promise<void>
}

/** The bridge state the kernel port reads (run id, seam, counter sink). */
export interface SeamKernelState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  /** The bridge's counter map (`SeamBridgeState.counters`); absent => `liveCounters()` reports `unavailable`. */
  readonly counters?: ReadonlyMap<string, number>
  bump(name: string, delta?: number): void
}

/** The confirming round (round 2, else round 1) of a 2-round proof receipt. */
function confirmingRound(outcome: ProofScriptOutcome): Record<string, unknown> | null {
  for (const round of [outcome.receipt?.['round2'], outcome.receipt?.['round1']]) {
    if (round && typeof round === 'object') return round as Record<string, unknown>
  }
  return null
}

/** The identity a confirmed receipt persists under, or the typed reason the host refuses to persist it. */
type HostReceiptIdentity =
  | { readonly kind: 'settled'; readonly oracle: string; readonly vulnClass: string }
  | {
      readonly kind: 'refused'
      readonly reasonCode: 'oracle_not_routable' | 'oracle_not_settled_identity'
    }

/**
 * The child oracle a confirmed universal (`--prove` without `<oracle>`) outcome settled through: the confirming
 * round's settled witness, else the verdict oracle the host reported. `null` (fail closed) when neither names a
 * concrete child oracle (still `universal`, or empty).
 */
function universalSettledOracleOf(
  round: Record<string, unknown> | null,
  outcome: ProofScriptOutcome,
): string | null {
  const witness = round?.['witness'] as { kind?: unknown; oracle?: unknown } | null | undefined
  const settled =
    witness && typeof witness === 'object' && witness.kind === 'settled'
      ? witness.oracle
      : outcome.oracle
  return typeof settled === 'string' && settled && !isUniversalProveOracle(settled) ? settled : null
}

/** Exchange / OOB event ids both confirming rounds' kernel receipts cited (round 1 first, de-duplicated). */
function allRoundIds(outcome: ProofScriptOutcome, key: 'exchangeIds' | 'oobEventIds'): string[] {
  const ids = [outcome.receipt?.['round1'], outcome.receipt?.['round2']].flatMap(r => {
    const cited = r && typeof r === 'object' ? (r as Record<string, unknown>)[key] : null
    return Array.isArray(cited) ? cited.filter((x): x is string => typeof x === 'string') : []
  })
  return [...new Set(ids)]
}

/** The run FindingSink's answer to one host-confirmed receipt: its finding id, or the structured refusal code. */
type HostReceiptPersistence =
  | { readonly kind: 'persisted'; readonly ref: HostReceiptRef }
  | {
      readonly kind: 'refused'
      readonly reasonCode:
        | 'host_receipt_sink_unbound'
        | 'host_receipt_target_unrecorded'
        | 'oracle_not_settled_identity'
        | 'finding_sink_persist_failed'
      readonly hint: string
    }

export function createSeamKernelPort(
  st: SeamKernelState,
  proveSend: SeamProveSend,
  allowedOrigins: readonly string[],
  personas: readonly CodingProvePersonaInfo[],
  /** C39-E4: each proof-script verdict + its decisive probe exchange (the run's coverage ledger settles on it). */
  onOutcome?: CodingProveHostOptions['onOutcome'],
): SeamKernelPort {
  // The run fact log the broker transport records every prove hop into; only ids it holds become terminal evidence.
  const factLog = st.seam.swarmRuntime?.factLog ?? null
  // Proof rounds hold their exclusive quiesce lease on the run broker; round end releases it + the round's jar.
  const rounds = createSeamRoundCustody(st, proveSend)
  const recording: Pick<
    ReturnType<typeof bindRecordedEvidence>,
    'send' | 'evidence' | 'websocket'
  > = factLog
    ? bindRecordedEvidence(factLog, rounds.send)
    : {
        send: rounds.send,
        evidence: { kind: 'unbound', reason: 'seam_fact_log_absent' },
        websocket: port => port,
      }
  // The port's one bound confirmation kernel (prove-host rounds and single-hop `prove` settle on it).
  const kernel = createProveHostKernel()
  const kis = seamKernelSnapshotPort(
    st.seam,
    st.runId,
    n => st.bump(n),
    KIS_RUN_STORAGE_CEILING_BYTES,
  )
  const verdicts = { seam: st.seam, kis: kis.linkage, bump: (n: string) => st.bump(n) }
  // The run's upstream cancellation (the engine config's horizon signal): it aborts every running proof round.
  const runBounds = horizonEngineBounds(resolveRunTimeHorizon(st.seam), st.seam)
  const runSignal = runBounds.signal ?? null
  // In-flight real rounds (run-scoped, emptied as each settles); `drainProofs` refuses new ones and awaits these. An
  // explore round counts: its auto refused-then-done rows are kernel confirmations persisted after its script ends.
  const inFlight = new Set<Promise<unknown>>()
  let draining = false
  const tracked = <T>(round: Promise<T>): Promise<T> => {
    inFlight.add(round)
    return round.finally(() => inFlight.delete(round))
  }
  const proveHost = createCodingProveHost({
    runId: st.runId,
    runtime: rounds.runtime,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    // A live read: a stall-credited horizon's deadline moves (`horizonEngineBounds`).
    runHorizon:
      runBounds.deadlineMs === undefined
        ? { kind: 'unbounded', reason: 'seam_declares_no_deadline' }
        : { kind: 'bounded', deadlineMs: () => runBounds.deadlineMs ?? Number.NEGATIVE_INFINITY },
    send: recording.send,
    personas,
    evidence: recording.evidence,
    kernel,
    endSession: rounds.endSession,
    sessionEndingRounds: rounds.sessionEndingRounds,
    redeemedTokens: rounds.redeemedTokens,
    originQuiesce: rounds.originQuiesce,
    // The seam's declared sentinel binding: a containerized lab target reaches only its mounted sentinel tree.
    fsSentinels: seamFsSentinelPort(st.seam.v9FsSentinel, name => st.bump(name)),
    credentialVault: seamCredentialVaultPort(st.seam, st.runId, allowedOrigins, n => st.bump(n)),
    targetLogs: seamLogsPort(st.seam, name => st.bump(name)),
    dbSnapshots: seamDbSnapshotPort(st.seam, name => st.bump(name)),
    planeCaptures: seamPlaneCapturePort(st.seam, name => st.bump(name)),
    statementJournal: seamStatementJournalPort(st.seam, name => st.bump(name)),
    // Every checkout outcome is recorded against the universe: a refused explore write's lead reads it (`forkFactOf`).
    forkUniverse: recordingForkUniverse(
      seamForkUniversePort(st.seam, name => st.bump(name)),
      reason =>
        recordSeamEvent(st, 'fork_checkout.unavailable', 'Fork universe checkout unavailable.', {
          reason,
        }),
    ),
    getRoleDenialWitnesses: createRoleWitnessPort(
      st.seam.swarmRuntime?.liveRoleDenialLedger ?? null,
    ),
    forkRoleWitnesses: createForkRoleWitnessPort(
      st.seam.swarmRuntime?.liveRoleDenialLedger ?? null,
    ),
    sourceRepo: st.seam.v9RepoDir
      ? { kind: 'mounted', repoRoot: st.seam.v9RepoDir }
      : { kind: 'unavailable', reason: 'seam_black_box_no_repo' },
    kernelSnapshots: kis.port,
    onCounter: (name, delta) => st.bump(name, delta),
    // `kovo.ws` hops of a proof round re-enter the round's quiesce lease on the run broker (as `send` above).
    sendWebsocket: recording.websocket(rounds.sendWebsocket),
    // `kovo.browser`: the run's ONE broker-proxied `ScopedBrowser`, its round subrequests on the round's lease (as `ws`).
    browserPort: rounds.browser,
    // The run's canary broker: real `kovo.mint('oobCanary')` callbacks + fact-log OOB events on the receipt.
    oobCustody: st.seam.swarmRuntime?.oobCustody ?? {
      kind: 'unavailable',
      reason: 'seam_oob_broker_absent',
    },
    // No host-side `onOutcome`: the coverage tap fires on the FINAL verdict, after `FindingSink` persistence.
  })
  const autoRtd = <T extends ProofScriptOutcome | ExploreScriptOutcome>(o: T): T =>
    persistAutoRefusedThenDone(o, persistReceipt, n => st.bump(n))
  // Host-side confirmations (auto refused-then-done rows + explore auto-matrix rows) are tallied once per outcome.
  const tally = <T extends ProofScriptOutcome | ExploreScriptOutcome>(o: T): T =>
    accountHostSideConfirmations(o, n => st.bump(n))
  // Explore auto-matrix rows settle through this port's own tracked `runProofScript` (source `explore_auto_matrix`).
  return {
    liveCounters: () =>
      st.counters
        ? { kind: 'live', counters: Object.fromEntries(st.counters) }
        : { kind: 'unavailable', reason: 'seam_kernel_state_counters_unbound' },
    listOracles: () => proveHost.listOracles(),
    // The round itself never settles; its admitted planted owner readbacks settle as tracked two-round proofs,
    // each admitted by the caller (`gated`); an `off` round sweeps nothing and carries no auto-matrix rows.
    runExploreScript: async input => {
      if (!draining) return tracked(runTrackedExplore(input))
      st.bump('kernel.explore_refused_after_close')
      return refusedExploreOutcome({
        name: 'Error',
        message: 'The run bridge is closing; no new explore round may start.',
        errorClass: 'script_error',
        reasonCode: 'seam_closed',
      })
    },
    postSourceLead: lead => persistSourceLead(st, lead),
    // Zero-send premise query: no round, lease, verdict event or tap.
    queryRbacPremise: query => proveHost.queryRbacPremise(query),
    async prove(input: RuntimeProveInput): Promise<RuntimeProveResult> {
      st.bump('kernel.prove_calls')
      const result = settleProve(input)
      st.bump(result.confirmed ? 'kernel.confirmed' : `kernel.rejected.${result.reasonCode}`)
      // Single-hop `kernel.prove` is a host differential over cited exchanges, never an agent's channel.
      const verdict = {
        confirmed: result.confirmed,
        oracle: result.oracle,
        reasonCode: result.reasonCode ?? null,
        failedStage: 'kernel_prove',
        findingId: result.receiptId ?? null,
        witnessKind: null,
      }
      // Single-hop settles on the bound kernel directly (no KIS family tap): linked only via a pre-kernel refusal.
      reportSeamVerdict(
        verdicts,
        'single_hop',
        'floor',
        verdict,
        factLog
          ? { kind: 'kernel', probeExchangeId: null }
          : { kind: 'pre_kernel', stage: 'seam_fact_log_absent' },
        verdictTargetRouteOf(factLog, {
          kind: 'single_hop',
          evidenceRefs: Array.isArray(input?.evidenceRefs) ? input.evidenceRefs : [],
        }),
      )
      return result
    },
    async drainProofs() {
      const first = !draining
      draining = true
      const startedMs = st.seam.hostRuntime.monotonicNow() // monotonic: the bridge's `transcript.close()` awaits this drain (no timer)
      if (inFlight.size > 0) st.bump('kernel.proof_drain_awaited', inFlight.size)
      await Promise.allSettled([...inFlight])
      await proveHost.closeExploreForks()
      if (first)
        st.bump('kernel.proof_drain_ms', Math.round(st.seam.hostRuntime.monotonicNow() - startedMs))
      if (first) rounds.reportQuiesceTelemetry()
    },
    runProofScript: ({ settlementSource: _s, bracketPeer: _p, ...input }) =>
      runProofScript(input, 'agent_prove'),
  }

  /** One tracked proof of `source` (an agent's `--prove`, or a host-authored explore auto-matrix row). */
  async function runProofScript(
    input: ProofScriptInput,
    source: VerifySettlementSource,
  ): Promise<ProofScriptOutcome> {
    // Static dry run: no round, no verdict event, no coverage tap.
    if (input.dryRun === true) return proveHost.runProofScript(input, { dryRun: true })
    if (draining) {
      st.bump('kernel.proof_refused_after_close')
      return {
        confirmed: false,
        oracle: input.oracle,
        round: 1,
        failedStage: 'seam_closed',
        reasonCode: 'seam_closed',
        hint: 'The run bridge is closing; no new proof round may start.',
      }
    }
    return tracked(runTrackedProof(input, source))
  }

  /** One explore round (aborted like a proof round) plus the settlement of the rows it listed. */
  async function runTrackedExplore({
    autoMatrix,
    ...input
  }: KernelExploreInput): Promise<ExploreScriptOutcome> {
    const cancel = roundCancelOf(runSignal, input.caller)
    const out = autoRtd(await proveHost.runExploreScript(input, cancel))
    if (autoMatrix.kind === 'off') {
      st.bump('kernel.explore_auto_matrix_off')
      return tally(withoutExploreAutoMatrix(out))
    }
    const settled = await settleExploreAutoMatrix(
      out,
      autoMatrix,
      i => runProofScript(input.caller ? { ...i, caller: input.caller } : i, 'explore_auto_matrix'),
      () => st.bump('kernel.explore_auto_matrix_unadmitted'),
      proveHost.exploreReplay,
      n => st.bump(n),
    )
    return tally(settled)
  }

  /** One real 2-round proof: host rounds (aborted by the run's or its swarm worker's cancellation), sink + verdict + taps. */
  async function runTrackedProof(
    input: ProofScriptInput,
    source: VerifySettlementSource,
  ): Promise<ProofScriptOutcome> {
    st.bump('kernel.prove_calls')
    const cancel = roundCancelOf(runSignal, input.caller) // a swarm worker's round also aborts on its own stop
    const decisive = await proveHost.runProofScriptDecisive(input, cancel)
    const [outcome, probeExchangeId] = [tally(autoRtd(decisive.outcome)), decisive.probeExchangeId]
    const unroutable =
      outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
    const settled = unroutable
      ? settleUnroutableOracle(input, outcome)
      : settleProofScriptOutcome(input, outcome, probeExchangeId ?? null)
    // The one round-close seam: the standing rejection is sealed before its verdict is linked below.
    if (decisive.hostGap !== null) kis.captureHostGap(decisive.hostGap)
    // A clean or unsettled auto-matrix sweep never reached the kernel: a pre-kernel settlement, no KIS capsule.
    const sweepStage = settled.confirmed ? null : autoMatrixPreKernelStageOf(settled.reasonCode)
    reportSeamVerdict(
      verdicts,
      'two_round',
      source,
      {
        confirmed: settled.confirmed,
        // A confirmed bare `--prove` reports the child oracle it settled through (the persisted identity's route).
        oracle: settled.confirmed ? settled.oracle : input.oracle,
        reasonCode: settled.reasonCode ?? null,
        failedStage: settled.failedStage ?? 'kernel_prove',
        findingId: settled.receiptId ?? null,
        witnessKind: settled.confirmed ? null : (settled.rejectionFacts?.witness?.kind ?? null),
      },
      unroutable
        ? { kind: 'pre_kernel', stage: 'oracle_unroutable' }
        : sweepStage !== null
          ? { kind: 'pre_kernel', stage: sweepStage }
          : { kind: 'kernel', probeExchangeId: probeExchangeId ?? null },
      verdictTargetRouteOf(factLog, {
        kind: 'two_round',
        probeExchangeId: probeExchangeId ?? null,
      }),
    )
    // The host settles directly (skipping `prove`), so only the final script verdict is counted here.
    st.bump(
      settled.confirmed
        ? 'kernel.confirmed'
        : sweepStage !== null
          ? `kernel.pre_kernel.${sweepStage}`
          : `kernel.rejected.${settled.reasonCode ?? 'kernel_rejected'}`,
    )
    onOutcome?.(settled, probeExchangeId)
    return settled
  }

  /**
   * Single-hop `kernel.prove`: the shared primitive relays the kernel's verdict over the seam fact log; a confirmation
   * persists as a `single_hop` host receipt through the run FindingSink (its finding id is the receipt id). No fact
   * log, an unbound sink or a refused receipt fails closed (downgrade), never a bridge-minted confirmation.
   */
  function settleProve(input: RuntimeProveInput): RuntimeProveResult {
    if (!factLog) {
      return { confirmed: false, oracle: String(input?.oracle), reasonCode: 'seam_fact_log_absent' }
    }
    const settled = settleSingleHopProve(
      {
        runId: st.runId,
        origin: allowedOrigins[0]!,
        factLog,
        kernel,
        personaPrivilegeOf: personaPrivilegeLookup(personas),
        isRecorded: id => factLog.getExchange(id) != null,
      },
      input,
    )
    if (settled.kind === 'rejected') return settled.result
    const { result } = settled
    const persisted = persistReceipt({
      oracle: result.oracle,
      vulnClass: settled.vulnClass,
      confirmed: result.confirmed,
      reasonCode: result.reasonCode,
      exchangeIds: settled.exchangeIds,
      oobEventIds: [], // a single-hop `kernel.prove` receipt cites no OOB event (buildSingleHopProof)
      // The host-armed decisive probe names the finding (its fact-log tenant seals a floor cross-tenant crossing).
      target: hostReceiptTargetOf(null, settled.probeExchangeId),
      ...(input.hypothesis ? { hypothesis: input.hypothesis } : {}),
      settlement: 'single_hop',
    })
    if (persisted.kind === 'refused') {
      st.bump(`kernel.prove_sink_rejected.${persisted.reasonCode}`)
      return { confirmed: false, oracle: result.oracle, reasonCode: persisted.reasonCode }
    }
    st.bump('kernel.prove_host_receipt_persisted')
    return { ...result, receiptId: persisted.ref.findingId }
  }

  /** Hand one kernel-confirmed receipt to the run's FindingSink (the one persistence authority); promote a composite. */
  function persistReceipt(receipt: HostConfirmedProofReceipt): HostReceiptPersistence {
    const persist = st.seam.swarmRuntime?.persistHostConfirmedReceipt ?? null
    if (!persist) {
      const hint = `No run FindingSink can persist ${receipt.oracle}.`
      return { kind: 'refused', reasonCode: 'host_receipt_sink_unbound', hint }
    }
    // The sink refuses an identity the prove host does not settle: name that refusal, never `target_unrecorded`.
    if (!isHostSettledIdentity(kernel, receipt)) {
      const hint = `${receipt.oracle} (${receipt.vulnClass}) is not an identity the prove host settles.`
      return { kind: 'refused', reasonCode: 'oracle_not_settled_identity', hint }
    }
    let ref: ReturnType<typeof persist>
    try {
      ref = persist(receipt)
    } catch (err) {
      return persistFailed(receipt, err)
    }
    if (ref && receipt.target.kind === 'chain_composite') st.bump('finding.chain_promoted')
    if (ref) return { kind: 'persisted', ref }
    return {
      kind: 'refused',
      reasonCode: 'host_receipt_target_unrecorded',
      hint: 'The confirmation cited no exchange recorded in the run fact log.',
    }
  }

  /** A FindingSink write threw (the sink rolled the confirm back): a durable event + a downgrade, never a confirm. */
  function persistFailed(receipt: HostConfirmedProofReceipt, err: unknown): HostReceiptPersistence {
    const error = err instanceof Error ? err.message : String(err)
    st.bump('finding.persist_failed')
    const detail = { oracle: receipt.oracle, settlement: receipt.settlement, error }
    recordSeamEvent(st, 'finding.persist_failed', 'Confirmed finding not persisted', detail)
    const hint = `The run FindingSink failed to persist ${receipt.oracle}: ${error}`
    return { kind: 'refused', reasonCode: 'finding_sink_persist_failed', hint }
  }

  /**
   * The host refused to route `input.oracle`: the refusal is recorded as a structured run event (never silent) and
   * the host rejection (with its routable-oracle hint) is returned unchanged: this path never confirms.
   */
  function settleUnroutableOracle(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
  ): ProofScriptOutcome {
    st.bump('kernel.script_unroutable')
    const message = `Proof-script oracle ${input.oracle} is not routable`
    recordSeamEvent(st, 'kernel.script_unroutable', message, { oracle: input.oracle })
    return outcome
  }

  /**
   * Persist the host-confirmed script as the finding's `PersistedProveArtifact` (Gate-6 `retestProveScript` input).
   * Auxiliary to the verdict: a missing persistence port / write failure is counted, never a downgrade.
   */
  function persistProveArtifact(
    input: ProofScriptInput,
    findingId: string,
    receipt: ProofScriptOutcome['receipt'],
  ): PersistedProveArtifact | null {
    const persist = st.seam.swarmRuntime?.persistProveArtifact
    if (!persist) {
      st.bump('prove_artifact.unbound')
      return null
    }
    try {
      const artifact = buildPersistedProveArtifact({
        proof: input,
        targetOrigin: allowedOrigins[0]!,
        personas,
        receipt,
        createdAt: st.seam.hostRuntime.wallNow(),
      })
      persist(findingId, artifact)
      st.bump('prove_artifact.persisted')
      return artifact
    } catch (err) {
      st.bump('prove_artifact.persist_failed')
      const error = err instanceof Error ? err.message : String(err)
      const message = 'Proof-script artifact not persisted'
      recordSeamEvent(st, 'prove_artifact.persist_failed', message, { findingId, error })
      return null
    }
  }

  /**
   * The persisted identity of a host-confirmed receipt: the canonical route under the confirming round's host-settled
   * class (`sqli_error`, `nosqli`, `cmdi`, ...) else the route's kernel vulnClass; for an oracle the host itself
   * settled outside the route table (a registered v8 family or a kernel single-hop vulnClass, both matched by exact id
   * in `routesOracle`) the oracle id, which IS the kernel class. A bare `--prove` (`universal`) has no identity of its
   * own: it persists under the child oracle its confirming round settled through, and fails closed when none settled.
   */
  function hostReceiptIdentity(oracle: string, outcome: ProofScriptOutcome): HostReceiptIdentity {
    const round = confirmingRound(outcome)
    const declared = isUniversalProveOracle(oracle)
      ? universalSettledOracleOf(round, outcome)
      : oracle
    if (declared === null) return { kind: 'refused', reasonCode: 'oracle_not_settled_identity' }
    const route = resolveOracleRoute(declared)
    const settledClass = round?.['vulnClass']
    const identity = route
      ? {
          oracle: route.canonical,
          vulnClass:
            typeof settledClass === 'string' && settledClass ? settledClass : route.kernelVulnClass,
        }
      : proveHost.routesOracle(declared)
        ? { oracle: declared, vulnClass: declared }
        : null
    return identity
      ? { kind: 'settled', ...identity }
      : { kind: 'refused', reasonCode: 'oracle_not_routable' }
  }

  /**
   * The prove host kernel already confirmed both isolated rounds over host-recorded exchanges, so its receipt
   * persists directly through the run's FindingSink (no re-settlement). An unroutable oracle, an unbound port or a
   * receipt whose exchanges are absent from the run fact log fails closed (downgrade), never a silent confirm.
   */
  function settleProofScriptOutcome(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): ProofScriptOutcome {
    if (!outcome.confirmed) return outcome
    const identity = hostReceiptIdentity(input.oracle, outcome)
    if (identity.kind === 'refused') {
      st.bump(`kernel.script_sink_rejected.${identity.reasonCode}`)
      const hint = `No run FindingSink can persist ${input.oracle} (settled as ${outcome.oracle}).`
      return sinkRejected(input, outcome, identity.reasonCode, hint)
    }
    const persisted = persistReceipt({
      oracle: identity.oracle,
      vulnClass: identity.vulnClass,
      confirmed: outcome.confirmed,
      reasonCode: outcome.reasonCode ?? 'kernel_confirmed',
      exchangeIds: allRoundIds(outcome, 'exchangeIds'),
      oobEventIds: allRoundIds(outcome, 'oobEventIds'),
      target: hostReceiptTargetOf(confirmingRound(outcome), citedProbeOf(outcome, probeExchangeId)),
      ...(input.hypothesis ? { hypothesis: input.hypothesis } : {}),
      settlement: 'two_round',
      ...(input.parentReceiptIds?.length ? { parentReceiptIds: input.parentReceiptIds } : {}),
    })
    if (persisted.kind === 'refused') {
      st.bump(`kernel.script_sink_rejected.${persisted.reasonCode}`)
      return sinkRejected(input, outcome, persisted.reasonCode, persisted.hint)
    }
    st.bump('kernel.script_host_receipt_persisted')
    const receiptId = persisted.ref.findingId
    // The run's receipt capsule plane takes the persisted proof + its host calibration (`shared-plane-receipts.ts`).
    const artifact = persistProveArtifact(input, receiptId, outcome.receipt)
    publishHostConfirmedProof(st.runId, persisted.ref, artifact)
    return { ...outcome, receiptId, ...calibrationFieldOf(persisted.ref) }
  }

  /**
   * P0-PROVE-HOST-PROBE-ATTRIBUTION defense in depth: a decisive probe the confirming receipt never cited (a baseline
   * read of another route) never names the finding; it resolves within the receipt (its last cited exchange).
   */
  function citedProbeOf(
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
  ): string | null {
    const cited = receiptExchangeIdsOf(confirmingRound(outcome))
    if (probeExchangeId === null || cited.size === 0 || cited.has(probeExchangeId))
      return probeExchangeId
    st.bump('kernel.script_probe_outside_receipt')
    return null
  }

  function sinkRejected(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    reasonCode: string,
    hint: string,
  ): ProofScriptOutcome {
    return {
      confirmed: false,
      oracle: input.oracle,
      round: outcome.round,
      ...(outcome.pathTemplate !== undefined ? { pathTemplate: outcome.pathTemplate } : {}),
      failedStage: 'finding_sink_settlement',
      reasonCode,
      hint,
      // Already-persisted auto refused-then-done receipts of the rounds stay boardable (never erased by the downgrade).
      ...(outcome.autoRefusedThenDone ? { autoRefusedThenDone: outcome.autoRefusedThenDone } : {}),
      // afterEach cleanup failures are never swallowed: the downgrade still renders them above the verdict.
      ...(outcome.cleanupWarnings?.length ? { cleanupWarnings: outcome.cleanupWarnings } : {}),
    }
  }
}
