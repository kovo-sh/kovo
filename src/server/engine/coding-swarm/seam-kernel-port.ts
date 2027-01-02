/**
 * The seam bridge's `kernel` port (extracted from `seam-runtime-bridge.ts`, C38 W3 S8c). Every `CodingProveHost`
 * confirmation settles ONCE and persists via `FindingSink` (`persistHostConfirmedReceipt`), never re-settled:
 *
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
 *   - Verdict events   -> a static preflight refusal (0 requests) emits only `coding_prove.preflight_refused`; every
 *                         other final `runProofScript` verdict emits ONE `v9.option7.verify_result` event
 *                         + its `VerifyResultLinkage` record (decisive probe -> KIS capsule id, or a pre-kernel stage).
 *   - `kovo.ws`        -> the seam's brokered WebSocket transport (`seam.v9WebSocketTransport`); a seam without one
 *                         leaves `kovo.ws` failing closed (`coding_prove.ws.unavailable`).
 *   - Prove artifacts -> a host-confirmed script that the FindingSink persisted is stored as the finding's versioned
 *                         `PersistedProveArtifact` (no minted values) via `swarmRuntime.persistProveArtifact`.
 *   - `runExploreScript` -> one zero-custody `kovo.round === 0` round: never settled, nothing persisted.
 *   - Teardown         -> explore and proof rounds alike run under `roundCancelOf` and are joined by `drainProofs`.
 *   - Round custody   -> the prove host's origin quiesce port is the run broker's (`seam.v9ProveRoundBroker`, C47-MWPI
 *                         W1-S3a): a proof round's first hop on an origin acquires its `EXCLUSIVE_PROVE` lease, every
 *                         hop carrying the round's `leaseToken` re-enters it on the broker (`workerId` + token), and
 *                         round end releases the lease (retiring in-flight writes as uncertain) and the round's broker
 *                         session jar (`releaseRoundSessionJar`).
 */
import type { ProveStatementJournalPort } from '../../verify/coding-prove/prove-statement-probe.ts'
import type {
  ExploreScriptInput,
  ExploreScriptOutcome,
  KovoScanRuntime,
  ProofScriptInput,
  ProofScriptOutcome,
  ProveHopRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import { readAccountStanding } from '../../runtime/lab/lab-persona-provisioner.ts'
import {
  createCodingProveHost,
  type CodingProvePersonaInfo,
} from '../../verify/coding-prove/index.ts'
import type { CodingProveHostOptions } from '../../verify/coding-prove/prove-host.ts'
import type { SettledClaim } from '../../verify/coding-prove/prove-confirmed-claims.ts'
import {
  buildPersistedProveArtifact,
  foldedProveArtifact,
  type PersistedProveArtifact,
} from '../../verify/coding-prove/prove-artifact.ts'
import { receiptExchangeIdsOf } from '../../verify/coding-prove/prove-receipt-probe.ts'
import { UNDECLARED_OPERATIONS, type OperationReader } from '../../verify/confirmed-dispatch.ts'
import { NO_FINDING_PLACES, type FindingPlaceReader } from './finding-place.ts'
import { seamCredentialVaultPort } from './seam-credential-vault.ts'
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
import { vaultGuestEntryPages } from '../../boundary/auth/vault-auth-custody-facts.ts'
import { KIS_RUN_STORAGE_CEILING_BYTES } from '../../run-safety-budgets.ts'
import {
  createForkRoleWitnessPort,
  createRoleWitnessPort,
  reportPreflightRefusal,
  rejectTelemetryOf,
  reportSeamVerdict,
  seamKernelSnapshotPort,
  seamVerdictPathOf,
} from './seam-role-witness-port.ts'
import {
  navigatedTargetOf,
  outcomeTargetRouteOf,
  withAttestedProbe,
} from './seam-verdict-target-route.ts'
import type { MutationIdentity } from '../../core/dedup/finding-fingerprint.ts'
import type { HostReceiptRefusalCode } from '../../core/ports/reject-reason-codes.ts'
import {
  calibrationFieldOf,
  hostReceiptMutationOf,
  hostReceiptTargetOf,
  isHostSettledIdentity,
  type HostConfirmedProofReceipt,
} from './seam-host-receipt.ts'
import { confirmingRound, hostReceiptIdentity } from './seam-receipt-identity.ts'
import { assertNever, horizonEngineBounds, resolveRunTimeHorizon } from './seam-contracts.ts'
import { publishHostConfirmedProof, type HostReceiptRef } from './shared-plane-receipts.ts'
import { roundCancelOf } from './seam-worker-identity.ts'
import { createSeamRoundCustody } from './seam-round-custody.ts'
import { seamLogsPort } from './seam-logs-port.ts'
import { ForkBootMeter } from './fork-boot-meter.ts'
import type { ForkWaitPort } from './fork-wait-stalls.ts'
import { recordingForkUniverse } from './refused-write-lead.ts'
import { madeUpTwinRecorder, persistSourceLead, recordSeamEvent } from './seam-run-events.ts'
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
     * The run's declared FS sentinel binding (live sessions: the run's lab mount, else its `unavailable` port;
     * in-process cells: theirs).
     */
    readonly v9FsSentinel: SeamFsSentinelBinding
  }
}

/** The artifacts one proof has persisted, by finding: a second claim folded into a finding joins the first. */
type ProofArtifacts = Map<string, PersistedProveArtifact>

/** The prove host's sentinel port for the seam's declared binding. */
export function seamFsSentinelPort(
  binding: SeamFsSentinelBinding,
  bump: (name: string) => void,
): ProveFsSentinelPort {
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

/**
 * The prove host's port for one declared seam port, counted by kind. A required member: only an untyped (cast) seam
 * omits it, which fails closed `unavailable` (`seam_<name>_undeclared`) like `seamLogsPort`.
 */
function declaredSeamPort<P extends { readonly kind: string }>(
  name: 'db_snapshot' | 'plane_captures' | 'statement_journal' | 'fork_universe',
  port: P | undefined,
  bump: (name: string) => void,
): P | { readonly kind: 'unavailable'; readonly reason: string } {
  bump(`kernel.${name}_${port?.kind ?? 'undeclared'}`)
  return port ?? { kind: 'unavailable', reason: `seam_${name}_undeclared` }
}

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
  liveCounters(): Readonly<Record<string, number>>
}

/** What the run makes of a final verdict: the engine's outage reading (`OriginLivenessMonitor.classifyProve`). */
export type RelabelVerdict = (verdict: ProofScriptOutcome) => ProofScriptOutcome

/** What the engine binds into the kernel rounds of its run. */
export interface KernelBindings {
  /** Where an agent's fork-checkout waits are credited (`fork-wait-stalls.ts`). */
  readonly forkWaits: ForkWaitPort
  /** Binds the last word on each proof's verdict, before the run records or returns it. */
  readonly relabelVerdicts: (relabel: RelabelVerdict) => void
}

/** The bridge state the kernel port reads (run id, seam, counter sink). */
export interface SeamKernelState {
  readonly runId: string
  readonly seam: V9Option7ExecutionSeam
  /** The bridge's counter map (`SeamBridgeState.counters`), read live by `liveCounters()`. */
  readonly counters: ReadonlyMap<string, number>
  bump(name: string, delta?: number): void
}

/** Exchange / OOB event ids both confirming rounds' kernel receipts cited (round 1 first, de-duplicated). */
function allRoundIds(outcome: ProofScriptOutcome, key: 'exchangeIds' | 'oobEventIds'): string[] {
  const ids = [outcome.receipt?.['round1'], outcome.receipt?.['round2']].flatMap(r => {
    const cited = r && typeof r === 'object' ? (r as Record<string, unknown>)[key] : null
    return Array.isArray(cited) ? cited.filter((x): x is string => typeof x === 'string') : []
  })
  return [...new Set(ids)]
}

/** The exchanges the deciding round of a confirmation cites (`[]`: a rejection, or a receipt that cites none). */
const citedExchangesOf = (outcome: ProofScriptOutcome): readonly string[] => [
  ...receiptExchangeIdsOf(confirmingRound(outcome)),
]

/** The run FindingSink's answer to one host-confirmed receipt: its finding id, or the structured refusal code. */
type HostReceiptPersistence =
  | { readonly kind: 'persisted'; readonly ref: HostReceiptRef }
  | {
      readonly kind: 'refused'
      readonly reasonCode: HostReceiptRefusalCode
      readonly hint: string
    }

export function createSeamKernelPort(
  st: SeamKernelState,
  proveSend: SeamProveSend,
  allowedOrigins: readonly string[],
  personas: readonly CodingProvePersonaInfo[],
  /** Each proof-script verdict + its decisive probe exchange (the run's surface ledger records it). */
  onOutcome?: CodingProveHostOptions['onOutcome'],
  /** Names the function in the scanned source that answered a confirmed finding's request. */
  placeOf: FindingPlaceReader = NO_FINDING_PLACES,
  /** The declared routes the run holds. */
  declaredRoutes: CodingProveHostOptions['declaredRoutes'] = {
    kind: 'unavailable',
    reason: 'seam_no_surface_ledger',
  },
  /** Reads which operation a confirmed request names, off the run's surface ledger. */
  operationOf: OperationReader = UNDECLARED_OPERATIONS,
  relabel: RelabelVerdict = verdict => verdict,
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
  // The port's one bound confirmation kernel (every prove-host round settles on it).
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
  // In-flight real rounds (run-scoped, emptied as each settles); `drainProofs` refuses new ones and awaits these.
  const inFlight = new Set<Promise<unknown>>()
  let draining = false
  const tracked = <T>(round: Promise<T>): Promise<T> => {
    inFlight.add(round)
    return round.finally(() => inFlight.delete(round))
  }
  const forkBoots = new ForkBootMeter(st.seam.hostRuntime, checkout =>
    recordSeamEvent(st, 'fork_checkout.settled', 'Fork checkout settled.', { ...checkout }),
  )
  const proveHost = createCodingProveHost({
    runId: st.runId,
    runtime: rounds.runtime,
    targetOrigin: allowedOrigins[0]!,
    allowedOrigins,
    uncoveredOrigins: st.seam.swarmRuntime?.uncoveredOrigins ?? [],
    guestEntryPages: () => vaultGuestEntryPages(st.seam.swarmRuntime?.personas ?? new Map()),
    // A live read: a stall-credited horizon's deadline moves (`horizonEngineBounds`).
    runHorizon:
      runBounds.deadlineMs === undefined
        ? { kind: 'unbounded', reason: 'seam_declares_no_deadline' }
        : { kind: 'bounded', deadlineMs: () => runBounds.deadlineMs ?? Number.NEGATIVE_INFINITY },
    send: recording.send,
    personas,
    accountStanding: readAccountStanding(st.runId),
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
    dbSnapshots: declaredSeamPort('db_snapshot', st.seam.v9DbSnapshot, n => st.bump(n)),
    planeCaptures: declaredSeamPort('plane_captures', st.seam.v9PlaneCaptures, n => st.bump(n)),
    statementJournal: declaredSeamPort('statement_journal', st.seam.v9StatementJournal, n =>
      st.bump(n),
    ),
    // Every checkout outcome is recorded against the universe: a refused explore write's lead reads it (`forkFactOf`).
    forkUniverse: recordingForkUniverse(
      forkBoots.metered(declaredSeamPort('fork_universe', st.seam.v9ForkUniverse, n => st.bump(n))),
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
    sourceRepo: { kind: 'mounted', repoRoot: st.seam.v9RepoDir },
    declaredRoutes,
    kernelSnapshots: kis.port,
    onCounter: (name, delta) => st.bump(name, delta),
    onMadeUpTwin: madeUpTwinRecorder(st),
    // `kovo.ws` hops of a proof round re-enter the round's quiesce lease on the run broker (as `send` above).
    sendWebsocket: recording.websocket(rounds.sendWebsocket),
    // `kovo.browser`: the run's ONE broker-proxied `ScopedBrowser`, its round subrequests on the round's lease (as `ws`).
    browserPort: rounds.browser,
    // The run's canary broker: real `kovo.mint('oobCanary')` callbacks + fact-log OOB events on the receipt.
    oobCustody: st.seam.swarmRuntime?.oobCustody ?? {
      kind: 'unavailable',
      reason: 'seam_oob_broker_absent',
    },
    // No host-side `onOutcome`: the surface-ledger tap fires on the FINAL verdict, after `FindingSink` persistence.
  })
  return {
    liveCounters: () => Object.fromEntries(st.counters),
    listOracles: () => proveHost.listOracles(),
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
    observedForkBootMs: () => forkBoots.latestMs(),
    async drainProofs() {
      const first = !draining
      draining = true
      const startedMs = st.seam.hostRuntime.monotonicNow() // monotonic: the bridge's `transcript.close()` awaits this drain (no timer)
      if (inFlight.size > 0) st.bump('kernel.proof_drain_awaited', inFlight.size)
      await Promise.allSettled([...inFlight])
      if (first)
        st.bump('kernel.proof_drain_ms', Math.round(st.seam.hostRuntime.monotonicNow() - startedMs))
      if (first) rounds.reportQuiesceTelemetry()
      // An aborted round leaves its saves behind: they land here, and a breach among them still fails the run.
      await kis.close()
    },
    runProofScript,
  }

  /** One tracked proof (an agent's `--prove`). */
  async function runProofScript(input: ProofScriptInput): Promise<ProofScriptOutcome> {
    // Static dry run: no round, no verdict event, no ledger tap.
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
    return tracked(runTrackedProof(input))
  }

  /** One explore round (aborted like a proof round). */
  function runTrackedExplore(input: ExploreScriptInput): Promise<ExploreScriptOutcome> {
    return proveHost.runExploreScript(input, roundCancelOf(runSignal, input.caller))
  }

  /** One real 2-round proof: host rounds (aborted by the run's or its swarm worker's cancellation), sink + verdict + taps. */
  async function runTrackedProof(input: ProofScriptInput): Promise<ProofScriptOutcome> {
    st.bump('kernel.prove_calls')
    const cancel = roundCancelOf(runSignal, input.caller) // a swarm worker's round also aborts on its own stop
    const decisive = await proveHost.runProofScriptDecisive(input, cancel)
    const { outcome } = decisive
    // No verdict settles, links or persists before the capsules of its kernel evaluations are saved and read back.
    await kis.saved()
    const unroutable =
      outcome.reasonCode === 'oracle_not_routable' && !proveHost.routesOracle(input.oracle)
    const artifacts: ProofArtifacts = new Map()
    const verdict = unroutable
      ? settleUnroutableOracle(input, outcome)
      : settleProofScriptOutcome(input, outcome, decisive.probeExchangeId, artifacts)
    const ownReceiptId = verdict.receiptId ?? null
    const persisted = settleAdditionalClaims(input, decisive.additional, ownReceiptId, artifacts)
    // Where the sink refused the first claim but holds another, the proof confirmed that one: it is the verdict.
    const [head, ...additional] =
      verdict.confirmed || persisted.length === 0
        ? [{ outcome: verdict, probeExchangeId: decisive.probeExchangeId }, ...persisted]
        : persisted
    const { probeExchangeId } = head!
    const route = outcomeTargetRouteOf(
      factLog,
      verdict.confirmed ? head!.outcome : outcome,
      probeExchangeId,
    )
    const { additionalConfirmations: _unpersisted, ...own } = head!.outcome as ProofScriptOutcome
    const settled: ProofScriptOutcome = {
      ...withAttestedProbe(own, route, factLog),
      ...(additional.length > 0 ? { additionalConfirmations: additional.map(c => c.outcome) } : {}),
    }
    // The one round-close seam: the standing rejection is sealed before its verdict is linked below.
    if (decisive.hostGap !== null) await kis.captureHostGap(decisive.hostGap)
    // A static refusal sent nothing, so it is no live-round verdict (an unroutable oracle keeps its `pre_kernel` row).
    if (settled.preflightRefused === true && !unroutable)
      reportPreflightRefusal(verdicts, 'agent_prove', {
        oracle: input.oracle,
        reasonCode: settled.reasonCode ?? 'preflight_refused',
        failedStage: settled.failedStage ?? 'preflight',
      })
    else
      reportSeamVerdict(
        verdicts,
        'two_round',
        'agent_prove',
        {
          confirmed: settled.confirmed,
          // A confirmed bare `--prove` reports the child oracle it settled through (the persisted identity's route).
          oracle: settled.confirmed ? settled.oracle : input.oracle,
          reasonCode: settled.reasonCode ?? null,
          failedStage: settled.failedStage ?? 'kernel_prove',
          findingId: settled.receiptId ?? null,
          reject: rejectTelemetryOf(settled),
        },
        unroutable
          ? { kind: 'pre_kernel', stage: 'oracle_unroutable' }
          : seamVerdictPathOf(
              settled,
              {
                kind: 'kernel',
                probeExchangeId,
                proofExchanges: settled.confirmed
                  ? citedExchangesOf(head!.outcome)
                  : (decisive.hostGap?.claims.transcript ?? citedExchangesOf(outcome)),
              },
              verdicts.kis,
            ),
        route,
      )
    for (const c of additional) reportAdditionalClaim(c)
    st.bump(
      settled.confirmed
        ? 'kernel.confirmed'
        : `kernel.rejected.${settled.reasonCode ?? 'kernel_rejected'}`,
    )
    // The events above keep the kernel's own reason; the run records what its caller is told.
    const final = relabel(settled)
    onOutcome?.(final, probeExchangeId)
    for (const c of additional) onOutcome?.(c.outcome, c.probeExchangeId)
    return final
  }

  /**
   * Persist every further claim a confirmed proof stands on, each under its own receipt. One the sink refuses is counted and
   * dropped: it never downgrades a sibling. One it folds into a row this proof already holds is no further finding.
   */
  function settleAdditionalClaims(
    input: ProofScriptInput,
    claims: readonly SettledClaim[],
    ownReceiptId: string | null,
    artifacts: ProofArtifacts,
  ): readonly SettledClaim[] {
    const held = new Set(ownReceiptId === null ? [] : [ownReceiptId])
    return claims.flatMap(({ outcome, probeExchangeId }) => {
      const settled = settleProofScriptOutcome(input, outcome, probeExchangeId, artifacts)
      if (!settled.confirmed || settled.receiptId === undefined) {
        const reasonCode = settled.reasonCode ?? 'unpersisted'
        st.bump(`kernel.script_additional_receipt_refused.${reasonCode}`)
        const detail = { oracle: outcome.oracle, reasonCode }
        const message = 'A further confirmed claim of a proof was not persisted'
        recordSeamEvent(st, 'kernel.script_additional_receipt_refused', message, detail)
        return []
      }
      if (held.has(settled.receiptId)) {
        st.bump('kernel.script_additional_receipt_folded')
        return []
      }
      held.add(settled.receiptId)
      st.bump('kernel.script_additional_receipt_persisted')
      const at = outcomeTargetRouteOf(factLog, outcome, probeExchangeId)
      return [{ outcome: withAttestedProbe(settled, at, factLog), probeExchangeId }]
    })
  }

  /** A further confirmed claim's own verdict row: run forensics read one per finding. */
  function reportAdditionalClaim({ outcome, probeExchangeId }: SettledClaim): void {
    const { confirmed, oracle, reasonCode, receiptId } = outcome
    reportSeamVerdict(
      verdicts,
      'two_round',
      'agent_prove',
      {
        ...{ confirmed, oracle, reasonCode: reasonCode ?? null },
        ...{ failedStage: 'kernel_prove', findingId: receiptId ?? null },
        reject: rejectTelemetryOf(outcome),
      },
      { kind: 'kernel', probeExchangeId, proofExchanges: citedExchangesOf(outcome) },
      outcomeTargetRouteOf(factLog, outcome, probeExchangeId),
    )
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
      ref = persist(receipt, placeOf, operationOf)
    } catch (err) {
      return persistFailed(receipt, err)
    }
    // A proof with parents is counted once, where its lineage is checked (`seam-confirmed-escalation.ts`).
    const isOwnChain =
      receipt.target.kind === 'chain_composite' && !receipt.parentReceiptIds?.length
    if (ref && isOwnChain) st.bump('finding.chain_promoted')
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
   * A finding that already holds a claim of this proof (`artifacts`) keeps it beside the new one.
   * Auxiliary to the verdict: a missing persistence port / write failure is counted, never a downgrade.
   */
  function persistProveArtifact(
    input: ProofScriptInput,
    findingId: string,
    { receipt, settledClaim, antiForgeryWrites }: ProofScriptOutcome,
    artifacts: ProofArtifacts,
  ): PersistedProveArtifact | null {
    const persist = st.seam.swarmRuntime?.persistProveArtifact
    if (!persist) {
      st.bump('prove_artifact.unbound')
      return null
    }
    try {
      const own = buildPersistedProveArtifact({
        proof: input,
        targetOrigin: allowedOrigins[0]!,
        personas,
        receipt,
        ...(settledClaim === undefined ? {} : { settledClaim }),
        ...(antiForgeryWrites === undefined ? {} : { antiForgeryWrites }),
        createdAt: st.seam.hostRuntime.wallNow(),
      })
      const held = artifacts.get(findingId)
      const artifact = held === undefined ? own : foldedProveArtifact(held, own)
      persist(findingId, artifact)
      artifacts.set(findingId, artifact)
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
   * The prove host kernel already confirmed both isolated rounds over host-recorded exchanges, so its receipt
   * persists directly through the run's FindingSink (no re-settlement). An unroutable oracle, an unbound port or a
   * receipt whose exchanges are absent from the run fact log fails closed (downgrade), never a silent confirm.
   */
  function settleProofScriptOutcome(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    probeExchangeId: string | null,
    artifacts: ProofArtifacts,
  ): ProofScriptOutcome {
    if (!outcome.confirmed) return outcome
    const identity = hostReceiptIdentity(o => proveHost.routesOracle(o), input.oracle, outcome)
    if (identity.kind === 'refused') {
      st.bump(`kernel.script_sink_rejected.${identity.reasonCode}`)
      const hint = `No run FindingSink can persist ${input.oracle} (settled as ${outcome.oracle}).`
      return sinkRejected(input, outcome, identity.reasonCode, hint)
    }
    const receipt: HostConfirmedProofReceipt = {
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
    }
    const persisted = persistReceipt(receipt)
    if (persisted.kind === 'refused') {
      st.bump(`kernel.script_sink_rejected.${persisted.reasonCode}`)
      return sinkRejected(input, outcome, persisted.reasonCode, persisted.hint)
    }
    st.bump('kernel.script_host_receipt_persisted')
    const receiptId = persisted.ref.findingId
    proveHost.recordConfirmedReceipt(receiptId, outcome)
    // The run's receipt capsule plane takes the persisted proof + its host calibration (`shared-plane-receipts.ts`).
    const artifact = persistProveArtifact(input, receiptId, outcome, artifacts)
    const mutation: MutationIdentity =
      factLog === null ? { kind: 'unrecorded' } : hostReceiptMutationOf(receipt, factLog)
    publishHostConfirmedProof(st.runId, persisted.ref, artifact, mutation)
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

  /**
   * A confirmation the sink refused, as a rejection that still names the operation it was decided on, so the surface ledger
   * keeps that operation open. It never carries the receipt or its id: nothing here may read as a finding.
   */
  function sinkRejected(
    input: ProofScriptInput,
    outcome: ProofScriptOutcome,
    reasonCode: HostReceiptRefusalCode,
    hint: string,
  ): ProofScriptOutcome {
    const { pathTemplate, probeMethod, probeDispatch, probeProtocolOp, attestedOwners } = outcome
    const navigatedTarget = navigatedTargetOf(outcome)
    return {
      confirmed: false,
      oracle: input.oracle,
      round: outcome.round,
      ...(pathTemplate === undefined ? {} : { pathTemplate }),
      ...(probeMethod === undefined ? {} : { probeMethod }),
      ...(probeDispatch === undefined ? {} : { probeDispatch }),
      ...(probeProtocolOp === undefined ? {} : { probeProtocolOp }),
      ...(attestedOwners === undefined ? {} : { attestedOwners }),
      ...(navigatedTarget === null ? {} : { navigatedTarget }),
      failedStage: 'finding_sink_settlement',
      reasonCode,
      hint,
      // afterEach cleanup failures are never swallowed: the downgrade still renders them above the verdict.
      ...(outcome.cleanupWarnings?.length ? { cleanupWarnings: outcome.cleanupWarnings } : {}),
    }
  }
}
