/**
 * C25 W1-B: The ONE shared `$0`-LLM Plane-1 pre-swarm stage of a `RunSession`.
 *
 * BOTH turn sources (`agentic` and `--no-llm`) run this exact pipeline BEFORE `TurnSource.drive()` hands off, over the
 * frames already captured into the run's Plane-1 `CapturedWireVault` (the host never pre-synthesizes seed traffic):
 *   1. seed the Plane-1 capture + live role-denial ledger from the vault (truncated frames are counted, never seeded;
 *      `learnFromVault` + `tenant_headers_hydrated` already run once at session open in `run-session.ts`);
 *   2. `executeAutorizeReplay` over `CapturedWireVault` with REQUIRED `personas` + `allowedOrigins`
 *      (`assertNoCrossTenantSelfGrant` always active);
 *   3. `verifyPlane1Anomalies` (`run-session-plane1-verify.ts`): every anomaly is host-adjudicated through the ONE
 *      shared `adjudicateTranscriptWithChoreography` path (auto-choreographed controls -> untouched kernel).
 *
 * Replay and confirmation run in bounded-parallel lanes (`resolveAutorizePoolConcurrency`); every unconfirmed dossier
 * rides the frozen handoff (`autorizeDossiers`) and the differential leads.
 *
 * Every kernel-confirmed outcome persists through the session `FindingSink`. Agentic sessions
 * (`reserveForInvestigator`) meter replay under the pre-investigator request ceiling
 * (`withPrepassRequestCeiling`) and yield a confirmation grace window before the run deadline
 * (`resolveMatrixSweepConfirmReserveMs`).
 *
 * C32 W1: the whole stage runs under a real child `AbortSignal` (`resolvePreSwarmStageDeadlines`: the concurrent agentic
 * stage is clamped to `PRE_SWARM_STAGE_DEADLINES.stageMaxMs`) passed to EVERY broker call, replay and confirmation.
 * Every unconfirmed anomaly (including the ones
 * a deadline-cut confirmation never reached) is streamed as a dossier and reported as a differential lead.
 */
import { autorizeDifferentialLeads, unreachedAnomalyDossiers } from '../engine/autorize-handoff.ts'
import { executeAutorizeReplay, type AutorizeReplayTransport } from '../engine/autorize-replay.ts'
import { persistConfirmedScriptProofFinding } from '../engine/script-proof-finding.ts'
import {
  matrixSweepStopLabel,
  type MatrixSweepConfirmResult,
  type MatrixSweepResult,
  type MatrixSweepStopReason,
  type MatrixSweepTelemetry,
  type Option7PreSwarmHandoff,
  type PreSwarmConfirmed,
  type PreSwarmHandle,
  type PreSwarmOutcome,
  type PreSwarmSettlement,
} from '../engine/engine-contracts.ts'
import {
  MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON,
  PREPASS_REQUEST_CEILING_STOP_REASON,
  resolveMatrixSweepConfirmReserveMs,
  withPrepassRequestCeiling,
} from '../run-safety-budgets.ts'
import {
  PRE_SWARM_STAGE_DEADLINE_STOP_REASON,
  PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON,
  resolvePreSwarmStageDeadlines,
  resolvePreSwarmWallclockCeiling,
} from '../core/budgets/run-safety-budgets-swarm.ts'
import { countSeamCounter } from '../core/ports/run-graph.ts'
import type { RecordedRequestExchange } from '../verify/compiler/trace-proof-compiler-types.ts'
import { brokerVerifyQuiesceCustody } from '../verify/adjudicator/verify-quiesce-custody.ts'
import {
  Plane1ExchangeCapture,
  verifyPlane1Anomalies,
  type VerifyPlane1AnomaliesResult,
} from './run-session-plane1-verify.ts'
import type { RunSession } from './run-session.ts'
import {
  autorizeSessionTransport,
  sessionEventSink,
  type SessionStageEvent,
} from './run-session-stage-transport.ts'

type StageEvent = SessionStageEvent

export { sessionEventSink }

/**
 * Agentic pre-swarm slot stop: pre-investigator request ceiling (`withPrepassRequestCeiling`) over the
 * confirmation grace reserve (`resolveMatrixSweepConfirmReserveMs`) over the run stop. Confirmation
 * honours ONLY the plain run stop. Pure over the injected clock + run-row readers.
 */
export function resolveMatrixSweepSlotStop(input: {
  readonly runStop: () => MatrixSweepStopReason | null
  readonly deadlineMs: number
  readonly now: () => number
  readonly budgetRequests: number
  readonly spentRequests: () => number
  readonly onEvent: StageEvent
}): { readonly shouldStop: () => MatrixSweepStopReason | null; readonly reserveMs: number } {
  const { runStop, deadlineMs, now, onEvent } = input
  const reserveMs = Number.isFinite(deadlineMs)
    ? resolveMatrixSweepConfirmReserveMs(deadlineMs - now())
    : 0
  const sweepDeadline = deadlineMs - reserveMs
  let reported = false
  const graceStop =
    reserveMs <= 0
      ? runStop
      : (): MatrixSweepStopReason | null => {
          const hostStop = runStop()
          if (hostStop !== null) return hostStop
          if (now() < sweepDeadline) return null
          if (!reported) {
            reported = true
            onEvent(
              'v10.matrix_sweep.confirm_grace_reserved',
              `Pre-swarm stage yielded ${reserveMs}ms before the run deadline for kernel confirmation`,
              { reserveMs, msToRunDeadline: Math.max(0, deadlineMs - now()) },
            )
          }
          return MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON
        }
  const ceiling = withPrepassRequestCeiling({
    stage: 'matrix_sweep',
    runBudgetRequests: input.budgetRequests > 0 ? input.budgetRequests : undefined,
    spentRequests: input.spentRequests,
    shouldStop: graceStop,
    onEvent,
  })
  return { shouldStop: ceiling.shouldStop ?? graceStop, reserveMs: Math.max(0, reserveMs) }
}

/** Secret-free reject-code histogram (`oracleId:reasonCode` -> count). */
function countReasons(reasons: readonly string[]): Record<string, number> {
  const out: Record<string, number> = {}
  for (const r of reasons) out[r] = (out[r] ?? 0) + 1
  return out
}

/** The confirm summary of a stage that attempted nothing. */
export function emptyPreSwarmConfirm(): MatrixSweepConfirmResult {
  return {
    confirmed: [],
    findingIds: [],
    remainingLeads: [],
    attempted: 0,
    rejected: 0,
    rejectedReasons: [],
    elapsedMs: 0,
  }
}

/** The sweep summary of a stage that probed nothing (zero anomalies, hence zero differential leads). */
export function emptyPreSwarmSweep(sweepId: string): MatrixSweepResult {
  return {
    sweepId,
    slotsPlanned: 0,
    slotsExecuted: 0,
    anomaliesFound: 0,
    leadsProduced: [],
    anomalies: [],
    confirmedCount: 0,
    elapsedMs: 0,
    stop: { kind: 'completed' },
  }
}

function toPreSwarmConfirm(res: VerifyPlane1AnomaliesResult | null): MatrixSweepConfirmResult {
  if (!res) return emptyPreSwarmConfirm()
  return {
    confirmed: res.confirmed,
    findingIds: res.findingIds,
    remainingLeads: [],
    attempted: res.attempted,
    rejected: res.rejected,
    rejectedReasons: res.rejectedReasons,
    elapsedMs: res.elapsedMs,
  }
}

/** Stage options: agentic sessions reserve for the investigator; the async stream adds its wall-clock stop + hook. */
export interface RunSessionPreSwarmOptions {
  readonly reserveForInvestigator: boolean
  /** Extra sweep/replay slot stop (the concurrent stream's wall-clock ceiling); confirmation never honours it. */
  readonly slotStop?: () => MatrixSweepStopReason | null
  /**
   * The concurrent stream's wall-clock ceiling: the stage's hard child deadline is clamped to it and to
   * `PRE_SWARM_STAGE_DEADLINES.stageMaxMs`. Absent (`--no-llm` sole driver) = the run window.
   */
  readonly stageCeilingMs?: number
  /** Each kernel-confirmed outcome as it persists (the concurrent stream's live engine channel). */
  readonly onConfirmed?: (confirmed: PreSwarmConfirmed) => void
}

export interface RunSessionPreSwarmResult {
  readonly sweep: MatrixSweepResult | null
  readonly confirm: MatrixSweepConfirmResult | null
  readonly telemetry: MatrixSweepTelemetry | null
  readonly handoff: Option7PreSwarmHandoff
}

/**
 * Run the ONE shared Plane-1 pre-swarm stage to completion (no-op on a session without approved origins or after
 * abort). `executed` collects every exchange's coverage tuple for the session close.
 */
export async function runSessionPreSwarmStage(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: RunSessionPreSwarmOptions,
): Promise<RunSessionPreSwarmResult> {
  const concurrent = opts.stageCeilingMs !== undefined
  const deadlines = resolvePreSwarmStageDeadlines(
    opts.stageCeilingMs ?? session.deadlineMs - Date.now(),
    concurrent,
  )
  const stage = childDeadlineSignal(session.graph.signal, deadlines.stageMs)
  const startedAt = Date.now()
  try {
    const result = await runPreSwarmStageBody(session, executed, opts, stage.signal)
    const elapsedMs = Math.max(0, Date.now() - startedAt)
    const tripped = stage.signal.aborted && !session.graph.signal.aborted
    if (result.sweep === null) return result
    sessionEventSink(session)(
      tripped ? 'pre_swarm.stage_deadline_reached' : 'pre_swarm.stage_settled_within_ceiling',
      tripped
        ? `Pre-swarm stage hit its ${deadlines.stageMs}ms hard deadline; unconfirmed anomalies ride as leads.`
        : `Pre-swarm stage settled in ${elapsedMs}ms within its ceiling.`,
      {
        turnSource: session.turnSource,
        concurrent,
        elapsedMs,
        stageMs: Number.isFinite(deadlines.stageMs) ? deadlines.stageMs : null,
        stopReason: matrixSweepStopLabel(result.sweep.stop),
      },
    )
    return result
  } finally {
    stage.dispose()
  }
}

/** A child deadline signal of `parent` (`Infinity` = the parent itself); `dispose` clears its timer (no leak). */
function childDeadlineSignal(
  parent: AbortSignal,
  ms: number,
): { readonly signal: AbortSignal; readonly dispose: () => void } {
  if (!Number.isFinite(ms)) return { signal: parent, dispose: () => undefined }
  const ctl = new AbortController()
  const timer = setTimeout(() => ctl.abort(PRE_SWARM_STAGE_DEADLINE_STOP_REASON), Math.max(0, ms))
  timer.unref?.()
  return { signal: AbortSignal.any([parent, ctl.signal]), dispose: () => clearTimeout(timer) }
}

async function runPreSwarmStageBody(
  session: RunSession,
  executed: RecordedRequestExchange[],
  opts: RunSessionPreSwarmOptions,
  signal: AbortSignal,
): Promise<RunSessionPreSwarmResult> {
  const { graph, run, assignment, secrets, findingSink } = session
  const confirmed: PreSwarmConfirmed[] = []
  const handoff = (sweep: MatrixSweepResult | null): Option7PreSwarmHandoff => ({
    matrixSweep: sweep,
    confirmed,
    autorizeDossiers: [...session.autorizeDossiers],
  })
  if (session.approvedOrigins.length === 0 || signal.aborted) {
    return { sweep: null, confirm: null, telemetry: null, handoff: handoff(null) }
  }
  const startedAt = Date.now()
  const runStop = (): MatrixSweepStopReason | null =>
    graph.signal.aborted ? 'aborted' : Date.now() >= session.deadlineMs ? 'timed_out' : null
  // Every stage consumer (sweep, replay AND confirmation) honours the hard stage deadline, never only the run stop.
  const stageStop = (): MatrixSweepStopReason | null =>
    runStop() ?? (signal.aborted ? PRE_SWARM_STAGE_DEADLINE_STOP_REASON : null)
  const onEvent = sessionEventSink(session)
  const onConfirmed = (outcome: PreSwarmConfirmed['outcome'], findingId: string) => {
    const entry: PreSwarmConfirmed = { outcome, findingId }
    confirmed.push(entry)
    opts.onConfirmed?.(entry)
  }

  const budget = opts.reserveForInvestigator
    ? investigatorReserve(session, stageStop, onEvent)
    : null
  const budgetStop = budget?.shouldStop ?? stageStop
  const extraStop = opts.slotStop
  const slotStop = extraStop
    ? (): MatrixSweepStopReason | null => budgetStop() ?? extraStop()
    : budgetStop
  let laneRequests = 0
  const onRequest = () => void (laneRequests += 1)
  const capture = new Plane1ExchangeCapture()
  const transport = capture.wrap(autorizeSessionTransport(session, executed, { signal, onRequest }))
  const vault = graph.capturedWireVault
  // Seed Plane-1 capture (so vault `ids.owner` resolves into the transcript) and the live role-denial ledger. A frame
  // whose response body the vault truncated is never seeded (partial transcript) and is counted, never silently dropped.
  let seedSkippedTruncated = 0
  for (const frame of vault.listReplayable()) {
    if (!frame.hostExchangeId) continue
    if (frame.responseBodyTruncated) {
      seedSkippedTruncated += 1
      continue
    }
    capture.seed({
      exchangeId: frame.hostExchangeId,
      origin: frame.origin,
      method: frame.method.toUpperCase(),
      pathAndQuery: frame.pathAndQuery,
      ...(frame.persona && frame.persona !== 'anon' ? { persona: frame.persona } : {}),
      requestHeaders: { ...frame.requestHeaders },
      ...(frame.rawRequestBody !== null ? { requestBody: frame.rawRequestBody } : {}),
      status: frame.status,
      responseHeaders: { ...frame.responseHeaders },
      responseBody: frame.rawResponseBody ?? '',
      timestampMs: Date.now(),
    })
    const pRec = session.personas.get(frame.persona)
    const tenant =
      pRec?.tenantRef ?? session.personaLedger.personaIdentity(frame.persona)?.tenant ?? null
    if (!tenant) continue
    session.liveRoleDenialLedger.recordExchange({
      exchangeId: frame.hostExchangeId,
      origin: frame.origin,
      method: frame.method,
      pathAndQuery: frame.pathAndQuery,
      status: frame.status,
      credKey: frame.persona,
      tenant,
      requestHeaders: frame.requestHeaders,
      requestBody: frame.rawRequestBody,
      responseHeaders: frame.responseHeaders,
      responseBody: frame.rawResponseBody,
    })
  }
  if (seedSkippedTruncated > 0)
    onEvent(
      'pre_swarm.seed_skipped_truncated',
      `Pre-swarm skipped ${seedSkippedTruncated} truncated vault frame(s) when seeding the Plane-1 transcript.`,
      { skipped: seedSkippedTruncated },
    )

  const replay =
    vault.listReplayable().length > 0
      ? await executeAutorizeReplay({
          vault,
          personaLedger: session.personaLedger,
          principals: session.principals,
          personas: session.personas,
          allowedOrigins: session.approvedOrigins,
          transport,
          signal,
          shouldStop: slotStop,
          liveRoleDenialLedger: session.liveRoleDenialLedger,
        })
      : null

  const autorizeConfirm =
    replay && replay.anomalies.length > 0
      ? await verifyPlane1Anomalies({
          anomalies: replay.anomalies,
          capture,
          transport,
          personas: session.personas,
          hostRolePremises: session.hostRolePremises,
          entityFactory: session.entityFactory,
          liveRoleDenialLedger: session.liveRoleDenialLedger,
          // Dynamic RBAC premise evaluations land in the authoritative session trace snapshot (not only events).
          onCounter: counter => void countSeamCounter(graph.trace, counter),
          credentialProvenance: graph.credentialProvenance,
          // Verify windows hold their origins on the run quiesce barrier as the stage's own broker worker.
          quiesce: brokerVerifyQuiesceCustody(graph.broker, run.id, assignment.id),
          signal,
          shouldStop: stageStop,
          persist: (out, hostSteps, vulnClassHint) =>
            persistConfirmedScriptProofFinding({
              host: graph,
              run,
              assignment,
              script: null,
              adjudicatedReceiptRow: out.receiptRow!,
              reason: out.reason,
              approvedOrigins: session.approvedOrigins,
              secrets,
              sink: findingSink,
              hostSteps,
              vulnClassHint,
            }),
          onConfirmed,
          onEvent,
        })
      : null
  capture.dispose()

  // 100% of unconfirmed anomalies survive: the ones confirmation never reached become dossiers too.
  const unreached = unreachedAnomalyDossiers(
    replay?.anomalies ?? [],
    autorizeConfirm?.dossiers ?? [],
  )
  const stageDossiers = [...(autorizeConfirm?.dossiers ?? []), ...unreached]
  session.autorizeDossiers.push(...stageDossiers)
  const leadsProduced = autorizeDifferentialLeads(stageDossiers)
  const factoryCounters = session.entityFactory.snapshotCounters()

  const stopCause = slotStop() ?? (replay?.aborted || graph.signal.aborted ? 'aborted' : null)
  const stop: MatrixSweepResult['stop'] =
    stopCause === null ? { kind: 'completed' } : { kind: 'aborted', reason: stopCause }
  const stopReason = matrixSweepStopLabel(stop)
  const confirm = { ...toPreSwarmConfirm(autorizeConfirm), remainingLeads: leadsProduced }
  const slotsPlanned = replay?.framesConsidered ?? 0
  const slotsExecuted = replay?.armsSent ?? 0
  const anomaliesFound = replay?.anomalies.length ?? 0
  const elapsedMs = Math.max(0, Date.now() - startedAt)
  const result: MatrixSweepResult = {
    sweepId: `autorize-pre-swarm:${run.id}`,
    slotsPlanned,
    slotsExecuted,
    anomaliesFound,
    leadsProduced,
    anomalies: (replay?.anomalies ?? []).map(a => ({
      origin: a.origin,
      method: a.method,
      slot: { request: { pathTemplate: a.pathTemplate } },
    })),
    confirmedCount: confirm.confirmed.length,
    seededObjectsCount: factoryCounters['fixture.mints_ok'],
    elapsedMs,
    stop,
  }
  const summaryNote =
    `Autorize pre-swarm completed: ${slotsExecuted} probe(s), ${anomaliesFound} anomaly(ies), ` +
    `${confirm.confirmed.length} confirmed, ${session.autorizeDossiers.length} dossier(s) (${stopReason}).`
  const telemetry: MatrixSweepTelemetry = {
    note: summaryNote,
    fact: {
      kind: 'note',
      origin: session.primaryOrigin,
      summary: summaryNote,
      data: {
        subkind: 'autorize_pre_swarm_summary',
        slotsPlanned,
        slotsExecuted,
        anomaliesFound,
        confirmedCount: confirm.confirmed.length,
        dossiers: session.autorizeDossiers.length,
        fixtureMintsOk: factoryCounters['fixture.mints_ok'],
        choreographedExchanges: autorizeConfirm?.choreographedExchanges ?? 0,
        framesSkippedSelfGrant: replay?.framesSkippedSelfGrant ?? 0,
      },
    },
  }

  if (anomaliesFound > 0)
    onEvent(
      'pre_swarm.differential_leads_emitted',
      `Pre-swarm emitted ${leadsProduced.length} differential lead(s) for unconfirmed anomalies.`,
      {
        turnSource: session.turnSource,
        leads: leadsProduced.length,
        anomaliesFound,
        confirmed: confirm.confirmed.length,
        unreachedDossiers: unreached.length,
        stopReason,
      },
    )
  onEvent('autorize.pre_swarm.completed', summaryNote, {
    turnSource: session.turnSource,
    framesConsidered: replay?.framesConsidered ?? 0,
    framesSkippedSelfGrant: replay?.framesSkippedSelfGrant ?? 0,
    armsSent: replay?.armsSent ?? 0,
    anomaliesFound,
    confirmed: confirm.confirmed.length,
    dossiers: session.autorizeDossiers.length,
    rejected: confirm.rejected,
    seedSkippedTruncated,
    setupWriteExchanges: autorizeConfirm?.setupWriteExchanges ?? 0,
    choreographedExchanges: autorizeConfirm?.choreographedExchanges ?? 0,
    fixtureMintsOk: factoryCounters['fixture.mints_ok'],
    fixtureRecipesLearned: factoryCounters['fixture.recipes_learned'],
    fixtureParseBodyTruncated: factoryCounters['fixture.parse_body_truncated'],
    fixtureRecipesTruncated: factoryCounters['fixture.recipes_truncated'],
    fixtureRecipeFallbacks: factoryCounters['fixture.recipe_fallbacks'],
  })
  onEvent(
    'v10.matrix_sweep.lane_summary',
    `Pre-swarm lane: ${anomaliesFound} anomaly(ies), ${confirm.attempted} kernel attempt(s), ` +
      `${confirm.confirmed.length} confirmed (${stopReason})`,
    {
      turnSource: session.turnSource,
      slotsPlanned,
      slotsExecuted,
      anomaliesFound,
      stopReason,
      prepassCeilingTripped: stopReason === PREPASS_REQUEST_CEILING_STOP_REASON,
      confirmGraceReserved: stopReason === MATRIX_SWEEP_CONFIRM_RESERVE_STOP_REASON,
      confirmReserveMs: budget?.reserveMs ?? 0,
      laneRequests,
      confirmAttempted: confirm.attempted,
      confirmRejected: confirm.rejected,
      confirmed: confirm.confirmed.length,
      rejectedReasons: countReasons(confirm.rejectedReasons),
      remainingLeads: leadsProduced.length,
      autorizeDossiers: session.autorizeDossiers.length,
      liveDenialPairs: session.liveRoleDenialLedger.pairsRecorded,
      dynamicPremisesEvaluated: autorizeConfirm?.dynamicPremisesEvaluated ?? 0,
    },
  )
  return { sweep: result, confirm, telemetry, handoff: handoff(result) }
}

/** `resolveMatrixSweepSlotStop` over the session's run row (budget + spend) and the wall clock. */
function investigatorReserve(
  session: RunSession,
  runStop: () => MatrixSweepStopReason | null,
  onEvent: StageEvent,
): { readonly shouldStop: () => MatrixSweepStopReason | null; readonly reserveMs: number } {
  const { storage } = session.graph
  const readRun = () => {
    try {
      return storage.run(session.run.id)
    } catch {
      return null
    }
  }
  return resolveMatrixSweepSlotStop({
    runStop,
    deadlineMs: session.deadlineMs,
    now: Date.now,
    budgetRequests: readRun()?.budgetRequests ?? 0,
    spentRequests: () => readRun()?.spentRequests ?? 0,
    onEvent,
  })
}

type ConfirmedSink = (confirmed: PreSwarmConfirmed) => void

/**
 * The live `PreSwarmHandle` of one concurrent pre-swarm stage (C32 W1: handed to the engine as
 * the live seam's `preSwarm`, never through a side channel).
 */
export class PreSwarmStream implements PreSwarmHandle {
  readonly kind = 'stream' as const
  private readonly backlog: PreSwarmConfirmed[] = []
  private sink: ConfirmedSink | null = null
  private outcome: Promise<PreSwarmOutcome> | null = null
  private readonly startedAtMs: number
  private readonly now: () => number

  constructor(startedAtMs: number, now: () => number = Date.now) {
    this.startedAtMs = startedAtMs
    this.now = now
  }

  /** Bind the running stage; its rejection is captured as an outcome (never an unhandled rejection). */
  track(stage: Promise<Option7PreSwarmHandoff>): void {
    if (this.outcome) throw new Error('PreSwarmStream already tracks a pre-swarm stage.')
    this.outcome = stage.then(
      (handoff): PreSwarmOutcome => ({ ok: true, handoff }),
      (error: unknown): PreSwarmOutcome => ({ ok: false, error }),
    )
  }

  settled(): Promise<PreSwarmOutcome> {
    if (!this.outcome) throw new Error('PreSwarmStream settled before a stage was tracked.')
    return this.outcome
  }

  /** A kernel-confirmed (already persisted) outcome; buffered until the engine subscribes. */
  confirm(confirmed: PreSwarmConfirmed): void {
    if (this.sink) this.sink(confirmed)
    else this.backlog.push(confirmed)
  }

  subscribeConfirmed(sink: ConfirmedSink): () => void {
    this.sink = sink
    for (const c of this.backlog.splice(0)) sink(c)
    return () => {
      if (this.sink === sink) this.sink = null
    }
  }

  async settle(onEvent: StageEvent): Promise<PreSwarmSettlement> {
    const waitStartedAt = this.now()
    const outcome = await this.settled()
    const handoff = outcome.ok ? outcome.handoff : null
    onEvent(
      'swarm.pre_swarm_async_settled',
      `Concurrent pre-swarm stage settled (${outcome.ok ? 'ok' : 'failed'}).`,
      {
        ok: outcome.ok,
        waitedAfterSwarmMs: Math.max(0, this.now() - waitStartedAt),
        elapsedMs: Math.max(0, this.now() - this.startedAtMs),
        confirmed: handoff?.confirmed.length ?? 0,
        dossiers: handoff?.autorizeDossiers.length ?? 0,
        leads: handoff?.matrixSweep?.leadsProduced.length ?? 0,
      },
    )
    if (!outcome.ok) throw outcome.error
    return { handoff }
  }
}

/**
 * C27 W1: launch the ONE shared pre-swarm stage WITHOUT blocking the agentic swarm's `T=0` launch. The stage runs with
 * `reserveForInvestigator` and its replay slots stop at `PRE_SWARM_MAX_WALLCLOCK_FRACTION` of the remaining run window
 * (truncation telemetry: `pre_swarm.wallclock_ceiling_reached`); C32 W1 adds the hard child-signal deadline
 * (`<= stageMaxMs`) over the whole stage. The returned typed handle is the stage's ONLY output (the engine receives it as the live seam's `preSwarm`):
 * kernel-confirmed outcomes reach the engine live through it, and its settled handoff carries the matrix-sweep summary
 * (`stop`, `leadsProduced`) the engine merges. `--no-llm` keeps the synchronous `runSessionPreSwarmStage`.
 */
export function startAsyncPreSwarmStream(
  session: RunSession,
  executed: RecordedRequestExchange[],
  now: () => number = Date.now,
): PreSwarmStream {
  const startedAt = now()
  const { ceilingMs, windowMs } = resolvePreSwarmWallclockCeiling(session.deadlineMs - startedAt)
  const onEvent = sessionEventSink(session)
  let reported = false
  const wallclockStop = (): MatrixSweepStopReason | null => {
    const elapsedMs = now() - startedAt
    if (elapsedMs < ceilingMs) return null
    if (!reported) {
      reported = true
      onEvent(
        'pre_swarm.wallclock_ceiling_reached',
        `Concurrent pre-swarm stage reached its ${ceilingMs}ms wall-clock ceiling; remaining slots yield to the swarm.`,
        { ceilingMs, windowMs, elapsedMs, stopReason: PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON },
      )
    }
    return PRE_SWARM_WALLCLOCK_CEILING_STOP_REASON
  }
  const stream = new PreSwarmStream(startedAt, now)
  onEvent(
    'pre_swarm.async_stream_started',
    'Pre-swarm stage streams concurrently with the T=0 swarm launch.',
    {
      ceilingMs: Number.isFinite(ceilingMs) ? ceilingMs : null,
      windowMs: Number.isFinite(windowMs) ? windowMs : null,
    },
  )
  const stage = runSessionPreSwarmStage(session, executed, {
    reserveForInvestigator: true,
    slotStop: wallclockStop,
    stageCeilingMs: ceilingMs,
    onConfirmed: c => stream.confirm(c),
  })
  stream.track(stage.then(r => r.handoff))
  return stream
}
