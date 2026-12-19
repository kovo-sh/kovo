/**
 * `PassiveRunFactsLedger` (C43 W0, edge `C43-E8`): a pure passive observer of raw host run facts. It never steers a run
 * (no route bucketing, no obligation queue, no quiescence gate): it only counts what already happened.
 *
 *   - `proveCalls`      — every confirmation-kernel request (`kernel.prove` + `kernel.runProofScript`), observed through
 *                         a forwarding decorator on the runtime's kernel port (`observeRuntime`);
 *   - `workersSpawned`  — `lifecycle/spawned` events, and `confirmedCount` — `confirmed` events, both drained from the
 *                         run's append-only board by cursor (`observeBoard`; the board already dedups by kernel receipt);
 *   - `distinct2xxOps`, `stopReason`, `terminal` — handed over by the engine at stop (its own raw ledger values:
 *                         proves by oracle class, open frontier counts, actively degraded persona sessions);
 *   - `spendUsd`, `elapsedMs` — read from the host telemetry port (the host meters, never an engine claim).
 *
 * `emitHostSummary` verifies the summary's internal consistency (finite non-negative counts, a recorded stop reason,
 * no confirmation without a kernel call, no worker stopped that never spawned). A verified summary emits
 * `telemetry.host_summary_emitted` plus one `host_summary.*` counter per raw fact; field names match
 * `RunCoverageSummary.stopReason` and the arena fairness `CellStopAccounting` (`stopReason`, `spendUsd`,
 * `confirmedCount`), so cells can be attested without re-deriving anything. An inconsistent summary is never emitted as
 * verified: `telemetry.host_summary_invalid` + `host_summary.violation.<code>` instead (fail closed, surfaced).
 */
import { settledHostConfirmationsOf } from '../ports/host-side-confirmations.ts'
import type { KovoScanRuntime } from '../ports/kovo-scan-runtime.ts'

/** Kernel requests the host filed on its own inside an explore / proof outcome (`host-side-confirmations.ts`). */
const hostSideKernelFilings = (out: Parameters<typeof settledHostConfirmationsOf>[0]): number =>
  settledHostConfirmationsOf(out).filter(c => c.filedWithKernel).length

/** Counter bumped once per verified host summary (`C43-E8`). */
export const HOST_SUMMARY_EMITTED_COUNTER = 'telemetry.host_summary_emitted'
/** Counter bumped once per summary that failed its consistency checks (never emitted as verified). */
export const HOST_SUMMARY_INVALID_COUNTER = 'telemetry.host_summary_invalid'

/** Structural view of the run board the ledger drains (satisfied by the engine's `SwarmBoard`). */
export interface RunFactsBoardView {
  readDeltaSince(cursor: number): {
    readonly cursor: number
    readonly events: readonly { readonly kind: string; readonly phase?: string }[]
  }
}

type RunTelemetry = KovoScanRuntime['telemetry']

export interface HostRunFactsSummary {
  readonly distinct2xxOps: number
  readonly proveCalls: number
  readonly confirmedCount: number
  readonly spendUsd: number
  readonly elapsedMs: number
  readonly workersSpawned: number
  readonly workersStopped: number
  readonly stopReason: string
  readonly verified: boolean
  /** Consistency violation codes (empty when `verified`). */
  readonly violations: readonly string[]
}

/** Engine-measured terminal facts emitted on EVERY summary (verified or not) as `host_summary.<name>` counters. */
export interface HostRunTerminalFacts {
  readonly provesAuthz: number
  readonly provesNonAuthz: number
  readonly unprobedSinkLeads: number
  readonly tier0Open: number
  readonly personaAuthDegradedActive: number
  /** Frames in the run-shared wire index at settlement (after every scout round; never a Turn-0 count). */
  readonly wireIndexFrames: number
}

export interface HostRunStopFacts {
  readonly distinct2xxOps: number
  readonly stopReason: string
  readonly terminal: HostRunTerminalFacts
}

const TERMINAL_COUNTERS = [
  ['provesAuthz', 'proves.authz'],
  ['provesNonAuthz', 'proves.non_authz'],
  ['unprobedSinkLeads', 'frontier.unprobed_sink_leads'],
  ['tier0Open', 'frontier.tier0_open'],
  ['personaAuthDegradedActive', 'persona_auth.degraded_active'],
  ['wireIndexFrames', 'wire_index_frames'],
] as const

const FACT_COUNTERS = [
  ['distinct2xxOps', 'distinct_2xx_ops'],
  ['proveCalls', 'prove_calls'],
  ['confirmedCount', 'confirmed'],
  ['workersSpawned', 'workers_spawned'],
  ['elapsedMs', 'elapsed_ms'],
] as const

export class PassiveRunFactsLedger {
  private proveCalls = 0
  private workersSpawned = 0
  private workersStopped = 0
  private confirmedCount = 0
  private board: RunFactsBoardView | null = null
  private cursor = 0

  /** The same runtime with its kernel port wrapped to count every kernel request (results pass through untouched). */
  observeRuntime<R extends KovoScanRuntime>(rt: R): R {
    const k = rt.kernel
    const kernel: KovoScanRuntime['kernel'] = {
      ...k,
      // The seam settles a round's host-side confirmations (auto-matrix + auto refused-then-done) inside the call.
      runExploreScript: async input => {
        const out = await k.runExploreScript(input)
        this.proveCalls += hostSideKernelFilings(out)
        return out
      },
      prove: input => {
        this.proveCalls += 1
        return k.prove(input)
      },
      runProofScript: async input => {
        this.proveCalls += 1
        const out = await k.runProofScript(input)
        // The proof's rounds file auto refused-then-done candidates with the kernel too (boarded receipts).
        this.proveCalls += hostSideKernelFilings(out)
        return out
      },
    }
    return { ...rt, kernel }
  }

  /** Bind the run board whose lifecycle / confirmation events this ledger counts (drained by cursor). */
  observeBoard(board: RunFactsBoardView): void {
    this.board = board
    this.cursor = 0
  }

  /** Build the summary at stop: drains the board delta, reads host spend / elapsed, checks consistency. */
  summarize(telemetry: RunTelemetry, stop: HostRunStopFacts): HostRunFactsSummary {
    this.drainBoard()
    const facts = {
      distinct2xxOps: stop.distinct2xxOps,
      proveCalls: this.proveCalls,
      confirmedCount: this.confirmedCount,
      spendUsd: telemetry.spendUsd(),
      elapsedMs: Math.round(telemetry.elapsedSec() * 1000),
      workersSpawned: this.workersSpawned,
      workersStopped: this.workersStopped,
      stopReason: stop.stopReason,
    }
    const violations: string[] = []
    for (const [key, value] of Object.entries(facts)) {
      if (typeof value === 'number' && !(Number.isFinite(value) && value >= 0))
        violations.push(`${key}_invalid`)
    }
    for (const [key] of TERMINAL_COUNTERS) {
      const value = stop.terminal[key]
      if (!(Number.isFinite(value) && value >= 0)) violations.push(`${key}_invalid`)
    }
    if (facts.stopReason.trim() === '') violations.push('stop_reason_missing')
    if (facts.confirmedCount > facts.proveCalls) violations.push('confirmed_without_kernel_call')
    if (facts.workersStopped > facts.workersSpawned) violations.push('worker_stopped_without_spawn')
    return { ...facts, verified: violations.length === 0, violations }
  }

  /**
   * Summarize and emit. ALWAYS (verified or not): `host_summary.stop_reason.<r>` (`missing` when blank),
   * `spend_micro_usd`, `workers_stopped` and the engine's terminal facts (an invalid value counts as 0 next to its
   * `violation.*`). Verified => `telemetry.host_summary_emitted` + the raw fact counters; else the violations.
   */
  emitHostSummary(telemetry: RunTelemetry, stop: HostRunStopFacts): HostRunFactsSummary {
    const summary = this.summarize(telemetry, stop)
    const count = (v: number): number => (Number.isFinite(v) && v >= 0 ? v : 0)
    const reason = summary.stopReason.trim() === '' ? 'missing' : summary.stopReason
    telemetry.recordCounter(`host_summary.stop_reason.${reason}`)
    telemetry.recordCounter(
      'host_summary.spend_micro_usd',
      Math.round(count(summary.spendUsd) * 1e6),
    )
    telemetry.recordCounter('host_summary.workers_stopped', count(summary.workersStopped))
    for (const [key, name] of TERMINAL_COUNTERS)
      telemetry.recordCounter(`host_summary.${name}`, count(stop.terminal[key]))
    if (!summary.verified) {
      telemetry.recordCounter(HOST_SUMMARY_INVALID_COUNTER)
      for (const v of summary.violations) telemetry.recordCounter(`host_summary.violation.${v}`)
      return summary
    }
    for (const [key, name] of FACT_COUNTERS)
      telemetry.recordCounter(`host_summary.${name}`, summary[key])
    telemetry.recordCounter(HOST_SUMMARY_EMITTED_COUNTER)
    return summary
  }

  private drainBoard(): void {
    if (this.board === null) return
    const delta = this.board.readDeltaSince(this.cursor)
    this.cursor = delta.cursor
    for (const e of delta.events) {
      if (e.kind === 'confirmed') this.confirmedCount += 1
      else if (e.kind === 'lifecycle' && e.phase === 'spawned') this.workersSpawned += 1
      else if (e.kind === 'lifecycle' && e.phase === 'stopped') this.workersStopped += 1
    }
  }
}
