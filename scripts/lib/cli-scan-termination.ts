/**
 * How a `kovo scan` run ended and the exit code it maps to (`scripts/cli.ts`): the run's latest engine terminal event
 * (`v9.option7.completed` / `v9.option7.failed`), its decoded `SwarmStopReason` and failure settlement, folded into
 * the `--fail-on` findings exit. Pure over the run's recorded events (no clock, no I/O beyond the store read).
 */
import type { SwarmRunFailureSettlement } from '../../src/server/engine/coding-swarm/run-failure-settlement.ts'
import type { SwarmStopReason } from '../../src/server/engine/coding-swarm/types.ts'
import type { Store } from '../../src/server/store.ts'
import { assertNever } from '../../src/shared/run-status.ts'

/** The engine's terminal report events (`runCodingSwarmOnSeam`), by the outcome each one reports. */
const CLI_ENGINE_TERMINAL_EVENTS: Readonly<Record<string, 'completed' | 'failed'>> = {
  'v9.option7.completed': 'completed',
  'v9.option7.failed': 'failed',
}

/**
 * How each recorded `SwarmStopReason` ends a scan, exhaustive over the closed union (a new reason fails `tsc` here until
 * it is classified). `concluded`: the engine finished or spent an operator budget (USD,
 * deadline, turns). `abnormal`: it stopped without concluding (every target origin lost,
 * a failed worker / Root / engine, an upstream abort, or a Root that stopped on empty responses).
 */
const CLI_STOP_REASON_ENDING: Readonly<Record<SwarmStopReason, 'concluded' | 'abnormal'>> = {
  finished: 'concluded',
  usd_budget: 'concluded',
  deadline: 'concluded',
  turn_budget: 'concluded',
  origin_liveness_lost: 'abnormal',
  worker_failed: 'abnormal',
  root_failed: 'abnormal',
  engine_error: 'abnormal',
  upstream_aborted: 'abnormal',
  root_empty_response: 'abnormal',
}

/**
 * The terminal event's `stopReason`, decoded against the closed `SwarmStopReason` union: `absent` when the engine
 * reported none, `unrecognized` (verbatim) when the string is not a member, i.e. producer / consumer drift.
 */
type CliStopReason =
  | { readonly kind: 'absent' }
  | { readonly kind: 'reported'; readonly reason: SwarmStopReason }
  | { readonly kind: 'unrecognized'; readonly raw: string }

const isSwarmStopReason = (raw: string): raw is SwarmStopReason =>
  Object.hasOwn(CLI_STOP_REASON_ENDING, raw)

function decodeCliStopReason(raw: unknown): CliStopReason {
  if (typeof raw !== 'string') return { kind: 'absent' }
  return isSwarmStopReason(raw) ? { kind: 'reported', reason: raw } : { kind: 'unrecognized', raw }
}

/** The stop reason as `summary.json` / stderr name it: the member or the verbatim unrecognized string, else `null`. */
function cliStopReasonName(stop: CliStopReason): string | null {
  switch (stop.kind) {
    case 'absent':
      return null
    case 'reported':
      return stop.reason
    case 'unrecognized':
      return stop.raw
    default:
      return assertNever(stop, 'CliStopReason')
  }
}

/** An abnormal member or an unrecognized reason (fail closed) stops the scan abnormally; an absent one does not. */
function cliStopIsAbnormal(stop: CliStopReason): boolean {
  switch (stop.kind) {
    case 'absent':
      return false
    case 'reported':
      return CLI_STOP_REASON_ENDING[stop.reason] === 'abnormal'
    case 'unrecognized':
      return true
    default:
      return assertNever(stop, 'CliStopReason')
  }
}

/**
 * How the scan's engine ended, from the run's LATEST terminal event: `outcome` is the event kind (`unreported` when the
 * engine never reported one), `stop` its measured `coding_swarm.stop.<reason>` decoded against `SwarmStopReason`,
 * `settlement` the failed run's typed `SwarmRunFailureSettlement` (`null` when the engine reported none). The run row
 * alone cannot tell: a failed engine with partial progress (e.g. `origin_liveness_lost`) still settles the run
 * `complete`.
 */
interface CliScanTermination {
  readonly outcome: 'completed' | 'failed' | 'unreported'
  readonly stop: CliStopReason
  readonly settlement: SwarmRunFailureSettlement | null
}

/** Every settlement kind, exhaustive at compile time (a new kind must be decoded here, never read as `null`). */
const SWARM_RUN_FAILURE_KINDS: Readonly<Record<SwarmRunFailureSettlement['kind'], true>> = {
  engine_failure: true,
  provider_outage_no_progress: true,
  sandbox_unavailable: true,
  sandbox_dead_shell_mid_run: true,
  infra_dead_shell: true,
}

function isSwarmRunFailureSettlement(v: unknown): v is SwarmRunFailureSettlement {
  const kind = v && typeof v === 'object' ? (v as { kind?: unknown }).kind : undefined
  return typeof kind === 'string' && Object.hasOwn(SWARM_RUN_FAILURE_KINDS, kind)
}

interface CliTerminalEvent {
  readonly outcome: 'completed' | 'failed'
  readonly detail: Readonly<Record<string, unknown>>
}

const recordOf = (v: unknown): Readonly<Record<string, unknown>> =>
  v && typeof v === 'object' ? (v as Record<string, unknown>) : {}

/** The run's LATEST engine terminal event, `null` when the engine never reported one. */
function latestTerminalEvent(
  storage: Pick<Store, 'eventsAfter'>,
  runId: string,
): CliTerminalEvent | null {
  let last: CliTerminalEvent | null = null
  for (let after = 0; ;) {
    const page = storage.eventsAfter(runId, after)
    if (page.length === 0) break
    for (const ev of page) {
      const outcome = CLI_ENGINE_TERMINAL_EVENTS[ev.kind]
      if (outcome) last = { outcome, detail: recordOf(ev.detail) }
    }
    after = page[page.length - 1]!.id
  }
  return last
}

/**
 * The engine counter of every exchange committed to an agent round's ledger (`commitRoundExchange`): explore and proof
 * rounds alike, on every channel. A round's HAR is no such count: only an explore round writes one, and it can fail.
 */
const AGENT_ROUND_EXCHANGES_COUNTER = 'coding_prove.host_hop.committed'

/**
 * `summary.json` `agentWireExchanges`: the live exchanges of the agents' own `kovo-run` rounds, the controls the host
 * sent inside them included. Never the run row's `spentRequests`: host recon and bootstrap probes raise that before the
 * first model turn. `null`: the engine reported no counters (unknown, never a fake 0); a reported counter set without
 * this counter is a measured 0.
 */
export function cliAgentWireExchanges(
  storage: Pick<Store, 'eventsAfter'>,
  runId: string,
): number | null {
  const counters = latestTerminalEvent(storage, runId)?.detail.engineCounters
  if (!counters || typeof counters !== 'object') return null
  const count = recordOf(counters)[AGENT_ROUND_EXCHANGES_COUNTER] ?? 0
  return typeof count === 'number' && Number.isFinite(count) ? count : null
}

function readCliScanTermination(
  storage: Pick<Store, 'eventsAfter'>,
  runId: string,
): CliScanTermination {
  const last = latestTerminalEvent(storage, runId)
  if (last === null) return { outcome: 'unreported', stop: { kind: 'absent' }, settlement: null }
  const { detail } = last
  return {
    outcome: last.outcome,
    stop: decodeCliStopReason(detail.stopReason),
    settlement: isSwarmRunFailureSettlement(detail.settlement) ? detail.settlement : null,
  }
}

/**
 * The scan stopped abnormally: its engine reported a failure (any failure settlement) or an abnormal / unrecognized
 * stop reason (`CLI_STOP_REASON_ENDING`). Such a scan never exits `0`; a concluded scan keeps the `--fail-on` `0` / `2`
 * contract and reportable findings keep exit `2` either way. `unreported` (no terminal event) is surfaced in
 * `summary.json` but judged on the run row alone.
 */
function cliScanExitCode(findingsExit: 0 | 1 | 2, termination: CliScanTermination): 0 | 1 | 2 {
  const abnormal = termination.outcome === 'failed' || cliStopIsAbnormal(termination.stop)
  return findingsExit === 0 && abnormal ? 1 : findingsExit
}

/** The scan's ending as `summary.json` / stderr / the process exit report it. */
export interface CliScanVerdict {
  readonly exitCode: 0 | 1 | 2
  readonly outcome: CliScanTermination['outcome']
  /** The reported stop reason (member or verbatim unrecognized string), `null` when none was reported. */
  readonly stopReason: string | null
  readonly settlement: SwarmRunFailureSettlement | null
  /** The stderr line for a run settled `complete` that still stopped abnormally (exit `1`), else `null`. */
  readonly abnormalNotice: string | null
}

/** Read the run's termination and fold it into the findings exit (`cliScanExitCode`). */
export function cliScanVerdict(
  storage: Pick<Store, 'eventsAfter'>,
  runId: string,
  findingsExit: 0 | 1 | 2,
  runStatus: string,
): CliScanVerdict {
  const termination = readCliScanTermination(storage, runId)
  const exitCode = cliScanExitCode(findingsExit, termination)
  const stopReason = cliStopReasonName(termination.stop)
  const abnormalNotice =
    exitCode === 1 && runStatus === 'complete'
      ? `Scan stopped abnormally: outcome=${termination.outcome} stopReason=${stopReason ?? 'none'}` +
        ` settlement=${termination.settlement?.kind ?? 'none'}.`
      : null
  return {
    exitCode,
    outcome: termination.outcome,
    stopReason,
    settlement: termination.settlement,
    abnormalNotice,
  }
}
