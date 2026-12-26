/**
 * Live `[cell-tick]` heartbeat for in-process arena cells (`scripts/arena-race.ts`).
 *
 * Every `KOVO_CELL_TICK_SEC` seconds (30 when unset, `0` disables) an active experiment cell writes ONE secret-free
 * structured line to stderr so `scripts/run-babysitter.mjs` can classify a structural stall mid-run (twin FP,
 * missing sandbox binary, zero-prove repo-read loop, dominant reject cliff) instead of after the cell exits:
 *
 *   [cell-tick] <engine>@<target> t=<s>s turns=<n> prove=<n> conf=<n> fp=<n> rej=<n> exit127=<n> topRej=<code>:<n>
 *     ctrip=<hard>:<diag> leads_open=<n> provers=<n> spend=$<usd>      (one line)
 *
 * Counts come only from host counters (`rt.counters()`: `llm.calls`, `kernel.prove_calls`, `kernel.confirmed`,
 * `kernel.rejected.<reasonCode>`), `rt.telemetry.spendUsd()` and a sandbox wrapper counting `execBash` exit 127.
 * `ctrip` counts the trips of the run's contract scope (`hard`: soundness + hard_abort) and reads `unbound` when the
 * cell runs in no scope, never a clean `0:0`. `leads_open` / `provers` are the board leads open and the provers running
 * now, each the difference of two engine counters.
 * `fp` is the confirmed count on a clean-twin cell (0 elsewhere). No bodies, commands, or probe strings leave here.
 * The timer is unref'd and stopped by the cell teardown (run-scoped disposal).
 *
 * Live scorecard stream (stdout, always on, independent of `KOVO_CELL_TICK_SEC`):
 *
 *   [LIVE_CONFIRMED] target=<t> engine=<e> count=<n> elapsed=<s>s spend=$<usd>
 *   [LIVE_PROGRESS] target=<t> engine=<e> confirmed=<n> proves=<m> elapsed=<s>s spend=$<usd>
 *
 * `[LIVE_CONFIRMED]` is written the instant the host `kernel.confirmed` counter rises: it is re-read after every
 * settled `kernel.runProofScript` / `sandbox.execBash` call of the cell runtime, on each heartbeat,
 * and once at stop. `[LIVE_PROGRESS]` is written every `LIVE_PROGRESS_SEC`. Scorecard counts only: never a finding
 * title, route, or body.
 */
import { currentContractScope, type ContractTrip } from '../../src/server/core/contracts/index.ts'
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { ArenaUsageError } from './arena-cell-runtime.ts'

export const CELL_TICK_TAG = '[cell-tick]'
export const CELL_TICK_ENV = 'KOVO_CELL_TICK_SEC'
/** Heartbeat period when `KOVO_CELL_TICK_SEC` is unset. */
export const CELL_TICK_FALLBACK_SEC = 30
export const LIVE_CONFIRMED_TAG = '[LIVE_CONFIRMED]'
export const LIVE_PROGRESS_TAG = '[LIVE_PROGRESS]'
/** Live `[LIVE_PROGRESS]` heartbeat period. */
export const LIVE_PROGRESS_SEC = 60
const SANDBOX_NOT_FOUND_EXIT = 127
const REJECTED_PREFIX = 'kernel.rejected.'

/** Contract trips by what they do to the run; `unbound`: no contract scope, so nothing was counted. */
type ContractTripCounts =
  | { readonly kind: 'unbound' }
  | { readonly kind: 'counted'; readonly hard: number; readonly diagnostic: number }

export interface CellTickSnapshot {
  readonly engineId: string
  readonly target: string
  readonly elapsedSec: number
  readonly turns: number
  readonly proveCalls: number
  readonly confirmed: number
  readonly fp: number
  readonly rejected: number
  readonly exit127: number
  readonly topRejection: { readonly code: string; readonly count: number } | null
  readonly contractTrips: ContractTripCounts
  readonly leadsOpen: number
  readonly provers: number
  readonly spendUsd: number
}

/** Reason codes are host enums; anything outside `[\w.-]` is masked so a tick stays one parseable token. */
const safeCode = (code: string): string => code.replace(/[^\w.-]/g, '_') || '_'

/** The exact live heartbeat line (contract-tested against `run-babysitter.mjs` `classifyLine`). */
export function formatCellTick(s: CellTickSnapshot): string {
  const top = s.topRejection ? `${safeCode(s.topRejection.code)}:${s.topRejection.count}` : 'none'
  const trips = s.contractTrips
  const ctrip = trips.kind === 'unbound' ? 'unbound' : `${trips.hard}:${trips.diagnostic}`
  return (
    `${CELL_TICK_TAG} ${s.engineId}@${s.target} t=${Math.floor(s.elapsedSec)}s turns=${s.turns} ` +
    `prove=${s.proveCalls} conf=${s.confirmed} fp=${s.fp} rej=${s.rejected} exit127=${s.exit127} ` +
    `topRej=${top} ctrip=${ctrip} leads_open=${s.leadsOpen} provers=${s.provers} ` +
    `spend=$${s.spendUsd.toFixed(4)}`
  )
}

/** Scorecard-only live snapshot: identifiers + host counts; never a title, route, or body. */
export interface LiveScoreSnapshot {
  readonly engineId: string
  readonly target: string
  readonly confirmed: number
  readonly proveCalls: number
  readonly elapsedSec: number
  readonly spendUsd: number
}

const liveHead = (tag: string, s: LiveScoreSnapshot): string =>
  `${tag} target=${safeCode(s.target)} engine=${safeCode(s.engineId)}`
const liveTail = (s: LiveScoreSnapshot): string =>
  `elapsed=${Math.floor(s.elapsedSec)}s spend=$${s.spendUsd.toFixed(4)}`

/** The line written the instant the confirmed count increases. */
export function formatLiveConfirmed(s: LiveScoreSnapshot): string {
  return `${liveHead(LIVE_CONFIRMED_TAG, s)} count=${s.confirmed} ${liveTail(s)}`
}

/** The periodic live scorecard heartbeat line. */
export function formatLiveProgress(s: LiveScoreSnapshot): string {
  return `${liveHead(LIVE_PROGRESS_TAG, s)} confirmed=${s.confirmed} proves=${s.proveCalls} ${liveTail(s)}`
}

function contractTripCounts(trips: readonly ContractTrip[] | null): ContractTripCounts {
  if (trips === null) return { kind: 'unbound' }
  let hard = 0
  let diagnostic = 0
  for (const { first, count } of trips) {
    if (first.severity === 'diagnostic') diagnostic += count
    else hard += count
  }
  return { kind: 'counted', hard, diagnostic }
}

/** Fold host counters into a tick snapshot (pure). */
export function cellTickSnapshot(input: {
  readonly engineId: string
  readonly target: string
  readonly cleanTwin: boolean
  readonly elapsedSec: number
  readonly counters: Readonly<Record<string, number>>
  readonly exit127: number
  /** The run's contract trips; `null` when the cell runs in no contract scope. */
  readonly contractTrips: readonly ContractTrip[] | null
  readonly spendUsd: number
}): CellTickSnapshot {
  const c = (k: string): number => input.counters[k] ?? 0
  let rejected = 0
  let topRejection: CellTickSnapshot['topRejection'] = null
  for (const [key, count] of Object.entries(input.counters)) {
    if (!key.startsWith(REJECTED_PREFIX) || count <= 0) continue
    rejected += count
    const code = key.slice(REJECTED_PREFIX.length)
    if (!topRejection || count > topRejection.count) topRejection = { code, count }
  }
  const confirmed = c('kernel.confirmed')
  return {
    engineId: input.engineId,
    target: input.target,
    elapsedSec: input.elapsedSec,
    turns: c('llm.calls'),
    proveCalls: c('kernel.prove_calls'),
    confirmed,
    fp: input.cleanTwin ? confirmed : 0,
    rejected,
    exit127: input.exit127,
    topRejection,
    contractTrips: contractTripCounts(input.contractTrips),
    leadsOpen: c('coding_swarm.board.lead_opened') - c('coding_swarm.board.lead_left_open'),
    provers: c('coding_swarm.worker.prover_started') - c('coding_swarm.worker.prover_settled'),
    spendUsd: input.spendUsd,
  }
}

/** `KOVO_CELL_TICK_SEC`: unset/empty -> 30, `0` -> disabled, else a positive finite number (fails fast otherwise). */
export function resolveCellTickSec(env: NodeJS.ProcessEnv = process.env): number {
  const raw = env[CELL_TICK_ENV]?.trim()
  if (raw === undefined || raw === '') return CELL_TICK_FALLBACK_SEC
  const sec = Number(raw)
  if (!Number.isFinite(sec) || sec < 0)
    throw new ArenaUsageError(
      `${CELL_TICK_ENV} must be a non-negative number of seconds (got ${raw})`,
    )
  return sec
}

type TickableRuntime = KovoScanRuntime & { counters(): Readonly<Record<string, number>> }

export interface ArenaCellTick {
  /** Wrap the cell runtime's kernel + sandbox (live confirm stream, exit-127 counting) and start the heartbeats. */
  start<R extends TickableRuntime>(rt: R): R
  /** Stop the heartbeats (idempotent) after a final confirmed-count check; part of the cell teardown. */
  stop(): void
}

/**
 * Per-cell heartbeat. Resolve it BEFORE the cell runtime is created so a malformed `KOVO_CELL_TICK_SEC` fails the
 * race before any resource is bound.
 */
export function createArenaCellTick(
  step: { readonly engineId: string; readonly target: string; readonly role: 'app' | 'twin' },
  deps: {
    readonly env?: NodeJS.ProcessEnv
    readonly write?: (line: string) => void
    /** Live scorecard sink (default: stdout). */
    readonly writeLive?: (line: string) => void
    readonly now?: () => number
    /** Live progress period in seconds (default `LIVE_PROGRESS_SEC`). */
    readonly liveProgressSec?: number
  } = {},
): ArenaCellTick {
  const intervalSec = resolveCellTickSec(deps.env)
  const write = deps.write ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const writeLive = deps.writeLive ?? ((line: string) => void process.stdout.write(`${line}\n`))
  const liveProgressSec = deps.liveProgressSec ?? LIVE_PROGRESS_SEC
  if (!Number.isFinite(liveProgressSec) || liveProgressSec <= 0)
    throw new ArenaUsageError(`live progress period must be positive (got ${liveProgressSec})`)
  const now = deps.now ?? Date.now
  let timers: ReturnType<typeof setInterval>[] = []
  let started = false
  let checkConfirmed: (() => void) | null = null
  return {
    start(rt) {
      if (started) throw new Error(`${step.engineId}@${step.target}: cell tick started twice`)
      started = true
      const t0 = now()
      const contracts = currentContractScope()
      let exit127 = 0
      let lastConfirmed = rt.counters()['kernel.confirmed'] ?? 0
      const live = (): LiveScoreSnapshot => {
        const counters = rt.counters()
        return {
          engineId: step.engineId,
          target: step.target,
          confirmed: counters['kernel.confirmed'] ?? 0,
          proveCalls: counters['kernel.prove_calls'] ?? 0,
          elapsedSec: (now() - t0) / 1000,
          spendUsd: rt.telemetry.spendUsd(),
        }
      }
      const check = (): void => {
        const snap = live()
        if (snap.confirmed <= lastConfirmed) return
        lastConfirmed = snap.confirmed
        writeLive(formatLiveConfirmed(snap))
      }
      checkConfirmed = check
      /** Re-read the confirmed counter the moment a settling call returns (or throws). */
      const settled = async <T>(call: () => Promise<T>): Promise<T> => {
        try {
          return await call()
        } finally {
          check()
        }
      }
      const { kernel, sandbox } = rt
      // Methods are resolved per call, so the wrapper never reads a kernel member the engine does not invoke.
      const wrapped: typeof rt = {
        ...rt,
        kernel: {
          ...kernel,
          ...(kernel?.runProofScript
            ? { runProofScript: input => settled(() => kernel.runProofScript!(input)) }
            : {}),
        },
        ...(sandbox
          ? {
              sandbox: {
                async execBash(req) {
                  const res = await settled(() => sandbox.execBash(req))
                  if (res.exitCode === SANDBOX_NOT_FOUND_EXIT) exit127 += 1
                  return res
                },
              },
            }
          : {}),
      }
      const liveTimer = setInterval(() => {
        check()
        writeLive(formatLiveProgress(live()))
      }, liveProgressSec * 1000)
      liveTimer.unref()
      timers.push(liveTimer)
      if (intervalSec === 0) return wrapped
      const timer = setInterval(() => {
        const snap = cellTickSnapshot({
          engineId: step.engineId,
          target: step.target,
          cleanTwin: step.role === 'twin',
          elapsedSec: (now() - t0) / 1000,
          counters: rt.counters(),
          exit127,
          contractTrips: contracts?.trips() ?? null,
          spendUsd: rt.telemetry.spendUsd(),
        })
        write(formatCellTick(snap))
      }, intervalSec * 1000)
      timer.unref()
      timers.push(timer)
      return wrapped
    },
    stop() {
      for (const timer of timers) clearInterval(timer)
      timers = []
      // A confirmation settled outside the wrapped calls since the last heartbeat still streams before teardown.
      checkConfirmed?.()
      checkConfirmed = null
    },
  }
}
