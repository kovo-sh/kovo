/**
 * Live `[cell-tick]` heartbeat for in-process arena cells (`scripts/arena-race.ts`).
 *
 * Every `KOVO_CELL_TICK_SEC` seconds (30 when unset, `0` disables) an active experiment cell writes ONE secret-free
 * structured line to stderr so `scripts/run-babysitter.mjs` can classify a structural stall mid-run (twin FP,
 * missing sandbox binary, zero-prove repo-read loop, dominant reject cliff) instead of after the cell exits:
 *
 *   [cell-tick] <engine>@<target> t=<s>s turns=<n> prove=<n> conf=<n> fp=<n> rej=<n> exit127=<n> topRej=<code>:<n> spend=$<usd>
 *
 * Counts come only from host counters (`rt.counters()`: `llm.calls`, `kernel.prove_calls`, `kernel.confirmed`,
 * `kernel.rejected.<reasonCode>`), `rt.telemetry.spendUsd()` and a sandbox wrapper counting `execBash` exit 127.
 * `fp` is the confirmed count on a clean-twin cell (0 elsewhere). No bodies, commands, or probe strings leave here.
 * The timer is unref'd and stopped by the cell teardown (run-scoped disposal).
 */
import type { KovoScanRuntime } from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { ArenaUsageError } from './arena-cell-runtime.ts'

export const CELL_TICK_TAG = '[cell-tick]'
export const CELL_TICK_ENV = 'KOVO_CELL_TICK_SEC'
/** Heartbeat period when `KOVO_CELL_TICK_SEC` is unset. */
export const CELL_TICK_FALLBACK_SEC = 30
const SANDBOX_NOT_FOUND_EXIT = 127
const REJECTED_PREFIX = 'kernel.rejected.'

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
  readonly spendUsd: number
}

/** Reason codes are host enums; anything outside `[\w.-]` is masked so a tick stays one parseable token. */
const safeCode = (code: string): string => code.replace(/[^\w.-]/g, '_') || '_'

/** The exact live heartbeat line (contract-tested against `run-babysitter.mjs` `classifyLine`). */
export function formatCellTick(s: CellTickSnapshot): string {
  const top = s.topRejection ? `${safeCode(s.topRejection.code)}:${s.topRejection.count}` : 'none'
  return (
    `${CELL_TICK_TAG} ${s.engineId}@${s.target} t=${Math.floor(s.elapsedSec)}s turns=${s.turns} ` +
    `prove=${s.proveCalls} conf=${s.confirmed} fp=${s.fp} rej=${s.rejected} exit127=${s.exit127} ` +
    `topRej=${top} spend=$${s.spendUsd.toFixed(4)}`
  )
}

/** Fold host counters into a tick snapshot (pure). */
export function cellTickSnapshot(input: {
  readonly engineId: string
  readonly target: string
  readonly cleanTwin: boolean
  readonly elapsedSec: number
  readonly counters: Readonly<Record<string, number>>
  readonly exit127: number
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
  /** Wrap the cell runtime's sandbox (exit-127 counting) and start the heartbeat. Call once. */
  start<R extends TickableRuntime>(rt: R): R
  /** Stop the heartbeat (idempotent); part of the cell teardown. */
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
    readonly now?: () => number
  } = {},
): ArenaCellTick {
  const intervalSec = resolveCellTickSec(deps.env)
  const write = deps.write ?? ((line: string) => void process.stderr.write(`${line}\n`))
  const now = deps.now ?? Date.now
  let timer: ReturnType<typeof setInterval> | null = null
  let started = false
  return {
    start(rt) {
      if (started) throw new Error(`${step.engineId}@${step.target}: cell tick started twice`)
      started = true
      let exit127 = 0
      const sandbox = rt.sandbox
      const wrapped: typeof rt = sandbox
        ? {
            ...rt,
            sandbox: {
              async execBash(req) {
                const res = await sandbox.execBash(req)
                if (res.exitCode === SANDBOX_NOT_FOUND_EXIT) exit127 += 1
                return res
              },
            },
          }
        : rt
      if (intervalSec === 0) return wrapped
      const t0 = now()
      timer = setInterval(() => {
        const snap = cellTickSnapshot({
          engineId: step.engineId,
          target: step.target,
          cleanTwin: step.role === 'twin',
          elapsedSec: (now() - t0) / 1000,
          counters: rt.counters(),
          exit127,
          spendUsd: rt.telemetry.spendUsd(),
        })
        write(formatCellTick(snap))
      }, intervalSec * 1000)
      timer.unref()
      return wrapped
    },
    stop() {
      if (timer) clearInterval(timer)
      timer = null
    },
  }
}
