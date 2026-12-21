/**
 * Unowned post-merge P0 retry timer (P0-UNOWNED-RETRY). `dispatchOpenP0s` otherwise runs only from a landing's
 * post-merge review child, so a P0 whose dispatch failed to start sat `claim=unowned` until some later landing (and
 * past MAX_RECLAIMS, for good). The standing merge-queue consumer (`merge-queue-daemon.mjs --daemon`) runs this
 * timer: every `p0UnownedRetryPeriodMs` it starts ONE detached `check-post-merge-review --dispatch-open` pass (the
 * same starter landings use, post-merge-review.mts `startDispatchOpenPass`) while any open P0 with an unclaimed,
 * unowned, dead or stalled claim is due under its ledger-derived backoff (post-merge-p0-retry-schedule.mts). Owned
 * live P0s, deferred P0s and coalesced waits are never retried here; passes never overlap.
 *
 * Every attempt and its outcome goes to `<state>/merge-logs/post-merge-p0.log`
 * (`P0_RETRY id=… attempt=n next_in=…s outcome=…`); the pass itself ledgers `p0_dispatched` / `p0_dispatch_error`.
 * A pass that could not even start ledgers `p0_dispatch_error` per due id (it counts toward the backoff) and stays
 * POST_MERGE_P0_UNOWNED with its reason.
 *
 * The timer never wedges: a throw while settling a retry or inside a pass listener (EMFILE, ENOSPC ...) is ledgered
 * as `p0_dispatch_error` with its error text per due id (visible in `merge-queue-daemon.mjs --status`) and the tick
 * still resolves, so the next period fires. A P0 whose start-failure streak hit `p0RetryMaxFailures` is exhausted:
 * the timer logs POST_MERGE_P0_UNOWNED once (on the attempt that reached the bound) and never retries it again. A
 * failed attempt (`p0_attempt_failed`: committed or not, its dispatcher exited non-zero) joins the same streak, and a
 * `repeated` failure signature is never due either (its supervisor already logged the one UNOWNED line).
 */
import { type ChildProcess, spawn } from 'node:child_process'
import { type OwnerAlive, ownerAlive } from './boot-safe-lock.mts'
import {
  AUTODISPATCH_ENV,
  type P0Status,
  appendP0Log,
  collectP0Status,
  p0Stream,
} from './post-merge-p0-dispatch.mts'
import {
  type P0RetrySchedule,
  p0RetryBudgets,
  p0RetryLine,
  p0RetrySchedule,
  p0RetryStreaks,
} from './post-merge-p0-retry-schedule.mts'
import { appendLedger, ledgerPath, readLedger } from './post-merge-review-ledger.mts'
import { startDispatchOpenPass } from './post-merge-review.mts'

/** Claim states nobody live holds: the timer retries these. */
const RETRYABLE: ReadonlySet<P0Status['claim']> = new Set([
  'unclaimed',
  'unowned',
  'dead',
  'stalled',
])

export interface P0RetryRow {
  id: string
  claim: P0Status['claim']
  schedule: P0RetrySchedule
}

/** Every open P0 nobody live owns, with its place in the retry schedule (timer + `--status`). */
export function p0RetryRows(
  stateDir: string,
  { now, isAlive, env }: { now: number; isAlive: OwnerAlive; env: NodeJS.ProcessEnv },
): P0RetryRow[] {
  const streaks = p0RetryStreaks(readLedger(ledgerPath(stateDir)).records)
  const budgets = p0RetryBudgets(env)
  return collectP0Status(stateDir, { isAlive, now })
    .filter(p => RETRYABLE.has(p.claim))
    .map(p => ({
      id: p.id,
      claim: p.claim,
      schedule: p0RetrySchedule(streaks.get(p.id), now, budgets),
    }))
}

/** `--status` lines: one `P0_RETRY` per unowned open P0 (merge-queue-daemon --status). */
export function p0RetryStatusLines(rows: readonly P0RetryRow[]): string[] {
  return rows.map(r => `  p0_retry:            ${p0RetryLine(r.id, r.schedule)} claim=${r.claim}`)
}

export interface P0RetryTimerDeps {
  repo: string
  stateDir: string
  env: NodeJS.ProcessEnv
  log: (m: string) => void
  spawn: typeof spawn
  now: () => number
  isAlive: OwnerAlive
}

export interface P0RetryTimer {
  /** One due-check; resolves once any pass it started has exited (tests drive it directly). */
  tick(): Promise<void>
  /** Stop the interval; an in-flight detached pass keeps running on its own. */
  stop(): void
}

/** One-line reason text (newlines would split a log record). */
const oneLine = (s: string): string => s.replace(/\s+/g, ' ').trim()
const errText = (err: unknown): string =>
  oneLine(String((err as { message?: unknown } | null)?.message ?? err))

export function createP0RetryTimer(deps: P0RetryTimerDeps): P0RetryTimer {
  let inflight: Promise<void> | null = null
  const say = (line: string) => {
    appendP0Log(deps.stateDir, line)
    deps.log(line)
  }
  const rows = () =>
    p0RetryRows(deps.stateDir, { now: deps.now(), isAlive: deps.isAlive, env: deps.env })
  const unowned = (id: string, reason: string) =>
    say(`POST_MERGE_P0_UNOWNED id=${id} stream=${p0Stream(id)} reason=${oneLine(reason)}`)
  const ledgerErrors = (due: readonly P0RetryRow[], reason: string) => {
    const ts = new Date(deps.now()).toISOString()
    appendLedger(
      ledgerPath(deps.stateDir),
      due.map(d => ({ kind: 'p0_dispatch_error', id: d.id, stream: p0Stream(d.id), reason, ts })),
    )
  }
  /** The attempt that reached the streak bound: one UNOWNED line, then the timer leaves the P0 alone. */
  const exhausted = (id: string, s: P0RetrySchedule) => {
    if (s.kind !== 'exhausted') return
    unowned(
      id,
      `retry streak exhausted after ${s.maxFailures} start failures; ${p0RetryLine(id, s)}`,
    )
  }
  const settle = (due: readonly P0RetryRow[], exit: string) => {
    const after = new Map(rows().map(r => [r.id, r]))
    for (const d of due) {
      const r = after.get(d.id)
      const attempt = `P0_RETRY id=${d.id} attempt=${d.schedule.attempt}`
      if (!r) say(`${attempt} next_in=0s outcome=owned exit=${exit}`)
      else {
        say(`${p0RetryLine(d.id, r.schedule)} outcome=unowned claim=${r.claim} exit=${exit}`)
        exhausted(d.id, r.schedule)
      }
    }
  }
  /**
   * A settle or listener throw: ledger `p0_dispatch_error` with its text per due id (it counts toward the backoff and
   * the streak bound) and log it. Never rethrows; a ledger that cannot even take the row is reported on the log.
   */
  const crashed = (due: readonly P0RetryRow[], where: string, err: unknown) => {
    const reason = oneLine(`retry ${where} threw: ${errText(err)}`)
    let ledgered = 'ledgered'
    try {
      ledgerErrors(due, reason)
    } catch (ledgerErr) {
      ledgered = `ledger_error=${errText(ledgerErr)}`
    }
    deps.log(`P0_RETRY_ERROR ids=${due.map(d => d.id).join(',')} reason=${reason} ${ledgered}`)
    if (ledgered !== 'ledgered') return
    const after = new Map(rows().map(r => [r.id, r]))
    for (const d of due) {
      const r = after.get(d.id)
      if (r) exhausted(d.id, r.schedule)
    }
  }
  /** Run a settle/listener step; any throw becomes a ledgered `p0_dispatch_error` instead of escaping the timer. */
  const guarded = (due: readonly P0RetryRow[], where: string, fn: () => void) => {
    try {
      fn()
    } catch (err) {
      try {
        crashed(due, where, err)
      } catch (reportErr) {
        deps.log(
          `P0_RETRY_ERROR ids=${due.map(d => d.id).join(',')} reason=retry ${where} threw: ${errText(err)}` +
            ` report_error=${errText(reportErr)}`,
        )
      }
    }
  }
  const failed = (due: readonly P0RetryRow[], reason: string) => {
    const clean = oneLine(`retry pass did not start: ${reason}`)
    ledgerErrors(due, clean)
    const after = new Map(rows().map(r => [r.id, r]))
    for (const d of due) {
      say(`P0_RETRY id=${d.id} attempt=${d.schedule.attempt} outcome=spawn_error reason=${clean}`)
      unowned(d.id, clean)
      const r = after.get(d.id)
      if (r) exhausted(d.id, r.schedule)
    }
  }
  const run = (due: readonly P0RetryRow[]) =>
    new Promise<void>(resolve => {
      let child: ChildProcess | null = null
      let done = false
      const finish = (where: string, fn: () => void) => {
        if (done) return
        done = true
        try {
          guarded(due, where, fn)
        } finally {
          resolve()
        }
      }
      try {
        child = startDispatchOpenPass(deps, deps.spawn, {
          started: log =>
            guarded(due, 'started listener', () => {
              for (const d of due)
                say(`${p0RetryLine(d.id, d.schedule)} claim=${d.claim} pass=started log=${log}`)
            }),
          failed: reason => finish('failed listener', () => failed(due, reason)),
        })
      } catch (err) {
        return finish('pass start', () => {
          throw err
        })
      }
      if (!child) return finish('pass start', () => {})
      child.on('exit', (code, signal) =>
        finish('settle', () => settle(due, signal ?? String(code))),
      )
    })
  const tick = async () => {
    if (inflight) return inflight
    if (deps.env[AUTODISPATCH_ENV] === '0') return
    let due: P0RetryRow[]
    try {
      due = rows().filter(r => r.schedule.kind === 'due')
    } catch (err) {
      deps.log(`P0_RETRY_ERROR reason=${errText(err)}`)
      return
    }
    if (!due.length) return
    inflight = run(due).finally(() => {
      inflight = null
    })
    return inflight
  }
  const timer = setInterval(() => void tick(), p0RetryBudgets(deps.env).periodMs)
  timer.unref()
  return {
    tick,
    stop: () => clearInterval(timer),
  }
}

/** The standing consumer's timer (merge-queue-daemon.mjs --daemon): first due-check at once, then every period. */
export function startP0UnownedRetryTimer(
  base: Pick<P0RetryTimerDeps, 'repo' | 'stateDir' | 'log' | 'env'>,
): P0RetryTimer {
  const timer = createP0RetryTimer({ ...base, spawn, now: Date.now, isAlive: ownerAlive })
  const { periodMs } = p0RetryBudgets(base.env)
  base.log(
    base.env[AUTODISPATCH_ENV] === '0'
      ? `P0_RETRY timer idle: ${AUTODISPATCH_ENV}=0 (auto-dispatch disabled)`
      : `P0_RETRY timer started period=${Math.round(periodMs / 1000)}s state=${base.stateDir}`,
  )
  void timer.tick()
  return timer
}
