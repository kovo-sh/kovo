/** What the rows of the continuous loop share: how they name an agent, and the time a group of steps covers. */
import { NOT_RECORDED, type AtomicState, type NotRecorded } from './step-record.ts'

/** An agent as other rows name it. `id` tells the same-named sub-workers of a resumed run apart. */
export interface AgentRef {
  readonly id: string
  readonly name: string
}

/** The time a group of steps covers. `unknown`: a step in it never finished, so it has no end. */
export interface LoopSpan {
  readonly kind: 'recorded'
  readonly outcome: 'running' | 'succeeded' | 'failed' | 'stopped'
  readonly startedAt: number
  readonly end:
    | { readonly kind: 'at'; readonly at: number }
    | { readonly kind: 'running' }
    | { readonly kind: 'unknown'; readonly lastSeenAt: number }
}

interface TimedRow {
  readonly startedAt: number
  readonly state: AtomicState | { readonly kind: 'stopped'; readonly durationMs: number }
}

/** `rows` has at least one. */
export function spanOf(rows: readonly TimedRow[]): LoopSpan {
  let startedAt = Infinity
  let lastSeenAt = -Infinity
  const seen = new Set<TimedRow['state']['kind']>()
  for (const row of rows) {
    seen.add(row.state.kind)
    startedAt = Math.min(startedAt, row.startedAt)
    const took = 'durationMs' in row.state ? row.state.durationMs : 0
    lastSeenAt = Math.max(lastSeenAt, row.startedAt + took)
  }
  const outcome =
    seen.has('failed') || seen.has('did_not_finish')
      ? 'failed'
      : seen.has('running')
        ? 'running'
        : seen.has('stopped')
          ? 'stopped'
          : 'succeeded'
  const end = seen.has('running')
    ? ({ kind: 'running' } as const)
    : seen.has('did_not_finish')
      ? ({ kind: 'unknown', lastSeenAt } as const)
      : ({ kind: 'at', at: lastSeenAt } as const)
  return { kind: 'recorded', outcome, startedAt, end }
}

/** A failure anywhere marks the phase; a sub-worker that was only cut off does not, so the first agent's end decides. */
export function phaseSpanOf(rows: readonly LoopSpan[]): LoopSpan | NotRecorded {
  const first = rows[0]
  if (!first) return NOT_RECORDED
  const has = (outcome: LoopSpan['outcome']) => rows.some(row => row.outcome === outcome)
  const outcome = has('failed') ? 'failed' : has('running') ? 'running' : first.outcome
  const running = rows.find(({ end }) => end.kind === 'running')
  const ends = rows.map(({ end, startedAt }) =>
    end.kind === 'at' ? end.at : end.kind === 'unknown' ? end.lastSeenAt : startedAt,
  )
  const last = Math.max(...ends)
  return {
    ...{ kind: 'recorded', outcome },
    startedAt: Math.min(...rows.map(({ startedAt }) => startedAt)),
    end: running
      ? running.end
      : rows.some(({ end }) => end.kind === 'unknown')
        ? { kind: 'unknown', lastSeenAt: last }
        : { kind: 'at', at: last },
  }
}
