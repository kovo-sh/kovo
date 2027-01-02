/**
 * What the wait of a job before its next try can be, what can happen to it, and what follows. `moveWaits` decides every
 * change, and `settleDispatchExit` stores it. The fields are those of `kovo.drainer-requeue.v1`, so older drainers read them.
 */
import { isErr } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  machine,
  states,
  take,
} from '../../src/server/interlock/machine.ts'
import { assertNever } from './merge-infra-verdict.mts'

/** Operator-approved requeue policy (KILL-USELESS-WAKEUPS brief): per-item retry budgets and the re-plan backoff. */
export const REQUEUE_POLICY = {
  maxExit75Requeues: 4,
  maxTransientRetries: 2,
  backoffMs: 60_000,
} as const

export interface RequeueEntry {
  readonly exit75: number
  readonly transient: number
  /** Epoch ms before which the drainer does not plan this item again. */
  readonly notBefore: number
}
export type RequeueState = Readonly<Record<string, RequeueEntry>>

const count: Field<number> = {
  read: raw => {
    if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0) return raw
    throw new Error(`Not a count: ${JSON.stringify(raw)}`)
  },
}

const Wait = states('scripts.coord-backlog-drainer-wait.Wait', {
  /** No entry: it was never tried again, or its last try ended for good. */
  None: {},
  /** It is not planned before `notBefore`. The counts are the tries it got so far. */
  Waiting: { exit75: count, transient: count, notBefore: count },
  /** Its turn did not come in any of its tries, or what it needs is gone. A person decides. */
  GivenUp: { transient: count },
})
type Wait = AnyOf<typeof Wait>

/** A given-up job is stored as one with no try left and nothing to wait for, which older drainers read as just that. */
const readWait = (stored: RequeueEntry | undefined): Wait => {
  if (stored === undefined) return Wait.None()
  const { exit75, transient, notBefore } = stored
  return exit75 >= REQUEUE_POLICY.maxExit75Requeues && notBefore === 0
    ? Wait.GivenUp({ transient })
    : Wait.Waiting({ exit75, transient, notBefore })
}
export const hasGivenUp = (stored: RequeueEntry | undefined): boolean =>
  readWait(stored).kind === 'GivenUp'

export const OnWait = events('scripts.coord-backlog-drainer-wait.OnWait', {
  /** Its turn did not come in time. */
  TimedOut: { notBefore: count },
  /** The merge refused its branch for a passing reason. It starts again over that branch. */
  Refused: { notBefore: count },
  /** It was skipped, because a job it needs waits again. */
  Skipped: { notBefore: count },
  /** Its turn did not come, and it gets no other try. */
  GiveUp: {},
  /** Its dispatch ended in any other way. */
  End: {},
})
type OnWait = AnyOf<typeof OnWait>

/** Every try was used. */
type Spent = 'spent'

/** One more try for a merge that was refused. */
const overItsBranch = (
  s: { readonly exit75: number; readonly transient: number },
  e: { readonly notBefore: number },
) =>
  s.transient >= REQUEUE_POLICY.maxTransientRetries
    ? 'spent'
    : Wait.Waiting({ ...s, transient: s.transient + 1, notBefore: e.notBefore })
const noneLeft = { exit75: REQUEUE_POLICY.maxExit75Requeues }

const wait = machine<typeof Wait, typeof OnWait, Spent>(Wait, OnWait, {
  None: {
    restarted: ignore,
    on: {
      TimedOut: (_, e) => Wait.Waiting({ exit75: 1, transient: 0, notBefore: e.notBefore }),
      Refused: (_, e) => Wait.Waiting({ exit75: 0, transient: 1, notBefore: e.notBefore }),
      Skipped: (_, e) => Wait.Waiting({ exit75: 0, transient: 0, notBefore: e.notBefore }),
      GiveUp: () => Wait.GivenUp({ transient: 0 }),
      End: ignore,
    },
  },
  Waiting: {
    restarted: ignore,
    on: {
      TimedOut: (s, e) =>
        s.exit75 >= REQUEUE_POLICY.maxExit75Requeues
          ? 'spent'
          : Wait.Waiting({ ...s, exit75: s.exit75 + 1, notBefore: e.notBefore }),
      Refused: overItsBranch,
      Skipped: (s, e) => Wait.Waiting({ ...s, notBefore: e.notBefore }),
      GiveUp: s => Wait.GivenUp({ transient: s.transient }),
      End: () => Wait.None(),
    },
  },
  GivenUp: {
    restarted: ignore,
    on: {
      // A person started it again, so it has a dispatch that ended.
      TimedOut: 'spent',
      Refused: (s, e) => overItsBranch({ ...noneLeft, transient: s.transient }, e),
      Skipped: (s, e) =>
        Wait.Waiting({ ...noneLeft, transient: s.transient, notBefore: e.notBefore }),
      GiveUp: ignore,
      End: () => Wait.None(),
    },
  },
})

function stored(to: Wait): RequeueEntry | undefined {
  switch (to.kind) {
    case 'None':
      return undefined
    case 'Waiting':
      return { exit75: to.exit75, transient: to.transient, notBefore: to.notBefore }
    case 'GivenUp':
      return { ...noneLeft, transient: to.transient, notBefore: 0 }
    default:
      return assertNever(to)
  }
}

/** The waits after `event` for each of `ids`, and the ids it was refused for. */
export function moveWaits(
  before: RequeueState,
  ids: readonly string[],
  event: OnWait,
): { readonly state: RequeueState; readonly spent: readonly string[] } {
  const entries = new Map(Object.entries(before))
  const spent = ids.filter(id => {
    const now = readWait(entries.get(id))
    const moved = take(now, wait.decide(now, event), to => {
      const entry = stored(to)
      if (entry === undefined) entries.delete(id)
      else entries.set(id, entry)
    })
    return isErr(moved)
  })
  return { state: Object.fromEntries(entries), spent }
}
