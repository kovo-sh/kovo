/**
 * What a job of a `--dag` run can be, what can happen to it, and what follows. `runDag` keeps the states, and `meta.json`
 * shows other processes one word for each. They end with the process: a run whose process is gone has no jobs.
 */
import { ok, type Result } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  cause,
  events,
  failures,
  type Field,
  ignore,
  live,
  liveMachine,
  nothing,
  states,
} from '../../src/server/interlock/machine.ts'
import { keep } from '../../src/server/interlock/memory.ts'
import type { TerminalResult } from './kovo-dispatch-dag-order.mts'
import { assertNever } from './merge-infra-verdict.mts'

export const DAG_SKIPPED = 'skipped-upstream-failed'

/** How a job ended: the `runNode` outcome plus its status (`exit: null` = never ran). */
export interface DagNodeResult extends TerminalResult {
  readonly exit: number | null
  readonly detail?: string | null
  readonly repaired?: number
  /** The failed `dependsOn` upstream of a skipped node. */
  readonly upstream?: string
}
const result = live<DagNodeResult>('status')
const branch: Field<string> = {
  read: raw => {
    if (typeof raw === 'string') return raw
    throw new Error(`Not a branch: ${JSON.stringify(raw)}`)
  },
}

const DagJob = states('scripts.dag-job-state.DagJob', {
  /** Its upstreams in this run are not done. */
  Waiting: {},
  /** Started, but it only waits for branches of other runs. It holds nothing. */
  Parked: {},
  /** It works, or waits for its turn on its files. Other runs must see this before it looks at what they hold. */
  Working: {},
  Ended: { result },
})
export type DagJob = AnyOf<typeof DagJob>

export const OnDagJob = events('scripts.dag-job-state.OnDagJob', {
  Park: {},
  Work: {},
  End: { result },
  /** Its upstream failed, and a retry landed after the job had read the failure. */
  StartAgain: {},
  /** A retry of this failed job landed on main. */
  RetryLanded: { branch },
  /** Some failed job has a landed retry: a job that was skipped may run after all. */
  LookAgain: {},
})

/** All of these are bugs of ours. */
const NoDagJob = {
  NotStarted: 'This job has not started.',
  Started: 'This job has already started.',
  Ended: 'This job has already ended.',
  NotEnded: 'This job has not ended.',
} as const
type NoDagJob = (typeof NoDagJob)[keyof typeof NoDagJob]

const end = (_: unknown, e: { readonly result: DagNodeResult }) => DagJob.Ended(e)
const rules = liveMachine<typeof DagJob, typeof OnDagJob, NoDagJob, object>(DagJob, OnDagJob, {
  Waiting: {
    work: nothing,
    on: {
      Park: () => DagJob.Parked(),
      Work: () => DagJob.Working(),
      End: end,
      StartAgain: NoDagJob.NotStarted,
      RetryLanded: NoDagJob.NotEnded,
      LookAgain: ignore,
    },
  },
  Parked: {
    work: nothing,
    on: {
      Park: NoDagJob.Started,
      Work: () => DagJob.Working(),
      End: end,
      StartAgain: () => DagJob.Waiting(),
      RetryLanded: NoDagJob.NotEnded,
      LookAgain: ignore,
    },
  },
  Working: {
    work: nothing,
    on: {
      Park: NoDagJob.Started,
      Work: ignore,
      End: end,
      StartAgain: () => DagJob.Waiting(),
      RetryLanded: NoDagJob.NotEnded,
      LookAgain: ignore,
    },
  },
  Ended: {
    work: nothing,
    on: {
      Park: NoDagJob.Ended,
      Work: NoDagJob.Ended,
      End: NoDagJob.Ended,
      StartAgain: NoDagJob.Ended,
      RetryLanded: (s, e) => DagJob.Ended({ result: { ...s.result, satisfiedByRetry: e.branch } }),
      LookAgain: ({ result: r }) =>
        r.status === DAG_SKIPPED && r.upstream !== undefined ? DagJob.Waiting() : ignore,
    },
  },
})

/** The word in `meta.json`. Dispatchers of every version read it, so a parked job has the word of a waiting one. */
const wordOf = (s: DagJob): string => {
  switch (s.kind) {
    case 'Waiting':
    case 'Parked':
      return 'pending'
    case 'Working':
      return 'active'
    case 'Ended':
      return s.result.status
    default:
      return assertNever(s)
  }
}

export const DagRunFailure = failures('scripts.dag-job-state.DagRunFailure', {
  /** `meta.json` could not be written: other runs still read the words of before. */
  NotPublished: { error: cause },
})
export type DagRunFailure = AnyOf<typeof DagRunFailure>
export const published: Result<void, DagRunFailure> = ok(undefined)

/** The states of one run. `send` is the only way to change one. */
export function keepDagJobs() {
  const jobs = keep(rules, {
    born: DagJob.Waiting(),
    together: () => {},
    tools: {},
    crashed: (_, error) => {
      throw error
    },
  })
  const get = (id: string): DagNodeResult | undefined => {
    const s = jobs.read(id)
    return s.kind === 'Ended' ? s.result : undefined
  }
  return {
    send(id: string, event: AnyOf<typeof OnDagJob>): void {
      const sent = jobs.send(id, event)
      if (!sent.ok) throw new Error(`${id}: ${event.kind}: ${sent.error}`)
    },
    wordOf: (id: string) => wordOf(jobs.read(id)),
    isWaiting: (id: string) => jobs.read(id).kind === 'Waiting',
    isStarted: (id: string) => ['Parked', 'Working'].includes(jobs.read(id).kind),
    /** The jobs that have ended, as the readiness rules read them. */
    results: { get, has: (id: string) => get(id) !== undefined },
  }
}
export type DagJobs = ReturnType<typeof keepDagJobs>
