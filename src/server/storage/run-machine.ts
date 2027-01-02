/** What a run can be, what can happen to it, and what follows. `RunsRepository` owns the stored state (`interlock/owner.ts`). */
import type { RunStatus as Status } from '../../domain.ts'
import {
  assertNever,
  type LegacyResumableNonTerminalRunStatusAlias,
  type LegacyTerminalRunStatusAlias,
} from '../run-status.ts'
import {
  NOT_RECORDED,
  readUnfinishedChecks,
  type UnfinishedChecks,
} from '../../shared/unfinished-checks.ts'
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  machine,
  oneOf,
  states,
  words,
} from '../interlock/machine.ts'

export const Phase = words({
  consent: 'Consent',
  discovery: 'Inventory',
  review: 'Scope review',
  threat_model: 'Threat model',
  investigation: 'Investigation',
  verification: 'Verification',
  complete: 'Complete',
})
const phase = oneOf(Phase)
/** What the run lost: nobody can end a run as complete without saying it. */
const unfinished: Field<UnfinishedChecks> = { read: readUnfinishedChecks }

export const Run = states('storage.run.Run', {
  Waiting: { phase },
  Running: { phase },
  Paused: { phase },
  OverBudget: { phase },
  Stopped: { phase },
  Failed: { phase },
  Complete: { unfinished },
})
export type Run = AnyOf<typeof Run>

export const On = events('storage.run.On', {
  /** The next phase of a run that is not over. */
  Enter: { phase },
  /** The person agreed to go on: consent or the reviewed scope. */
  Approve: { phase },
  /** The run needs the person. */
  Ask: { phase },
  Pause: {},
  HitBudget: {},
  Resume: {},
  Stop: {},
  Fail: {},
  Finish: { unfinished },
})
export type On = AnyOf<typeof On>

export const No = {
  NotRunning: 'Only running work can be paused.',
  NotPaused: 'This run is not paused.',
  NotFinished: 'Only running work can be completed.',
  NotWaiting: 'This run does not wait for an approval.',
  Ended: 'This run has already ended.',
} as const
type No = (typeof No)[keyof typeof No]

type In = { readonly phase: Parameters<typeof Phase.say>[0] }
const resume = (s: In) =>
  s.phase === Phase.consent || s.phase === Phase.review ? Run.Waiting(s) : Run.Running(s)
const ends = {
  Stop: (s: In) => Run.Stopped(s),
  Fail: (s: In) => Run.Failed(s),
} as const
const over = {
  restarted: ignore,
  on: {
    Enter: No.Ended,
    Approve: No.Ended,
    Ask: No.Ended,
    Pause: No.Ended,
    HitBudget: ignore,
    Resume: No.Ended,
    Stop: No.Ended,
    Fail: ignore,
    Finish: ignore,
  },
} as const

export const run = machine<typeof Run, typeof On, No>(Run, On, {
  Waiting: {
    restarted: ignore,
    on: {
      ...ends,
      Enter: (_, e) => Run.Waiting(e),
      Approve: (_, e) => Run.Running(e),
      Ask: (_, e) => Run.Waiting(e),
      Pause: No.NotRunning,
      HitBudget: ignore,
      Resume: No.NotPaused,
      Finish: No.NotFinished,
    },
  },
  Running: {
    restarted: ignore, // `recover()` sends Pause, with the rest of the crash repair
    on: {
      ...ends,
      Enter: (_, e) => Run.Running(e),
      Approve: No.NotWaiting,
      Ask: (_, e) => Run.Waiting(e),
      Pause: s => Run.Paused(s),
      HitBudget: s => Run.OverBudget(s),
      Resume: No.NotPaused,
      Finish: (_, e) => Run.Complete(e),
    },
  },
  Paused: {
    restarted: ignore,
    on: {
      ...ends,
      Enter: (_, e) => Run.Paused(e),
      Approve: No.NotWaiting,
      Ask: No.NotWaiting,
      Pause: ignore,
      HitBudget: ignore,
      Resume: resume,
      Finish: No.NotFinished,
    },
  },
  OverBudget: {
    restarted: ignore,
    on: {
      ...ends,
      Enter: (_, e) => Run.OverBudget(e),
      Approve: No.NotWaiting,
      Ask: No.NotWaiting,
      Pause: ignore,
      HitBudget: ignore,
      Resume: resume,
      Finish: No.NotFinished,
    },
  },
  Stopped: over,
  Failed: over,
  Complete: over,
})

// The three columns of the run row
export const statusOf = (s: Run): Status => {
  switch (s.kind) {
    case 'Waiting':
      return 'waiting'
    case 'Running':
      return 'running'
    case 'Paused':
      return 'paused'
    case 'OverBudget':
      return 'budget_paused'
    case 'Stopped':
      return 'stopped'
    case 'Failed':
      return 'failed'
    case 'Complete':
      return 'complete'
    default:
      return assertNever(s, 'Unhandled run state')
  }
}
export const saveRun = (s: Run) =>
  s.kind === 'Complete'
    ? ([statusOf(s), 'complete', JSON.stringify(s.unfinished)] as const)
    : ([statusOf(s), s.phase, JSON.stringify(NOT_RECORDED)] as const)
/** An older row may hold a word of `LEGACY_*` (`shared/run-status.ts`). It stays as it is until something happens to its run. */
const kindOf = (
  status: Status | LegacyTerminalRunStatusAlias | LegacyResumableNonTerminalRunStatusAlias,
): Run['kind'] | undefined => {
  switch (status) {
    case 'waiting':
    case 'queued':
      return 'Waiting'
    case 'running':
      return 'Running'
    case 'paused':
      return 'Paused'
    case 'budget_paused':
      return 'OverBudget'
    case 'stopped':
    case 'cancelled':
    case 'canceled':
      return 'Stopped'
    case 'failed':
      return 'Failed'
    case 'complete':
    case 'completed':
      return 'Complete'
    default:
      // Any other word is not a known state, which the owner refuses by name.
      status satisfies never
      return undefined
  }
}
export const loadRun = (row: Readonly<Record<string, unknown>>): unknown => ({
  kind: kindOf(row['status'] as Status),
  phase: row['phase'],
  unfinished: JSON.parse(String(row['unfinished_checks'])),
  status: row['status'], // only for the message about a status we do not know
})
/** For the callers that still name a status. `unfinished`: what the run lost if it ends as complete now. */
export const eventFor = (status: Status, unfinished: UnfinishedChecks): On => {
  switch (status) {
    case 'waiting':
    case 'running':
      return On.Resume()
    case 'paused':
      return On.Pause()
    case 'budget_paused':
      return On.HitBudget()
    case 'stopped':
      return On.Stop()
    case 'failed':
      return On.Fail()
    case 'complete':
      return On.Finish({ unfinished })
    default:
      return assertNever(status, 'Unhandled RunStatus')
  }
}
