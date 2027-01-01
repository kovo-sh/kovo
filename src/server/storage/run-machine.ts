/** What a run can be, what can happen to it, and what follows. `RunsRepository` owns the stored state (`interlock/owner.ts`). */
import type { RunStatus as Status } from '../../domain.ts'
import type { LegacyResumableNonTerminalRunStatusAlias, LegacyTerminalRunStatusAlias } from '../run-status.ts'
import { type AnyOf, events, ignore, machine, nothing, oneOf, states, words } from '../interlock/machine.ts'

export const Phase = words({
  consent: 'Consent', discovery: 'Inventory', review: 'Scope review', threat_model: 'Threat model',
  investigation: 'Investigation', verification: 'Verification', complete: 'Complete',
})
const phase = oneOf(Phase)

export const Run = states({
  Waiting: { phase },
  Running: { phase },
  Paused: { phase },
  OverBudget: { phase },
  Stopped: { phase },
  Failed: { phase },
  Complete: {},
})
export type Run = AnyOf<typeof Run>

export const On = events({
  /** The next phase of a run that is not over. */
  Enter: { phase },
  /** The person agreed to go on: consent or the reviewed scope. */
  Approve: { phase },
  /** The run needs the person. */
  Ask: { phase },
  Pause: {}, HitBudget: {}, Resume: {}, Stop: {}, Fail: {}, Finish: {},
})
export type On = AnyOf<typeof On>

export const No = {
  NotRunning: 'Only running work can be paused.',
  NotPaused: 'This run is not paused.',
  NotWaiting: 'This run does not wait for an approval.',
  Ended: 'This run has already ended.',
} as const
type No = (typeof No)[keyof typeof No]

type In = { readonly phase: Parameters<typeof Phase.say>[0] }
const resume = (s: In) => (s.phase === Phase.consent || s.phase === Phase.review ? Run.Waiting(s) : Run.Running(s))
const ends = { Stop: (s: In) => Run.Stopped(s), Fail: (s: In) => Run.Failed(s), Finish: () => Run.Complete() } as const
const over = {
  work: nothing, restarted: ignore,
  on: { Enter: No.Ended, Approve: No.Ended, Ask: No.Ended, Pause: No.Ended, HitBudget: ignore, Resume: No.Ended, Stop: No.Ended, Fail: ignore, Finish: ignore },
} as const

/** The engine still does a run's work itself, so no state owes any here. */
export const run = machine<typeof Run, typeof On, No, object>(Run, On, {
  Waiting: {
    work: nothing, restarted: ignore,
    on: { ...ends, Enter: (_, e) => Run.Waiting(e), Approve: (_, e) => Run.Running(e), Ask: (_, e) => Run.Waiting(e), Pause: No.NotRunning, HitBudget: ignore, Resume: No.NotPaused },
  },
  Running: {
    work: nothing, restarted: ignore, // `recover()` sends Pause, with the rest of the crash repair
    on: { ...ends, Enter: (_, e) => Run.Running(e), Approve: No.NotWaiting, Ask: (_, e) => Run.Waiting(e), Pause: s => Run.Paused(s), HitBudget: s => Run.OverBudget(s), Resume: No.NotPaused },
  },
  Paused: {
    work: nothing, restarted: ignore,
    on: { ...ends, Enter: (_, e) => Run.Paused(e), Approve: No.NotWaiting, Ask: No.NotWaiting, Pause: ignore, HitBudget: ignore, Resume: resume },
  },
  OverBudget: {
    work: nothing, restarted: ignore,
    on: { ...ends, Enter: (_, e) => Run.OverBudget(e), Approve: No.NotWaiting, Ask: No.NotWaiting, Pause: ignore, HitBudget: ignore, Resume: resume },
  },
  Stopped: over,
  Failed: over,
  Complete: over,
})

// The two columns of the run row
const STATUS = {
  Waiting: 'waiting', Running: 'running', Paused: 'paused', OverBudget: 'budget_paused', Stopped: 'stopped', Failed: 'failed', Complete: 'complete',
} as const satisfies Readonly<Record<Run['kind'], Status>>
export const statusOf = (s: Run): Status => STATUS[s.kind]
export const saveRun = (s: Run) => [statusOf(s), s.kind === 'Complete' ? 'complete' : s.phase] as const
/** What an older row may say instead (`shared/run-status.ts`). Such a row stays as it is until something happens to its run. */
const OLD_STATUS = {
  completed: 'Complete', cancelled: 'Stopped', canceled: 'Stopped', queued: 'Waiting',
} as const satisfies Readonly<Record<LegacyTerminalRunStatusAlias | LegacyResumableNonTerminalRunStatusAlias, Run['kind']>>
const KINDS = new Map<unknown, string>([...Object.entries(STATUS).map(([kind, status]) => [status, kind] as const), ...Object.entries(OLD_STATUS)])
export const loadRun = (row: Readonly<Record<string, unknown>>): unknown => ({ kind: KINDS.get(row['status']), phase: row['phase'] })
/** For the callers that still name a status. */
export const eventFor = (status: Status): On => {
  switch (status) {
    case 'waiting': case 'running': return On.Resume()
    case 'paused': return On.Pause()
    case 'budget_paused': return On.HitBudget()
    case 'stopped': return On.Stop()
    case 'failed': return On.Fail()
    case 'complete': return On.Finish()
  }
}
