/** What a worker can be, what can happen to it, and what follows. `RunsRepository` owns the stored state (`interlock/owner.ts`). */
import { isFixTrial, type WorkerPhase, type WorkerStatus } from '../../domain.ts'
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
import { assertNever } from '../run-status.ts'

export const Job = words({
  discovery: 'Discovery',
  threat_model: 'Mapping',
  investigation: 'Testing',
  verification: 'Review',
  retest: 'Fix verification',
  patch_trial: 'Patch trial',
} satisfies Record<WorkerPhase, string>)
const job = oneOf(Job)

const lease: Field<string> = {
  read: raw => {
    if (typeof raw === 'string') return raw
    throw new Error(`Not a lease: ${JSON.stringify(raw)}`)
  },
}
/** Milliseconds since 1970. */
const until: Field<number> = {
  read: raw => {
    if (typeof raw === 'number') return raw
    throw new Error(`Not a time: ${JSON.stringify(raw)}`)
  },
}

export const Worker = states('storage.assignment.Worker', {
  Queued: { job },
  Running: { job, lease, until },
  Paused: { job },
  /** Waits for a manual approval. */
  Waiting: { job },
  Complete: { job },
  Failed: { job },
  Canceled: { job },
})
export type Worker = AnyOf<typeof Worker>

export const OnWorker = events('storage.assignment.OnWorker', {
  Start: { lease, until },
  /** It could not begin, or is to try once more. */
  PutBack: {},
  AskApproval: {},
  Finish: {},
  Fail: {},
  Cancel: {},
  RunPaused: {},
  RunResumed: {},
  RunComplete: {},
  RunStopped: {},
  KovoRestarted: {},
})
export type OnWorker = AnyOf<typeof OnWorker>

export const NoWorker = {
  Running: 'This work has already started.',
  Paused: 'This work is paused with its run.',
  Ended: 'This work has already ended.',
  /** Somebody else holds the work now, or nobody does. */
  NotHeld: 'This work belongs to another holder.',
} as const
export type NoWorker = (typeof NoWorker)[keyof typeof NoWorker]

/** Whether Kovo starts a queued worker with this job. A resumed scan makes workers of its own, and a patch is asked for again. */
const startsAgain = {
  discovery: false,
  threat_model: false,
  investigation: false,
  verification: true,
  retest: true,
  patch_trial: false,
} as const satisfies Record<WorkerPhase, boolean>

type In = { readonly job: WorkerPhase }
const again = (s: In) => (startsAgain[s.job] ? Worker.Queued(s) : Worker.Canceled(s))
/** The pause of its run ends a patch trial. A scan worker stays on hold until its session has closed it. */
const hold = (s: In) => (s.job === Job.patch_trial ? Worker.Canceled(s) : Worker.Paused(s))
const live = {
  Finish: (s: In) => Worker.Complete(s),
  Fail: (s: In) => Worker.Failed(s),
  Cancel: (s: In) => Worker.Canceled(s),
  RunStopped: (s: In) => Worker.Canceled(s),
  RunComplete: (s: In) => (isFixTrial(s.job) ? ignore : Worker.Canceled(s)),
  RunPaused: hold,
  RunResumed: ignore,
  KovoRestarted: again,
} as const
const start = (s: In, e: { readonly lease: string; readonly until: number }) =>
  Worker.Running({ job: s.job, lease: e.lease, until: e.until })
const askApproval = (s: In) => Worker.Waiting(s)
const over = {
  restarted: ignore,
  on: {
    Start: NoWorker.Ended,
    PutBack: NoWorker.Ended,
    AskApproval: NoWorker.Ended,
    Finish: NoWorker.Ended,
    Fail: NoWorker.Ended,
    Cancel: NoWorker.Ended,
    RunPaused: ignore,
    RunResumed: ignore,
    RunComplete: ignore,
    RunStopped: ignore,
    KovoRestarted: ignore,
  },
} as const

// `restarted` is always `ignore`: `recover()` sends `KovoRestarted`, with the rest of the crash repair
export const worker = machine<typeof Worker, typeof OnWorker, NoWorker>(Worker, OnWorker, {
  Queued: {
    restarted: ignore,
    on: {
      ...live,
      Start: start,
      PutBack: ignore,
      AskApproval: askApproval,
      KovoRestarted: s => (startsAgain[s.job] ? ignore : Worker.Canceled(s)),
    },
  },
  Running: {
    restarted: ignore,
    on: { ...live, Start: NoWorker.Running, PutBack: again, AskApproval: askApproval },
  },
  Paused: {
    restarted: ignore,
    on: {
      ...live,
      Start: NoWorker.Paused,
      PutBack: NoWorker.Paused,
      AskApproval: NoWorker.Paused,
      RunPaused: ignore,
      RunResumed: again,
    },
  },
  Waiting: {
    restarted: ignore,
    on: { ...live, Start: start, PutBack: again, AskApproval: ignore },
  },
  Complete: over,
  Failed: over,
  Canceled: over,
})

// The columns of the worker's row
export const workerStatusOf = (s: Worker): WorkerStatus => {
  switch (s.kind) {
    case 'Queued':
      return 'queued'
    case 'Running':
      return 'running'
    case 'Paused':
      return 'paused'
    case 'Waiting':
      return 'waiting_approval'
    case 'Complete':
      return 'complete'
    case 'Failed':
      return 'failed'
    case 'Canceled':
      return 'canceled'
    default:
      return assertNever(s, 'Unhandled worker state')
  }
}
export const saveWorker = (s: Worker) => {
  const held = s.kind === 'Running' ? ([s.lease, s.until] as const) : ([null, null] as const)
  return [s.job, workerStatusOf(s), ...held] as const
}
const KINDS: Readonly<Record<WorkerStatus, Worker['kind']>> = {
  queued: 'Queued',
  running: 'Running',
  paused: 'Paused',
  waiting_approval: 'Waiting',
  complete: 'Complete',
  failed: 'Failed',
  canceled: 'Canceled',
}
export const loadWorker = (row: Readonly<Record<string, unknown>>): unknown => ({
  kind: Reflect.get(KINDS, String(row['status'])),
  job: row['phase'],
  // An older Kovo also stored running work that nobody held.
  lease: row['lease'] ?? '',
  until: row['lease_expires_at'] ?? 0,
  status: row['status'], // only for the message about a status we do not know
})
