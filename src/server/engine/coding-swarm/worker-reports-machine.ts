/**
 * Where the reports of settled sub-workers are on their way to the main session, and what follows. `RootWorkerEvents` keeps
 * the state. One batch is out at a time: a report that arrives meanwhile waits for the next one.
 */
import {
  type AnyOf,
  events,
  ignore,
  live,
  liveMachine,
  nothing,
  states,
} from '../../interlock/machine.ts'
import type { PendingWorkerEventBatch, SettledWorkerReport } from './root-worker-events.ts'

type Batch = PendingWorkerEventBatch
const reports = live<readonly SettledWorkerReport[]>('length')
const batch = live<Batch>('batchId')

export const Reports = states('engine.coding-swarm.worker-reports.Reports', {
  None: {},
  /** In no batch yet. */
  Waiting: { reports },
  /** A batch was formed, and the current conversation does not hold it. */
  Formed: { batch, reports },
  /** The current conversation holds the batch, and no served turn has read it. */
  Shown: { batch, reports },
})
export type Reports = AnyOf<typeof Reports>

export const On = events('engine.coding-swarm.worker-reports.On', {
  Arrived: { report: live<SettledWorkerReport>('workerId') },
  /** `batch` takes every report that waits. */
  BatchFormed: { batch },
  BatchShown: {},
  /** A turn was served with the batch in context. */
  BatchRead: {},
  /** A checkpoint opened a conversation that holds none of it. */
  ConversationOpened: {},
  RunOver: {},
})

/** The reports the next batch takes. */
export const waitingIn = (s: Reports): readonly SettledWorkerReport[] =>
  s.kind === 'None' ? [] : s.reports

const always = {
  BatchShown: ignore,
  BatchRead: ignore,
  ConversationOpened: ignore,
  RunOver: () => Reports.None(),
} as const
/** No batch is out. */
const free = {
  ...always,
  Arrived: (s: Reports, { report }: { readonly report: SettledWorkerReport }) =>
    Reports.Waiting({ reports: [...waitingIn(s), report] }),
  BatchFormed: (_: Reports, { batch }: { readonly batch: Batch }) =>
    Reports.Formed({ batch, reports: [] }),
} as const

export const reportsMachine = liveMachine<typeof Reports, typeof On, never, object>(Reports, On, {
  None: { work: nothing, on: free },
  Waiting: { work: nothing, on: free },
  Formed: {
    work: nothing,
    on: {
      ...always,
      Arrived: (s, { report }) => Reports.Formed({ ...s, reports: [...s.reports, report] }),
      BatchFormed: ignore,
      BatchShown: s => Reports.Shown(s),
    },
  },
  Shown: {
    work: nothing,
    on: {
      ...always,
      Arrived: (s, { report }) => Reports.Shown({ ...s, reports: [...s.reports, report] }),
      BatchFormed: ignore,
      BatchRead: s =>
        s.reports.length === 0 ? Reports.None() : Reports.Waiting({ reports: s.reports }),
      ConversationOpened: s => Reports.Formed(s),
    },
  },
})
