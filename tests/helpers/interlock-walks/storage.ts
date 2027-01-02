/** The laws of the machines whose states are columns of the database. */
import {
  loadReview,
  type OnReview,
  type Review,
  saveReview,
} from '../../../src/server/storage/lead-review-machine.ts'
import {
  type OnPatch,
  type Patch,
  loadPatch,
  savePatch,
} from '../../../src/server/storage/patch-machine.ts'
import { loadRun, type On, type Run, saveRun } from '../../../src/server/storage/run-machine.ts'
import {
  loadStep,
  type OnStep,
  type Step,
  stepStatusOf,
} from '../../../src/server/storage/step-machine.ts'
import {
  Job,
  loadWorker,
  type OnWorker,
  saveWorker,
  type Worker,
} from '../../../src/server/storage/assignment-machine.ts'
import { isFixTrial, type WorkerPhase } from '../../../src/domain.ts'
import {
  NO_LOSSES,
  NOT_RECORDED,
  type UnfinishedChecks,
} from '../../../src/shared/unfinished-checks.ts'
import { machineIn } from '../interlock-tables.ts'
import {
  everyState,
  everyStep,
  neverIgnored,
  neverRefused,
  plain,
  stateIn,
} from '../walk-machine.ts'

type Phase = Extract<Run, { kind: 'Waiting' }>['phase']
const phases = [
  ...[{ phase: 'consent' }, { phase: 'discovery' }, { phase: 'review' }, { phase: 'threat_model' }],
  ...[{ phase: 'investigation' }, { phase: 'verification' }, { phase: 'complete' }],
] as unknown as readonly [{ phase: Phase }, ...{ phase: Phase }[]]
const lost = { ...NO_LOSSES, throttled: 1 }
const accounts: readonly [{ unfinished: UnfinishedChecks }, ...{ unfinished: UnfinishedChecks }[]] =
  [
    { unfinished: NOT_RECORDED },
    { unfinished: { kind: 'none' } },
    { unfinished: { kind: 'some', checks: 2, ...lost, atEnd: lost } },
  ]
const isIn = <K extends string>(s: { readonly kind: string }, ...kinds: K[]): boolean =>
  (kinds as string[]).includes(s.kind)

const isEnded = (s: Run) => isIn(s, 'Stopped', 'Failed', 'Complete')
const run = machineIn<Run, On>('src/server/storage/run-machine.ts', (table, { read }) => ({
  starts: [stateIn(table, 'Waiting', { phase: 'consent' })],
  events: {
    ...{ Enter: phases, Approve: phases, Ask: phases },
    ...{ Pause: plain, HitBudget: plain, Resume: plain, Stop: plain, Fail: plain },
    Finish: accounts,
  },
  ends: { Stopped: [], Failed: [], Complete: [] },
  reload: state => {
    const [status, phase, unfinished_checks] = saveRun(state)
    return read(loadRun({ status, phase, unfinished_checks }))
  },
  laws: [
    everyStep('Only Enter, Approve and Ask change the phase, to the one they name', s => {
      if (s.to.kind === 'Complete' || s.from.kind === 'Complete') return true
      return (
        s.to.phase === (s.answer === 'moved' && 'phase' in s.event ? s.event.phase : s.from.phase)
      )
    }),
    everyStep('An approval starts a run that waits for the person, and nothing else does', s => {
      if (s.event.kind === 'Approve')
        return (
          (s.answer === 'moved') === (s.from.kind === 'Waiting') &&
          (s.answer !== 'moved' || s.to.kind === 'Running')
        )
      return s.from.kind !== 'Waiting' || s.to.kind !== 'Running'
    }),
    everyStep(
      'The next phase can come in every run that is not over, and starts and stops nothing',
      s =>
        s.event.kind !== 'Enter' ||
        ((s.answer === 'moved') === !isEnded(s.from) && s.to.kind === s.from.kind),
    ),
    everyStep('A run that asks the person waits, and a paused run cannot ask', s => {
      if (s.event.kind !== 'Ask') return true
      if (!isIn(s.from, 'Running', 'Waiting')) return s.answer === 'refused'
      return s.answer === 'moved' && s.to.kind === 'Waiting'
    }),
    everyStep('Only running work stops for a pause or for its budget', s => {
      const isRunning = s.from.kind === 'Running'
      if (s.event.kind !== 'Pause' && s.event.kind !== 'HitBudget') return true
      if (isRunning) return s.to.kind === (s.event.kind === 'Pause' ? 'Paused' : 'OverBudget')
      const isPaused = isIn(s.from, 'Paused', 'OverBudget')
      return s.answer === (s.event.kind === 'Pause' && !isPaused ? 'refused' : 'ignored')
    }),
    everyStep(
      'Only running work is completed: a run that waits, is paused or is over its budget refuses',
      s => {
        if (s.event.kind !== 'Finish') return s.to.kind !== 'Complete' || s.from.kind === 'Complete'
        if (s.from.kind === 'Running') return s.to.kind === 'Complete'
        return s.answer === (isEnded(s.from) ? 'ignored' : 'refused')
      },
    ),
    everyStep('A complete run keeps what it said it lost when it finished', s => {
      if (s.to.kind !== 'Complete') return true
      const said = s.from.kind === 'Complete' ? s.from : s.event.kind === 'Finish' ? s.event : null
      return JSON.stringify(s.to.unfinished) === JSON.stringify(said?.unfinished)
    }),
    everyStep(
      'Paused work goes on by Resume alone, and then still waits for a missing approval',
      s => {
        const isPaused = isIn(s.from, 'Paused', 'OverBudget')
        if (s.event.kind !== 'Resume') return !isPaused || !isIn(s.to, 'Running', 'Waiting')
        if (!isPaused) return s.answer === 'refused'
        const waits = 'phase' in s.to && (s.to.phase === 'consent' || s.to.phase === 'review')
        return s.to.kind === (waits ? 'Waiting' : 'Running')
      },
    ),
    everyStep('Stop and Fail end every run that is not over, and only they and Finish do', s => {
      if (isEnded(s.from)) return true
      if (s.event.kind === 'Stop') return s.to.kind === 'Stopped'
      if (s.event.kind === 'Fail') return s.to.kind === 'Failed'
      return !isEnded(s.to) || (s.event.kind === 'Finish' && s.to.kind === 'Complete')
    }),
    neverIgnored('Enter', 'Approve', 'Ask', 'Resume', 'Stop'),
    neverRefused('HitBudget', 'Fail'),
  ],
}))

const step = machineIn<Step, OnStep>('src/server/storage/step-machine.ts', (table, { read }) => ({
  starts: [stateIn(table, 'Waiting', {})],
  events: {
    ...{ Answer: plain, Fail: plain, Cancel: plain },
    ...{ ReviseGoal: plain, RevokeScope: plain, RunEnded: plain },
  },
  ends: { Answered: ['RevokeScope'], Unanswered: ['RevokeScope'], Canceled: [], Revoked: [] },
  reload: state => read(loadStep({ status: stepStatusOf(state) })),
  laws: [
    everyStep(
      'Every event closes a follow-up that waits',
      s => s.from.kind !== 'Waiting' || s.to.kind !== 'Waiting',
    ),
    everyStep('What the operator reads about the end is what ended it', ({ answer, event, to }) => {
      if (answer !== 'moved') return true
      if (event.kind === 'Answer') return to.kind === 'Answered'
      if (event.kind === 'Fail') return to.kind === 'Unanswered'
      return to.kind === (event.kind === 'RevokeScope' ? 'Revoked' : 'Canceled')
    }),
    neverIgnored('Answer', 'Fail'),
    neverRefused('Cancel', 'ReviseGoal', 'RevokeScope', 'RunEnded'),
  ],
}))

const verdicts = ['fixed', 'reproduced', 'inconclusive', 'skipped'] as const
const checks = (['draft', 'withheld', 'approved', 'rejected', 'export_blocked'] as const).flatMap(
  found => verdicts.map(verdict => ({ found, verdict })),
) as [{ found: 'draft'; verdict: 'fixed' }]
const patch = machineIn<Patch, OnPatch>(
  'src/server/storage/patch-machine.ts',
  (table, { read }) => ({
    starts: [stateIn(table, 'Open', { undecided: 'draft', verdict: 'skipped' })],
    events: { Check: checks, Approve: plain, Reject: plain, Reopen: plain },
    ends: {
      Approved: ['Check', 'Reject', 'Reopen'],
      Rejected: ['Check', 'Approve', 'Reopen'],
      Blocked: ['Check'],
    },
    reload: state => {
      const [status, undecided_status, dynamic_retest_verdict] = savePatch(state)
      const row = { status, undecided_status, dynamic_retest_verdict }
      return read(loadPatch(row))
    },
    laws: [
      everyStep(
        'A new check counts, whatever was decided before it',
        ({ event, to }) =>
          event.kind !== 'Check' ||
          (savePatch(to)[0] === event.found && to.verdict === event.verdict),
      ),
      everyStep(
        'A decision changes nothing of what the checks had found',
        ({ from, event, to }) => {
          if (event.kind === 'Check') return true
          const [, ...before] = savePatch(from)
          return before.join() === savePatch(to).slice(1).join()
        },
      ),
      everyStep(
        'The last word of the operator counts, but for a patch with credentials in it',
        s => {
          if (s.event.kind === 'Check' || s.from.kind === 'Blocked') return true
          const word = { Approve: 'Approved', Reject: 'Rejected', Reopen: 'Open' } as const
          // Whether a patch that its checks withheld may be approved is an open question, so this does not answer it.
          const isOpenQuestion =
            s.event.kind === 'Approve' && 'undecided' in s.from && s.from.undecided === 'withheld'
          return isOpenQuestion || s.to.kind === Reflect.get(word, s.event.kind)
        },
      ),
      neverIgnored('Check', 'Approve'),
      neverRefused('Check', 'Reject', 'Reopen'),
    ],
  }),
)

const jobs = Object.values(Job).filter(job => typeof job === 'string') as [WorkerPhase]
const isOver = (s: Worker) => isIn(s, 'Complete', 'Failed', 'Canceled')
const worker = machineIn<Worker, OnWorker>(
  'src/server/storage/assignment-machine.ts',
  (table, { read }) => ({
    starts: jobs.map(job => stateIn(table, 'Queued', { job })) as [Worker],
    events: {
      Start: [
        { lease: 'ann', until: 0 },
        { lease: 'bob', until: 1 },
      ],
      ...{ PutBack: plain, AskApproval: plain, Finish: plain, Fail: plain, Cancel: plain },
      ...{ RunPaused: plain, RunResumed: plain, RunComplete: plain, RunStopped: plain },
      KovoRestarted: plain,
    },
    ends: { Complete: [], Failed: [], Canceled: [] },
    reload: state => {
      const [phase, status, lease, lease_expires_at] = saveWorker(state)
      const row = { phase, status, lease, lease_expires_at }
      return read(loadWorker(row))
    },
    laws: [
      everyStep('Work never changes its job', ({ from, to }) => from.job === to.job),
      everyStep(
        'Work that waits gets the holder who starts it, and nobody takes it from them',
        s => {
          const starts = s.event.kind === 'Start' && isIn(s.from, 'Queued', 'Waiting')
          if (!starts) return s.to.kind !== 'Running' || isSameHolder(s.from, s.to)
          return s.to.kind === 'Running' && isSameHolder(s.event as Held, s.to)
        },
      ),
      everyStep(
        'Work is queued again only if Kovo starts that job by itself, and is canceled otherwise',
        s => {
          const starts = s.from.job === 'verification' || s.from.job === 'retest'
          const isSentBack =
            (s.event.kind === 'PutBack' && isIn(s.from, 'Running', 'Waiting')) ||
            (s.event.kind === 'RunResumed' && s.from.kind === 'Paused') ||
            (s.event.kind === 'KovoRestarted' && !isOver(s.from))
          if (isSentBack) return s.to.kind === (starts ? 'Queued' : 'Canceled')
          return s.to.kind !== 'Queued' || s.from.kind === 'Queued'
        },
      ),
      everyStep('What ends work that is not over says how it ended', ({ from, event, to }) => {
        if (isOver(from)) return true
        if (event.kind === 'Finish') return to.kind === 'Complete'
        if (event.kind === 'Fail') return to.kind === 'Failed'
        return (event.kind !== 'Cancel' && event.kind !== 'RunStopped') || to.kind === 'Canceled'
      }),
      everyStep(
        'The end of a complete run ends its work, but not the trial of a fix',
        s =>
          s.event.kind !== 'RunComplete' ||
          isOver(s.from) ||
          s.to.kind === (isFixTrial(s.from.job) ? s.from.kind : 'Canceled'),
      ),
      everyStep(
        'The pause of a run puts its work on hold, and ends a patch trial',
        s =>
          s.event.kind !== 'RunPaused' ||
          isOver(s.from) ||
          s.to.kind === (s.from.job === 'patch_trial' ? 'Canceled' : 'Paused'),
      ),
      everyStep(
        'Work that is not on hold does not notice that its run goes on',
        s => s.event.kind !== 'RunResumed' || s.from.kind === 'Paused' || s.answer === 'ignored',
      ),
      everyStep('Work waits for an approval only when it asked, which work on hold cannot', s => {
        if (s.event.kind !== 'AskApproval')
          return s.to.kind !== 'Waiting' || s.from.kind === 'Waiting'
        if (s.from.kind === 'Paused') return s.answer === 'refused'
        return isOver(s.from) ? s.answer === 'refused' : s.to.kind === 'Waiting'
      }),
      everyStep(
        'Only queued work can be put back without any effect',
        s => s.event.kind !== 'PutBack' || (s.answer === 'ignored') === (s.from.kind === 'Queued'),
      ),
      neverIgnored('Start', 'Finish', 'Fail', 'Cancel'),
      neverRefused('RunPaused', 'RunResumed', 'RunComplete', 'RunStopped', 'KovoRestarted'),
    ],
  }),
)
interface Held {
  readonly lease: string
  readonly until: number
}
const isSameHolder = (a: object, b: Held): boolean =>
  'lease' in a && 'until' in a && a.lease === b.lease && a.until === b.until

const review = machineIn<Review, OnReview>(
  'src/server/storage/lead-review-machine.ts',
  (table, { read }) => ({
    starts: [stateIn(table, 'Open', {})],
    events: {
      Decide: [{ decision: 'dismissed' }, { decision: 'reverify_requested' }],
      Replace: [{ findingId: 'f1' }, { findingId: 'f2' }],
      Reopen: plain,
    },
    ends: { Replaced: ['Reopen'] },
    reload: state => {
      const [operator_disposition, superseded_by_finding_id] = saveReview(state)
      const row = { operator_disposition, superseded_by_finding_id }
      return read(loadReview(row))
    },
    laws: [
      everyState(
        'A lead that a finding replaced names the finding',
        s => s.kind !== 'Replaced' || s.findingId !== '',
      ),
      everyStep(
        'The last decision counts until a finding replaces the lead',
        ({ from, event, to }) => {
          if (event.kind !== 'Decide' || from.kind === 'Replaced') return true
          return to.kind === 'Decided' && to.decision === event.decision
        },
      ),
      everyStep(
        'The first finding replaces the lead, and what the operator had said stays known',
        s => {
          if (s.from.kind === 'Replaced') return s.event.kind === 'Reopen' || s.answer !== 'moved'
          if (s.event.kind !== 'Replace') return s.to.kind !== 'Replaced'
          const names = s.to.kind === 'Replaced' && s.to.findingId === s.event.findingId
          return names && saveReview(s.to)[0] === saveReview(s.from)[0]
        },
      ),
      everyStep('Only Reopen moves a replaced lead, back to what the operator had said', s => {
        if (s.event.kind !== 'Reopen') return s.from.kind !== 'Replaced' || s.answer !== 'moved'
        if (s.from.kind !== 'Replaced') return s.answer === 'ignored'
        return s.to.kind !== 'Replaced' && saveReview(s.to)[0] === saveReview(s.from)[0]
      }),
      neverIgnored('Decide'),
      neverRefused('Replace', 'Reopen'),
    ],
  }),
)

export const storage = await Promise.all([run, step, patch, worker, review])
