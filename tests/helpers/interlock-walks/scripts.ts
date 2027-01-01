/** The laws of the machines of the dispatcher and its backlog. All but the job of a run are read back from a file. */
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AnyOf, Kind } from '../../../src/server/interlock/machine.ts'
import type { BacklogItem } from '../../../scripts/lib/coord-backlog.mts'
import { moveRow, On as OnRow } from '../../../scripts/lib/coord-backlog-row.mts'
import {
  moveWaits,
  OnWait,
  REQUEUE_POLICY,
  type RequeueState,
} from '../../../scripts/lib/coord-backlog-drainer-wait.mts'
import {
  DAG_SKIPPED,
  type DagJob,
  type DagNodeResult,
  type OnDagJob,
} from '../../../scripts/lib/dag-job-state.mts'
import type { Ticket } from '../../../scripts/lib/kovo-dispatch-queue-claim.mts'
import {
  changeSession,
  type Dispatch,
  type OnSession,
  readSession,
  sameDispatch,
  type Session,
} from '../../../scripts/lib/kovo-dispatch-session.mts'
import { machineIn } from '../interlock-tables.ts'
import {
  everyState,
  everyStep,
  isSame,
  keyOf,
  neverIgnored,
  neverRefused,
  plain,
  stateIn,
} from '../walk-machine.ts'

/** The states or events of a module that keeps their names to itself. */
type Named<D> = { [K in keyof D & string]: Kind & { readonly kind: K } & D[K] }[keyof D & string]

interface Tries {
  readonly exit75: number
  readonly transient: number
}
type Wait = Named<{
  None: object
  Waiting: Tries & { readonly notBefore: number }
  GivenUp: { readonly transient: number }
}>
type WaitEvent = AnyOf<typeof OnWait>
const { maxExit75Requeues, maxTransientRetries } = REQUEUE_POLICY
const triesOf = (s: Wait): Tries => {
  if (s.kind === 'None') return { exit75: 0, transient: 0 }
  return { exit75: s.kind === 'GivenUp' ? maxExit75Requeues : s.exit75, transient: s.transient }
}
const triesAfter = (s: Wait, event: WaitEvent): Tries => {
  const { exit75, transient } = triesOf(s)
  if (event.kind === 'TimedOut') return { exit75: exit75 + 1, transient }
  return { exit75, transient: transient + (event.kind === 'Refused' ? 1 : 0) }
}
// Not 0: a wait until 0 after the last try is stored as a job that was given up. The drainer always names a time after now.
const times = [{ notBefore: 1 }, { notBefore: 2 }] as const
const wait = machineIn<Wait, WaitEvent>(
  'scripts/lib/coord-backlog-drainer-wait.mts',
  (table, { asked }) => ({
    starts: [stateIn(table, 'None', {})],
    events: { TimedOut: times, Refused: times, Skipped: times, GiveUp: plain, End: plain },
    ends: {
      None: ['TimedOut', 'Refused', 'Skipped', 'GiveUp'],
      // A person can start a job again that was given up.
      GivenUp: ['Refused', 'Skipped', 'End'],
    },
    reload: (_, __, path) => {
      const stored = path.reduce<RequeueState>((all, e) => moveWaits(all, ['a'], e).state, {})
      moveWaits(stored, ['a'], OnWait.End())
      return asked()
    },
    laws: [
      everyState('No job gets more tries than the policy allows', s => {
        const { exit75, transient } = triesOf(s)
        return exit75 <= maxExit75Requeues && transient <= maxTransientRetries
      }),
      everyStep(
        'A try is counted once, a skip costs none, and the job waits until the time named',
        s => {
          if (s.event.kind === 'work' || s.event.kind === 'restarted' || !('notBefore' in s.event))
            return true
          if (s.answer !== 'moved') return true
          const next = { ...triesAfter(s.from, s.event), notBefore: s.event.notBefore }
          return (
            s.to.kind === 'Waiting' && isSame({ ...triesOf(s.to), notBefore: s.to.notBefore }, next)
          )
        },
      ),
      everyStep(
        'A try is refused exactly when none of its sort is left',
        ({ from, event, answer }) => {
          const { exit75, transient } = triesOf(from)
          if (event.kind === 'TimedOut')
            return (answer === 'refused') === (exit75 === maxExit75Requeues)
          if (event.kind !== 'Refused') return answer !== 'refused'
          return (answer === 'refused') === (transient === maxTransientRetries)
        },
      ),
      everyStep(
        'A job that is given up keeps its refused merges, and one that ended keeps nothing',
        s => {
          if (s.event.kind === 'End') return s.to.kind === 'None'
          if (s.event.kind !== 'GiveUp') return true
          return s.to.kind === 'GivenUp' && s.to.transient === triesOf(s.from).transient
        },
      ),
      neverIgnored('TimedOut', 'Refused', 'Skipped'),
    ],
  }),
)

type Row = Named<{
  Open: object
  Claimed: { readonly by: string }
  ClaimedByUnknown: object
  Done: object
  Landed: { readonly sha: string }
  Dropped: { readonly why: string }
}>
type RowEvent = AnyOf<typeof OnRow>
const openItem = { id: 'a', status: 'open', createdAt: '', updatedAt: '' } as BacklogItem
const isDone = (s: Row) => ['Done', 'Landed', 'Dropped'].includes(s.kind)
const row = machineIn<Row, RowEvent>('scripts/lib/coord-backlog-row.mts', (table, { asked }) => ({
  starts: [stateIn(table, 'Open', {}), stateIn(table, 'ClaimedByUnknown', {})],
  events: {
    Claim: [{ by: 'ann' }, { by: 'bob' }],
    Release: [{ by: 'ann' }, { by: 'bob' }],
    ...{ ReleaseAny: plain, Finish: plain },
    Land: [{ sha: 'aa' }, { sha: 'bb' }],
    Drop: [{ why: 'no need' }, { why: 'too late' }],
  },
  ends: { Done: [], Landed: [], Dropped: [] },
  reload: (_, start, path) => {
    const first: BacklogItem = start.kind === 'Open' ? openItem : { ...openItem, status: 'claimed' }
    const item = path.reduce((now, event) => {
      const moved = moveRow(now, event, '')
      return moved.ok ? moved.value : now
    }, first)
    moveRow(item, OnRow.ReleaseAny(), '')
    return asked()
  },
  laws: [
    everyStep('Only an open row can be claimed, by whoever asks', ({ from, event, to }) => {
      if (event.kind !== 'Claim') return to.kind !== 'Claimed' || from.kind === 'Claimed'
      if (from.kind === 'Open') return to.kind === 'Claimed' && to.by === event.by
      return isSame(from, to)
    }),
    everyStep(
      'Whoever claims what they hold already hears nothing, and everybody else is refused',
      s => {
        if (s.event.kind !== 'Claim' || s.from.kind === 'Open') return true
        return (s.answer === 'refused') === !(s.from.kind === 'Claimed' && s.from.by === s.event.by)
      },
    ),
    everyStep(
      'Only the holder gives a claim back, or an operator, who can do so for anybody',
      s => {
        const isClaim = s.from.kind === 'Claimed' || s.from.kind === 'ClaimedByUnknown'
        const isHolder =
          s.event.kind === 'Release' && s.from.kind === 'Claimed' && s.from.by === s.event.by
        const isGivenBack = isHolder || (s.event.kind === 'ReleaseAny' && isClaim)
        if (isGivenBack) return s.to.kind === 'Open'
        return s.event.kind === 'Release' || s.event.kind === 'ReleaseAny'
          ? s.answer === 'refused'
          : s.to.kind !== 'Open' || s.from.kind === 'Open'
      },
    ),
    everyStep(
      'A row that is not done ends as the event says, whoever holds it',
      ({ from, event, to }) => {
        if (isDone(from)) return true
        if (event.kind === 'Finish') return to.kind === 'Done'
        if (event.kind === 'Land') return to.kind === 'Landed' && to.sha === event.sha
        return event.kind !== 'Drop' || (to.kind === 'Dropped' && to.why === event.why)
      },
    ),
    everyStep(
      'A row that is done keeps its end, and only the very same landing may be told again',
      s => {
        if (!isDone(s.from)) return true
        const isSameLanding =
          s.event.kind === 'Land' && s.from.kind === 'Landed' && s.from.sha === s.event.sha
        return (
          isSame(s.from, s.to) &&
          (s.event.kind !== 'Land' || (s.answer === 'ignored') === isSameLanding)
        )
      },
    ),
    neverIgnored('Drop'),
    neverRefused('Finish'),
  ],
}))

type DagEvent = AnyOf<typeof OnDagJob>
const results: [{ result: DagNodeResult }, ...{ result: DagNodeResult }[]] = [
  { result: { status: 'ok', exit: 0 } },
  { result: { status: 'failed', exit: 1 } },
  { result: { status: DAG_SKIPPED, exit: null, upstream: 'up' } },
  { result: { status: DAG_SKIPPED, exit: null, detail: 'unreachable' } },
]
const dagJob = machineIn<DagJob, DagEvent>('scripts/lib/dag-job-state.mts', table => ({
  starts: [stateIn(table, 'Waiting', {})],
  events: {
    ...{ Park: plain, Work: plain, End: results, StartAgain: plain },
    ...{ RetryLanded: [{ branch: 'a-r2' }, { branch: 'a-r3' }], LookAgain: plain },
  },
  ends: { Ended: ['LookAgain'] },
  laws: [
    everyStep('Only a job that waits can park, and every job that has not ended can work', s => {
      if (s.event.kind === 'Park')
        return (
          s.answer === (s.from.kind === 'Waiting' ? 'moved' : 'refused') &&
          isSame(s.to.kind, s.from.kind === 'Waiting' ? 'Parked' : s.from.kind)
        )
      if (s.event.kind === 'Work')
        return s.from.kind === 'Ended'
          ? s.answer === 'refused'
          : s.to.kind === 'Working' && s.answer !== 'refused'
      return s.to.kind === s.from.kind || (s.to.kind !== 'Parked' && s.to.kind !== 'Working')
    }),
    everyStep(
      'A job ends with the result it is given, and later only learns which retry has landed',
      s => {
        const { from, event, to } = s
        if (from.kind !== 'Ended') {
          if (event.kind !== 'End') return to.kind !== 'Ended'
          return to.kind === 'Ended' && isSame(to.result, event.result)
        }
        if (event.kind !== 'RetryLanded') return to.kind !== 'Ended' || isSame(from, to)
        return (
          to.kind === 'Ended' &&
          isSame(to.result, { ...from.result, satisfiedByRetry: event.branch })
        )
      },
    ),
    everyStep(
      'A job waits again when it must start again, or was skipped for an upstream that a retry landed',
      s => {
        if (s.from.kind === 'Waiting')
          return s.event.kind !== 'StartAgain' || s.answer === 'refused'
        const isSkipped =
          s.from.kind === 'Ended' &&
          s.from.result.status === DAG_SKIPPED &&
          s.from.result.upstream !== undefined
        const isAgain = s.event.kind === 'StartAgain' && s.from.kind !== 'Ended'
        return (
          (s.to.kind === 'Waiting') === (isAgain || (s.event.kind === 'LookAgain' && isSkipped))
        )
      },
    ),
    neverIgnored('Park', 'End', 'StartAgain', 'RetryLanded'),
    neverRefused('LookAgain'),
  ],
}))

type Reserved = { readonly claim: { readonly files: readonly string[]; readonly pid: number } }
type Claim = Named<{ Free: object; Working: Reserved; Landing: Reserved }>
type ClaimEvent = Named<{ Take: Reserved; GiveWay: object; End: { readonly ticket: Ticket } }>
const claim = machineIn<Claim, ClaimEvent>('scripts/lib/kovo-dispatch-queue-claim.mts', table => ({
  starts: [stateIn(table, 'Free', {})],
  events: {
    Take: [{ claim: { files: ['a'], pid: 1 } }, { claim: { files: ['b'], pid: 2 } }],
    GiveWay: plain,
    End: [
      { ticket: 'Settled' },
      { ticket: 'MayLand' },
      { ticket: 'Unknown' },
      { ticket: 'AfterOurs' },
    ],
  },
  ends: { Free: ['Take'] },
  laws: [
    everyStep(
      'Whoever takes a claim works, with the files they named',
      ({ event, to }) =>
        event.kind !== 'Take' || (to.kind === 'Working' && isSame(to.claim, event.claim)),
    ),
    everyStep(
      'Files stay held until the job has ended and its ticket can change nothing any more',
      s => {
        if (s.event.kind !== 'End' || s.from.kind === 'Free') return true
        if (s.event.ticket === 'Settled') return s.to.kind === 'Free'
        return s.to.kind === 'Landing' && isSame(s.to.claim, s.from.claim)
      },
    ),
    everyStep(
      'Only a job at work gives way, and then holds nothing',
      ({ from, event, answer, to }) => {
        if (event.kind !== 'GiveWay') return true
        return from.kind === 'Working' ? to.kind === 'Free' : answer === 'refused'
      },
    ),
    neverRefused('Take', 'End'),
  ],
}))

type SessionEvent = AnyOf<typeof OnSession>
const dispatchOf = (pid: number, startedAt: string): Dispatch => ({
  ...{ branch: 'agents/a', worktreePath: '/work/a', pid, owner: 'pid-only', startedAt },
})
const jobs = [dispatchOf(1, 'monday'), dispatchOf(2, 'monday'), dispatchOf(1, 'tuesday')] as const
const workerSession = (digit: string) =>
  ({
    ...{ kind: 'local', sessionId: `${digit.repeat(8)}-1111-1111-1111-111111111111` },
    ...{ node: 'n1', worktreePath: '/work/a', sessionFile: '/work/a.jsonl' },
  }) as Extract<Session, { kind: 'Kept' }>['session']
const withJobs = <D extends object>(...more: D[]) =>
  jobs.flatMap(job => more.map(data => ({ job, ...data }))) as [{ job: Dispatch } & D]
const reasons = withJobs({ reason: 'exit 1' }, { reason: '' })
/** What is written depends on the new state alone, so one way to each state is enough. Every write goes to the disk. */
const sessionsRead = new Map<string, Session>()
const env = { KOVO_STATE_DIR: mkdtempSync(join(tmpdir(), 'kovo-walk-sessions-')) }
process.once('exit', () => rmSync(env.KOVO_STATE_DIR, { recursive: true, force: true }))
const session = machineIn<Session, SessionEvent>(
  'scripts/lib/kovo-dispatch-session.mts',
  table => ({
    starts: [stateIn(table, 'Free', {})],
    events: {
      ...{ Dispatch: withJobs({}), Resume: withJobs({}), Land: withJobs({}) },
      KeptSession: withJobs({ session: workerSession('1') }, { session: workerSession('2') }),
      KeptNone: withJobs({ node: 'n1' }, { node: 'n2' }),
      ...{ Fail: reasons, Cancel: reasons },
    },
    ends: {
      Landed: ['Dispatch', 'Resume'],
      Failed: ['Dispatch', 'Resume'],
      Cancelled: ['Dispatch', 'Resume'],
    },
    reload: (state, _, path) => {
      const key = keyOf(state)
      const known = sessionsRead.get(key)
      if (known !== undefined) return known
      const stream = `s${sessionsRead.size}`
      for (const event of path) changeSession(stream, env, event, () => {})
      const now = readSession(stream, env)
      if (!now.ok) throw new Error(now.error.why)
      sessionsRead.set(key, now.value)
      return now.value
    },
    laws: [
      everyStep('Only the dispatcher that started the job reports on it or ends it', s => {
        if (s.event.kind === 'work' || s.event.kind === 'restarted') return true
        if (s.event.kind === 'Dispatch' || s.event.kind === 'Resume') return s.answer === 'moved'
        const isRunning =
          s.from.kind === 'Armed' || s.from.kind === 'Kept' || s.from.kind === 'Bare'
        return (s.answer === 'refused') === !(isRunning && sameDispatch(s.from.job, s.event.job))
      }),
      everyStep(
        'A new worker starts without a session, and a repair keeps the one of its own dispatcher',
        s => {
          const { from, event, to } = s
          if (event.kind !== 'Dispatch' && event.kind !== 'Resume') return true
          const keeps =
            event.kind === 'Resume' && from.kind === 'Kept' && sameDispatch(from.job, event.job)
          if (to.kind === 'Free' || !isSame(to.job, event.job)) return false
          return keeps
            ? to.kind === 'Kept' && isSame(to.session, from.session)
            : to.kind === 'Armed'
        },
      ),
      everyStep(
        'The record says what was reported: the session, the node without one, or how the job ended',
        s => {
          const { answer, event, to } = s
          if (answer !== 'moved') return true
          if (event.kind === 'KeptSession')
            return to.kind === 'Kept' && isSame(to.session, event.session)
          if (event.kind === 'KeptNone') return to.kind === 'Bare' && to.node === event.node
          if (event.kind === 'Land') return to.kind === 'Landed'
          if (event.kind === 'Fail') return to.kind === 'Failed' && to.reason === event.reason
          return event.kind !== 'Cancel' || (to.kind === 'Cancelled' && to.reason === event.reason)
        },
      ),
      everyStep(
        'A worker that never ran does not take away the session that is kept',
        s => s.event.kind !== 'KeptNone' || s.from.kind !== 'Kept' || isSame(s.from, s.to),
      ),
      neverIgnored('Dispatch', 'Resume', 'KeptSession', 'Land', 'Fail', 'Cancel'),
    ],
  }),
)

type Use = Named<{ None: object; Pulling: object; Collecting: object }>
type Owner = 'Gone' | 'Self' | 'Alive' | 'Foreign' | 'Missing' | 'Nowhere'
type UseEvent = Named<{ Launched: object; Found: { readonly owner: Owner }; Ended: object }>
const remote = machineIn<Use, UseEvent>('scripts/lib/remote-job-result.mts', table => ({
  starts: [stateIn(table, 'None', {})],
  events: {
    ...{ Launched: plain, Ended: plain },
    Found: [
      ...[{ owner: 'Gone' }, { owner: 'Self' }, { owner: 'Alive' }],
      ...[{ owner: 'Foreign' }, { owner: 'Missing' }, { owner: 'Nowhere' }],
    ] as unknown as [{ owner: Owner }],
  },
  ends: { None: ['Launched', 'Found'] },
  laws: [
    everyStep('A result that this process is at work on is in no second use', s => {
      if (s.from.kind === 'None' || s.event.kind === 'Ended') return true
      return s.answer === 'refused'
    }),
    everyStep('Our own job pulls its result', s => {
      if (s.from.kind !== 'None') return s.to.kind !== 'Pulling' || s.from.kind === 'Pulling'
      return (s.to.kind === 'Pulling') === (s.event.kind === 'Launched')
    }),
    everyStep('Nobody collects a result unless its dispatcher is surely gone, or is us', s => {
      if (s.from.kind !== 'None' || s.event.kind !== 'Found') return true
      const isOurs = s.event.owner === 'Gone' || s.event.owner === 'Self'
      return isOurs ? s.to.kind === 'Collecting' : s.answer === 'refused'
    }),
    everyStep(
      'The end of the work lets go of the result',
      s => s.event.kind !== 'Ended' || s.to.kind === 'None',
    ),
    neverIgnored('Launched', 'Found'),
    neverRefused('Ended'),
  ],
}))

export const scripts = await Promise.all([wait, row, dagJob, claim, session, remote])
