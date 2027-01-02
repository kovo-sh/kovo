/** The laws of the machines of the coding swarm: its main session, its workers and their reports, and the proof rounds they run. */
import {
  type On as OnRoot,
  type Root,
  unreadIn,
} from '../../../src/server/engine/coding-swarm/root-session-machine.ts'
import type {
  PendingWorkerEventBatch,
  SettledWorkerReport,
} from '../../../src/server/engine/coding-swarm/root-worker-events.ts'
import {
  isActive,
  type Life,
  type On as OnLife,
  stopAskedOf,
} from '../../../src/server/engine/coding-swarm/worker-life-machine.ts'
import {
  type On as OnReports,
  type Reports,
  waitingIn,
} from '../../../src/server/engine/coding-swarm/worker-reports-machine.ts'
import { WorkerStopRequest } from '../../../src/server/engine/coding-swarm/worker-stop-cause.ts'
import { type AnyOf, nothing } from '../../../src/server/interlock/machine.ts'
import type { ForkCheckout } from '../../../src/server/verify/coding-prove/prove-fork-checkout.ts'
import {
  asksForLive,
  CANONICAL_FORK_PLAN,
  type CanonicalForkPlan,
  type On as OnUniverse,
  openUniverse,
  plansFork,
  type RoundUniverseState as Universe,
} from '../../../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import { machineIn } from '../interlock-tables.ts'
import {
  everyState,
  everyStep,
  isSame,
  neverIgnored,
  neverRefused,
  plain,
  stateIn,
} from '../walk-machine.ts'

const root = machineIn<Root, AnyOf<typeof OnRoot>>(
  'src/server/engine/coding-swarm/root-session-machine.ts',
  table => ({
    starts: [stateIn(table, 'UpToDate', {})],
    events: {
      ...{ ResultAdded: plain, ResultsRead: plain, Yielded: plain, Parked: plain },
      FinishAccepted: [{ disposition: 'verified' }, { disposition: 'deadline' }],
    },
    // Three unread results are no other case than two.
    same: s => ('unread' in s ? { ...s, unread: Math.min(s.unread, 2) } : s),
    ends: { Finished: [] },
    laws: [
      everyState('A session with unread results says so', s => s.kind !== 'Unread' || s.unread > 0),
      everyStep('A result is unread until a turn has read it, and nothing else reads it', s => {
        if (s.from.kind === 'Finished' || s.event.kind === 'FinishAccepted') return true
        if (s.event.kind === 'ResultsRead') return unreadIn(s.to) === 0
        return unreadIn(s.to) === unreadIn(s.from) + (s.event.kind === 'ResultAdded' ? 1 : 0)
      }),
      everyStep(
        'A session waits for its workers from its yield until it parks or learns more',
        s => {
          if (s.from.kind === 'Finished' || s.event.kind === 'FinishAccepted') return true
          if (s.event.kind === 'Yielded') return s.to.kind === 'Yielded'
          const isOver = s.event.kind === 'Parked' || s.event.kind === 'ResultAdded'
          return (s.to.kind === 'Yielded') === (s.from.kind === 'Yielded' && !isOver)
        },
      ),
      everyStep('The first accepted finish is the end, and nothing else finishes', s => {
        if (s.from.kind === 'Finished') return isSame(s.from, s.to)
        if (s.event.kind !== 'FinishAccepted') return s.to.kind !== 'Finished'
        return s.to.kind === 'Finished' && s.to.disposition === s.event.disposition
      }),
      neverRefused('ResultAdded', 'ResultsRead', 'Yielded', 'Parked', 'FinishAccepted'),
    ],
  }),
)

const requests = [
  new WorkerStopRequest('stopped_by_root', 'enough'),
  new WorkerStopRequest('sibling_confirmed', 'proven'),
] as const
const roundsIn = (s: Life): number => ('rounds' in s ? s.rounds : 0)
/** The time is up at once, or asking for the time throws. Without a deadline only a round or the session ends the wait. */
const deadline = (schedule: (ms: number, done: () => void) => object) => (s: Life) =>
  s.kind === 'StopWaits' && s.patience.kind === 'at_most' ? { runtime: { schedule } } : nothing
const life = machineIn<Life, AnyOf<typeof OnLife>>(
  'src/server/engine/coding-swarm/worker-life-machine.ts',
  table => ({
    starts: [stateIn(table, 'Unknown', {})],
    events: {
      ...{ Launched: plain, RoundStarted: plain, RoundEnded: plain, SessionEnded: plain },
      ...{ Ended: plain, RunOver: plain },
      Stop: requests.flatMap(request => [
        { request, patience: { kind: 'until_the_round_ends' } },
        { request, patience: { kind: 'at_most', ms: 5 } },
        { request, patience: { kind: 'at_most', ms: 0 } },
      ]) as unknown as [{ request: WorkerStopRequest; patience: { kind: 'at_most'; ms: 5 } }],
    },
    endings: {
      'comes to its deadline': deadline((_, done) => (done(), { dispose: () => {} })),
      throws: deadline(() => {
        throw new Error('a bug')
      }),
    },
    // Three rounds are no other case than two. Fewer than none never come: the pool ends only what it started.
    same: s => ('rounds' in s ? { ...s, rounds: Math.max(-1, Math.min(s.rounds, 3)) } : s),
    ends: { Unknown: ['Launched'], Over: ['RunOver'] },
    laws: [
      everyStep('A worker runs from its launch, without a round, and is launched once', s => {
        if (s.event.kind !== 'Launched') return s.from.kind !== 'Unknown' || isSame(s.from, s.to)
        if (s.from.kind !== 'Unknown') return s.answer === 'ignored'
        return s.to.kind === 'Running' && s.to.rounds === 0
      }),
      everyStep('Every round counts from its start to its end', s => {
        if (!('rounds' in s.from) || !('rounds' in s.to)) return true
        const more = { RoundStarted: 1, RoundEnded: -1 }[s.event.kind as string] ?? 0
        return s.to.rounds === s.from.rounds + more
      }),
      everyStep(
        'A stop lands at once, unless a round is under way and there is time to wait',
        s => {
          if (s.event.kind !== 'Stop')
            return s.to.kind !== 'StopWaits' || s.from.kind === 'StopWaits'
          if (s.from.kind !== 'Running') return s.answer === 'refused'
          const { patience } = s.event
          if (stopAskedOf(s.to) !== s.event.request) return false
          if (s.from.rounds === 0) return s.to.kind === 'Stopping' && s.to.landed === 'at_once'
          if (patience.kind === 'at_most' && patience.ms <= 0)
            return s.to.kind === 'Stopping' && s.to.landed === 'deadline_reached_before'
          return s.to.kind === 'StopWaits' && isSame(s.to.patience, patience)
        },
      ),
      everyStep('The stop that waits lands when the last round ends, or at its deadline', s => {
        if (s.from.kind !== 'StopWaits') return true
        const isLast = s.event.kind === 'RoundEnded' && roundsIn(s.from) === 1
        if (isLast || s.event.kind === 'work')
          return (
            s.to.kind === 'Stopping' &&
            s.to.landed === (isLast ? 'round_settled' : 'deadline_expired')
          )
        return s.to.kind !== 'Stopping' && (s.to.kind !== 'StopWaits' || samePatience(s.from, s.to))
      }),
      everyStep('The first stop names the cause until the worker is over', s => {
        const asked = stopAskedOf(s.from)
        if (asked !== null && isActive(s.to)) return stopAskedOf(s.to) === asked
        return asked !== null || s.event.kind === 'Stop' || stopAskedOf(s.to) === null
      }),
      everyStep('A session that ended by itself is spared the stop that waits, and only it', s => {
        if (s.event.kind !== 'SessionEnded')
          return s.to.kind !== 'Spared' || s.from.kind === 'Spared'
        return s.from.kind === 'StopWaits' ? s.to.kind === 'Spared' : isSame(s.from, s.to)
      }),
      everyStep('What has landed stays as it landed', s => {
        if (s.from.kind !== 'Stopping' && s.from.kind !== 'Spared') return true
        return !isActive(s.to) || isSame(s.from, s.to)
      }),
      everyStep(
        'A worker holds its slot until it has settled, and the end of the run forgets it',
        s => {
          if (s.event.kind === 'RunOver') return s.to.kind === 'Unknown'
          if (s.event.kind === 'Ended' && s.from.kind === 'Unknown') return s.answer === 'refused'
          if (s.event.kind === 'Ended') return s.to.kind === 'Over' && s.answer !== 'refused'
          return s.event.kind === 'Launched' || isActive(s.to) === isActive(s.from)
        },
      ),
      neverIgnored('Stop'),
      neverRefused('Launched', 'RoundStarted', 'RoundEnded', 'SessionEnded', 'RunOver'),
    ],
  }),
)
type Waits = Extract<Life, { kind: 'StopWaits' }>
const samePatience = (a: Waits, b: Waits): boolean => isSame(a.patience, b.patience)

const settled = ['w1', 'w2'].map(workerId => ({
  report: { workerId } as SettledWorkerReport,
})) as unknown as [{ report: SettledWorkerReport }]
const batches = ['e1', 'e2'].map(batchId => ({
  batch: { batchId } as PendingWorkerEventBatch,
})) as unknown as [{ batch: PendingWorkerEventBatch }]
const batchIn = (s: Reports) => ('batch' in s ? s.batch : undefined)
const reports = machineIn<Reports, AnyOf<typeof OnReports>>(
  'src/server/engine/coding-swarm/worker-reports-machine.ts',
  table => ({
    starts: [stateIn(table, 'None', {})],
    events: {
      ...{ Arrived: settled, BatchFormed: batches, BatchShown: plain, BatchRead: plain },
      ...{ ConversationOpened: plain, RunOver: plain },
    },
    // A third report waits as the second one does.
    same: s => ('reports' in s ? { ...s, reports: s.reports.slice(0, 2) } : s),
    ends: { None: ['Arrived', 'BatchFormed'] },
    laws: [
      everyState(
        'Reports wait, or nothing does',
        s => s.kind !== 'Waiting' || s.reports.length > 0,
      ),
      everyStep(
        'Every report waits, in the order they came, for the one batch that takes all',
        s => {
          if (s.event.kind === 'RunOver') return s.to.kind === 'None'
          const before = waitingIn(s.from)
          const isTaken = s.event.kind === 'BatchFormed' && batchIn(s.from) === undefined
          const more = s.event.kind === 'Arrived' ? [s.event.report] : []
          return isSame(waitingIn(s.to), isTaken ? [] : [...before, ...more])
        },
      ),
      everyStep(
        'One batch is out at a time, from when it is formed until a turn has read it',
        s => {
          if (s.event.kind === 'RunOver') return true
          const out = batchIn(s.from)
          if (out === undefined)
            return batchIn(s.to) === (s.event.kind === 'BatchFormed' ? s.event.batch : undefined)
          const isRead = s.event.kind === 'BatchRead' && s.from.kind === 'Shown'
          return batchIn(s.to) === (isRead ? undefined : out)
        },
      ),
      everyStep('A batch is shown again in a conversation that does not hold it', s => {
        const isOut = batchIn(s.from) !== undefined && batchIn(s.to) !== undefined
        if (!isOut) return s.to.kind !== 'Shown'
        if (s.event.kind === 'BatchShown') return s.to.kind === 'Shown'
        return s.to.kind === (s.event.kind === 'ConversationOpened' ? 'Formed' : s.from.kind)
      }),
      neverRefused('Arrived', 'BatchFormed', 'BatchShown', 'BatchRead', 'ConversationOpened'),
      neverRefused('RunOver'),
    ],
  }),
)

const attested = { kind: 'shared_recon_readonly', unforkable: {} } as CanonicalForkPlan
const checkouts = [1, 2].map(() => ({ checkout: { then: () => {} } })) as unknown as [
  { checkout: Promise<ForkCheckout> },
]
type Copy = Omit<Extract<AnyOf<typeof OnUniverse>, { kind: 'ProofForkInstalled' }>, 'kind'>
type Dialed = Omit<Extract<AnyOf<typeof OnUniverse>, { kind: 'ScopeDialed' }>, 'kind'>
const copyOf = (entry: 'auto' | 'explicit', forkId: string, installedAt: number) =>
  ({
    ...{ entry, installedAt, fork: { forkId }, dial: { kind: 'fork', role: forkId } },
    ...{ roles: { witnesses: forkId }, epochs: { openEpochs: forkId }, peers: { kind: forkId } },
  }) as unknown as Copy
const copies = [copyOf('auto', 'f1', 1), copyOf('explicit', 'f2', 2)] as const
const dialOf = (role: string) =>
  ({
    dial: { kind: 'fork', role, fsSentinel: { kind: 'not_armed' } },
    peers: { kind: role },
  }) as unknown as Dialed
const dials = [dialOf('one'), dialOf('two')] as const
const noFork = ['uncommitted', 'live', 'twins_live', 'fork_scope', 'fork_spent']
type OnCopy = Extract<Universe, { kind: 'prove_auto_fork' | 'fork_settling' }>
const isOnCopy = (s: Universe): s is OnCopy =>
  s.kind === 'prove_auto_fork' || s.kind === 'fork_settling'
const ownFork = (s: OnCopy) => [s.fork, s.dial, s.roles, s.epochs, s.installedAt]
/** What the plan of the round is after the event. */
const planAfter = ({ plan, kind }: Universe, e: AnyOf<typeof OnUniverse>): Universe['plan'] => {
  const isFree = noFork.includes(kind)
  if (e.kind === 'Pinned') return isFree && plansFork(plan) ? e.plan : plan
  if (e.kind === 'Attested') return isFree && plan === e.was ? e.plan : plan
  if (e.kind === 'RoundOver') return plansFork(plan) ? { kind: 'fork_released' } : plan
  const mayCheckOut = ['uncommitted', 'live', 'fork_spent'].includes(kind)
  if (e.kind !== 'CheckoutStarted' || !mayCheckOut || plan.kind === 'fork_released') return plan
  return { kind: 'fork_checkout', checkout: e.checkout }
}
/** Where an event takes a round, by the state it was in; it goes nowhere else. */
const WAYS: Readonly<Record<string, Readonly<Record<string, string>>>> = {
  DialedLive: { uncommitted: 'live' },
  ProofForkInstalled: { uncommitted: 'prove_auto_fork', fork_spent: 'prove_auto_fork' },
  ExploreForkInstalled: { uncommitted: 'explore_fork', live: 'explore_fork' },
  SettlementStarted: { prove_auto_fork: 'fork_settling' },
  ForkLost: { uncommitted: 'fork_spent', fork_settling: 'fork_spent' },
  ScopeOpened: { uncommitted: 'fork_scope' },
  TwinsOnLive: { fork_scope: 'twins_live' },
  ScopeClosed: { fork_scope: 'fork_spent', twins_live: 'live' },
  RoundOver: {
    ...{ prove_auto_fork: 'fork_spent', fork_settling: 'fork_spent', explore_fork: 'fork_spent' },
  },
}
const universe = machineIn<Universe, AnyOf<typeof OnUniverse>>(
  'src/server/verify/coding-prove/prove-round-universe-machine.ts',
  () => ({
    starts: [openUniverse({ kind: 'fork_on_first_hop' }), openUniverse(CANONICAL_FORK_PLAN)],
    events: {
      ...{ DialedLive: plain, JoinedByScript: plain, LiveRefused: plain, ForkLost: plain },
      ...{ SettlementStarted: plain, ScopeOpened: plain, ScopeForkEnded: plain, RoundOver: plain },
      ...{ TwinsOnLive: plain, ScopeClosed: plain, CheckoutStarted: checkouts },
      Pinned: [{ plan: CANONICAL_FORK_PLAN }, { plan: attested }],
      Attested: [
        { was: CANONICAL_FORK_PLAN, plan: attested },
        { was: attested, plan: CANONICAL_FORK_PLAN },
      ],
      ...{ ProofForkInstalled: copies, ExploreForkInstalled: dials, ScopeDialed: dials },
    },
    ends: {
      live: ['ExploreForkInstalled'],
      fork_spent: ['ProofForkInstalled'],
    },
    laws: [
      everyStep(
        'A round that was on a fork never dials the live target again, but for twins that no fork can serve',
        ({ from, event, to }) => {
          const isLive = ['uncommitted', 'live', 'twins_live'].includes(to.kind)
          const wasLive = ['uncommitted', 'live', 'twins_live'].includes(from.kind)
          return !isLive || wasLive || event.kind === 'TwinsOnLive'
        },
      ),
      everyStep('A round changes its place only by the ways that are named here', s => {
        if (s.event.kind === 'work' || s.event.kind === 'restarted') return false
        const way = WAYS[s.event.kind]?.[s.from.kind]
        return s.to.kind === (s.answer === 'refused' ? s.from.kind : (way ?? s.from.kind))
      }),
      everyStep('A round gets a fork of its own only from a checkout that it has started', s => {
        const { from, event, answer, to } = s
        if (event.kind !== 'ProofForkInstalled' && event.kind !== 'ExploreForkInstalled')
          return true
        const mayEnter = WAYS[event.kind]![from.kind] !== undefined
        if (!mayEnter || from.plan.kind !== 'fork_checkout') return answer === 'refused'
        if (event.kind === 'ExploreForkInstalled')
          return to.kind === 'explore_fork' && to.dial === event.dial && to.peers === event.peers
        return isOnCopy(to) && isSame({ ...from, ...event, kind: to.kind }, to)
      }),
      everyStep('The plan of a round changes only by what is said of it', s => {
        if (s.event.kind === 'work' || s.event.kind === 'restarted') return false
        return isSame(s.to.plan, planAfter(s.from, s.event))
      }),
      everyStep(
        'A round that is over has no fork and waits for none',
        s => s.event.kind !== 'RoundOver' || (noFork.includes(s.to.kind) && !plansFork(s.to.plan)),
      ),
      everyStep('A proof round keeps its one fork until it leaves it', ({ from, event, to }) => {
        if (!isOnCopy(from) || !isOnCopy(to)) return true
        const entry = event.kind === 'JoinedByScript' ? 'explicit' : from.entry
        return isSame(ownFork(from), ownFork(to)) && to.entry === entry
      }),
      everyStep('Only a proof round on its fork can be joined by its script', s => {
        if (s.event.kind !== 'JoinedByScript') return true
        return (s.answer === 'moved') === isOnCopy(s.from)
      }),
      everyStep(
        'A round asks for the live target once the fork that the host chose was in the way',
        s => {
          const isHosts = isOnCopy(s.from)
            ? s.from.entry === 'auto'
            : s.from.kind === 'uncommitted' && s.from.plan.kind === 'fork_checkout'
          const asks = asksForLive(s.from) || (s.event.kind === 'LiveRefused' && isHosts)
          return asksForLive(s.to) === asks
        },
      ),
      everyStep(
        'A scope dials the fork it was given until that fork ends',
        ({ from, event, to }) => {
          if (to.kind !== 'fork_scope') return true
          if (event.kind === 'ScopeDialed')
            return to.dial === event.dial && to.peers === event.peers
          if (event.kind === 'ScopeForkEnded' || from.kind !== 'fork_scope')
            return to.dial.kind === 'canonical'
          return to.dial === from.dial
        },
      ),
      everyStep(
        'The callbacks of the last fork stay known after it',
        ({ from, event, answer, to }) => {
          const isNew =
            event.kind === 'ScopeDialed' ||
            event.kind === 'ExploreForkInstalled' ||
            event.kind === 'ProofForkInstalled'
          // A refused install changes nothing; one that moved the round names its own fork's callbacks.
          return isSame(to.peers, isNew && answer === 'moved' ? event.peers : from.peers)
        },
      ),
      everyStep('An event that only some rounds can meet is refused by every other', s => {
        const only = ['ScopeOpened', 'TwinsOnLive', 'ForkLost', 'ScopeDialed', 'CheckoutStarted']
        if (!only.includes(s.event.kind)) return true
        const isScope = s.event.kind === 'ScopeDialed' && s.from.kind === 'fork_scope'
        const way = WAYS[s.event.kind]?.[s.from.kind]
        const isPlan = s.event.kind === 'CheckoutStarted' && s.from.plan.kind !== 'fork_released'
        const mayPlan = isPlan && ['uncommitted', 'live', 'fork_spent'].includes(s.from.kind)
        return (s.answer === 'moved') === (isScope || way !== undefined || mayPlan)
      }),
      neverIgnored('CheckoutStarted', 'ProofForkInstalled', 'ExploreForkInstalled'),
      neverIgnored('JoinedByScript', 'ForkLost', 'ScopeOpened', 'ScopeDialed', 'TwinsOnLive'),
      neverRefused('DialedLive', 'Pinned', 'Attested', 'LiveRefused', 'SettlementStarted'),
      neverRefused('ScopeForkEnded', 'ScopeClosed', 'RoundOver'),
    ],
  }),
)

export const swarm = await Promise.all([root, life, reports, universe])
