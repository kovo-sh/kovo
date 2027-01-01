/** The laws of the machines that a scan keeps in memory: its listeners, the logins of its accounts and its early reviews. */
import { err, ok } from '../../../src/server/core/fx/result.ts'
import {
  BindFailure,
  type ListenerBind,
} from '../../../src/server/boundary/transport/canary-broker-listener-machine.ts'
import type { CanaryListener } from '../../../src/server/boundary/transport/canary-broker-listener-bind.ts'
import {
  clearedAtIn,
  type Login,
  loginIn,
  type On as OnLogin,
  type Suspect,
  suspectOf,
} from '../../../src/server/boundary/transport/login-machine.ts'
import type { AnyOf, Kind } from '../../../src/server/interlock/machine.ts'
import {
  type Early,
  type EarlyReview,
  isPaid,
  type On as OnEarly,
} from '../../../src/server/orchestration/early-review-machine.ts'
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

/** The states or events of a module that keeps their names to itself. */
type Named<D> = { [K in keyof D & string]: Kind & { readonly kind: K } & D[K] }[keyof D & string]
type Bind = { readonly bind: ListenerBind }
type Listening = { readonly listener: CanaryListener }
type Listener = Named<{
  Unbound: object
  Binding: Bind
  Bound: Listening
  Closing: {
    readonly open: { readonly kind: 'none' } | ({ readonly kind: 'listener' } & Listening)
    readonly then: { readonly kind: 'rest' } | ({ readonly kind: 'bind' } & Bind)
  }
  Failed: { readonly failure: AnyOf<typeof BindFailure> }
  Refused: { readonly refusal: { readonly reason: string } }
}>
type ListenerEvent = Named<{ Bind: Bind; Up: Listening; Close: object; Forget: object }>

const error = new Error('a failure we expect')
const refusal = { reason: 'public_base' } as unknown as Parameters<
  typeof BindFailure.Refused
>[0]['refusal']
type End = 'well' | 'failed' | 'refused' | 'threw'
let end: End = 'well'
const listeners = ['one', 'two'].map(address => ({
  ...{ kind: 'callback', address, port: 1, baseUrl: '' },
  server: {
    closeAllConnections: () => {
      if (end === 'threw') throw error
    },
    close: (closed: () => void) => closed(),
  },
})) as unknown as [CanaryListener, CanaryListener]
const binds = ['one', 'two'].map(socketPath => ({
  at: { kind: 'relay', socketPath },
  open: () => {
    if (end === 'threw') return Promise.reject(error)
    if (end === 'failed') return Promise.resolve(err(BindFailure.NotBound({ error })))
    return Promise.resolve(
      end === 'refused' ? err(BindFailure.Refused({ refusal })) : ok(listeners[0]),
    )
  },
})) as unknown as [ListenerBind, ListenerBind]
const ending = (how: End) => () => {
  end = how
  // `Up` is an event of its own here. The real bind sends it before its work ends.
  return { up: () => {} }
}
const isIdle = (s: Listener) => ['Unbound', 'Failed', 'Refused'].includes(s.kind)
const listener = machineIn<Listener, ListenerEvent>(
  'src/server/boundary/transport/canary-broker-listener-machine.ts',
  table => ({
    starts: [stateIn(table, 'Unbound', {})],
    events: {
      Bind: [{ bind: binds[0] }, { bind: binds[1] }],
      Up: [{ listener: listeners[0] }, { listener: listeners[1] }],
      ...{ Close: plain, Forget: plain },
    },
    endings: {
      'ends well': ending('well'),
      fails: ending('failed'),
      'is refused': ending('refused'),
      throws: ending('threw'),
    },
    ends: { Unbound: ['Bind'], Failed: ['Bind'], Refused: ['Bind', 'Forget'] },
    laws: [
      everyStep('Only a bind under way brings a listener up', ({ from, event, answer, to }) => {
        if (event.kind !== 'Up') return to.kind !== 'Bound' || from.kind === 'Bound'
        if (from.kind !== 'Binding') return answer === 'refused'
        return to.kind === 'Bound' && to.listener === event.listener
      }),
      everyStep(
        'An open listener is never lost: it goes on, or is the one that is closed',
        ({ from, event, to }) => {
          if (from.kind !== 'Bound') return true
          if (event.kind !== 'Close') return isSame(from, to)
          return (
            to.kind === 'Closing' &&
            to.open.kind === 'listener' &&
            to.open.listener === from.listener
          )
        },
      ),
      everyStep('After a close nothing is open, and nothing will be', ({ from, event, to }) => {
        if (event.kind !== 'Close') return true
        if (isIdle(from)) return isSame(from, to)
        if (to.kind !== 'Closing' || to.then.kind !== 'rest') return false
        return from.kind !== 'Binding' || to.open.kind === 'none'
      }),
      everyStep(
        'A bind starts at once, or after the close under way; the first who asks is the one',
        s => {
          if (s.event.kind !== 'Bind') return true
          if (isIdle(s.from)) return s.to.kind === 'Binding' && s.to.bind === s.event.bind
          if (s.from.kind !== 'Closing' || s.from.then.kind === 'bind') return isSame(s.from, s.to)
          const isWaiting =
            s.to.kind === 'Closing' && s.to.then.kind === 'bind' && s.to.then.bind === s.event.bind
          return isWaiting && isSame((s.to as typeof s.from).open, s.from.open)
        },
      ),
      everyStep(
        'A refusal is known until somebody forgets it, and nothing else is forgotten',
        s =>
          s.event.kind !== 'Forget' ||
          (s.from.kind === 'Refused' ? s.to.kind === 'Unbound' : isSame(s.from, s.to)),
      ),
      neverIgnored('Up'),
      neverRefused('Bind', 'Close', 'Forget'),
    ],
  }),
)

const suspect = (by: Suspect['by']) => ({ by, at: 1 }) as Suspect
const suspects = [suspect('write'), suspect('principal'), suspect('cookie')] as const
const ofSuspects = suspects.map(x => ({ suspect: x })) as unknown as readonly [{ suspect: Suspect }]
const times = [{ at: 1 }, { at: 2 }] as const
const isCleared = (s: Login) => clearedAtIn(s) !== null
const login = machineIn<Login, AnyOf<typeof OnLogin>>(
  'src/server/boundary/transport/login-machine.ts',
  table => ({
    starts: [stateIn(table, 'SigningIn', {})],
    events: {
      ...{ Seen: plain, AccountServed: plain, FenceLifted: plain, RunOver: plain },
      NewLogin: [
        { began: 1, at: 1, generation: 0 },
        { began: 1, at: 2, generation: 9 },
      ],
      Served: [
        { sentAt: 1, of: ['write', 'principal', 'cookie'] },
        { sentAt: 0, of: ['write', 'principal', 'cookie'] },
        { sentAt: 2, of: ['write'] },
        { sentAt: 2, of: ['principal', 'cookie'] },
      ],
      ...{ Suspected: ofSuspects, Blamed: ofSuspects },
      Died: [
        { by: 'shared_session', at: 1 },
        { by: 'isolated_relogin', at: 2 },
      ],
      ...{
        CookieCleared: times,
        PageServed: times,
        FenceRaised: times,
        Asked: times,
        Retried: times,
      },
    },
    // No rule asks for the generation, which only counts up, or for the last question. Suspects are found by sort, in any order.
    same: s => {
      if (s.kind === 'SigningIn') return s
      const login = { ...s.login, generation: 0, suspects: new Set(s.login.suspects) }
      return s.kind === 'Ended' ? { ...s, login, askedAt: 0 } : { ...s, login }
    },
    ends: {
      SigningIn: ['Seen', 'NewLogin', 'Served', 'Suspected', 'CookieCleared', 'Died'],
      Ended: ['NewLogin', 'PageServed', 'AccountServed', 'RunOver'],
    },
    laws: [
      everyState('A login has at most one suspect of each sort', s => {
        const all = loginIn(s).suspects
        return new Set(all.map(x => x.by)).size === all.length
      }),
      everyStep(
        'A new login forgets the cookie, the suspects and the end of the old one',
        ({ event, to }) => {
          if (event.kind !== 'NewLogin') return true
          const { began, since, suspects: known } = loginIn(to)
          return (
            to.kind === 'SignedIn' &&
            known.length === 0 &&
            began === event.began &&
            since === event.at
          )
        },
      ),
      everyStep(
        'The generation grows with every login and recovery, and with nothing else',
        ({ from, event, to }) => {
          if (event.kind === 'RunOver') return to.kind === 'SigningIn'
          const [before, after] = [loginIn(from).generation, loginIn(to).generation]
          const isBack = from.kind === 'Ended' && to.kind !== 'Ended'
          if (event.kind === 'NewLogin') return after === Math.max(before + 1, event.generation)
          return after === before + (isBack ? 1 : 0)
        },
      ),
      everyStep(
        'The first time that the app cleared the cookie counts, until a login or a retry that settles it',
        s => {
          const { from, event, to } = s
          if (event.kind === 'CookieCleared')
            return clearedAtIn(to) === (clearedAtIn(from) ?? event.at)
          if (event.kind === 'NewLogin' || event.kind === 'RunOver') return !isCleared(to)
          if (event.kind !== 'Retried') return clearedAtIn(to) === clearedAtIn(from)
          const isServedSince = isCleared(from) && loginIn(from).since > clearedAtIn(from)!
          return isServedSince
            ? !isCleared(to) && loginIn(to).staleBefore === event.at
            : isSame(from, to)
        },
      ),
      everyStep(
        'A login keeps the time it began, and is proven anew only by its own page',
        ({ from, event, to }) => {
          if (event.kind === 'NewLogin' || event.kind === 'RunOver') return true
          const isProven = from.kind === 'Ended' && event.kind === 'PageServed'
          return (
            loginIn(to).began === loginIn(from).began &&
            (isProven || loginIn(to).since === loginIn(from).since)
          )
        },
      ),
      everyStep(
        'Requests from before a cleared cookie stay stale on the next login',
        ({ from, event, to }) =>
          event.kind !== 'NewLogin' ||
          loginIn(to).staleBefore === (isCleared(from) ? event.at : loginIn(from).staleBefore),
      ),
      everyStep(
        'An answer clears the suspects it speaks for from before its request, and no other',
        ({ from, event, to }) => {
          if (event.kind !== 'Served') return true
          const left = loginIn(from).suspects.filter(
            x => !event.of.includes(x.by) || x.at >= event.sentAt,
          )
          return isSame(loginIn(to).suspects, left)
        },
      ),
      everyStep(
        'A suspect is known from when it is named until it is blamed',
        ({ from, event, to }) => {
          if (event.kind === 'Suspected') {
            const others = loginIn(from).suspects.filter(x => x.by !== event.suspect.by)
            return isSame(loginIn(to).suspects, [...others, event.suspect])
          }
          if (event.kind === 'Blamed') return !loginIn(to).suspects.includes(event.suspect)
          const mayClear = ['NewLogin', 'Served', 'PageServed', 'RunOver'].includes(event.kind)
          return mayClear || isSame(loginIn(from).suspects, loginIn(to).suspects)
        },
      ),
      everyStep(
        'A login that was found dead keeps its first cause, and its fence goes up again',
        s => {
          const { from, event, to } = s
          if (event.kind !== 'Died') return to.kind !== 'Ended' || from.kind === 'Ended'
          if (to.kind !== 'Ended' || !isSame(to.fence, { kind: 'up', at: event.at })) return false
          if (from.kind === 'Ended') return isSame({ ...to, fence: 0 }, { ...from, fence: 0 })
          return to.by === event.by && to.askedAt === event.at && isSame(to.login, loginIn(from))
        },
      ),
      everyStep(
        'The page that refused a login revives it, and so does the account if its own login had failed',
        s => {
          const { from, event, to } = s
          if (from.kind !== 'Ended') return event.kind !== 'PageServed' || s.answer === 'ignored'
          if (event.kind === 'AccountServed')
            return (to.kind !== 'Ended') === (from.by === 'isolated_relogin')
          if (event.kind !== 'PageServed') return true
          return (
            to.kind !== 'Ended' &&
            loginIn(to).since === event.at &&
            suspectOf(loginIn(to), 'write') === undefined
          )
        },
      ),
      everyStep(
        'What does not revive a dead login leaves its cause, its fence and its last question',
        ({ from, event, to }) => {
          if (from.kind !== 'Ended' || to.kind !== 'Ended') return true
          if (['Died', 'FenceRaised', 'FenceLifted', 'Asked'].includes(event.kind)) return true
          const { by, fence, askedAt } = from
          return isSame({ by: to.by, fence: to.fence, askedAt: to.askedAt }, { by, fence, askedAt })
        },
      ),
      everyStep(
        'The fence and the time of the last question belong to a dead login, and change alone',
        s => {
          const { from, event, to } = s
          const fence = { FenceRaised: 'up', FenceLifted: 'lifted' }[event.kind as string]
          if (fence === undefined && event.kind !== 'Asked') return true
          if (from.kind !== 'Ended' || to.kind !== 'Ended') return isSame(from, to)
          if (event.kind === 'Asked') return isSame(to, { ...from, askedAt: event.at })
          const isRight =
            to.fence.kind === fence &&
            (event.kind !== 'FenceRaised' || isSame(to.fence, { kind: 'up', at: event.at }))
          return isRight && isSame({ ...to, fence: 0 }, { ...from, fence: 0 })
        },
      ),
      everyStep(
        'An account that is seen at work is signed in, and a known one learns nothing from it',
        s =>
          s.event.kind !== 'Seen' ||
          (s.from.kind === 'SigningIn' ? s.to.kind === 'SignedIn' : isSame(s.from, s.to)),
      ),
    ],
  }),
)

const reviews = ['one', 'two'].map(canonicalEffectKey => ({
  sealed: {},
  canonicalEffectKey,
})) as unknown as [EarlyReview, EarlyReview]
const reviewIn = (s: Early) => ('review' in s ? s.review : undefined)
const early = machineIn<Early, AnyOf<typeof OnEarly>>(
  'src/server/orchestration/early-review-machine.ts',
  table => ({
    starts: [stateIn(table, 'None', {})],
    events: {
      ...{ Paid: plain, NotStarted: plain, Claimed: plain, PassPlanned: plain },
      ...{ Confirmed: plain, RunOver: plain },
      Started: [{ review: reviews[0] }, { review: reviews[1] }],
      Ended: [{ answer: 'none' }, { answer: 'conviction' }, { answer: 'other' }],
    },
    ends: {
      None: ['Paid'],
      Answered: ['Confirmed', 'RunOver'],
      Convicted: ['Confirmed', 'RunOver'],
      GivenUp: ['RunOver'],
    },
    laws: [
      everyStep('Money is kept for a case only from its payment until its review has ended', s => {
        if (s.event.kind === 'Paid')
          return (
            (s.answer === 'moved') === (s.from.kind === 'None') &&
            (s.answer !== 'moved' || isPaid(s.to))
          )
        return !isPaid(s.to) || isPaid(s.from)
      }),
      everyStep(
        'A case that is paid gets its review, or its money back when no reviewer starts',
        s => {
          if (s.event.kind !== 'Started' && s.event.kind !== 'NotStarted') return true
          if (s.from.kind !== 'Starting') return s.answer === 'refused'
          if (s.event.kind === 'NotStarted') return s.to.kind === 'None'
          return (
            s.to.kind === 'Reviewing' &&
            s.to.review === s.event.review &&
            s.to.recordedBy === 'scan'
          )
        },
      ),
      everyStep('A lead keeps its one review until the run is over', ({ from, event, to }) => {
        if (event.kind === 'RunOver') return to.kind === 'None'
        return reviewIn(from) === undefined || reviewIn(to) === reviewIn(from)
      }),
      everyStep(
        'Only the first answer counts, and only while the review is under way',
        ({ from, event, to }) => {
          if (event.kind !== 'Ended')
            return to.kind === from.kind || (to.kind !== 'Answered' && to.kind !== 'Convicted')
          if (from.kind !== 'Reviewing') return isSame(from, to)
          return (
            to.kind ===
            { none: 'GivenUp', conviction: 'Convicted', other: 'Answered' }[event.answer]
          )
        },
      ),
      everyStep(
        'The close pass takes a review that can still answer, and records it from then on',
        s => {
          const { from, event, answer, to } = s
          if (event.kind === 'Claimed') {
            if (!('review' in from) || from.kind === 'GivenUp') return answer === 'refused'
            return to.kind === from.kind && to.recordedBy === 'close'
          }
          return !('review' in from && 'review' in to) || to.recordedBy === from.recordedBy
        },
      ),
      everyStep(
        'The close pass gives up what it did not take, unless it has answered',
        ({ from, event, to }) => {
          if (event.kind !== 'PassPlanned') return true
          const isGivenUp = from.kind === 'Reviewing' && from.recordedBy === 'scan'
          return isGivenUp ? to.kind === 'GivenUp' : isSame(from, to)
        },
      ),
      everyStep(
        'No review of a proven operation counts any more',
        ({ from, event, to }) =>
          event.kind !== 'Confirmed' ||
          ('review' in from ? to.kind === 'GivenUp' : isSame(from, to)),
      ),
      neverIgnored('Paid'),
      neverRefused('Ended', 'PassPlanned', 'Confirmed', 'RunOver'),
    ],
  }),
)

export const scan = await Promise.all([listener, login, early])
