/**
 * What the login of a test account can be, what can happen to it, and what follows. `PersonaAuthLifecycle` keeps the state,
 * one for the shared login of an account and one for each isolated login (`personaLoginKey`). A new login is one event, and
 * all that is known of the old one ends with it. No state holds a credential.
 */
import {
  type AnyOf,
  events,
  type Field,
  ignore,
  live,
  liveMachine,
  nothing,
  oneOf,
  states,
  words,
} from '../../interlock/machine.ts'
import type { CookieKillSuspect, CustodySuspect } from './persona-death-attribution.ts'

/** What may have ended a login, should it turn out dead: at most one of each, the newest. */
export type Suspect =
  /** An accepted write of the account. */
  | (CustodySuspect & { readonly by: 'write' })
  /** An accepted write of anybody that named the account's own principal. */
  | (CustodySuspect & { readonly by: 'principal' })
  /** An answer that cleared or replaced the session cookie. */
  | (CookieKillSuspect & { readonly by: 'cookie' })

/** One login. */
export interface LoginFacts {
  /** Broker counter when it began, which no other login of the account shares (`0`: it was there before the run). */
  readonly began: number
  /** When it began, or when its page last served it again after it was found dead: an older request says nothing of it. */
  readonly since: number
  /** What the health feed calls it: grows with every login and every recovery. */
  readonly generation: number
  /** A request sent before this rode an earlier login, whose cookie the app had cleared. */
  readonly staleBefore: number
  readonly suspects: readonly Suspect[]
}
const FIRST: LoginFacts = {
  ...{ began: 0, since: Number.NEGATIVE_INFINITY, generation: 0 },
  ...{ staleBefore: Number.NEGATIVE_INFINITY, suspects: [] },
}

export const EndedBy = words({
  shared_session: 'The app refused the shared login, and nothing renewed it.',
  isolated_relogin: 'The account could not sign in again on a login of its own.',
})
export type EndedBy = Exclude<keyof typeof EndedBy, 'say'>

type Cookie =
  | { readonly kind: 'held' }
  /** The app cleared it on the wire. */
  | { readonly kind: 'cleared'; readonly at: number }
type Fence =
  /** Requests are refused before the wire, but for one try per interval. */
  | { readonly kind: 'up'; readonly at: number }
  /** The account signed in on an isolated login. */
  | { readonly kind: 'lifted' }

/** Milliseconds, or a count. */
const number: Field<number> = {
  read: raw => {
    if (typeof raw === 'number') return raw
    throw new Error(`Not a number: ${JSON.stringify(raw)}`)
  },
}
const login = live<LoginFacts>('began')

export const Login = states({
  /** No login was announced here, and none was seen at work. */
  SigningIn: {},
  SignedIn: { login },
  /** The app cleared the session cookie, and no new login or refusal has settled what that means. */
  InDoubt: { login, clearedAt: number },
  /** Found dead, and nothing renewed it. `askedAt`: when it was found dead, or the host last asked its page again. */
  Ended: {
    ...{ login, by: oneOf(EndedBy), cookie: live<Cookie>('kind'), fence: live<Fence>('kind') },
    askedAt: number,
  },
})
export type Login = AnyOf<typeof Login>
type In<K extends Login['kind']> = Extract<Login, { kind: K }>

export const On = events({
  /** An answer to a request that rode it arrived. */
  Seen: {},
  /** The account signed in again, whoever asked for it. `generation`: what the session pool calls the login, or `0`. */
  NewLogin: { began: number, at: number, generation: number },
  /** An answer only the account gets, to a request sent at `sentAt`, clears every suspect of `of` from before it. */
  Served: { sentAt: number, of: live<readonly Suspect['by'][]>('includes') },
  Suspected: { suspect: live<Suspect>('by') },
  /** A death was blamed on it. */
  Blamed: { suspect: live<Suspect>('by') },
  CookieCleared: { at: number },
  Died: { by: oneOf(EndedBy), at: number },
  /** The page that refused this very login serves it again. */
  PageServed: { at: number },
  /** An isolated login of the account works. */
  AccountServed: {},
  FenceRaised: { at: number },
  FenceLifted: {},
  /** The host is about to ask the page of a dead login again. */
  Asked: { at: number },
  /** An old request is sent again on the login in use. */
  Retried: { at: number },
  RunOver: {},
})
export type On = AnyOf<typeof On>

type Alive = In<'SignedIn'> | In<'InDoubt'>
type Known = Alive | In<'Ended'>
const cookieOf = (s: Known): Cookie => {
  if (s.kind === 'Ended') return s.cookie
  return s.kind === 'InDoubt' ? { kind: 'cleared', at: s.clearedAt } : { kind: 'held' }
}
const alive = (of: LoginFacts, cookie: Cookie): Alive =>
  cookie.kind === 'held'
    ? Login.SignedIn({ login: of })
    : Login.InDoubt({ login: of, clearedAt: cookie.at })
/** The same state with other facts of its login. */
const having = (s: Known, of: LoginFacts): Login =>
  s.kind === 'Ended' ? Login.Ended({ ...s, login: of }) : alive(of, cookieOf(s))

const known = {
  Seen: ignore,
  NewLogin: (s: Known, e: { began: number; at: number; generation: number }) =>
    Login.SignedIn({
      login: {
        ...{ began: e.began, since: e.at, suspects: [] },
        generation: Math.max(s.login.generation + 1, e.generation),
        staleBefore: cookieOf(s).kind === 'cleared' ? e.at : s.login.staleBefore,
      },
    }),
  Served: (s: Known, { sentAt, of }: { sentAt: number; of: readonly Suspect['by'][] }) => {
    const suspects = s.login.suspects.filter(x => !of.includes(x.by) || x.at >= sentAt)
    return having(s, { ...s.login, suspects })
  },
  Suspected: (s: Known, { suspect }: { suspect: Suspect }) => {
    const others = s.login.suspects.filter(x => x.by !== suspect.by)
    return having(s, { ...s.login, suspects: [...others, suspect] })
  },
  Blamed: (s: Known, { suspect }: { suspect: Suspect }) =>
    having(s, { ...s.login, suspects: s.login.suspects.filter(x => x !== suspect) }),
  /** Its page served it after the cookie was cleared: the request that is sent again rides a login that lives. */
  Retried: (s: Known, { at }: { at: number }) => {
    const cookie = cookieOf(s)
    if (cookie.kind === 'held' || s.login.since <= cookie.at) return ignore
    const of = { ...s.login, staleBefore: at }
    return s.kind === 'Ended'
      ? Login.Ended({ ...s, login: of, cookie: { kind: 'held' } })
      : Login.SignedIn({ login: of })
  },
  RunOver: () => Login.SigningIn(),
} as const

const living = {
  ...known,
  Died: (s: Alive, { by, at }: { by: EndedBy; at: number }) =>
    Login.Ended({
      ...{ login: s.login, by, cookie: cookieOf(s), fence: { kind: 'up', at }, askedAt: at },
    }),
  AccountServed: ignore,
  FenceRaised: ignore,
  FenceLifted: ignore,
  Asked: ignore,
  /** A new login came while the host asked about the dead one. */
  PageServed: ignore,
} as const

/** What is first seen of an account belongs to the login it came with. */
const first = Login.SignedIn({ login: FIRST })

export const loginMachine = liveMachine<typeof Login, typeof On, never, object>(Login, On, {
  SigningIn: {
    work: nothing,
    on: {
      Seen: () => first,
      NewLogin: (_, e) => known.NewLogin(first, e),
      Served: () => first,
      Suspected: (_, e) => known.Suspected(first, e),
      CookieCleared: (_, { at }) => Login.InDoubt({ login: FIRST, clearedAt: at }),
      Died: (_, e) => living.Died(first, e),
      ...{ Blamed: ignore, AccountServed: ignore, FenceRaised: ignore, FenceLifted: ignore },
      ...{ Asked: ignore, PageServed: ignore, Retried: ignore, RunOver: ignore },
    },
  },
  SignedIn: {
    work: nothing,
    on: {
      ...living,
      CookieCleared: (s, { at }) => Login.InDoubt({ login: s.login, clearedAt: at }),
    },
  },
  InDoubt: { work: nothing, on: { ...living, CookieCleared: ignore } },
  Ended: {
    work: nothing,
    on: {
      ...known,
      CookieCleared: (s, { at }) =>
        s.cookie.kind === 'held' ? Login.Ended({ ...s, cookie: { kind: 'cleared', at } }) : ignore,
      /** It was dead already: only the fence goes up again. */
      Died: (s, { at }) => Login.Ended({ ...s, fence: { kind: 'up', at } }),
      PageServed: (s, { at }) => {
        const suspects = s.login.suspects.filter(x => x.by !== 'write') // it outlived the account's own writes
        const { generation } = s.login
        return alive({ ...s.login, since: at, generation: generation + 1, suspects }, s.cookie)
      },
      AccountServed: s => {
        if (s.by !== EndedBy.isolated_relogin) return ignore
        return alive({ ...s.login, generation: s.login.generation + 1 }, s.cookie)
      },
      FenceRaised: (s, { at }) => Login.Ended({ ...s, fence: { kind: 'up', at } }),
      FenceLifted: s => Login.Ended({ ...s, fence: { kind: 'lifted' } }),
      Asked: (s, { at }) => Login.Ended({ ...s, askedAt: at }),
    },
  },
})

export const loginIn = (s: Login): LoginFacts => (s.kind === 'SigningIn' ? FIRST : s.login)

/** When the app cleared the session cookie of the login in use; `null`: it did not. */
export const clearedAtIn = (s: Login): number | null => {
  const cookie = s.kind === 'SigningIn' ? null : cookieOf(s)
  return cookie?.kind === 'cleared' ? cookie.at : null
}

/** What a request sent at `sentAt` rode: the login in use, one whose cookie the app cleared, or one replaced since then. */
export type RiddenLogin = 'live' | 'dead_jar' | 'superseded_jar'
export const riddenLoginOf = (s: Login, sentAt: number): RiddenLogin => {
  if (clearedAtIn(s) !== null) return 'dead_jar'
  return sentAt < loginIn(s).staleBefore ? 'superseded_jar' : 'live'
}

export const suspectOf = <B extends Suspect['by']>({ suspects }: LoginFacts, by: B) =>
  suspects.find((x): x is Extract<Suspect, { by: B }> => x.by === by)
