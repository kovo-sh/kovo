/**
 * Walks a state machine (`src/server/interlock/machine.ts`): every state it can reach, with every event, and the shortest way to
 * each. `check` then holds the laws of the machine against all of it. Nothing is random: the same table gives the same walk.
 */
import { inspect } from 'node:util'
import {
  ignore,
  type Kind,
  type LiveMachine,
  type Machine,
  nothing,
} from '../../src/server/interlock/machine.ts'

/** One machine with the names of its states and events. */
export interface Table<S extends Kind, E extends Kind> {
  readonly states: object
  readonly events: object
  readonly machine: Machine<S, E, string> | LiveMachine<S, E, string, never>
}
type DataOf<E> = Omit<E, 'kind'>
/** The data to send with each event. An event left out does not compile, and `walk` refuses it by name. */
export type Samples<E extends Kind> = {
  readonly [K in E['kind']]: readonly [
    DataOf<Extract<E, { kind: K }>>,
    ...DataOf<Extract<E, { kind: K }>>[],
  ]
}
/** For an event without data. */
export const plain = [{}] as const

/** A way in which the work of a state can end: it gives the tools that make it end so, or `nothing` where it never does. */
export type Endings<S> = Readonly<Record<string, (state: S) => object | typeof nothing>>
export interface Plan<S extends Kind, E extends Kind> {
  /** The state of something new, and those that only an older record can have. */
  readonly starts: readonly [S, ...S[]]
  readonly events: Samples<E>
  /** Only for a machine whose states have work. */
  readonly endings?: Endings<S>
  /** The part of a state that tells it from others, when the rest only counts up for ever. */
  readonly same?: (state: S) => unknown
}

/** No event, but it changes the state all the same: its work ended, or the server started again and the table says what then. */
export type Happening =
  | { readonly kind: 'work'; readonly how: string }
  | { readonly kind: 'restarted' }
interface Place<S, E> {
  readonly state: S
  /** The shortest way here from a start. */
  readonly path: readonly (E | Happening)[]
  readonly start: S
}
export interface Step<S, E> {
  readonly from: S
  readonly event: E | Happening
  readonly answer: 'moved' | 'ignored' | 'refused'
  /** `from`, unless it moved. */
  readonly to: S
  readonly at: Place<S, E>
  /** `at`, unless it moved. */
  readonly into: Place<S, E>
}
export interface Walk<S, E> {
  readonly places: readonly Place<S, E>[]
  readonly steps: readonly Step<S, E>[]
}

const identities = new WeakMap<object, number>()
let identity = 0
/** The same text for equal states. Functions are equal only to themselves, and sets have no order. */
export const keyOf = (x: unknown): string => {
  if (typeof x === 'function') {
    if (!identities.has(x)) identities.set(x, ++identity)
    return `fn${identities.get(x)}`
  }
  if (typeof x !== 'object' || x === null)
    return typeof x === 'string' ? JSON.stringify(x) : String(x)
  if (Array.isArray(x)) return `[${x.map(keyOf).join()}]`
  if (x instanceof Set) return `{${[...x].map(keyOf).toSorted().join()}}`
  const errors = x instanceof AggregateError ? keyOf(x.errors) : ''
  if (x instanceof Error) return `${x.name}(${x.message}${errors})`
  return `{${Object.entries(x)
    .map(([name, value]) => `${name}:${keyOf(value)}`)
    .toSorted()
    .join()}}`
}
export const isSame = (a: unknown, b: unknown): boolean => a === b || keyOf(a) === keyOf(b)

const namesOf = (table: object): string[] => Object.keys(table)
const make = (makers: object, kind: string, data: object): Kind =>
  (Reflect.get(makers, kind) as (data: object) => Kind)(data)
/** A state of a machine whose module keeps the makers to itself. */
export const stateIn = <S extends Kind, K extends S['kind']>(
  table: Table<S, never>,
  kind: K,
  data: DataOf<Extract<S, { kind: K }>>,
): S => make(table.states, kind, data) as S

const eventsOf = <E extends Kind>(events: object, samples: Samples<E>): E[] => {
  const given: Readonly<Record<string, readonly object[] | undefined>> = samples
  const unknown = Object.keys(samples).filter(kind => !Object.hasOwn(events, kind))
  const missing = namesOf(events).filter(kind => !given[kind]?.length)
  if (unknown.length > 0) throw new Error(`No such event: ${unknown.join(', ')}`)
  if (missing.length > 0) throw new Error(`No sample for the event ${missing.join(', ')}`)
  return namesOf(events).flatMap(kind =>
    given[kind]!.map(data => make(events, kind, data) as unknown as E),
  )
}

/** Ends the work of `state` in every way it can end. None for a state without work. */
async function endsOfWork<S extends Kind, E extends Kind>(
  { machine }: Table<S, E>,
  state: S,
  endings: Endings<S>,
): Promise<{ event: Happening; to: S }[]> {
  const job = 'workOf' in machine ? machine.workOf(state) : nothing
  if (job === nothing) return []
  if (Object.keys(endings).length === 0)
    throw new Error(`No sample for the end of the work of ${state.kind}`)
  const ends: { event: Happening; to: S }[] = []
  for (const [how, toolsFor] of Object.entries(endings)) {
    const tools = toolsFor(state)
    if (tools === nothing) continue
    let to: S
    try {
      to = (await job.go('a', state, tools as never, new AbortController().signal))(state)
    } catch (error) {
      to = job.crashed(state, error)
    }
    ends.push({ event: { kind: 'work', how }, to })
  }
  return ends
}

export async function walk<S extends Kind, E extends Kind>(
  table: Table<S, E>,
  { starts, events: samples, endings = {}, same = state => state }: Plan<S, E>,
): Promise<Walk<S, E>> {
  const { machine } = table
  const events = eventsOf<E>(table.events, samples)
  const places = new Map<string, Place<S, E>>()
  const steps: Step<S, E>[] = []
  const reach = (place: Place<S, E>): Place<S, E> => {
    const key = keyOf(same(place.state))
    const known = places.get(key) ?? place
    places.set(key, known)
    return known
  }
  for (const start of starts) reach({ state: start, path: [], start })
  // A map also visits what is added while it is read, in that order: nearest first.
  for (const at of places.values()) {
    const { state: from, path, start } = at
    const move = (event: E | Happening, to: S): void => {
      const into = reach({ state: to, path: [...path, event], start })
      steps.push({ from, event, answer: 'moved', to, at, into })
    }
    for (const event of events) {
      const next = machine.decide(from, event)
      if (next === ignore) steps.push({ from, event, answer: 'ignored', to: from, at, into: at })
      else if ('no' in next) steps.push({ from, event, answer: 'refused', to: from, at, into: at })
      else move(event, next.to)
    }
    const again = 'restarted' in machine ? machine.restarted(from) : ignore
    if (again !== ignore && 'to' in again) move({ kind: 'restarted' }, again.to)
    for (const { event, to } of await endsOfWork(table, from, endings)) move(event, to)
  }
  return { places: [...places.values()], steps }
}

const show = ({ kind, ...data }: { readonly kind: string }): string => {
  const text = inspect(data, { depth: 1, breakLength: Infinity })
  return text === '{}' ? kind : `${kind} ${text}`
}
/** The sequence of events a person can follow. */
export const showPath = <S extends Kind, E extends Kind>(
  { start, path }: Place<S, E>,
  ...then: readonly (E | Happening)[]
): string => [`start at ${show(start)}`, ...[...path, ...then].map(show)].join('\n  -> ')

/** A sentence that is true of the whole walk. `broken` gives the shortest way to where it is not. */
export interface Law<S extends Kind, E extends Kind> {
  readonly says: string
  readonly broken: (walk: Walk<S, E>) => string | undefined
}
export const everyState = <S extends Kind, E extends Kind>(
  says: string,
  holds: (state: S) => boolean,
): Law<S, E> => ({
  says,
  broken: ({ places }) => {
    const at = places.find(({ state }) => !holds(state))
    return at && `${showPath(at)}\n  gives ${show(at.state)}`
  },
})
export const everyStep = <S extends Kind, E extends Kind>(
  says: string,
  holds: (step: Step<S, E>) => boolean,
): Law<S, E> => ({
  says,
  broken: ({ steps }) => {
    const step = steps.find(s => !holds(s))
    if (step === undefined) return undefined
    const end = step.answer === 'moved' ? `gives ${show(step.to)}` : `is ${step.answer}`
    return `${showPath(step.at, step.event)}\n  ${end}`
  },
})
/** Whoever sends one of these gets what they asked for, or hears why not. */
export const neverIgnored = <S extends Kind, E extends Kind>(...kinds: E['kind'][]): Law<S, E> =>
  everyStep(
    `${kinds.join(', ')}: done or refused, never silently ignored`,
    ({ event, answer }) => answer !== 'ignored' || !(kinds as string[]).includes(event.kind),
  )
/** These report a fact, so there is nobody to refuse. */
export const neverRefused = <S extends Kind, E extends Kind>(...kinds: E['kind'][]): Law<S, E> =>
  everyStep(
    `${kinds.join(', ')}: never refused`,
    ({ event, answer }) => answer !== 'refused' || !(kinds as string[]).includes(event.kind),
  )

/** The states where a machine can rest for good, each with the events that may still take it to another kind of state. */
export type Ends<S extends Kind, E extends Kind> = {
  readonly [K in S['kind']]?: readonly E['kind'][]
}
/** The laws of every machine. */
export const commonLaws = <S extends Kind, E extends Kind>(
  table: Table<S, E>,
  ends: Ends<S, E>,
): Law<S, E>[] => {
  const leaves: Readonly<Record<string, readonly string[] | undefined>> = ends
  const isLeft = ({ from, to }: Step<S, E>) => from.kind !== to.kind
  return [
    {
      says: 'Every state in the table can be reached',
      broken: ({ places }) => {
        const seen = new Set<string>(places.map(({ state }) => state.kind))
        return namesOf(table.states).find(kind => !seen.has(kind))
      },
    },
    {
      says: 'Every event in the table changes something somewhere',
      broken: ({ steps }) => {
        const useful = new Set<string>(
          steps.filter(s => !isSame(s.from, s.to)).map(s => s.event.kind),
        )
        return namesOf(table.events).find(kind => !useful.has(kind))
      },
    },
    everyStep('An end is left only by the events named for it', s => {
      const named = leaves[s.from.kind]
      if (named?.length === 0) return s.answer !== 'moved'
      return named === undefined || !isLeft(s) || named.includes(s.event.kind)
    }),
    {
      says: 'Every event named for an end does leave it',
      broken: ({ steps }) => {
        const left = new Set(steps.filter(isLeft).map(s => `${s.from.kind} by ${s.event.kind}`))
        return Object.entries(leaves)
          .flatMap(([end, events]) => events!.map(event => `${end} by ${event}`))
          .find(way => !left.has(way))
      },
    },
    {
      says: 'Every state can reach an end',
      broken: ({ places, steps }) => {
        const before = new Map(places.map(place => [place, [] as Place<S, E>[]]))
        for (const { at, into } of steps) before.get(into)!.push(at)
        const reaches = new Set(places.filter(({ state }) => leaves[state.kind] !== undefined))
        for (const place of reaches) for (const from of before.get(place)!) reaches.add(from)
        const stuck = places.find(place => !reaches.has(place))
        return stuck && showPath(stuck)
      },
    },
    everyStep(
      'The end of work always leads to another kind of state, or nothing would ever go on',
      s => s.event.kind !== 'work' || isLeft(s),
    ),
  ]
}
