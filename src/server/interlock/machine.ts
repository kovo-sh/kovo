import type { Result } from '../core/fx/result.ts'

/** One field of a state or event: reads a raw value, or throws. There is no flag, optional or null field: those are states. */
export interface Field<T> {
  readonly stored: true
  readonly read: (raw: unknown) => T
}
/** A value that exists only in an event, such as a proof. It is never stored. */
export interface Given<T> {
  readonly stored: false
  readonly read: (raw: unknown) => T
}
const field = <T>(what: string, is: (raw: unknown) => raw is T): Field<T> => ({
  stored: true,
  read: raw => {
    if (is(raw)) return raw
    throw new Error(`Not ${what}: ${JSON.stringify(raw)}`)
  },
})
export const text = field('a text', raw => typeof raw === 'string')
export const count = field(
  'a count',
  (raw): raw is number => Number.isSafeInteger(raw) && Number(raw) >= 0,
)
/** A closed list of words with the text a person reads. `Ended.Asked` is the word, `Ended.say(word)` the text. */
export const words = <const T extends Readonly<Record<string, string>> & { readonly say?: never }>(
  texts: T,
) =>
  Object.freeze({
    ...Object.fromEntries(Object.keys(texts).map(word => [word, word])),
    say: (word: keyof T & string): string => texts[word]!,
  }) as { readonly [K in keyof T & string]: K } & {
    readonly say: (word: keyof T & string) => string
  }
export const oneOf = <W extends object>(all: W): Field<Exclude<keyof W & string, 'say'>> =>
  field(
    `one of ${Object.keys(all).join(', ')}`,
    (raw): raw is Exclude<keyof W & string, 'say'> =>
      typeof raw === 'string' && raw !== 'say' && Object.hasOwn(all, raw),
  )
export const list = <T>(of: Field<T>): Field<readonly T[]> => ({
  stored: true,
  read: raw => {
    if (Array.isArray(raw)) return Object.freeze(Array.from(raw, x => of.read(x)))
    throw new Error('Not a list')
  },
})
export const given = <T>(is: (raw: unknown) => raw is T): Given<T> => ({
  stored: false,
  read: raw => {
    if (is(raw)) return raw
    throw new Error('Not the given value')
  },
})
/** What a library threw at us. Only in failures and events, never stored. */
export const cause: Given<unknown> = { stored: false, read: raw => raw }
type AnyField = Field<unknown> | Given<unknown>

/**
 * Every state and event is one of these. The private field makes it impossible to write one by hand: an object literal or a changed copy
 * (`{ ...state, pass: 9 }`) has the wrong type, and `madeBy` also catches one that was forced through with a cast.
 */
class Made {
  readonly #by: object
  constructor(by: object, kind: string, shape: Readonly<Record<string, AnyField>>, data: object) {
    this.#by = by
    Object.assign(
      this,
      { kind },
      Object.fromEntries(
        Object.entries(shape).map(([name, f]) => [name, f.read(Reflect.get(data, name))]),
      ),
    )
    Object.freeze(this)
  }
  static madeBy(all: object, x: unknown): boolean {
    return typeof x === 'object' && x !== null && #by in x && x.#by === all
  }
}
export const madeBy = Made.madeBy
export type Kind = Made & { readonly kind: string }

type Shape<F> = Readonly<Record<string, F>> & { readonly kind?: never }
type Data<D> = {
  readonly [K in keyof D]: D[K] extends { readonly read: (raw: unknown) => infer T } ? T : never
}
type Makers<D> = {
  readonly [K in keyof D & string]: [keyof D[K]] extends [never]
    ? () => Made & { readonly kind: K }
    : (data: Data<D[K]>) => Made & { readonly kind: K } & Data<D[K]>
}
type AnyMakers = Readonly<Record<string, (...a: never[]) => Kind>>
export type AnyOf<M> = {
  [K in keyof M]: M[K] extends (...a: never[]) => infer R ? Extract<R, Kind> : never
}[keyof M]

const makers = <D extends Readonly<Record<string, Readonly<Record<string, AnyField>>>>>(
  defs: D,
): Makers<D> => {
  const all: Record<string, unknown> = {}
  for (const [kind, shape] of Object.entries(defs))
    all[kind] = (data: object = {}) => new Made(all, kind, shape, data)
  return Object.freeze(all) as Makers<D>
}
/** Names every state once, with its data. `Lab.Stopping({ … })` is the only way to make one. */
export const states = <const D extends Readonly<Record<string, Shape<Field<unknown>>>>>(
  defs: D,
): Makers<D> => makers(defs)
export const events = <const D extends Readonly<Record<string, Shape<AnyField>>>>(
  defs: D,
): Makers<D> => makers(defs)
/** Names every way a tool can fail that we expect. Anything else a tool throws is a bug. */
export const failures = events
export type Of<M, K extends AnyOf<M>['kind']> = Extract<AnyOf<M>, { readonly kind: K }>
/** Reads a stored state; throws when it is no state of today. */
export const readState = <M extends object>(all: M, raw: unknown): AnyOf<M> => {
  const kind: unknown = typeof raw === 'object' && raw !== null ? Reflect.get(raw, 'kind') : null
  if (typeof kind !== 'string' || !Object.hasOwn(all, kind))
    throw new Error(`Not a known state: ${JSON.stringify(raw)}`)
  return (Reflect.get(all, kind) as (data: unknown) => AnyOf<M>)(raw)
}

export const ignore = 'ignore',
  nothing = 'nothing'
/** How a piece of work ended: what it makes of the state as it is then, and the failure to log. */
export interface Ended<S> {
  readonly next: (now: S) => S
  readonly failure: Kind | null
}
/** Outside work of a state, made by `jobsOf` only. Its outcome is not an event, so nobody can send it. */
export class Job<A, S, Tools> {
  readonly #go: (state: A, tools: Tools, stop: AbortSignal) => Promise<Ended<S>>
  readonly #crashed: (state: A) => S
  constructor(
    go: (state: A, tools: Tools, stop: AbortSignal) => Promise<Ended<S>>,
    crashed: (state: A) => S,
  ) {
    this.#go = go
    this.#crashed = crashed
  }
  go(state: A, tools: Tools, stop: AbortSignal): Promise<Ended<S>> {
    return this.#go(state, tools, stop)
  }
  crashed(state: A): S {
    return this.#crashed(state)
  }
}
/**
 * The work goes on while the state keeps its kind, and stops when the kind changes. So `done` and `failed` get the state as
 * it is when the work ends. `failed` gets exactly the failures that `run` can return.
 */
export const jobsOf =
  <S extends Kind, Tools>() =>
  <A, V, F extends Kind>(w: {
    readonly run: (state: A, tools: Tools, stop: AbortSignal) => Promise<Result<V, F>>
    readonly done: (state: NoInfer<A>, value: V) => S
    readonly failed: (state: NoInfer<A>, failure: F) => S
    /** `run` threw: a bug of ours, already reported. */
    readonly crashed: (state: NoInfer<A>) => S
  }): Job<A, S, Tools> =>
    new Job<A, S, Tools>(async (state, tools, stop) => {
      const result = await w.run(state, tools, stop)
      return result.ok
        ? { next: now => w.done(now as unknown as A, result.value), failure: null }
        : { next: now => w.failed(now as unknown as A, result.error), failure: result.error }
    }, w.crashed)

export type Rules<S extends Kind, E extends Kind, No extends string, Tools> = {
  readonly [A in S['kind']]: {
    readonly work: typeof nothing | Job<Extract<S, { kind: A }>, S, Tools>
    /** The server stopped while this was the stored state. */
    readonly restarted: typeof ignore | ((state: Extract<S, { kind: A }>) => S)
    readonly on: {
      readonly [B in E['kind']]:
        | typeof ignore
        | No
        | ((
            state: Extract<S, { kind: A }>,
            event: Extract<E, { kind: B }>,
          ) => S | typeof ignore | No)
    }
  }
}
export interface Machine<S extends Kind, E extends Kind, No extends string, Tools> {
  readonly states: object
  /** Pure: the next state, `ignore`, or the reason to refuse. */
  readonly decide: (now: S, event: E) => { readonly to: S } | { readonly no: No } | typeof ignore
  readonly restarted: (now: S) => S | typeof ignore
  readonly workOf: (now: S) => typeof nothing | Job<S, S, Tools>
}
export const machine = <M extends AnyMakers, N extends AnyMakers, No extends string, Tools>(
  all: M,
  on: N,
  rules: Rules<AnyOf<M>, AnyOf<N>, No, Tools>,
): Machine<AnyOf<M>, AnyOf<N>, No, Tools> => {
  type S = AnyOf<M>
  type E = AnyOf<N>
  type Part = {
    readonly work: typeof nothing | Job<S, S, Tools>
    readonly restarted: typeof ignore | ((s: S) => S)
    readonly on: Readonly<
      Record<string, typeof ignore | No | ((s: S, e: E) => S | typeof ignore | No)>
    >
  }
  const part = (now: Kind): Part => (rules as unknown as Readonly<Record<string, Part>>)[now.kind]!
  return {
    states: all,
    decide: (now, event) => {
      if (!madeBy(on, event)) throw new Error('Not an event of this machine')
      const cell = part(now).on[(event as Kind).kind]!,
        next = typeof cell === 'function' ? cell(now, event) : cell
      return typeof next !== 'string' ? { to: next } : next === ignore ? ignore : { no: next }
    },
    restarted: now => {
      const r = part(now).restarted
      return r === ignore ? ignore : r(now)
    },
    workOf: now => part(now).work,
  }
}
