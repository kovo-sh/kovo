/** One field of a state or event: reads a raw value, or throws. There is no flag, optional or null field: those are states. */
export interface Field<T> {
  readonly read: (raw: unknown) => T
}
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
export const oneOf = <W extends object>(all: W): Field<Exclude<keyof W & string, 'say'>> => {
  const is = (raw: unknown): raw is Exclude<keyof W & string, 'say'> =>
    typeof raw === 'string' && raw !== 'say' && Object.hasOwn(all, raw)
  return {
    read: raw => {
      if (is(raw)) return raw
      throw new Error(
        `Not one of ${Object.keys(all).filter(is).join(', ')}: ${JSON.stringify(raw)}`,
      )
    },
  }
}

/**
 * Every state and event is one of these. The private field makes it impossible to write one by hand: an object literal or a changed copy
 * (`{ ...state, pass: 9 }`) has the wrong type, and `madeBy` also catches one that was forced through with a cast.
 */
class Made {
  readonly #by: object
  constructor(
    by: object,
    kind: string,
    shape: Readonly<Record<string, Field<unknown>>>,
    data: object,
  ) {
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
export type Kind = Made & { readonly kind: string }

type Shape = Readonly<Record<string, Field<unknown>>> & { readonly kind?: never }
type Data<D> = {
  readonly [K in keyof D]: D[K] extends Field<infer T> ? T : never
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

/** Names every state once, with its data. `Lab.Stopping({ … })` is the only way to make one. */
export const states = <const D extends Readonly<Record<string, Shape>>>(defs: D): Makers<D> => {
  const all: object = Object.freeze(
    Object.fromEntries(
      Object.entries(defs).map(([kind, shape]) => [
        kind,
        (data: object = {}) => new Made(all, kind, shape, data),
      ]),
    ),
  )
  return all as Makers<D>
}
/** Names everything that can happen, in the same way. */
export const events = states

export const ignore = 'ignore'
type Cell<S, E, No> = typeof ignore | No | ((state: S, event: E) => S | typeof ignore | No)
type Restarted<A, S> = typeof ignore | ((state: A) => S)
export type Rules<S extends Kind, E extends Kind, No extends string> = {
  readonly [A in S['kind']]: {
    /** The server stopped while this was the stored state. */
    readonly restarted: Restarted<Extract<S, { kind: A }>, S>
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
export type Step<S, No> = { readonly to: S } | { readonly no: No } | typeof ignore
export interface Machine<S extends Kind, E extends Kind, No extends string> {
  /** Reads a stored state; throws when it is no state of today. */
  readonly read: (raw: unknown) => S
  /** Pure: the next state, `ignore`, or the reason to refuse. */
  readonly decide: (now: S, event: E) => Step<S, No>
  readonly restarted: (now: S) => Step<S, No>
}
/**
 * The rules of one kind, for a state of that kind. TypeScript cannot say that `rules[now.kind]` takes `now`: it sees a union of
 * functions, each for another kind. `Rules` has checked every one of them where the rules were written.
 */
const rulesOf = <S extends Kind, E extends Kind, No extends string>(
  rules: Rules<S, E, No>,
  now: S,
) =>
  Reflect.get(rules, now.kind) as {
    readonly restarted: Restarted<S, S>
    readonly on: Readonly<Record<string, Cell<S, E, No>>>
  }
/** Calls the maker of the stored kind, which reads every field again. */
const readState = <M extends object>(all: M, raw: unknown): AnyOf<M> => {
  const kind: unknown = typeof raw === 'object' && raw !== null ? Reflect.get(raw, 'kind') : null
  if (typeof kind !== 'string' || !Object.hasOwn(all, kind))
    throw new Error(`Not a known state: ${JSON.stringify(raw)}`)
  return (Reflect.get(all, kind) as (data: unknown) => AnyOf<M>)(raw)
}
export const machine = <M extends AnyMakers, N extends AnyMakers, No extends string>(
  all: M,
  on: N,
  rules: Rules<AnyOf<M>, AnyOf<N>, No>,
): Machine<AnyOf<M>, AnyOf<N>, No> => {
  const step = (next: AnyOf<M> | typeof ignore | No): Step<AnyOf<M>, No> => {
    if (typeof next === 'string') return next === ignore ? ignore : { no: next }
    if (!Made.madeBy(all, next)) throw new Error('A rule returned no state of this machine')
    return { to: next }
  }
  return {
    read: raw => readState(all, raw),
    decide: (now, event) => {
      if (!Made.madeBy(on, event)) throw new Error('Not an event of this machine')
      const cell = rulesOf(rules, now).on[(event as Kind).kind]!
      return step(typeof cell === 'function' ? cell(now, event) : cell)
    },
    restarted: now => {
      const { restarted } = rulesOf(rules, now)
      return step(restarted === ignore ? ignore : restarted(now))
    },
  }
}
