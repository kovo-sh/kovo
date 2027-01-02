import { err, ok, type Result } from '../core/fx/result.ts'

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
/** An object that lives only in memory, such as a server. It is known by one of its parts. A stored state cannot hold one. */
export const live = <T extends object>(part: keyof T & string): Field<T> => {
  const is = (raw: unknown): raw is T => typeof raw === 'object' && raw !== null && part in raw
  return {
    read: raw => {
      if (is(raw)) return raw
      throw new Error(`Not an object with ${part}`)
    },
  }
}
/** Milliseconds, or a count. */
export const number: Field<number> = {
  read: raw => {
    if (typeof raw === 'number') return raw
    throw new Error(`Not a number: ${JSON.stringify(raw)}`)
  },
}
/** What a library threw at us. Only in failures. */
export const cause: Field<unknown> = { read: raw => raw }

/**
 * Who made what, for the whole process. `kovo serve` loads this file twice, natively and inside the SSR bundle, and one copy
 * decides on events that the other made. So a family is known by its name and not by its object. The marks are kept here and
 * never on the state or event, where a copy or an object written by hand could carry them along.
 */
interface Brands {
  /** The makers of a family (`Lab`, `On`), and its tag. */
  readonly makers: WeakMap<object, string>
  /** Every state and event, and the tag of the family that made it. */
  readonly instances: WeakMap<object, string>
}
const BRANDS = Symbol.for('kovo.interlockBrands')
const brands = ((globalThis as Record<symbol, Brands | undefined>)[BRANDS] ??= {
  makers: new WeakMap(),
  instances: new WeakMap(),
})

/**
 * Every state and event is one of these. The protected field exists only as a type and makes it impossible to write one by hand:
 * an object literal or a changed copy (`{ ...state, pass: 9 }`) has the wrong type, and `madeBy` also catches one that was forced
 * through with a cast.
 */
class Made {
  declare protected readonly made: never
  constructor(
    tag: string,
    kind: string,
    shape: Readonly<Record<string, Field<unknown>>>,
    data: object,
  ) {
    Object.assign(
      this,
      { kind },
      Object.fromEntries(
        Object.entries(shape).map(([name, f]) => [name, f.read(Reflect.get(data, name))]),
      ),
    )
    Object.freeze(this)
    brands.instances.set(this, tag)
  }
  static madeBy(all: object, x: unknown): boolean {
    const tag = brands.makers.get(all)
    return (
      tag !== undefined && typeof x === 'object' && x !== null && brands.instances.get(x) === tag
    )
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

/** The families of this copy of the file. Another copy names the same ones again. */
const declared = new Set<string>()
const family =
  (role: 'states' | 'events' | 'failures') =>
  <const D extends Readonly<Record<string, Shape>>>(name: string, defs: D): Makers<D> => {
    const tag = `${role}:${name}`
    if (name.trim() === '') throw new Error(`These ${role} need a name`)
    if (declared.has(tag)) throw new Error(`Two families have the same name: ${tag}`)
    declared.add(tag)
    const all: object = Object.freeze(
      Object.fromEntries(
        Object.entries(defs).map(([kind, shape]) => [
          kind,
          (data: object = {}) => new Made(tag, kind, shape, data),
        ]),
      ),
    )
    brands.makers.set(all, tag)
    return all as Makers<D>
  }
/**
 * Names every state once, with its data. `Lab.Stopping({ … })` is the only way to make one. `name` is the path of the file and
 * the constant, such as `runtime.lab.Lab`: no other family has it, and every copy of the code gives the same one.
 */
export const states = family('states')
/** Names everything that can happen, in the same way. */
export const events = family('events')
/** Names every way a tool can fail that we expect. Anything else a tool throws is a bug. */
export const failures = family('failures')

export const ignore = 'ignore'
type Cell<S, E, No> = typeof ignore | No | ((state: S, event: E) => S | typeof ignore | No)
type Answers<A, S, E extends Kind, No> = {
  readonly [B in E['kind']]:
    | typeof ignore
    | No
    | ((state: A, event: Extract<E, { kind: B }>) => S | typeof ignore | No)
}
type Restarted<A, S> = typeof ignore | ((state: A) => S)
export type Rules<S extends Kind, E extends Kind, No extends string> = {
  readonly [A in S['kind']]: {
    /** The server stopped while this was the stored state. */
    readonly restarted: Restarted<Extract<S, { kind: A }>, S>
    readonly on: Answers<Extract<S, { kind: A }>, S, E, No>
  }
}

export const nothing = 'nothing'
/** Outside work of a state, made by `jobOf` only. Its outcome is not an event, so nobody can send it. */
export interface Job<A, S, Tools> {
  /** What the outcome makes of the state as it is when the work ends. */
  readonly go: (id: string, state: A, tools: Tools, stop: AbortSignal) => Promise<(now: A) => S>
  /** The work, or what its outcome did, threw: a bug of ours. */
  readonly crashed: (now: A, error: unknown) => S
}
/**
 * The work goes on while the state keeps its kind, and stops when the kind changes. So `done` and `failed` get the state as
 * it is when the work ends. `failed` gets exactly the failures that `run` can return.
 */
export const jobOf =
  <A, S extends Kind, Tools>() =>
  <V, F extends Kind>(w: {
    readonly run: (id: string, state: A, tools: Tools, stop: AbortSignal) => Promise<Result<V, F>>
    readonly done: (now: A, value: V) => S
    readonly failed: (now: A, failure: F) => S
    readonly crashed: (now: A, error: unknown) => S
  }): Job<A, S, Tools> => ({
    go: async (id, state, tools, stop) => {
      const end = await w.run(id, state, tools, stop)
      return now => (end.ok ? w.done(now, end.value) : w.failed(now, end.error))
    },
    crashed: w.crashed,
  })
/** The rules of states that live in memory. No restart finds them again; each kind names its work instead. */
export type LiveRules<S extends Kind, E extends Kind, No extends string, Tools> = {
  readonly [A in S['kind']]: {
    readonly work: typeof nothing | Job<Extract<S, { kind: A }>, S, Tools>
    readonly on: Answers<Extract<S, { kind: A }>, S, E, No>
  }
}

export type Step<S, No> = { readonly to: S } | { readonly no: No } | typeof ignore
interface Decides<S extends Kind, E extends Kind, No extends string> {
  /** Pure: the next state, `ignore`, or the reason to refuse. */
  readonly decide: (now: S, event: E) => Step<S, No>
}
export interface Machine<S extends Kind, E extends Kind, No extends string> extends Decides<
  S,
  E,
  No
> {
  /** Reads a stored state; throws when it is no state of today. */
  readonly read: (raw: unknown) => S
  readonly restarted: (now: S) => Step<S, No>
}
export interface LiveMachine<
  S extends Kind,
  E extends Kind,
  No extends string,
  Tools,
> extends Decides<S, E, No> {
  readonly workOf: (now: S) => typeof nothing | Job<S, S, Tools>
}
/** What every owner does with a step: `put` stores the next state, or throws and nothing has changed. */
export const take = <S extends Kind, No extends string>(
  from: S,
  step: Step<S, No>,
  put: (to: S) => void,
): Result<S, No> => {
  if (step === ignore) return ok(from)
  if ('no' in step) return err(step.no)
  put(step.to)
  return ok(step.to)
}

/**
 * The rules of one kind, for a state of that kind. TypeScript cannot say that `rules[now.kind]` takes `now`: it sees a union of
 * functions, each for another kind. `Rules` and `LiveRules` have checked every one of them where the rules were written.
 */
const rulesOf = <Part>(rules: object, now: Kind): Part => Reflect.get(rules, now.kind) as Part
/** Calls the maker of the stored kind, which reads every field again. */
const readState = <M extends object>(all: M, raw: unknown): AnyOf<M> => {
  const kind: unknown = typeof raw === 'object' && raw !== null ? Reflect.get(raw, 'kind') : null
  if (typeof kind !== 'string' || !Object.hasOwn(all, kind))
    throw new Error(`Not a known state: ${JSON.stringify(raw)}`)
  return (Reflect.get(all, kind) as (data: unknown) => AnyOf<M>)(raw)
}
const stepIn =
  <M extends AnyMakers, No extends string>(all: M) =>
  (next: AnyOf<M> | typeof ignore | No): Step<AnyOf<M>, No> => {
    if (typeof next === 'string') return next === ignore ? ignore : { no: next }
    if (!Made.madeBy(all, next)) throw new Error('A rule returned no state of this machine')
    return { to: next }
  }
const decideBy =
  <M extends AnyMakers, N extends AnyMakers, No extends string>(all: M, on: N, rules: object) =>
  (now: AnyOf<M>, event: AnyOf<N>): Step<AnyOf<M>, No> => {
    if (!Made.madeBy(on, event)) throw new Error('Not an event of this machine')
    const { on: cells } = rulesOf<{
      readonly on: Readonly<Record<string, Cell<AnyOf<M>, AnyOf<N>, No>>>
    }>(rules, now)
    const cell = cells[(event as Kind).kind]!
    return stepIn<M, No>(all)(typeof cell === 'function' ? cell(now, event) : cell)
  }
export const machine = <M extends AnyMakers, N extends AnyMakers, No extends string>(
  all: M,
  on: N,
  rules: Rules<AnyOf<M>, AnyOf<N>, No>,
): Machine<AnyOf<M>, AnyOf<N>, No> => ({
  read: raw => readState(all, raw),
  decide: decideBy<M, N, No>(all, on, rules),
  restarted: now => {
    const { restarted } = rulesOf<{ readonly restarted: Restarted<AnyOf<M>, AnyOf<M>> }>(rules, now)
    return stepIn<M, No>(all)(restarted === ignore ? ignore : restarted(now))
  },
})
export const liveMachine = <
  M extends AnyMakers,
  N extends AnyMakers,
  No extends string,
  Tools extends object,
>(
  all: M,
  on: N,
  rules: LiveRules<AnyOf<M>, AnyOf<N>, No, Tools>,
): LiveMachine<AnyOf<M>, AnyOf<N>, No, Tools> => ({
  decide: decideBy<M, N, No>(all, on, rules),
  workOf: now =>
    rulesOf<{ readonly work: typeof nothing | Job<AnyOf<M>, AnyOf<M>, Tools> }>(rules, now).work,
})
