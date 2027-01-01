import type { Result } from '../core/fx/result.ts'
import { type Job, type Kind, type LiveMachine, nothing, type Step, take } from './machine.ts'

export interface LiveHost<S extends Kind, Tools> {
  /** The state of an id nothing is known of. It has no data, so an id that comes back to it is forgotten. */
  readonly born: S
  /** What must change with the state, such as a file. When it throws, the state has not changed. */
  readonly together: (id: string, from: S, to: S) => void
  /** What the work of a state may use. */
  readonly tools: Tools
  /** Something threw: a bug. */
  readonly crashed: (id: string, error: unknown) => void
}
interface Work {
  readonly stop: AbortController
  readonly ended: Promise<void>
}
interface Waiter<S> {
  readonly when: (state: S) => boolean
  readonly tell: (state: S) => void
}

/**
 * Keeps states that live in memory, and runs their work. Only this function can reach the map, so nobody else can write a state.
 * The work of a kind starts with it, is told to stop when the kind changes, and has really ended before the next work starts.
 */
export function keep<S extends Kind, E extends Kind, No extends string, Tools>(
  m: LiveMachine<S, E, No, Tools>,
  host: LiveHost<S, Tools>,
) {
  const states = new Map<string, S>()
  const working = new Map<string, Work>()
  const waiting = new Map<string, Set<Waiter<S>>>()
  const read = (id: string): S => states.get(id) ?? host.born

  const change = (id: string, next: (now: S) => Step<S, No>): Result<S, No> => {
    const from = read(id)
    return take(from, next(from), to => {
      host.together(id, from, to)
      if (to.kind === host.born.kind) states.delete(id)
      else states.set(id, to)
      if (to.kind !== from.kind) begin(id, to)
      const all = waiting.get(id)
      for (const waiter of all ?? [])
        if (waiter.when(to)) {
          all?.delete(waiter)
          waiter.tell(to)
        }
      if (all?.size === 0) waiting.delete(id)
    })
  }

  /** The state has a new kind: its work follows the work of the old one. */
  const begin = (id: string, state: S): void => {
    const before = working.get(id),
      job = m.workOf(state)
    if (before === undefined && job === nothing) return
    const stop = new AbortController()
    const ended = Promise.resolve(before?.ended)
      .then(() => (job === nothing || stop.signal.aborted ? undefined : perform(id, job, stop)))
      .catch((error: unknown) => {
        host.crashed(id, error)
      })
      .then(() => {
        if (working.get(id) === work) working.delete(id)
      })
    const work: Work = { stop, ended }
    working.set(id, work)
    before?.stop.abort() // last, so whatever reacts to it finds the new state and its work
  }
  /** An outcome that comes after the state has moved on belongs to nothing. */
  const perform = async (id: string, job: Job<S, S, Tools>, stop: AbortController) => {
    const settle = (to: (now: S) => S): void => {
      if (!stop.signal.aborted) change(id, now => ({ to: to(now) }))
    }
    try {
      settle(await job.go(id, read(id), host.tools, stop.signal))
    } catch (error) {
      host.crashed(id, error)
      settle(now => job.crashed(now, error))
    }
  }

  return Object.freeze({
    read,
    /** The ids with a state of their own. */
    known: (): readonly string[] => [...states.keys()],
    /** The state after the event, or the reason why not. */
    send: (id: string, event: E): Result<S, No> => change(id, now => m.decide(now, event)),
    /** The first state that fits, from now on. */
    until: (id: string, when: (state: S) => boolean): Promise<S> => {
      const now = read(id)
      if (when(now)) return Promise.resolve(now)
      const { promise, resolve } = Promise.withResolvers<S>()
      const all = waiting.get(id) ?? new Set()
      waiting.set(id, all.add({ when, tell: resolve }))
      return promise
    },
  })
}

/** Keeps one state, of a machine whose states have no work. */
export function keepOne<S extends Kind, E extends Kind, No extends string>(
  m: LiveMachine<S, E, No, object>,
  born: S,
) {
  const crashed = (_: string, error: unknown) => {
    throw error
  }
  const all = keep(m, { born, together: () => {}, tools: {}, crashed })
  return Object.freeze({ read: () => all.read(''), send: (event: E) => all.send('', event) })
}
