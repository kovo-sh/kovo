/**
 * What one sub-worker can be, what can happen to it, and what follows. `SwarmWorkerPool` keeps the state.
 *
 * A proof round (`kovo-run --prove`, no dry run) ends with the coverage fact a stop is usually based on, so a stop asked
 * while one runs waits for the last of them, and never past the run's deadline as it was when the stop was asked. Without a
 * deadline the round's own timeout bounds the wait. The run's own end cancels the worker at once, through its signal.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { ok } from '../../core/fx/result.ts'
import {
  type AnyOf,
  events,
  ignore,
  jobOf,
  live,
  liveMachine,
  nothing,
  number,
  oneOf,
  states,
  words,
} from '../../interlock/machine.ts'
import type { WorkerStopRequest } from './worker-stop-cause.ts'

/** When a stop aborted the worker; the text is the counter of a stop that met a proof round. */
export const Landed = words({
  at_once: '',
  deadline_reached_before: 'worker.stop_grace_no_wall_budget',
  round_settled: 'worker.stop_grace_round_settled',
  deadline_expired: 'worker.stop_grace_deadline_expired',
})
/** How long a stop may wait for a proof round. */
type Patience =
  | { readonly kind: 'until_the_round_ends' }
  | { readonly kind: 'at_most'; readonly ms: number }

const request = live<WorkerStopRequest>('why')
const patience = live<Patience>('kind')

export const Life = states('engine.coding-swarm.worker-life.Life', {
  /** Not launched, or its run is over. */
  Unknown: {},
  /** `rounds`: its proof rounds in flight. */
  Running: { rounds: number },
  /** A stop was asked, and waits for the rounds. */
  StopWaits: { rounds: number, request, patience },
  /** Its session ended by itself while a stop waited: nothing is left to abort. */
  Spared: { request },
  /** Its signal is aborted, and it winds down. */
  Stopping: { request, landed: oneOf(Landed) },
  /** It settled, or the drain gave it up. */
  Over: {},
})
export type Life = AnyOf<typeof Life>
type In<K extends Life['kind']> = Extract<Life, { kind: K }>

export const On = events('engine.coding-swarm.worker-life.On', {
  Launched: {},
  RoundStarted: {},
  RoundEnded: {},
  Stop: { request, patience },
  SessionEnded: {},
  Ended: {},
  RunOver: {},
})
export type On = AnyOf<typeof On>
type Stop = Extract<On, { kind: 'Stop' }>

const land = (request: WorkerStopRequest, landed: Exclude<keyof typeof Landed, 'say'>) =>
  Life.Stopping({ request, landed })

const deadline = jobOf<In<'StopWaits'>, Life, { readonly runtime: HostRuntime }>()({
  run: async (_, { patience }, { runtime }, stop) => {
    const { promise, resolve } = Promise.withResolvers<void>()
    const timer = patience.kind === 'at_most' ? runtime.schedule(patience.ms, resolve, 'ref') : null
    stop.addEventListener('abort', () => (timer?.dispose(), resolve()), { once: true })
    return ok(await promise)
  },
  done: ({ request }) => land(request, 'deadline_expired'),
  failed: now => now,
  crashed: ({ request }) => land(request, 'deadline_expired'),
})

const quiet = {
  Launched: ignore,
  RoundStarted: ignore,
  RoundEnded: ignore,
  Stop: 'not_running',
  SessionEnded: ignore,
  Ended: ignore,
  RunOver: () => Life.Unknown(),
} as const
const active = { ...quiet, Stop: 'already_stopping', Ended: () => Life.Over() } as const

export const lifeMachine = liveMachine<
  typeof Life,
  typeof On,
  'not_running' | 'already_stopping',
  { readonly runtime: HostRuntime }
>(Life, On, {
  Unknown: {
    work: nothing,
    on: { ...quiet, Launched: () => Life.Running({ rounds: 0 }), Ended: 'not_running' },
  },
  Running: {
    work: nothing,
    on: {
      ...active,
      RoundStarted: s => Life.Running({ rounds: s.rounds + 1 }),
      RoundEnded: s => Life.Running({ rounds: s.rounds - 1 }),
      Stop: ({ rounds }, { request, patience }: Stop) => {
        if (rounds === 0) return land(request, 'at_once')
        if (patience.kind === 'at_most' && patience.ms <= 0)
          return land(request, 'deadline_reached_before')
        return Life.StopWaits({ rounds, request, patience })
      },
    },
  },
  StopWaits: {
    work: deadline,
    on: {
      ...active,
      RoundStarted: s => Life.StopWaits({ ...s, rounds: s.rounds + 1 }),
      RoundEnded: s =>
        s.rounds === 1
          ? land(s.request, 'round_settled')
          : Life.StopWaits({ ...s, rounds: s.rounds - 1 }),
      SessionEnded: ({ request }) => Life.Spared({ request }),
    },
  },
  Spared: { work: nothing, on: active },
  Stopping: { work: nothing, on: active },
  Over: { work: nothing, on: quiet },
})

/** It holds its slot, and the main session waits for its report. */
export const isActive = (s: Life): boolean => s.kind !== 'Unknown' && s.kind !== 'Over'

/** The first stop asked of it alone, while it has not settled. */
export const stopAskedOf = (s: Life): WorkerStopRequest | null =>
  'request' in s ? s.request : null
