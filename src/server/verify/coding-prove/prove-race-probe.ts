/**
 * Race probes of a plain `kovo.prove({ setup, probe })` (`layer: verify`): a probe thunk that calls `kovo.sync([...])` is
 * a race, never one attributed request. The host learns that only when the thunk runs, so:
 *
 *   - {@link watchRaceProbe} runs the call's differential; a `kovo.sync` reached inside its `probe` phase
 *     ({@link divertRaceProbe}) is refused BEFORE any arm is prepared or sent and marks the call as a race;
 *   - `kovo.prove` then hands the same thunks to the host twin custody (`prove-twin-race.ts`): the burst twin and its
 *     serial twin, each on the fresh state its own `setup` run created, bracketed by the owner readbacks the script
 *     marked, else by the host's own ({@link hostRaceBracket}): a `GET` of the race arm's own target as its own sender,
 *     sent once the first arm is known and before it reaches the wire, then after every arm completed.
 *
 * Choreography only: the untouched race kernels judge the recorded twins.
 */
import { AsyncLocalStorage } from 'node:async_hooks'
import type { RaceFirstArm } from './prove-actor-surface.ts'
import { inDiffProbePhase } from './prove-diff.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const RACE_PROBE_USAGE =
  'await kovo.prove({ setup: async () => (await (await owner.fetch(createUrl, init)).json()).id, ' +
  'probe: id => kovo.sync([() => owner.fetch(opUrl, init), () => owner.fetch(opUrl, init)]) })'

export const raceProbeMisuse = (problem: string): ProveSandboxApiMisuseError =>
  new ProveSandboxApiMisuseError(`kovo.prove race probe: ${problem}`, RACE_PROBE_USAGE)

interface RaceWatch {
  diverted: boolean
}
const raceWatchStore = new AsyncLocalStorage<RaceWatch>()

/** What a watched differential was: its own result, or a race the host has yet to run as twins. */
export type WatchedProbe<T> =
  | { readonly kind: 'settled'; readonly value: T }
  | { readonly kind: 'race' }

/** Run one `kovo.prove` differential; a `kovo.sync` in its probe phase turns the call into a `race` (nothing sent). */
export async function watchRaceProbe<T>(body: () => Promise<T>): Promise<WatchedProbe<T>> {
  const watch: RaceWatch = { diverted: false }
  try {
    const value = await raceWatchStore.run(watch, body)
    // A script that swallowed the diversion still raced: its probe thunk is re-run as twins, never read as settled.
    return watch.diverted ? { kind: 'race' } : { kind: 'settled', value }
  } catch (err) {
    if (watch.diverted) return { kind: 'race' }
    throw err
  }
}

/** The `kovo.sync` seam: inside a watched probe phase the barrier is diverted to the host's twins (it never sends). */
export function divertRaceProbe(): void {
  const watch = raceWatchStore.getStore()
  if (watch === undefined || !inDiffProbePhase()) return
  watch.diverted = true
  throw raceProbeMisuse('the host re-runs this kovo.sync probe as a burst twin and a serial twin')
}

/** Sends one host readback: a `GET` of `url` as `persona`, recorded in the round. */
export type RaceReadPort = (persona: string, url: string) => Promise<RecordedProveExchange>

/** One twin's host readbacks around its race. */
export interface HostRaceBracket {
  /** The `before` readback hook `kovo.sync` awaits once its first arm is known and still unsent. */
  readonly firstArm: RaceFirstArm
  /** The `before` readback the hook sent (`null`: no arm of this twin ever reached `kovo.sync`). */
  readonly before: () => RecordedProveExchange | null
  /** One readback of the raced target after every arm completed. */
  readonly readAfter: (arm: RecordedProveExchange) => Promise<RecordedProveExchange>
}

export function hostRaceBracket(read: RaceReadPort): HostRaceBracket {
  let before: RecordedProveExchange | null = null
  return {
    firstArm: {
      kind: 'host_read',
      read: async arm => {
        before = await read(arm.persona, arm.req.url)
        return before.exchangeId
      },
    },
    before: () => before,
    readAfter: arm => read(arm.actorPersona, arm.rawRequestUrl),
  }
}
