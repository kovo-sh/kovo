/**
 * What a race twin's re-run of script code starts without (`layer: verify`). The host runs a raced script, or its
 * `setup` thunk, once per twin (`prove-twin-race.ts`), and each run signs in, creates its objects and binds its params
 * anew. A twin's external sign-in (`anon.loginAs({ label, steps })`) lives on that twin's own fork, and a param read
 * off a setup response (a fresh UUID) names that fork's own object, so neither outlives the run that made it:
 *
 *   - {@link scriptRunMarkOf} notes the external sign-ins and settlement params standing before the re-run code;
 *   - {@link rewindScriptRun} drops what was added since, so the same label signs in again and the same param key binds
 *     the new object's id. The dropped sign-in's id is a tombstone: no later hop rides a session of another fork. The
 *     run's own `afterEach` cleanups go too ({@link dropRunCleanups}): the fork they would restore is gone with it.
 *
 * The n-th sign-in of a label is ONE sign-in: `loginAs` refuses a re-run whose flow differs from the first
 * ({@link SignInFlows}), so two twins never race as two different accounts under one persona id. Recorded exchanges are never touched.
 */
import type { CodingProvePersonaInfo, ProveHostCore } from './prove-host-core.ts'
import { roundExternalSignInsOf, slotAfterRelease } from './prove-host-persona-sessions.ts'
import type { RoundState } from './prove-round-state.ts'

/** Live counter: one external sign-in was dropped so the next race twin signs in on its own state. */
const SIGN_IN_REWOUND_COUNTER = 'coding_prove.race_twin.sign_in_rewound'

type SignInCore = Pick<ProveHostCore, 'hostPersonaSessions' | 'personaMap' | 'onCounter'>

/** A script's `afterEach` cleanup in `RoundState.deferred`; every untagged entry there is the host's own teardown. */
type ScriptCleanup = (() => unknown) & { readonly scriptCleanup: true }

/** Tag `run` as a script cleanup, so a race twin's re-run can tell it from host teardown. */
export const scriptCleanupOf = (run: () => unknown): ScriptCleanup =>
  Object.assign(run, { scriptCleanup: true as const })

const isScriptCleanup = (fn: () => unknown): fn is ScriptCleanup => 'scriptCleanup' in fn

/** The external sign-ins, settlement params and script cleanups of a round at one point of its script. */
export interface ScriptRunMark {
  readonly signIns: ReadonlySet<string>
  readonly params: ReadonlyMap<string, unknown>
  readonly cleanups: ReadonlySet<() => unknown>
}

export const scriptRunMarkOf = (
  { hostPersonaSessions }: Pick<SignInCore, 'hostPersonaSessions'>,
  state: RoundState,
): ScriptRunMark => ({
  signIns: roundExternalSignInsOf(hostPersonaSessions, state),
  params: new Map(state.bindings.params),
  cleanups: new Set(state.deferred),
})

/** Run `run` and note in `added` every external sign-in it made, also when it throws. */
export async function signInsAddedBy<T>(
  { hostPersonaSessions }: Pick<SignInCore, 'hostPersonaSessions'>,
  state: RoundState,
  added: Set<string>,
  run: () => Promise<T>,
): Promise<T> {
  const before = roundExternalSignInsOf(hostPersonaSessions, state)
  try {
    return await run()
  } finally {
    for (const id of roundExternalSignInsOf(hostPersonaSessions, state))
      if (!before.has(id)) added.add(id)
  }
}

/**
 * Drop every script cleanup registered since `mark`. Host teardown (jars, mint registries, sockets) always stays: it
 * belongs to the round, not to one run of its script.
 */
export function dropRunCleanups(
  { deferred }: Pick<RoundState, 'deferred'>,
  mark: Pick<ScriptRunMark, 'cleanups'>,
): void {
  const kept = deferred.filter(fn => !isScriptCleanup(fn) || mark.cleanups.has(fn))
  deferred.splice(0, deferred.length, ...kept)
}

/** Drop every external sign-in, settlement param and script cleanup the round added since `mark`. */
export function rewindScriptRun(core: SignInCore, state: RoundState, mark: ScriptRunMark): void {
  const { hostPersonaSessions: sessions, personaMap } = core
  for (const id of roundExternalSignInsOf(sessions, state)) {
    if (mark.signIns.has(id)) continue
    if (!(personaMap instanceof Map)) throw new Error('the run persona registry is not open')
    const after = slotAfterRelease(sessions.get(id)!)
    if (after === undefined) sessions.delete(id)
    else sessions.set(id, after)
    ;(personaMap as Map<string, CodingProvePersonaInfo>).delete(id)
    core.onCounter?.(SIGN_IN_REWOUND_COUNTER)
  }
  const { params } = state.bindings
  params.clear()
  for (const [key, value] of mark.params) params.set(key, value)
  dropRunCleanups(state, mark)
}

/** The n-th sign-in of a label in one script run -> the flow its first completed sign-in of the round ran, as text. */
export type SignInFlows = Map<string, string>

/** Whether `flow` is the one sign-in `key` names in this round (the first completed one defines it). */
export function sameSignInFlow(flows: SignInFlows, key: string, flow: unknown): boolean {
  const text = JSON.stringify(flow)
  const first = flows.get(key)
  if (first === undefined) flows.set(key, text)
  return first === undefined || first === text
}
