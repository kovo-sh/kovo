// `kovo setup` looks again at a key that its provider has refused, before it asks the user for another one: they can have repaired it
// there, or the fault was the provider's. The server makes one test call with the key it has, and notes what that says of the key.
// `kovo status`, `kovo wait` and `kovo doctor` only name what is noted.
import { canTestModel, recheckModelCredit, testSavedModel } from './model-credit.mjs'
import { asSaved, faultOfModel } from './model-in-use.mjs'
import { keyReceived } from './model-key-state.mjs'
import { changesPlace, keyName, recordedPlace } from './model-providers.mjs'
import { hasSavedKey } from './setup-kept-key.mjs'
import { localConnection } from './setup-recovery.mjs'

/** With one of these the user asks for another key, so it does not matter whether the saved one works. */
const OTHER_KEY_FLAGS = Object.freeze(['model-key', 'found-key', 'model-provider', 'model-region'])

/** The model that setup has saved, when its key is refused and nothing newer takes its place; else null. */
async function refusedModel(ctx, home, state, flags, deps) {
  if (!canTestModel(state) || keyReceived(home) || OTHER_KEY_FLAGS.some(flag => flags[flag])) return null
  const found = await faultOfModel(ctx, localConnection(ctx, home), state.steps.model_key.details.profileId, deps)
  if (found?.fault.state !== 'rejected' || (await hasSavedKey(ctx, home, deps, 'save'))) return null
  return found
}

/**
 * Test the saved model when it has too little credit or its key was refused: one call for both.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @returns {Promise<{ state: import('./setup-state.mjs').SetupState, warnings: { code: string, message: string }[], isSignedIn: boolean }>}
 *   `warnings`: that the call did not say whether a refused key works now (no answer, or no money left), so nobody is asked for another
 *   one; `isSignedIn`: the refused key works again, and during the call the user has signed in for another one, which counts
 */
export async function recheckModel(ctx, home, state, flags, deps) {
  const refused = await refusedModel(ctx, home, state, flags, deps)
  if (refused === null) return { state: (await recheckModelCredit(ctx, home, state, deps)).state, warnings: [], isSignedIn: false }
  const { model, fault } = refused
  const { state: after, check } = await testSavedModel(ctx, home, asSaved(model), deps)
  if (check.kind !== 'still_low') {
    const isSignedIn = await hasSavedKey(ctx, home, deps, 'save')
    // A link or a line for another key, from when this one was refused, has no one to wait for, unless it was used during the call.
    if (!isSignedIn && !keyReceived(home) && !changesPlace(after)) deps.stopSignInListener(home)
    return { state: after, warnings: [], isSignedIn }
  }
  const asks = { state: after, warnings: [], isSignedIn: false }
  // The user has left for another provider, whose key is still to come: without a key that works, setup goes on asking for it.
  if (changesPlace(after)) return asks
  const now = (await faultOfModel(ctx, localConnection(ctx, home), model.id, deps))?.fault
  // The server notes when a key was refused: another time is that of this call.
  if (now?.state === 'unreadable' || (now?.state === 'rejected' && now.at !== fault.at)) return asks
  const key = keyName(recordedPlace(after.steps.model_key.details))
  const message = `The ${key} was refused before, and Kovo could not check whether it works again: ${check.reason}`
  return { ...asks, warnings: [{ code: 'model_key_not_checked', message }] }
}
