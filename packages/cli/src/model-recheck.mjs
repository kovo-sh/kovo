// `kovo setup` looks again at a key that its provider has refused, before it asks the user for another one: they can have repaired it
// there, or the fault was the provider's. The server makes one test call with the key it has, and notes what that says of the key.
// `kovo status`, `kovo wait` and `kovo doctor` only name what is noted.
import { canTestModel, recheckModelCredit, testSavedModel } from './model-credit.mjs'
import { asSaved, faultOfModel } from './model-in-use.mjs'
import { keyReceived } from './model-key-state.mjs'
import { changesPlace, keyName, recordedPlace } from './model-providers.mjs'
import { hasSavedKey, keyStanding, savedBySignIn } from './setup-kept-key.mjs'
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
 * @returns {Promise<{ state: import('./setup-state.mjs').SetupState, warnings: { code: string, message: string }[], opensKeyStep: boolean }>}
 *   `warnings`: that the call did not say whether a refused key works now (no answer, or no money left), so nobody is asked for another
 *   one; `opensKeyStep`: whatever the call said of the refused key, another one counts: that of a sign-in which ended meanwhile, or the one
 *   setup was asking for already because the user has left for another provider
 */
export async function recheckModel(ctx, home, state, flags, deps) {
  const refused = await refusedModel(ctx, home, state, flags, deps)
  if (refused === null) return { state: (await recheckModelCredit(ctx, home, state, deps)).state, warnings: [], opensKeyStep: false }
  const { model, fault } = refused
  const connection = localConnection(ctx, home)
  // From before the call, which can note something else of the key than that it was refused.
  const isAskedForOther = changesPlace(state) && (await keyStanding(ctx, connection, state, deps)).kind === 'open'
  const { state: after, check } = await testSavedModel(ctx, home, asSaved(model), deps)
  const isSignedIn = await savedBySignIn(ctx, home, after, deps, 'save')
  if (check.kind !== 'still_low') {
    // A link or a line for another key, from when this one was refused, has no one to wait for, unless it was used during the call.
    if (!isSignedIn && !keyReceived(home) && !changesPlace(after)) deps.stopSignInListener(home)
    return { state: after, warnings: [], opensKeyStep: isSignedIn }
  }
  const unsaid = { state: after, warnings: [], opensKeyStep: isSignedIn || isAskedForOther }
  if (unsaid.opensKeyStep) return unsaid
  const now = (await faultOfModel(ctx, connection, model.id, deps))?.fault
  // The server notes when a key was refused: another time is that of this call.
  if (now?.state === 'unreadable' || (now?.state === 'rejected' && now.at !== fault.at)) return unsaid
  const key = keyName(recordedPlace(after.steps.model_key.details))
  const message = `The ${key} was refused before, and Kovo could not check whether it works again: ${check.reason}`
  return { ...unsaid, warnings: [{ code: 'model_key_not_checked', message }] }
}
