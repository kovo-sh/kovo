// The model keys setup does not have to ask for (again).
// - The key the user just typed or piped is kept at once, before the server that saves it runs.
// - After a reinstall: a plain uninstall keeps the data of the Kovo server, and the OpenRouter key is in it, so setup asks the
//   server that runs on that data before it asks the user. The server never gives the key itself back.
import { OPENROUTER_DEFAULT_PROFILE } from './openrouter-auth.mjs'
import { keyReceived } from './model-key-state.mjs'
import { rpcCall } from './rpc.mjs'
import { completed, FINISH_MODEL_KEY, liveSignInUrl, localConnection, modelOutcome, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { isPassed } from './setup-state.mjs'

/** The model profiles the server has, each with its key. @param {object} ctx @param {object} conn @returns {Promise<unknown>} */
export const listSavedModels = (ctx, conn) => rpcCall(ctx, conn, 'listModels', undefined)

/**
 * Check the key this call was given (typed or piped) with OpenRouter, and keep it until the model_key step saves it. This needs
 * neither the Kovo server nor the setup lock. The key is newer than any sign-in that still waits, so that one ends.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @returns {Promise<{ kind: 'kept' } | { kind: 'not_kept', outcome: ReturnType<typeof modelOutcome>,
 *   failure: { stage: import('./openrouter-auth.mjs').SignInStage, reason: string } }>}
 */
export async function keepGivenKey(ctx, home, state, flags, deps) {
  const prepared = await deps.prepareOpenRouter(ctx, { keyStdin: true })
  if (prepared.kind !== 'prepared') {
    const command = isPassed(state.steps.model_key) ? FINISH_MODEL_KEY : STEP_COMMAND_RESUME
    const outcome = modelOutcome(prepared, liveSignInUrl(ctx, home, flags), command)
    return { kind: 'not_kept', outcome, failure: { stage: prepared.stage, reason: prepared.reason } }
  }
  // In this order: a `kovo wait` never sees the link gone and no key.
  await deps.stageModel(ctx, home, prepared)
  deps.stopSignInListener(home)
  return { kind: 'kept' }
}

/**
 * Should setup look for the kept key first? Not when this call gives another key, or a browser sign-in already brought one.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {Record<string, unknown>} flags
 */
export const mayUseKeptKey = (home, state, flags) =>
  state.keptKey !== undefined && !flags['key-stdin'] && !flags['model-key'] && !keyReceived(home)

/**
 * The key step's outcome when the server still has the key an earlier install saved; null when there was none, when it is gone
 * (the data was deleted, or the user removed the key), or {@link mayUseKeptKey} says no.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {{ listSavedModels: typeof listSavedModels }} deps
 */
export async function keptKeyOutcome(ctx, home, state, flags, deps) {
  if (!mayUseKeptKey(home, state, flags)) return null
  const models = await deps.listSavedModels(ctx, localConnection(ctx, home))
  const usable = (Array.isArray(models) ? models : []).filter(model =>
    model?.enabled === true && typeof model.id === 'string' && model.endpoint === OPENROUTER_DEFAULT_PROFILE.endpoint)
  const same = usable.find(({ id }) => id === state.keptKey?.profileId)
  if (same !== undefined) return completed(state.keptKey)
  const [other] = usable
  // Added in the dashboard since: nothing is known about its credit.
  return other === undefined ? null : completed({
    source: 'dashboard', profileId: other.id, profileName: other.name, model: other.model, credit: { kind: 'ok', balanceUsd: null },
  })
}
