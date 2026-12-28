// The model key after a reinstall. A plain uninstall keeps the data of the Kovo server, and the OpenRouter key is in it, so setup
// asks the server that runs on that data before it asks the user. The server never gives the key itself back.
import { existsSync } from 'node:fs'
import { OPENROUTER_DEFAULT_PROFILE } from './openrouter-auth.mjs'
import { pendingKeyFile } from './openrouter-signin.mjs'
import { rpcCall } from './rpc.mjs'
import { completed, localConnection } from './setup-recovery.mjs'

/** The model profiles the server has, each with its key. @param {object} ctx @param {object} conn @returns {Promise<unknown>} */
export const listSavedModels = (ctx, conn) => rpcCall(ctx, conn, 'listModels', undefined)

/**
 * Should setup look for the kept key first? Not when this call gives another key, or a browser sign-in already brought one.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {Record<string, unknown>} flags
 */
export const mayUseKeptKey = (home, state, flags) =>
  state.keptKey !== undefined && !flags['key-stdin'] && !flags['model-key'] && !existsSync(pendingKeyFile(home))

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
