// @ts-check
// Which of the AI models in the Kovo server is used. A new key takes the place of the one before, whose model is switched off: whoever
// deletes that key at its provider would leave Kovo with a dead one. After a change of provider only the new model is used: Kovo's
// server would else go on to the next one that is switched on, at a provider the user no longer wants. The others stay there with their
// keys, switched off, so going back needs no key.
import { redactText } from './fix-prompt.mjs'
import {
  keyName, OPENROUTER_PLACE, placeInUse, placeOfModel, placeRecord, providerAt, recordedPlace, samePlace,
} from './model-providers.mjs'
import { isOwn, lostLimit, profileBefore, setupModels } from './model-region.mjs'
import { rpcCall } from './rpc.mjs'
import { completed, failed, localConnection, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {{ id: string, providerId: string, name: string, endpoint: string, model: string, region: string, retention?: string,
 *   providerRouting?: Record<string, unknown> | null, enabled: boolean, updatedAt: number, priority: number, contextWindow: number, maxTokens: number, thinkingLevel: string, roleAffinity: string }} SavedModel
 * @typedef {{ listSavedModels: typeof listSavedModels, enableModel: typeof enableModel, moveModel: typeof moveModel }} ModelPorts
 */

/** The model profiles the server has, each with its key. @param {object} ctx @param {any} conn @returns {Promise<unknown>} */
export const listSavedModels = (ctx, conn) => rpcCall(ctx, conn, 'listModels', undefined)

/** @param {object} ctx @param {any} conn @param {string} profileId @param {boolean} enabled @returns {Promise<unknown>} */
export const enableModel = (ctx, conn, profileId, enabled) => rpcCall(ctx, conn, 'toggleModelProfile', { profileId, enabled })

/**
 * Switch `saved` on in another region, with the key it has. The server makes a test call there first; it knows the price.
 * @param {object} ctx @param {any} conn @param {SavedModel} saved @param {ModelPlace['region']} region @returns {Promise<unknown>}
 */
export function moveModel(ctx, conn, saved, region) {
  const { id, providerId, name, model, priority, contextWindow, maxTokens, thinkingLevel, roleAffinity } = saved
  const kept = { id, providerId, name, model, priority, contextWindow, maxTokens, thinkingLevel, roleAffinity }
  return rpcCall(ctx, conn, 'saveModel', { ...kept, region, enabled: true })
}

/** @param {any} ctx @param {string} home @param {Pick<ModelPorts, 'listSavedModels'>} deps @returns {Promise<SavedModel[]>} */
export async function savedModels(ctx, home, deps) {
  const models = await deps.listSavedModels(ctx, localConnection(ctx, home))
  return Array.isArray(models) ? models.filter(model => typeof model?.id === 'string') : []
}

/**
 * Go over to a model the server has at `place` already; null: it has none, so a key is needed. It stays in its region, unless the user asks
 * for another one.
 * @param {any} ctx @param {string} home @param {ModelPlace} place @param {unknown} earlier what `profileBefore` says
 * @param {ModelPorts} deps @param {(text: string) => void} say
 */
export async function switchToSaved(ctx, home, place, earlier, deps, say) {
  const models = await savedModels(ctx, home, deps)
  const there = models.filter(model => placeOfModel(model)?.provider === place.provider)
  // First the one that setup adds, and of those one that needs no new test call.
  // One that is switched on comes before the one whose place it took; of two that are off, the server names the one used last first.
  const own = there.filter(isOwn).sort((a, b) => Number(b.enabled) - Number(a.enabled))
  const inRegion = (/** @type {SavedModel} */ model) => !place.isAsked || placeOfModel(model)?.region === place.region
  const saved = own.find(inRegion) ?? own[0] ?? there.find(inRegion) ?? there[0]
  if (saved === undefined) return null
  const lost = lostLimit(models, place, earlier)
  if (lost !== null) say(lost)
  const conn = localConnection(ctx, home)
  try {
    if (!inRegion(saved)) await deps.moveModel(ctx, conn, saved, place.region)
    else if (!saved.enabled) await deps.enableModel(ctx, conn, saved.id, true)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    const { name } = providerAt(place)
    return failed(`Kovo could not go over to ${name}: ${redactText(error.message)} Nothing was changed.`, [
      remediation('Try again', kovoCommand(['setup', '--json', '--model-provider', place.provider])),
      remediation('Go on with the AI model of before', STEP_COMMAND_RESUME),
    ])
  }
  return completed({
    ...{ source: 'saved_before', profileId: saved.id, profileName: saved.name, model: saved.model },
    ...{ credit: { kind: 'ok', balanceUsd: null }, ...placeRecord(place.isAsked ? place : (placeOfModel(saved) ?? place)) },
  })
}

/**
 * After the key step has saved or found the model of `details`: when that was a change of provider, or the first one and the user asked
 * for it, switch every other model off and say so. A new key for the provider in use, which can be the one before a reinstall or a
 * reset that kept Kovo's data, switches off only the model that setup had added for a key before: the user may have added the others.
 * @param {any} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} before the state the step began with
 * @param {Record<string, unknown>} details @param {boolean} isAsked the user asked for the region: else another one than setup has noted is
 *   from the dashboard, and no change of theirs now
 * @param {ModelPorts} deps @param {(text: string) => void} say
 */
export async function useOnly(ctx, home, before, details, isAsked, deps, say) {
  const now = recordedPlace(details)
  const last = placeInUse(before)
  // Without a wish, a first key is of OpenRouter.
  const isSame = last === null
    ? before.modelProvider === undefined && samePlace(OPENROUTER_PLACE, now)
    : last.provider === now.provider && (!isAsked || last.region === now.region)
  // Without a new key nothing took the place of another.
  if (isSame && details.source === 'saved_before') return
  const { name } = providerAt(now)
  if (last !== null && !isSame) say(`Kovo uses ${name}${now.region === 'us' ? ' in the United States' : ''} now.`)
  /** @type {string[]} */
  const off = []
  try {
    const others = (await savedModels(ctx, home, deps)).filter(({ id, enabled }) => enabled && id !== details.profileId)
    const replaced = setupModels(others, profileBefore(before)).filter(model => placeOfModel(model)?.provider === now.provider)
    for (const { id, name: other } of isSame ? replaced : others) {
      await deps.enableModel(ctx, localConnection(ctx, home), id, false)
      off.push(`"${other}"`)
    }
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    say(`Kovo could not switch off every other AI model, so it may still use one: ${redactText(error.message)} ` +
      'You can switch them off in the dashboard, under Settings, Models.')
  }
  if (off.length === 0) return
  if (isSame) say(`The new ${keyName(now)} takes the place of the one before.`)
  const [stay, are] = off.length === 1 ? ['stays', 'it'] : ['stay', 'them']
  say(`${off.join(', ')} ${stay} in Kovo with the key, switched off. ` +
    `You can switch ${are} on again in the dashboard, under Settings, Models.`)
}

/**
 * Why the scan of `conn` got no answers from its AI model, in the provider's own meaning: no money left, or a key it no longer takes; or
 * that the server has lost the key.
 * The server forgets that with the next call that works. '': nothing is wrong, or the server does not say.
 * @param {any} ctx @param {any} conn @returns {Promise<string>}
 */
export async function refusedCalls(ctx, conn) {
  let models
  let providers
  try {
    [models, providers] = await Promise.all([rpcCall(ctx, conn, 'listModels', undefined), rpcCall(ctx, conn, 'listProviders', undefined)])
  } catch (error) {
    // The scan is over either way, and its results do not wait for this: a server of another version may not know the question.
    if (error instanceof CliError) return ''
    throw error
  }
  if (!Array.isArray(models) || !Array.isArray(providers)) return ''
  const used = new Set(models.filter(model => model?.enabled === true).map(model => model.providerId))
  return providers
    .filter(({ id, keyHealth }) => used.has(id) && typeof keyHealth?.error === 'string')
    .map(({ name, keyHealth }) => {
      const why = redactText(keyHealth.error)
      const did = keyHealth.state === 'unreadable' ? '' : " refused Kovo's last call to the AI model"
      return `${redactText(name)}${did}: ${why}`
    })
    .join(' ')
}
