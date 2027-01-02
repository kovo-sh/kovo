// @ts-check
// Which of the AI models in the Kovo server is used. A new key takes the place of the one before, whose model is switched off: whoever
// deletes that key at its provider would leave Kovo with a dead one. After a change of provider only the new model is used: Kovo's
// server would else go on to the next one that is switched on, at a provider the user no longer wants. The others stay there with their
// keys, switched off, so going back needs no key.
import { redactText } from './fix-prompt.mjs'
import {
  addressOf, isOpenRouter, keyName, placeArgs, placeInUse, placeOfModel, placeRecord, providerAt, recordedPlace, regionOf,
} from './model-providers.mjs'
import { isSamePlace, knownProfile, modelAt, modelInUse, nextRegion, replacedModels, withUsedModel } from './model-region.mjs'
import { rpcCall } from './rpc.mjs'
import { completed, failed, localConnection, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { loadSetupState, saveSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {{ id: string, providerId: string, name: string, endpoint: string, model: string, region: string, retention?: string,
 *   providerRouting?: Record<string, unknown> | null, enabled: boolean, priority: number, contextWindow: number, maxTokens: number,
 *   thinkingLevel: string, roleAffinity: string }} SavedModel
 * @typedef {{ listSavedModels: typeof listSavedModels, listSavedKeys: typeof listSavedKeys, enableModel: typeof enableModel,
 *   moveModel: typeof moveModel }} ModelPorts
 * @typedef {Pick<ModelPorts, 'listSavedModels' | 'listSavedKeys'>} KeyPorts
 * @typedef {{ providerId: string, state: 'unreadable' | 'rejected' | 'no_credit', at: number | undefined, said: string }} KeyFault what the
 *   server says of a key, as it names it: `unreadable`: the server has lost it; `at`: when the provider refused the call; `said`: the
 *   sentence for the user, never with a part of the key
 * @typedef {{ kind: 'none' } | { kind: 'some' | 'all', lost: KeyFault[], models: { id: string, isGone: boolean }[] }} LostKeys the keys in
 *   use that give no answers until there is another. `some`: another model that is switched on still works; `models`: those that do not;
 *   `isGone`: the server has lost its key
 */

/** The model profiles the server has, each with its key. @param {object} ctx @param {any} conn @returns {Promise<unknown>} */
export const listSavedModels = (ctx, conn) => rpcCall(ctx, conn, 'listModels', undefined)

/** The providers the server has, each with what it knows of its key. @param {object} ctx @param {any} conn @returns {Promise<unknown>} */
export const listSavedKeys = (ctx, conn) => rpcCall(ctx, conn, 'listProviders', undefined)

/** @param {object} ctx @param {any} conn @param {string} profileId @param {boolean} enabled @returns {Promise<unknown>} */
export const enableModel = (ctx, conn, profileId, enabled) => rpcCall(ctx, conn, 'toggleModelProfile', { profileId, enabled })

/** A model as the server has it, for a call about it: switched on, and with the key that is there. @param {SavedModel} saved */
export function asSaved({ id, providerId, name, model, priority, contextWindow, maxTokens, thinkingLevel, roleAffinity }) {
  return { id, providerId, name, model, priority, contextWindow, maxTokens, thinkingLevel, roleAffinity, enabled: true }
}

/**
 * Switch `saved` on in another region, with the key it has. The server makes a test call there first; it knows the price.
 * @param {object} ctx @param {any} conn @param {SavedModel} saved @param {string} region @returns {Promise<unknown>}
 */
export const moveModel = (ctx, conn, saved, region) => rpcCall(ctx, conn, 'saveModel', { ...asSaved(saved), region })

/** @param {any} ctx @param {string} home @param {Pick<ModelPorts, 'listSavedModels'>} deps @returns {Promise<SavedModel[]>} */
export async function savedModels(ctx, home, deps) {
  const models = await deps.listSavedModels(ctx, localConnection(ctx, home))
  return Array.isArray(models) ? models.filter(model => typeof model?.id === 'string') : []
}

/** @param {unknown} providers what {@link listSavedKeys} gives @returns {KeyFault[]} */
const faultsOf = providers => (Array.isArray(providers) ? providers : [])
  .filter(({ keyHealth }) => typeof keyHealth?.error === 'string')
  .map(({ id, name, keyHealth: { state, error, at } }) => {
    const did = state === 'unreadable' ? '' : " refused Kovo's last call to the AI model"
    return { providerId: id, state, at, said: `${redactText(name)}${did}: ${redactText(error)}` }
  })

/** The server has lost it. @param {KeyFault} fault */
const isGone = ({ state }) => state === 'unreadable'
/** Gone, or refused. That there was no money left, the provider said once: it can have changed since. @param {KeyFault} fault */
const isLost = fault => isGone(fault) || fault.state === 'rejected'

/** `ask`, or null when the server does not say: it does not answer, or one of another version does not know the question. */
export async function orNotSaid(/** @type {() => Promise<any>} */ ask) {
  try {
    return await ask()
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/** The lost keys of all models, also of those that are switched off. @param {any} ctx @param {string} home @param {ModelPorts} deps */
export const lostKeysOfAll = async (ctx, home, deps) =>
  faultsOf(await orNotSaid(() => deps.listSavedKeys(ctx, localConnection(ctx, home)))).filter(isLost)

/** Is the key of `model` one of `lost`? @param {KeyFault[]} lost @param {SavedModel} model */
export const hasLostKey = (lost, { providerId }) => lost.some(fault => fault.providerId === providerId)

/** The models that are switched on, and what is wrong with their keys. @param {any} ctx @param {any} conn @param {KeyPorts} deps */
async function keysInUse(ctx, conn, deps) {
  const [models, providers] = (await orNotSaid(() => Promise.all([deps.listSavedModels(ctx, conn), deps.listSavedKeys(ctx, conn)]))) ?? []
  /** @type {SavedModel[]} */
  const used = Array.isArray(models) ? models.filter(model => model?.enabled === true) : []
  return { used, faults: faultsOf(providers).filter(({ providerId }) => used.some(model => model.providerId === providerId)) }
}

/**
 * The model `id` and what is wrong with its key; null: it is not switched on, nothing is wrong, or the server does not say.
 * @param {any} ctx @param {any} conn @param {unknown} id @param {KeyPorts} deps
 */
export async function faultOfModel(ctx, conn, id, deps) {
  const { used, faults } = await keysInUse(ctx, conn, deps)
  const model = used.find(one => one.id === id)
  const fault = faults.find(({ providerId }) => providerId === model?.providerId)
  return model === undefined || fault === undefined ? null : { model, fault }
}

/** @param {any} ctx @param {any} conn @param {KeyPorts} deps @returns {Promise<LostKeys>} `none` also when the server does not say */
export async function lostKeys(ctx, conn, deps) {
  const { used, faults } = await keysInUse(ctx, conn, deps)
  const lost = faults.filter(isLost)
  if (lost.length === 0) return { kind: 'none' }
  const off = used.filter(model => hasLostKey(lost, model))
  const gone = lost.filter(isGone)
  const models = off.map(model => ({ id: model.id, isGone: hasLostKey(gone, model) }))
  return { kind: off.length < used.length ? 'some' : 'all', lost, models }
}

/**
 * Go over to a model the server has at `place` already; null: it has none with a key that works, so a key is needed. It runs in the
 * region that {@link nextRegion} says; where its address fixes another one, only a new key can.
 * @param {any} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {ModelPlace} place
 * @param {ModelPorts} deps @param {(text: string) => void} say
 */
export async function switchToSaved(ctx, home, state, place, deps, say) {
  const lost = await lostKeysOfAll(ctx, home, deps)
  const models = await savedModels(ctx, home, deps)
  // The one used there counts also without its key: a new one then keeps what the user has set for it.
  const known = knownProfile(state, place.provider)
  const saved = modelAt(models.filter(model => model.id === known || !hasLostKey(lost, model)), place, state)
  if (saved === undefined || hasLostKey(lost, saved)) return null
  const { region, said, lifted } = nextRegion(models, saved, place, state)
  const moves = regionOf(saved) !== region
  if (moves && addressOf(saved.endpoint)?.fixed) return null
  if (said !== null) say(said)
  const conn = localConnection(ctx, home)
  try {
    if (moves) await deps.moveModel(ctx, conn, saved, region)
    else if (!saved.enabled) await deps.enableModel(ctx, conn, saved.id, true)
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    const { name } = providerAt(place)
    const again = isOpenRouter(place) ? ['--model-provider', 'openrouter'] : placeArgs(place)
    return failed(`Kovo could not go over to ${name}: ${redactText(error.message)} Nothing was changed.`, [
      remediation('Try again', kovoCommand(['setup', '--json', ...again])),
      remediation('Go on with the AI model of before', STEP_COMMAND_RESUME),
    ])
  }
  if (lifted !== null) say(lifted)
  return completed({
    ...{ source: 'saved_before', profileId: saved.id, profileName: saved.name, model: saved.model },
    ...{ credit: { kind: 'ok', balanceUsd: null }, ...placeRecord({ provider: place.provider, region: region === 'us' ? 'us' : 'any' }) },
  })
}

/**
 * After the key step has saved or found the model of `details`: when that was a change of provider, or the first one and the user asked
 * for it, switch every other model off and say so. A new key for the provider in use, which can be the one before a reinstall or a
 * reset that kept Kovo's data, switches off only what it takes the place of ({@link replacedModels}).
 * Which model was in use at the provider of before is noted, for the way back.
 * @param {any} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} before the state the step began with
 * @param {Record<string, unknown>} details @param {boolean} isAsked the user asked for the region
 * @param {ModelPorts} deps @param {(text: string) => void} say
 */
export async function useOnly(ctx, home, before, details, isAsked, deps, say) {
  const now = recordedPlace(details)
  const last = placeInUse(before)
  const place = isAsked ? { ...now, isAsked } : now
  const isSame = isSamePlace(place, before)
  // Without a new key nothing took the place of another.
  if (isSame && details.source === 'saved_before') return
  const { name } = providerAt(now)
  if (last !== null && !isSame) say(`Kovo uses ${name}${now.region === 'us' ? ' in the United States' : ''} now.`)
  /** Those with their key, and those whose key the server has lost: only the first can be used again. @type {[string[], string[]]} */
  const [off, offWithoutKey] = [[], []]
  try {
    const all = (await savedModels(ctx, home, deps)).filter(({ id }) => id !== details.profileId)
    const used = modelInUse(all, before)
    const usedAt = used && placeOfModel(used)?.provider
    if (!isSame && usedAt && usedAt !== now.provider)
      saveSetupState(home, withUsedModel(loadSetupState(home, ctx.now()), usedAt, used.id))
    const gone = (await lostKeysOfAll(ctx, home, deps)).filter(isGone)
    for (const model of replacedModels(all, place, before)) {
      await deps.enableModel(ctx, localConnection(ctx, home), model.id, false)
      ;(hasLostKey(gone, model) ? offWithoutKey : off).push(`"${model.name}"`)
    }
  } catch (error) {
    if (!(error instanceof CliError)) throw error
    say(`Kovo could not switch off every other AI model, so it may still use one: ${redactText(error.message)} ` +
      'You can switch them off in the dashboard, under Settings, Models.')
  }
  if (off.length + offWithoutKey.length === 0) return
  if (isSame) say(`The new ${keyName(now)} takes the place of the one before.`)
  const stayed = (/** @type {string[]} */ names) => `${names.join(', ')} ${names.length === 1 ? 'stays' : 'stay'} in Kovo`
  if (offWithoutKey.length > 0) say(`${stayed(offWithoutKey)}, switched off.`)
  if (off.length === 0) return
  say(`${stayed(off)} with the key, switched off. ` +
    `You can switch ${off.length === 1 ? 'it' : 'them'} on again in the dashboard, under Settings, Models.`)
}

/**
 * Why the scan of `conn` got no answers from its AI model, in the provider's own meaning: no money left, or a key it no longer takes; or
 * that the server has lost the key.
 * The server forgets that with the next call that works. '': nothing is wrong, or the server does not say.
 * @param {any} ctx @param {any} conn @returns {Promise<string>}
 */
export const refusedCalls = async (ctx, conn) =>
  (await keysInUse(ctx, conn, { listSavedModels, listSavedKeys })).faults.map(({ said }) => said).join(' ')
