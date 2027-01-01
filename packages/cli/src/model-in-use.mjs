// @ts-check
// Which of the AI models in the Kovo server is used. A new key takes the place of the one before, whose model is switched off: whoever
// deletes that key at its provider would leave Kovo with a dead one. After a change of provider only the new model is used: Kovo's
// server would else go on to the next one that is switched on, at a provider the user no longer wants. The others stay there with their
// keys, switched off, so going back needs no key.
import { redactText } from './fix-prompt.mjs'
import {
  keyName, modelProfile, OPENROUTER_PLACE, placeInUse, placeOfModel, placeRecord, providerAt, recordedPlace, samePlace,
} from './model-providers.mjs'
import { rpcCall } from './rpc.mjs'
import { completed, failed, localConnection, remediation, STEP_COMMAND_RESUME } from './setup-recovery.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {{ id: string, providerId: string, name: string, endpoint: string, model: string, region: string, enabled: boolean,
 *   priority: number, contextWindow: number, maxTokens: number, thinkingLevel: string, roleAffinity: string }} SavedModel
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
 * @param {object} ctx @param {any} conn @param {SavedModel} saved @param {ModelPlace['region']} region @returns {Promise<unknown>}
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
async function orNotSaid(/** @type {() => Promise<any>} */ ask) {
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
 * Is this the model that setup itself adds for a key of this provider, in whatever region?
 * @param {SavedModel} model @param {ModelPlace} place
 */
const isOwn = (model, place) => placeOfModel(model)?.provider === place.provider && model.model === modelProfile(place).model

/**
 * Go over to a model the server has at `place` already; null: it has none with a key that works, so a key is needed.
 * @param {any} ctx @param {string} home @param {ModelPlace} place @param {ModelPorts} deps
 */
export async function switchToSaved(ctx, home, place, deps) {
  const lost = await lostKeysOfAll(ctx, home, deps)
  const there = (await savedModels(ctx, home, deps))
    .filter(model => placeOfModel(model)?.provider === place.provider && !hasLostKey(lost, model))
  // First the one that setup adds, and of those one that needs no new test call.
  // One that is switched on comes before the one whose place it took; of two that are off, the server names the one used last first.
  const own = there.filter(model => isOwn(model, place)).sort((a, b) => Number(b.enabled) - Number(a.enabled))
  const inRegion = (/** @type {SavedModel} */ model) => placeOfModel(model)?.region === place.region
  const saved = own.find(inRegion) ?? own[0] ?? there.find(inRegion) ?? there[0]
  if (saved === undefined) return null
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
    ...{ credit: { kind: 'ok', balanceUsd: null }, ...placeRecord(place) },
  })
}

/**
 * After the key step has saved or found the model of `details`: when that was a change of provider, or the first one and the user asked
 * for it, switch every other model off and say so. A new key for the provider in use, which can be the one before a reinstall or a
 * reset that kept Kovo's data, switches off only the model that setup had added for a key before: the user may have added the others.
 * @param {any} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} before the state the step began with
 * @param {Record<string, unknown>} details @param {ModelPorts} deps @param {(text: string) => void} say
 */
export async function useOnly(ctx, home, before, details, deps, say) {
  const now = recordedPlace(details)
  const last = placeInUse(before)
  // Without a wish, a first key is of OpenRouter.
  const isSame = last === null ? before.modelProvider === undefined && samePlace(OPENROUTER_PLACE, now) : samePlace(last, now)
  // Without a new key nothing took the place of another.
  if (isSame && details.source === 'saved_before') return
  const { name } = providerAt(now)
  if (last !== null && !samePlace(last, now)) say(`Kovo uses ${name}${now.region === 'us' ? ' in the United States' : ''} now.`)
  const { model_key: step } = before.steps
  const earlier = (step.status === 'done' ? step.details : before.keptKey)?.profileId
  // The user can have given the one of the key before another model.
  const isReplaced = (/** @type {SavedModel} */ model) =>
    isOwn(model, now) || (model.id === earlier && placeOfModel(model)?.provider === now.provider)
  /** Those with their key, and those whose key the server has lost: only the first can be used again. @type {[string[], string[]]} */
  const [off, offWithoutKey] = [[], []]
  try {
    const others = (await savedModels(ctx, home, deps)).filter(({ id, enabled }) => enabled && id !== details.profileId)
    const gone = (await lostKeysOfAll(ctx, home, deps)).filter(isGone)
    for (const model of isSame ? others.filter(isReplaced) : others) {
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
