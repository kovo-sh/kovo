// @ts-check
// On which hosts an AI model may run, and whether they may store prompts: the user sets that at the saved model, in Kovo's server. A new
// key keeps it. The CLI reads it there each time; the setup state only says which model that is, by its profile id.
import { isOpenRouter, modelProfile, placeInUse, placeOfModel, providerAt } from './model-providers.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {import('./model-providers.mjs').KeyState} KeyState
 * @typedef {import('./model-in-use.mjs').SavedModel} SavedModel
 */

/** Is this the model that setup itself adds for a key of its provider, in whatever region? @param {SavedModel} model */
export function isOwn(model) {
  const place = placeOfModel(model)
  return place !== null && model.model === modelProfile(place).model
}

/** @template {KeyState} S @param {S} state @param {ModelPlace['provider']} provider @param {string} profileId @returns {S} */
export const withUsedModel = (state, provider, profileId) => ({ ...state, usedModels: { ...state.usedModels, [provider]: profileId } })

/**
 * The profile that setup knows as the one in use at `provider`: at the provider in use, that of the saved or kept key; at one that Kovo has
 * left, the one noted then.
 * @param {KeyState} state @param {ModelPlace['provider']} provider @returns {unknown}
 */
export function knownProfile(state, provider) {
  const { steps: { model_key: step }, keptKey, usedModels } = state
  const own = placeInUse(state)?.provider === provider ? (step.status === 'done' ? step.details : keptKey)?.profileId : undefined
  return own ?? usedModels?.[provider]
}

/**
 * The model that Kovo uses at the provider of `place`, or used there last, whatever model the user has given that profile since.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {KeyState} state
 */
export function modelAt(saved, place, state) {
  const there = saved.filter(model => placeOfModel(model)?.provider === place.provider)
  const known = there.find(({ id }) => id === knownProfile(state, place.provider))
  // One that is switched on comes before the one whose place it took; of two that are off, the server names the one used last first.
  const own = there.filter(isOwn).sort((a, b) => Number(b.enabled) - Number(a.enabled))
  // At the provider in use, the user has switched it off and can use another one there.
  if (known?.enabled === false && placeInUse(state)?.provider === place.provider)
    return [...own, ...there].find(({ enabled }) => enabled) ?? known
  const inRegion = (/** @type {SavedModel} */ model) => placeOfModel(model)?.region === place.region
  // Not known: first the one that setup adds, and of those one that needs no new test call.
  return known ?? own.find(inRegion) ?? own[0] ?? there.find(inRegion) ?? there[0]
}

/** The model in use now, as far as it is setup's. @param {readonly SavedModel[]} saved @param {KeyState} state */
export function modelInUse(saved, state) {
  const last = placeInUse(state)
  return last === null ? saved.find(model => model.enabled && isOwn(model)) : modelAt(saved, last, state)
}

/** Can the user choose `region` at this provider? OpenRouter has all of them, on the dashboard. @param {ModelPlace} place @param {string} region */
export const offersRegion = (place, region) => region === 'any' || isOpenRouter(place) || (region === 'us' && providerAt(place).hasUs)

/**
 * What to say before Kovo goes over to `place`, when the user has limited the hosts of the model in use in a way this provider does not
 * offer; else null. Only OpenRouter has a choice of single hosts.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {KeyState} state
 */
export function lostLimit(saved, place, state) {
  const used = modelInUse(saved, state)
  if (used === undefined) return null
  const { region = 'any', providerRouting } = used
  const lost = []
  if (!place.isAsked && !offersRegion(place, region)) lost.push(`hosts in the ${region === 'us' ? 'United States' : region.toUpperCase()}`)
  if (providerRouting && placeOfModel(used)?.provider === 'openrouter' && !isOpenRouter(place)) lost.push('single hosts')
  if (lost.length === 0) return null
  return `${providerAt(place).name} has no choice of ${lost.join(' or of ')}, so what you set for the AI model does not hold there.`
}

/**
 * Region, prompt storage and choice of hosts for a new key at `place`, as the user set them: those of the model whose place it takes there,
 * else the region of the one in use at another provider. A region the user asks for now comes first.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {KeyState} state
 * @returns {Partial<Pick<SavedModel, 'region' | 'retention' | 'providerRouting'>>} empty: there is no model of before
 */
export function keptLimits(saved, place, state) {
  const there = modelAt(saved, place, state)
  const before = there ?? modelInUse(saved, state)
  if (before === undefined) return {}
  if (typeof before.region !== 'string') throw new CliError('The server does not say in which region the AI model of before may run.')
  const kept = offersRegion(place, before.region) ? before.region : 'any'
  return {
    region: place.isAsked ? place.region : kept,
    ...(there?.retention ? { retention: there.retention } : {}),
    ...(there?.providerRouting ? { providerRouting: there.providerRouting } : {}),
  }
}
