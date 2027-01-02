// @ts-check
// On which hosts an AI model may run, and whether they may store prompts: the user sets that at the saved model, in Kovo's server. A new
// key keeps it. The CLI reads it there each time; the setup state only says which model that is, by its profile id.
import { isOpenRouter, modelProfile, newestAt, placeInUse, placeOfModel, providerAt, regionOf } from './model-providers.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {import('./model-providers.mjs').KeyState} KeyState
 * @typedef {import('./model-in-use.mjs').SavedModel} SavedModel
 */

/** Is this a model that setup itself adds for a key of its provider, in whatever region? @param {SavedModel} model */
export function isOwn(model) {
  const place = placeOfModel(model)
  return place !== null && [modelProfile(place).model, newestAt(place)?.model].includes(model.model)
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
 * The model that counts at the provider of `place`: one that the server has switched on, else the one used there last. Of several, setup's
 * record says which, whatever model the user has given that profile since.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {KeyState} state
 */
export function modelAt(saved, place, state) {
  const there = saved.filter(model => placeOfModel(model)?.provider === place.provider)
  const known = there.find(({ id }) => id === knownProfile(state, place.provider))
  if (known?.enabled) return known
  // Of two that are off, the server names the one used last first.
  const own = there.filter(isOwn)
  const inRegion = (/** @type {SavedModel} */ model) => placeOfModel(model)?.region === place.region
  // Not known: first the one that setup adds, and of those one that needs no new test call.
  return [...own, ...there].find(({ enabled }) => enabled) ?? known ?? own.find(inRegion) ?? own[0] ?? there.find(inRegion) ?? there[0]
}

/**
 * The model in use now: one that is switched on, wherever the user has done that.
 * @param {readonly SavedModel[]} saved @param {KeyState} state
 */
export function modelInUse(saved, state) {
  const on = saved.filter(({ enabled }) => enabled)
  const last = placeInUse(state)
  const atLast = (/** @type {readonly SavedModel[]} */ models) => (last === null ? undefined : modelAt(models, last, state))
  return atLast(on) ?? on.find(isOwn) ?? on[0] ?? atLast(saved)
}

/**
 * What the server saves for a new key at `place`: the newest model when it has none at all yet, or when the one that setup added there
 * before is that; else the one of always.
 * @param {readonly SavedModel[]} saved without the new one @param {ModelPlace} place @param {KeyState} state before the key step
 */
export function profileForKey(saved, place, state) {
  const newest = newestAt(place)
  const own = saved.filter(model => placeOfModel(model)?.provider === place.provider && isOwn(model))
  const known = own.find(({ id }) => id === knownProfile(state, place.provider))
  const counts = known?.enabled ? [known] : own.filter(model => model.enabled || model === known)
  const before = counts.length > 0 ? counts : own
  const isNewest = saved.length === 0 || (before.length > 0 && before.every(({ model }) => model === newest?.model))
  return { ...modelProfile(place), ...(isNewest ? newest : {}) }
}

/**
 * Is `place` no change for setup: another key for the provider in use? Without a wish, a first key is of OpenRouter. Only a region that the
 * user asks for is a change: else another one than setup has noted is from the dashboard.
 * @param {ModelPlace} place @param {KeyState} state before the key step
 */
export function isSamePlace(place, state) {
  const last = placeInUse(state)
  if (last === null) return state.modelProvider === undefined && isOpenRouter(place)
  return last.provider === place.provider && (!place.isAsked || last.region === place.region)
}

/**
 * The models that are switched off once there is one at `place`: after a change all others, else the one that setup knows and every copy of
 * the one it adds for a key. The user can have added the rest.
 * @param {readonly SavedModel[]} saved without the new one @param {ModelPlace} place @param {KeyState} state before the key step
 */
export function replacedModels(saved, place, state) {
  const on = saved.filter(({ enabled }) => enabled)
  if (!isSamePlace(place, state)) return on
  const known = knownProfile(state, place.provider)
  const added = profileForKey(saved, place, state).model
  return on.filter(model => placeOfModel(model)?.provider === place.provider && (model.id === known || model.model === added))
}

/** Can the user choose `region` at this provider? OpenRouter's are on the dashboard. @param {ModelPlace} place @param {string} region */
export const offersRegion = (place, region) =>
  region === 'any' || (region === 'us' && providerAt(place).usEndpoint !== null) || (isOpenRouter(place) && ['us', 'eu'].includes(region))

/**
 * The one check that no region widens without a word: the limit `before` that a model in `after` does not keep, as a sentence names it.
 * @param {string | undefined} before the region of the model in use @param {string} after that of the next one
 */
export const lostRegion = (before = 'any', after) =>
  before === 'any' || before === after ? null : `hosts in the ${before === 'us' ? 'United States' : before.toUpperCase()}`

/**
 * The limit that setup has noted, while the server has neither a model in use nor the one it was noted for: the user has deleted that one,
 * and one that is off and was not in use says nothing of it.
 * @param {readonly SavedModel[]} saved @param {KeyState} state @returns {string[]}
 */
export function notedLimit(saved, state) {
  const last = placeInUse(state)
  if (last === null || last.region === 'any') return []
  return saved.some(({ id, enabled }) => enabled || id === knownProfile(state, last.provider)) ? [] : [last.region]
}

/**
 * In which region the next model in use runs, and what to say before Kovo goes over to it: the one the user asks for now, else a limit that
 * holds already, that of the model in use first. One that is off can add a limit, never lift one. Only OpenRouter has a choice of single hosts.
 * @param {readonly SavedModel[]} saved @param {SavedModel | undefined} there the model of before at `place`
 * @param {ModelPlace} place @param {KeyState} state @returns {{ region: string, said: string | null, lifted: string | null }}
 *   `lifted`: what to say once Kovo has gone over to it: that a limit has ended
 */
export function nextRegion(saved, there, place, state) {
  const used = modelInUse(saved, state)
  const before = [used, there, ...replacedModels(saved, place, state)].filter(model => model !== undefined)
  const regions = before.map(regionOf)
  if (regions.some(region => typeof region !== 'string'))
    throw new CliError('The server does not say in which region the AI model of before may run.')
  const limits = [...notedLimit(saved, state), ...regions.filter(region => region !== 'any')]
  const kept = limits.find(region => offersRegion(place, region)) ?? 'any'
  const region = place.isAsked ? place.region : kept
  const hosts = lostRegion(limits[0], region)
  const lost = hosts === null || place.isAsked ? [] : [hosts]
  if (used?.providerRouting && placeOfModel(used)?.provider === 'openrouter' && !isOpenRouter(place)) lost.push('single hosts')
  const { name } = providerAt(place)
  const said = `${name} has no choice of ${lost.join(' or of ')}, so what you set for the AI model does not hold there.`
  // The user can have asked in an earlier call, and set the limit in the dashboard since.
  const isLifted = hosts !== null && place.isAsked === true && region === 'any'
  const lifted = isLifted ? `The AI model is not limited to ${hosts} any more, as you asked.` : null
  return { region, said: lost.length === 0 ? null : said, lifted }
}

/**
 * Region, prompt storage and choice of hosts for a new key at `place`. The last two are those of the model of before there; its hosts only
 * for the same model, as others need not have it.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {KeyState} state
 * @returns {{ limits: Pick<SavedModel, 'region'> & Partial<Pick<SavedModel, 'retention' | 'providerRouting'>>, said: string[], lifted: string | null }}
 *   `said`: what the user has to know before the key is saved; `lifted`: after it ({@link nextRegion})
 */
export function keptLimits(saved, place, state) {
  const there = modelAt(saved, place, state)
  const { region, said, lifted } = nextRegion(saved, there, place, state)
  const { model } = profileForKey(saved, place, state)
  const hosts = there?.providerRouting ? there : null
  const isSameModel = hosts?.model === model
  const lostHosts = hosts !== null && !isSameModel
    ? [`The single hosts you chose for ${hosts.model} are not used with the new key, whose AI model is ${model}.`]
    : []
  return {
    limits: {
      region,
      ...(there?.retention ? { retention: there.retention } : {}),
      ...(hosts !== null && isSameModel ? { providerRouting: hosts.providerRouting } : {}),
    },
    said: [...(said === null ? [] : [said]), ...lostHosts],
    lifted,
  }
}
