// @ts-check
// On which hosts an AI model may run, and whether they may store prompts: the user sets that at the saved model, in Kovo's server. A new
// key keeps it. The CLI reads it there each time and has no record of its own.
import { isOpenRouter, modelProfile, placeOfModel, providerAt } from './model-providers.mjs'
import { CliError } from './util.mjs'

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {import('./model-in-use.mjs').SavedModel} SavedModel
 */

/** Is this the model that setup itself adds for a key of its provider, in whatever region? @param {SavedModel} model */
export function isOwn(model) {
  const place = placeOfModel(model)
  return place !== null && model.model === modelProfile(place).model
}

/** The profile setup has saved for the key before, also for one in the kept data. @param {import('./model-providers.mjs').KeyState} state */
export const profileBefore = ({ steps: { model_key: step }, keptKey }) => (step.status === 'done' ? step.details : keptKey)?.profileId

/**
 * Those of `saved` that are setup's: its own model at each provider, and the profile `earlier`, which the user can have given another
 * model. Those in use come first, and of these `earlier`; of those that are off, the one changed last.
 * @param {readonly SavedModel[]} saved @param {unknown} earlier what {@link profileBefore} says
 */
export const setupModels = (saved, earlier) =>
  saved
    .filter(model => isOwn(model) || (model.id === earlier && placeOfModel(model) !== null))
    .sort((a, b) =>
      Number(b.enabled) - Number(a.enabled) ||
      (a.enabled ? Number(b.id === earlier) - Number(a.id === earlier) : b.updatedAt - a.updatedAt))

/** Can the user choose `region` at this provider? OpenRouter has all of them, on the dashboard. @param {ModelPlace} place @param {string} region */
export const offersRegion = (place, region) => region === 'any' || isOpenRouter(place) || (region === 'us' && providerAt(place).hasUs)

/**
 * What to say before Kovo goes over to `place`, when the user has limited the hosts of the model in use in a way this provider does not
 * offer; else null. Only OpenRouter has a choice of single hosts.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {unknown} earlier
 */
export function lostLimit(saved, place, earlier) {
  const inUse = setupModels(saved, earlier).find(({ enabled }) => enabled)
  if (inUse === undefined) return null
  const { region = 'any', providerRouting } = inUse
  const lost = []
  if (!place.isAsked && !offersRegion(place, region)) lost.push(`hosts in the ${region === 'us' ? 'United States' : region.toUpperCase()}`)
  if (providerRouting && placeOfModel(inUse)?.provider === 'openrouter' && !isOpenRouter(place)) lost.push('single hosts')
  if (lost.length === 0) return null
  return `${providerAt(place).name} has no choice of ${lost.join(' or of ')}, so what you set for the AI model does not hold there.`
}

/**
 * Region, prompt storage and choice of hosts for a new key at `place`, as the user set them: those of the model whose place it takes there,
 * else the region of the one in use at another provider. A region the user asks for now comes first.
 * @param {readonly SavedModel[]} saved @param {ModelPlace} place @param {unknown} earlier
 * @returns {Partial<Pick<SavedModel, 'region' | 'retention' | 'providerRouting'>>} empty: there is no model of before
 */
export function keptLimits(saved, place, earlier) {
  const models = setupModels(saved, earlier)
  const there = models.find(model => placeOfModel(model)?.provider === place.provider)
  const before = there ?? models.find(({ enabled }) => enabled)
  if (before === undefined) return {}
  if (typeof before.region !== 'string') throw new CliError('The server does not say in which region the AI model of before may run.')
  const kept = offersRegion(place, before.region) ? before.region : 'any'
  return {
    region: place.isAsked ? place.region : kept,
    ...(there?.retention ? { retention: there.retention } : {}),
    ...(there?.providerRouting ? { providerRouting: there.providerRouting } : {}),
  }
}
