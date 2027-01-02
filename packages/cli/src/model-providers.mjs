// @ts-check
// The model providers setup takes a key for: name, address, Kovo's default model there and the page where a key is made. The CLI
// ships without dependencies, so this is its own copy of what `src/domain/known-providers.ts` says (`tests/model-provider-choice.test.mjs`
// compares the two). OpenRouter is what setup offers: it is one click. For the others the user makes a key and types it.
import { CliError } from './util.mjs'

/**
 * @typedef {'openrouter' | 'deepinfra' | 'fireworks' | 'together' | 'parasail'} ProviderId
 * @typedef {'any' | 'us'} Region
 * @typedef {{ provider: ProviderId, region: Region, isAsked?: true }} ModelPlace where the model runs; `us`: only on hosts in the United
 *   States; `isAsked`: the user asks for that region now, so it counts before the one of a saved model ({@link placeOfCall})
 * @typedef {{ id: ProviderId, name: string, endpoint: string, model: string, protocol: 'responses' | 'chat-completions',
 *   keysUrl: string, variables: readonly string[], usEndpoint: string | null, tested: boolean }} Provider `variables`: the environment
 *   variables programs read its key from; `usEndpoint`: its own address for hosts in the US, and so the choice of region that setup
 *   offers; `tested`: somebody has run Kovo there with a real account
 */

const DEFAULT_MODEL_LABEL = 'DeepSeek V4.1 Flash'

/** @type {readonly Provider[]} */
export const MODEL_PROVIDERS = Object.freeze([
  {
    id: 'openrouter',
    name: 'OpenRouter',
    endpoint: 'https://openrouter.ai/api/v1',
    model: 'deepseek/deepseek-v4.1-flash-1017',
    protocol: 'responses',
    keysUrl: 'https://openrouter.ai/settings/keys',
    variables: ['OPENROUTER_API_KEY'],
    usEndpoint: null,
    tested: true,
  },
  {
    id: 'deepinfra',
    name: 'DeepInfra',
    endpoint: 'https://api.deepinfra.com/v1/openai',
    model: 'deepseek-ai/DeepSeek-V4.1-Flash-1017',
    protocol: 'chat-completions',
    keysUrl: 'https://deepinfra.com/dash/api_keys',
    variables: ['DEEPINFRA_API_KEY', 'DEEPINFRA_TOKEN'],
    usEndpoint: null,
    tested: false,
  },
  {
    id: 'fireworks',
    name: 'Fireworks',
    endpoint: 'https://api.fireworks.ai/inference/v1',
    model: 'accounts/fireworks/models/deepseek-v4p1-flash-1017',
    protocol: 'chat-completions',
    keysUrl: 'https://app.fireworks.ai/settings/users/api-keys',
    variables: ['FIREWORKS_API_KEY'],
    usEndpoint: 'https://us.api.fireworks.ai/inference/v1',
    tested: false,
  },
  {
    id: 'together',
    name: 'Together',
    endpoint: 'https://api.together.ai/v1',
    model: 'deepseek-ai/DeepSeek-V4.1-Flash-1017',
    protocol: 'chat-completions',
    keysUrl: 'https://api.together.ai/settings/api-keys',
    variables: ['TOGETHER_API_KEY'],
    usEndpoint: 'https://us-api.together.ai/v1',
    tested: false,
  },
  {
    id: 'parasail',
    name: 'Parasail',
    endpoint: 'https://api.parasail.io/v1',
    model: 'parasail-deepseek-v41-flash-1017',
    protocol: 'chat-completions',
    keysUrl: 'https://platform.parasail.io/api-keys',
    variables: ['PARASAIL_API_KEY'],
    usEndpoint: null,
    tested: false,
  },
])

/** Every variable that can hold a key: no background process gets one. */
export const KEY_VARIABLES = Object.freeze(MODEL_PROVIDERS.flatMap(({ variables }) => variables))

/** @type {ModelPlace} */
export const OPENROUTER_PLACE = Object.freeze({ provider: 'openrouter', region: 'any' })

const OTHER_NAMES = new Intl.ListFormat('en-GB', { type: 'disjunction' })
  .format(MODEL_PROVIDERS.filter(({ id }) => id !== 'openrouter').map(({ name }) => name))
/** Said once, where setup asks for the OpenRouter key. */
export const OTHER_PROVIDERS = `Kovo also works with ${OTHER_NAMES}: say so if you prefer one.`

/** @param {ModelPlace} place @returns {Provider} */
export function providerAt({ provider }) {
  const known = MODEL_PROVIDERS.find(({ id }) => id === provider)
  if (known === undefined) throw new CliError(`Unexpected model provider: ${String(provider)}`)
  return known
}

/** @param {ModelPlace} place */
export const isOpenRouter = place => place.provider === 'openrouter'
/** @param {ModelPlace} a @param {ModelPlace} b */
export const samePlace = (a, b) => a.provider === b.provider && a.region === b.region

/** `OpenRouter key`, `DeepInfra key`. @param {ModelPlace} place */
export const keyName = place => `${providerAt(place).name} key`
/** `an OpenRouter key`, `a DeepInfra key`. @param {ModelPlace} place */
export const aKey = place => `${isOpenRouter(place) ? 'an' : 'a'} ${keyName(place)}`
/** The title of the key step, as long as nobody has chosen the provider. */
export const KEY_STEP = 'Connecting the AI model'
/** @param {ModelPlace} place */
export const keyStepTitle = place => (isOpenRouter(place) ? 'Connecting OpenRouter' : KEY_STEP)

/** What the Kovo server saves for a new key, without the key. The server knows the address and the model of a region itself. */
export function modelProfile(/** @type {ModelPlace} */ place) {
  const { name, endpoint, model, protocol } = providerAt(place)
  return { name: `${name} ${DEFAULT_MODEL_LABEL}`, endpoint, model, protocol, ...(isOpenRouter(place) ? {} : { region: place.region }) }
}

/**
 * What a new Kovo gets at OpenRouter, with its prices: the server takes it for a model like any that the user adds, so it has no list of
 * its own for it. At the other providers, and for everything that recognises a model, {@link modelProfile} stays the one that counts.
 */
const NEWEST = Object.freeze({
  ...{ model: 'deepseek/deepseek-v4.1-flash-1214', inputCostPerMtok: 0.15, cachedInputCostPerMtok: 0.003, outputCostPerMtok: 0.6 },
})
/** @param {ModelPlace} place */
export const newestAt = place => (isOpenRouter(place) ? NEWEST : null)

/** The place as a record holds it: a record without one, as those of an older Kovo, is about OpenRouter. @param {ModelPlace} place */
export const placeRecord = place => (isOpenRouter(place) ? {} : { provider: place.provider, region: place.region })

/** @param {any} value @returns {value is ModelPlace} */
export function isPlace(value) {
  const known = MODEL_PROVIDERS.find(({ id }) => id === value?.provider)
  return known !== undefined && (value.region === 'any' || (value.region === 'us' && known.usEndpoint !== null))
}

/** The place {@link placeRecord} wrote. @param {any} record @returns {ModelPlace} */
export const recordedPlace = record => (isPlace(record) ? { provider: record.provider, region: record.region } : OPENROUTER_PLACE)

/**
 * Whose address `endpoint` is, and the region that it fixes, whatever the model says; null: of no provider setup knows. OpenRouter has
 * hosts for one region (`eu.openrouter.ai`), by the rule of the server (`isOpenRouterOrigin`).
 * @param {unknown} endpoint @returns {{ known: Provider, fixed: string | null } | null}
 */
export function addressOf(endpoint) {
  const known = MODEL_PROVIDERS.find(at => at.endpoint === endpoint || at.usEndpoint === endpoint)
  if (known !== undefined) return { known, fixed: known.endpoint === endpoint ? null : 'us' }
  const [openRouter] = MODEL_PROVIDERS
  const origin = URL.canParse(String(endpoint)) ? new URL(String(endpoint)).origin : ''
  if (origin === 'https://openrouter.ai') return { known: openRouter, fixed: null }
  if (!origin.startsWith('https://') || !origin.endsWith('.openrouter.ai')) return null
  return { known: openRouter, fixed: origin.slice('https://'.length, -'.openrouter.ai'.length) }
}

/** The region in which a model that the server has runs. @param {{ endpoint: string, region: string }} model */
export const regionOf = ({ endpoint, region }) => addressOf(endpoint)?.fixed ?? region

/** Where a model that the server has runs; null: not at a provider setup knows. @param {any} model @returns {ModelPlace | null} */
export function placeOfModel(model) {
  const known = addressOf(model?.endpoint)?.known
  return known === undefined ? null : { provider: known.id, region: known.usEndpoint !== null && regionOf(model) === 'us' ? 'us' : 'any' }
}

/**
 * What of the setup state says whose key it is.
 * @typedef {Partial<Record<ProviderId, string>>} UsedModels
 * @typedef {{ modelProvider?: ModelPlace, keptKey?: Record<string, unknown>, declinedKeyPlace?: ModelPlace, usedModels?: UsedModels,
 *   steps: Record<'model_key', any> }} KeyState
 */

/**
 * Whose key Kovo's server uses now, and so who is paid: the one that setup has saved, else the one in the kept data of an earlier
 * install, also after a no to it, until there is another. Null: there is none.
 * @param {KeyState} state @returns {ModelPlace | null}
 */
export function placeInUse({ steps: { model_key: step }, keptKey, declinedKeyPlace }) {
  if (step.status === 'done') return recordedPlace(step.details)
  return keptKey === undefined ? (declinedKeyPlace ?? null) : recordedPlace(keptKey)
}

/**
 * Whose key setup is about: the provider the user asked for, else the one in use. Who is paid is another question: {@link placeInUse}.
 * @param {KeyState} state
 */
export const wantedPlace = state => state.modelProvider ?? placeInUse(state) ?? OPENROUTER_PLACE

/**
 * {@link wantedPlace} in a call with `flags`, which says whether the user asks for its region.
 * @param {Record<string, unknown>} flags @param {KeyState} state @returns {ModelPlace}
 */
export function placeOfCall(flags, state) {
  const place = wantedPlace(state)
  const wish = state.modelProvider
  return flags['model-region'] !== undefined || wish?.region === 'us' || wish?.isAsked ? { ...place, isAsked: true } : place
}

/** The title of the key step as setup stands now. @param {KeyState} state */
export function keyTitleNow(state) {
  const isOpen = state.modelProvider === undefined && placeInUse(state) === null
  return isOpen ? KEY_STEP : keyStepTitle(wantedPlace(state))
}

/** The user wants another provider, or another region, than the one in use. @param {KeyState} state */
export function changesPlace(state) {
  const now = placeInUse(state)
  return now !== null && state.modelProvider !== undefined && !samePlace(state.modelProvider, now)
}

/**
 * What `--model-provider` and `--model-region` ask for; null: neither is given.
 * @param {Record<string, unknown>} flags @param {KeyState} state a provider keeps the region chosen before @returns {ModelPlace | null}
 */
export function askedPlace(flags, state) {
  const { 'model-provider': named, 'model-region': region } = flags
  if (named === undefined && region === undefined) return null
  const before = wantedPlace(state)
  const known = MODEL_PROVIDERS.find(({ id }) => id === (named ?? before.provider))
  if (known === undefined)
    throw new CliError(`--model-provider takes one of ${MODEL_PROVIDERS.map(({ id }) => id).join(', ')}.`, { exitCode: 8 })
  if (region === undefined) return { provider: known.id, region: before.provider === known.id ? before.region : 'any' }
  if (region !== 'any' && region !== 'us') throw new CliError('--model-region takes us or any.', { exitCode: 8 })
  if (known.usEndpoint === null) {
    const those = MODEL_PROVIDERS.filter(({ usEndpoint }) => usEndpoint !== null).map(({ id }) => id).join(' or ')
    throw new CliError(`--model-region goes with --model-provider ${those}.`, { exitCode: 8 })
  }
  // `any` is there without a word of the user too, `us` never: the key can come in a later call, which has to know.
  return { provider: known.id, region, ...(region === 'any' ? { isAsked: true } : {}) }
}

/**
 * `state` with what this call asks for. What setup has saved a key for is no wish; before that, the key step has to look for one.
 * @template {KeyState} S @param {S} state @param {ModelPlace} place @returns {S}
 */
export function withAskedPlace(state, place) {
  const now = state.steps.model_key.status === 'done' ? placeInUse(state) : null
  if (now === null || !samePlace(now, place)) return { ...state, modelProvider: place }
  const { modelProvider: _, ...rest } = state
  return /** @type {S} */ (rest)
}

/** `state` without a wish that what setup has saved meets already. @template {KeyState} S @param {S} state @returns {S} */
export const withoutMetWish = state => (state.modelProvider === undefined ? state : withAskedPlace(state, state.modelProvider))

/** `state` after the user has put the key off: that any region will do was about that key. @template {KeyState} S @param {S} state @returns {S} */
export function withoutAnyWish(state) {
  if (!state.modelProvider?.isAsked) return state
  const { isAsked: _, ...modelProvider } = state.modelProvider
  return { ...state, modelProvider }
}

/** The options that name `place` in a command. Without them setup means OpenRouter. @param {ModelPlace} place */
export const placeArgs = ({ provider, region, isAsked }) =>
  provider === 'openrouter' ? [] : ['--model-provider', provider, ...(region === 'us' || isAsked ? ['--model-region', region] : [])]

/**
 * For a provider nobody has tried with a real account, when Kovo did not use it before; else null.
 * @param {ModelPlace} place @param {ModelPlace | null} before
 */
export function untestedNote(place, before) {
  const { name, tested } = providerAt(place)
  if (tested || before?.provider === place.provider) return null
  return `Nobody has tested Kovo with a real ${name} account yet: if something does not work, please report it at ` +
    'https://github.com/kovo-sh/kovo/issues.'
}
