// @ts-check
// The model providers setup takes a key for: name, address, Kovo's default model there and the page where a key is made. The CLI
// ships without dependencies, so this is its own copy of what `src/domain/known-providers.ts` says (`tests/model-provider-choice.test.mjs`
// compares the two). OpenRouter is what setup offers: it is one click. For the others the user makes a key and types it.
import { CliError } from './util.mjs'

/**
 * @typedef {'openrouter' | 'deepinfra' | 'fireworks' | 'together' | 'parasail'} ProviderId
 * @typedef {'any' | 'us'} Region
 * @typedef {{ provider: ProviderId, region: Region }} ModelPlace where the model runs; `us`: only on hosts in the United States
 * @typedef {{ id: ProviderId, name: string, endpoint: string, model: string, protocol: 'responses' | 'chat-completions',
 *   keysUrl: string, variables: readonly string[], hasUs: boolean, tested: boolean }} Provider `variables`: the environment
 *   variables programs read its key from; `hasUs`: it has a choice of region that setup offers; `tested`: somebody has run Kovo there
 *   with a real account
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
    hasUs: false,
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
    hasUs: false,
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
    hasUs: true,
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
    hasUs: true,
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
    hasUs: false,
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

/** The place as a record holds it: a record without one, as those of an older Kovo, is about OpenRouter. @param {ModelPlace} place */
export const placeRecord = place => (isOpenRouter(place) ? {} : { provider: place.provider, region: place.region })

/** @param {any} value @returns {value is ModelPlace} */
export function isPlace(value) {
  const known = MODEL_PROVIDERS.find(({ id }) => id === value?.provider)
  return known !== undefined && (value.region === 'any' || (value.region === 'us' && known.hasUs))
}

/** The place {@link placeRecord} wrote. @param {any} record @returns {ModelPlace} */
export const recordedPlace = record => (isPlace(record) ? { provider: record.provider, region: record.region } : OPENROUTER_PLACE)

/** Where a model that the server has runs; null: not at a provider setup knows. @param {any} model @returns {ModelPlace | null} */
export function placeOfModel(model) {
  const known = MODEL_PROVIDERS.find(({ endpoint }) => endpoint === model?.endpoint)
  return known === undefined ? null : { provider: known.id, region: known.hasUs && model.region === 'us' ? 'us' : 'any' }
}

/** An address of OpenRouter; one of its in-region addresses (`eu.openrouter.ai`) is a region by itself. */
const ROUTER = /^https:\/\/(?:(eu|us)\.)?openrouter\.ai\//
/** @param {any} model one that the server has @returns {string} */
export const regionOf = model => ROUTER.exec(model.endpoint)?.[1] ?? model.region ?? 'any'

/**
 * Where the prompts may go with the model that setup saves or switches on next at `place`: at least as strict as with the one that the
 * server uses now, whatever setup has on record. Only the user's own word in this call widens the region.
 * @param {any[]} models what the server has, in the order in which it uses those that are switched on @param {ModelPlace} place
 * @param {unknown} asked the `--model-region` of this call @param {any} [saved] the model to switch on; null: a new one
 * @returns {{ limits: { region: string, retention: string, providerRouting: object | null }, lost: string | null }} `lost`: what the user
 *   has to read before it is saved, when a limit ends
 */
export function nextLimits(models, place, asked, saved = null) {
  const { name, model, hasUs } = providerAt(place)
  const router = isOpenRouter(place)
  const used = models.find(({ enabled }) => enabled) ?? { endpoint: '' }
  const [before, own] = [regionOf(used), regionOf(saved ?? { endpoint: '' })]
  const kept = before !== 'any' && (router || (hasUs && before === 'us')) ? before : own
  // A place in the US is one that the user asked for, maybe in an earlier call.
  const region = String(asked ?? (place.region === 'us' ? 'us' : kept))
  // Prompt storage and hosts are settings of OpenRouter only.
  const wasRouter = ROUTER.test(used.endpoint)
  const storesNone = wasRouter && used.retention !== 'allowed'
  const retention = storesNone ? 'none' : (saved?.retention ?? (router && wasRouter ? 'allowed' : 'none'))
  const hosts = wasRouter ? used.providerRouting : null
  // Hosts are chosen for one model. The server does not show a choice that it cannot read, and says so.
  const keepsHosts = router && Boolean(hosts) && used.model === (saved?.model ?? model)
  const losesHosts = !keepsHosts && wasRouter && (Boolean(hosts) || String(used.lastError).startsWith('This model is skipped:'))
  const regions = asked === undefined ? [...new Set([before, own])].filter(at => at !== 'any' && at !== region) : []
  const ends = [
    ...regions.map(at => `only hosts in the ${at.toUpperCase()}`),
    ...(storesNone && !router ? ['only hosts that store no prompts'] : []),
    ...(losesHosts ? ['only the hosts you chose'] : []),
  ]
  return {
    limits: { region, retention, providerRouting: keepsHosts ? hosts : (saved?.providerRouting ?? null) },
    lost: ends.length === 0
      ? null
      : `With the AI model at ${name}, your limit on where prompts go will not hold: ${ends.join(', ')}.`,
  }
}

/**
 * What of the setup state says whose key it is.
 * @typedef {{ modelProvider?: ModelPlace, keptKey?: Record<string, unknown>, declinedKeyPlace?: ModelPlace,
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
  if (!known.hasUs) {
    const those = MODEL_PROVIDERS.filter(({ hasUs }) => hasUs).map(({ id }) => id).join(' or ')
    throw new CliError(`--model-region goes with --model-provider ${those}.`, { exitCode: 8 })
  }
  return { provider: known.id, region }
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

/** The options that name `place` in a command. Without them setup means OpenRouter. @param {ModelPlace} place */
export const placeArgs = ({ provider, region }) =>
  provider === 'openrouter' ? [] : ['--model-provider', provider, ...(region === 'us' ? ['--model-region', 'us'] : [])]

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
