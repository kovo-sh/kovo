// The key step of setup, also while the server that will save the key does not run yet (`keyAhead`), and the model keys setup does not
// have to ask for (again).
// - The key the user just typed or piped is kept at once, before the server that saves it runs.
// - After a reinstall: a plain uninstall keeps the data of the Kovo server, and the model key is in it, so setup asks the
//   server that runs on that data before it asks the user. The server never gives the key itself back.
// - In the server of a Kovo from before setup (an older one, `kovo up`), while the user has said nothing about a key (`serverMayHaveKey`).
// - One that is on this computer (`found-model-key.mjs`): in the environment, or saved by another tool.
// - After a change of provider: the one before stays in the server, switched off, so going back to it needs no key (`model-in-use.mjs`).
import { WAIT_COMMAND, WAIT_UNTIL_OVER } from './agent-wait.mjs'
import { findModelKey, keyEnding, keyMark } from './found-model-key.mjs'
import { redactText } from './fix-prompt.mjs'
import { noteKeyLine, noteKeyRefused } from './key-line.mjs'
import { forgetKeyRefusal, GIVEN, isGivenKey } from './key-refusal.mjs'
import { creditWarning } from './model-credit.mjs'
import { hasLostKey, lostKeys, lostKeysOfAll, orNotSaid, savedModels, switchToSaved, useOnly } from './model-in-use.mjs'
import { keyReceived, noteKeyWord, serverMayHaveKey } from './model-key-state.mjs'
import {
  aKey, changesPlace, isOpenRouter, keyName, OPENROUTER_PLACE, placeArgs, placeInUse, placeOfCall, placeOfModel, placeRecord, providerAt,
  recordedPlace, regionOf, samePlace, untestedNote, wantedPlace, withoutMetWish,
} from './model-providers.mjs'
import { knownProfile, lostRegion, modelAt, modelInUse, notedLimit, withUsedModel } from './model-region.mjs'
import { keyPromptCommand, typedKeyRequest } from './openrouter-auth.mjs'
import { dropPendingKey, pendingKeyPlace, pendingKeyRecord, readSignInState, signInNow } from './openrouter-signin.mjs'
import { askedLater, settleReport, SIGN_IN } from './reports.mjs'
import { confirm } from './setup-host.mjs'
import { emitRunning, runningJobData, runningText } from './setup-job-report.mjs'
import {
  completed, FINISH_MODEL_KEY, liveSignInUrl, localConnection, modelKeySource, modelOutcome, needsHuman, remediation, saveKeptKey,
  STEP_COMMAND_RESUME, WAIT_FIX,
} from './setup-recovery.mjs'
import { isPassed, loadSetupState, saveSetupState, stoppedData } from './setup-state.mjs'
import { CliError } from './util.mjs'
import { failedProvider } from './signin-failure.mjs'
import { kovoCommand } from './user-command.mjs'

/**
 * Check the key this call was given (typed or piped) with its provider, and keep it until the model_key step saves it. This needs
 * neither the Kovo server nor the setup lock. The key is newer than any sign-in that still waits, so that one ends.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @returns {Promise<{ kind: 'kept' } | { kind: 'not_kept', outcome: ReturnType<typeof modelOutcome>,
 *   failure: import('./setup-state.mjs').SignInFailure }>} `failure` is noted for a `kovo wait`, whoever has its turn at setup
 */
export async function keepGivenKey(ctx, home, state, flags, deps) {
  const place = placeOfCall(flags, state)
  const prepared = await deps.prepareOpenRouter(ctx, { keyStdin: true, place })
  if (prepared.kind !== 'prepared') {
    const command = isPassed(state.steps.model_key) ? FINISH_MODEL_KEY : STEP_COMMAND_RESUME
    const outcome = modelOutcome(prepared, liveSignInUrl(ctx, home, flags), command, place)
    const at = new Date(ctx.now()).toISOString()
    const failure = { stage: prepared.stage, reason: prepared.reason, at, ...failedProvider(place) }
    noteKeyRefused(home, failure)
    return { kind: 'not_kept', outcome, failure }
  }
  // In this order: a `kovo wait` never sees the link gone and no key.
  await deps.stageModel(ctx, home, { ...prepared, place })
  deps.stopSignInListener(home)
  return { kind: 'kept' }
}

/** @typedef {import('./model-in-use.mjs').SavedModel} SavedModel */

/** Kovo goes over to `next` as it is: the limit of region it does not keep. @param {readonly SavedModel[]} before without `next`, when that is new
 * @param {SavedModel} next @param {import('./setup-state.mjs').SetupState} state @param {(text: string) => void} say */
function sayLostLimit(before, next, state, say) {
  const limit = lostRegion(notedLimit(before, state)[0] ?? regionOf(modelInUse(before, state) ?? next), regionOf(next))
  if (limit !== null) say(`The AI model "${next.name}" is not limited to ${limit}, as the one before is.`)
}

/** The models of the server; null: it does not say. @param {object} ctx @param {string} home @param {Pick<import('./model-in-use.mjs').ModelPorts, 'listSavedModels'>} deps */
async function savedModelsIfSaid(ctx, home, deps) {
  try {
    return await savedModels(ctx, home, deps)
  } catch (error) {
    if (error instanceof CliError) return null
    throw error
  }
}

/**
 * What becomes of the region the user asked for once the saved key goes on: the wish ends when the server's model runs there, whatever setup
 * has noted, as the user can have moved it in the dashboard. Until then it holds for the next key, and the answer says so.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Pick<import('./model-in-use.mjs').ModelPorts, 'listSavedModels'>} deps
 * @returns {Promise<{ state: import('./setup-state.mjs').SetupState, warnings: { code: string, message: string }[] }>}
 */
export async function settleRegionWish(ctx, home, state, deps) {
  const wish = state.modelProvider
  const step = state.steps.model_key
  // An open key step looks for a wish itself.
  if (wish === undefined || step.status !== 'done') return { state, warnings: [] }
  const isRegionAsked = wish.region === 'us' || wish.isAsked
  if (!isRegionAsked || placeInUse(state)?.provider !== wish.provider) return { state: withoutMetWish(state), warnings: [] }
  const saved = await savedModelsIfSaid(ctx, home, deps)
  const used = saved === null ? undefined : modelAt(saved, wish, state)
  if (used === undefined) return { state, warnings: [] }
  if (regionOf(used) === wish.region) {
    // Another model that the user added says nothing of setup's own, which can be switched on again: for that one the wish stays.
    if (used.id !== knownProfile(state, wish.provider)) return { state, warnings: [] }
    // Noted too: once that model is gone, only the note says in which region the next one runs.
    const model_key = { ...step, details: { ...step.details, ...placeRecord({ provider: wish.provider, region: wish.region }) } }
    return { state: withoutMetWish({ ...state, steps: { ...state.steps, model_key } }), warnings: [] }
  }
  const where = wish.region === 'us' ? 'only on hosts in the United States' : 'on hosts in any region'
  const message = `You asked that the AI model runs ${where}. That does not hold yet: \`${kovoCommand(['setup', ...placeArgs(wish)])}\`.`
  return { state, warnings: [{ code: 'model_region_waits', message }] }
}

/**
 * The sign-in page of an older Kovo, which an update leaves open, has saved the key without the limits of the model in use.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {string} profileId its model
 * @param {Pick<import('./model-in-use.mjs').ModelPorts, 'listSavedModels'>} deps @param {(text: string) => void} say
 */
async function sayLimitOfOlder(ctx, home, state, profileId, deps, say) {
  const saved = await savedModelsIfSaid(ctx, home, deps)
  const next = saved?.find(({ id }) => id === profileId)
  if (next) sayLostLimit(saved.filter(model => model !== next), next, state, say)
  else say('Kovo could not check in which region the new AI model may run: see its settings in the dashboard.')
}

/** What setup records of a model that it did not save itself. @param {SavedModel} model */
const recordOf = model => ({
  ...{ profileId: model.id, profileName: model.name, model: model.model, credit: { kind: 'ok', balanceUsd: null } },
  ...placeRecord(placeOfModel(model) ?? OPENROUTER_PLACE),
})

/**
 * {@link keptKeyOutcome} with a key that setup has not saved. The first model in use decides; null: there is none, it is at an address that
 * the user named, or the server does not say all of it. @type {typeof keptKeyOutcome}
 */
async function serverKeyOutcome(ctx, home, state, deps, say) {
  if (!serverMayHaveKey(home, state)) return null
  const keys = await orNotSaid(() => deps.listSavedKeys(ctx, localConnection(ctx, home)))
  const lost = await lostKeysOfAll(ctx, home, { ...deps, listSavedKeys: async () => keys })
  const first = (await savedModelsIfSaid(ctx, home, deps))?.find(model => model.enabled && !hasLostKey(lost, model))
  // Asked again: another call can have said something about a key since.
  if (!Array.isArray(keys) || placeOfModel(first) === null || !serverMayHaveKey(home, state)) return null
  say(usesKey(placeOfModel(first), `of the AI model "${first.name}", which its server has already`, null))
  return completed({ ...recordOf(first), source: 'kept' })
}

/**
 * The key step's outcome when the server still has the key an earlier install saved; null when it is gone (the data was deleted, the
 * user removed the key, or a power cut took it) or its provider refuses it.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {import('./model-in-use.mjs').ModelPorts} deps @param {(text: string) => void} say
 */
export async function keptKeyOutcome(ctx, home, state, deps, say) {
  if (state.keptKey === undefined) return serverKeyOutcome(ctx, home, state, deps, say)
  // One at an address the user named in the dashboard is not setup's to judge.
  const lost = await lostKeysOfAll(ctx, home, deps)
  const models = await savedModels(ctx, home, deps)
  const usable = models
    .filter(model => model.enabled && placeOfModel(model) !== null && !hasLostKey(lost, model))
  const same = usable.some(({ id }) => id === state.keptKey?.profileId)
  const wanted = recordedPlace(state.keptKey).provider
  const other = usable.find(model => placeOfModel(model)?.provider === wanted) ?? usable[0]
  if (other === undefined) return null
  // Another one was added in the dashboard since: nothing is known about its credit.
  const details = same ? state.keptKey : recordOf(other)
  if (!same) sayLostLimit(models, other, state, say)
  say(usesKey(recordedPlace(details), 'that an earlier install saved', details.credit))
  return completed({ ...details, source: 'kept' })
}

/**
 * @typedef {{ said: string, isGone: boolean, fixes: ReturnType<typeof remediation>[] }} LostKey `isGone`: the server has lost the key that
 *   setup saved; `fixes`: the browser sign-in, then the line to type; empty: only the dashboard can change that key
 * @typedef {{ kind: 'fine' } | ({ kind: 'open' } & LostKey) | ({ kind: 'named', works: boolean } & LostKey)} KeyStanding what the server
 *   says now of the keys in use, whatever setup has on record. `fine` also when it does not say; `open`: no model works, so the key step
 *   that had passed is open again; `named`: the user hears of it and setup goes on, because another model `works`, or they add the key
 *   themselves
 */

/**
 * @param {any} ctx @param {any} conn @param {import('./setup-state.mjs').SetupState} state
 * @param {import('./model-in-use.mjs').KeyPorts} deps @param {boolean} [notKnown] the key was tested again without an answer
 *   (`model-recheck.mjs`), so the step stays as it is @returns {Promise<KeyStanding>}
 */
export async function keyStanding(ctx, conn, state, deps, notKnown = false) {
  const keys = await lostKeys(ctx, conn, deps)
  if (keys.kind === 'none') return { kind: 'fine' }
  const { model_key: step } = state.steps
  const said = keys.lost.map(fault => (/[.!?]$/.test(fault.said) ? fault.said : `${fault.said}.`)).join(' ')
  const isOpen = keys.kind === 'all' && step.status === 'done' && state.modelKeyChoice !== 'skip' && !notKnown
  const place = wantedPlace(state)
  const signIn = isOpenRouter(place) ? 'Sign in to OpenRouter for a new key' : `Give Kovo a new ${keyName(place)}`
  const fixes = [
    remediation(signIn, isOpen ? STEP_COMMAND_RESUME : FINISH_MODEL_KEY),
    remediation('Or the user (not the agent) types a new key in their own terminal', keyPromptCommand(ctx, place)),
  ]
  const own = step.status === 'done' ? keys.models.find(({ id }) => id === step.details.profileId) : undefined
  const isGone = own?.isGone === true
  if (isOpen) return { kind: 'open', said, isGone, fixes }
  return { kind: 'named', works: keys.kind === 'some', said, isGone, fixes: own === undefined ? [] : fixes }
}

/** The warning of {@link lostKeyWarnings}. */
export const KEY_LOST = 'model_key_lost'
/** Where the user changes a key that is not setup's. */
export const KEY_IN_DASHBOARD = 'You can give Kovo another key in the dashboard, under Settings, Providers.'

/** What an answer that is about something else says of the lost keys. @param {KeyStanding} keys */
export function lostKeyWarnings(keys) {
  if (keys.kind === 'fine') return []
  const works = keys.kind === 'named' && keys.works
  const next = keys.fixes.length === 0 ? KEY_IN_DASHBOARD : `For a new key: \`${keys.fixes[0].command}\`.`
  return [{ code: KEY_LOST, message: `${keys.said}${works ? ' Kovo goes on with its other AI model.' : ''} ${next}` }]
}

/**
 * Where the key stands while its step is open again: the record of the step says `saved`.
 * @param {{ now: () => number }} ctx @param {string} home
 */
export const openKeyState = (ctx, home) => ({ kind: signInNow(home, ctx.now())?.kind === 'waiting' ? 'waiting' : 'missing' })

const USE_IT = 'kovo setup --json --found-key yes'
const ANOTHER = 'kovo setup --json --found-key no'

/** @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace */

/** Which key Kovo uses without having asked. @param {ModelPlace} place @param {string} which @param {any} credit */
const usesKey = (place, which, credit) =>
  `Kovo uses the ${keyName(place)} ${which}${credit?.kind === 'low' ? ', which has too little credit for a scan' : ''}. ` +
  `To ${isOpenRouter(place) ? 'sign in for' : 'give Kovo'} another key: \`${ANOTHER}\`.`

/** `(ends in …ab12)`. @param {string} key */
const endsIn = key => `(ends in …${keyEnding(key)})`

/** The marks of the keys Kovo has saved, of which its server has the last. @param {import('./setup-state.mjs').SetupState} state */
const savedKeys = ({ steps: { model_key: step } }) =>
  /** @type {string[]} */ (step.status === 'done' ? (step.details.savedKeys ?? []) : [])

/** Where a key in the environment comes from. */
const ENVIRONMENT = Object.freeze(['env', 'user_env'])

/**
 * The saved key came from the environment and has too little credit, and the Kovo that saved it kept no mark of it (an older version):
 * the key that is in the environment now can be that one.
 * @param {import('./setup-state.mjs').SetupState} state
 */
const unmarkedWithoutCredit = state =>
  creditWarning(state) !== null && ENVIRONMENT.includes(String(state.steps.model_key.details.source)) && savedKeys(state).length === 0

/**
 * The keys that do not count after a `--found-key yes`: it takes back the no to the key of the last question, without one every no.
 * @param {Pick<import('./setup-state.mjs').SetupState, 'passedKeys' | 'askedKey'>} state
 */
const passedAfterYes = ({ passedKeys = [], askedKey }) => (askedKey === undefined ? [] : passedKeys.filter(mark => mark !== askedKey.mark))

/**
 * The first key that is there and that Kovo has not saved already.
 * @param {object} ctx @param {import('./setup-state.mjs').SetupState} state @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @param {Pick<Parameters<typeof findModelKey>[1], 'passed' | 'kept' | 'asks'> & { isGone?: boolean }} look `isGone`: the server has lost
 *   the saved one, so that in the environment counts again
 */
const keyThere = (ctx, state, deps, { passed, isGone = false, ...look }) => findModelKey(ctx, {
  ...look,
  passed: [...passed, ...(isGone && ENVIRONMENT.includes(String(state.steps.model_key.details?.source)) ? [] : savedKeys(state))],
  place: wantedPlace(state),
  // With a saved key the user has a provider.
  chosen: state.modelProvider !== undefined || state.steps.model_key.status === 'done',
  windowsUserKey: deps.windowsUserKey,
})

/**
 * A finished browser sign-in has saved its key in the Kovo server that runs now, which still has it and uses it, and no key step has taken
 * that up yet. While no server runs (`stage`), the one that got the key is not asked. A server that does not answer that question has said
 * nothing against the key.
 * @param {object} ctx @param {string} home @param {Pick<typeof import('./setup-deps.mjs').setupDeps, 'bootId' | 'listSavedModels'>} deps
 * @param {import('./openrouter-signin.mjs').SignInSink} sink
 */
export async function hasSavedKey(ctx, home, deps, sink) {
  /** @type {Parameters<typeof settleReport>[4]} */
  const isThere = async ({ profileId }) => {
    try {
      return (await savedModels(ctx, home, deps)).some(({ id, enabled }) => id === profileId && enabled) ? 'yes' : 'no'
    } catch (error) {
      if (!(error instanceof CliError)) throw error
      return 'not_known'
    }
  }
  return (await settleReport(ctx, home, SIGN_IN, deps, sink === 'save' ? isThere : askedLater)).kind === 'counts'
}

/** {@link hasSavedKey}, and that is the provider the user wants. @param {import('./setup-state.mjs').SetupState} state */
export const savedBySignIn = async (ctx, home, state, deps, sink) =>
  isOpenRouter(wantedPlace(state)) && (await hasSavedKey(ctx, home, deps, sink))

/**
 * After the key step has passed: does this call want another key than the one that counts now? A skipped one, one of another provider,
 * one without credit (a new sign-in can pick a higher per-key limit), one that was there already, or any when there is a new one to
 * take. That of another provider and one that was there also go on once their sign-in is finished. One that the server has lost, or that
 * was refused, by itself when nothing else works (`keyStanding`).
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @param {boolean} notKnown as for {@link keyStanding}
 */
export async function wantsOtherKey(ctx, home, state, flags, deps, notKnown) {
  const step = state.steps.model_key
  if (step.status === 'skipped') return Boolean(flags['model-key'] || flags['found-key'] || flags['model-provider'])
  if (step.status !== 'done') return false
  const declined = flags['found-key'] === 'no'
  const keys = await keyStanding(ctx, localConnection(ctx, home), state, deps, notKnown)
  if (keys.kind === 'open') return true
  // The sign-in has saved another one, which is used beside it until the step has run.
  if (keys.kind === 'named' && keys.fixes.length > 0 && (declined || flags['model-key'] || (await hasSavedKey(ctx, home, deps, 'save'))))
    return true
  if (changesPlace(state)) {
    const asks = ['model-provider', 'model-region', 'model-key', 'found-key'].some(flag => flags[flag] !== undefined)
    return asks || (await savedBySignIn(ctx, home, state, deps, 'save'))
  }
  if (flags['model-region'] !== undefined) {
    // The user can have changed it in the dashboard since setup noted it.
    const saved = await savedModels(ctx, home, deps).catch(error => {
      if (!(error instanceof CliError)) throw error
      const command = kovoCommand(['setup', '--model-region', String(flags['model-region'])])
      throw new CliError(`Kovo cannot check in which region its AI model runs. ${error.message}`, {
        hint: error.hint,
        remediation: [{ code: 'try_again', message: 'Try again', command }],
      })
    })
    const used = modelAt(saved, wantedPlace(state), state)
    if (used !== undefined && regionOf(used) !== flags['model-region']) return true
  }
  if (creditWarning(state) !== null && (flags['model-key'] || declined)) return true
  if (flags['found-key'] === 'yes')
    return 'key' in (await keyThere(ctx, state, deps, { passed: passedAfterYes(state), kept: false, asks: true }))
  if (flags['model-key']) {
    const found = await keyThere(ctx, state, deps, { passed: state.passedKeys ?? [], kept: false, asks: false })
    if (found.kind === 'environment') return true
  }
  if (creditWarning(state) !== null) return false
  if (isGivenKey(state)) return false
  return declined || (await hasSavedKey(ctx, home, deps, 'save')) || (Boolean(flags['model-key']) && readSignInState(home) !== null)
}

/** From now on this key does not count, whoever looks. @param {{ now: () => number }} ctx @param {string} home @param {string} key */
function passOver(ctx, home, key) {
  const state = loadSetupState(home, ctx.now())
  saveSetupState(home, { ...state, passedKeys: [...(state.passedKeys ?? []), keyMark(key)] })
}

/**
 * `--found-key no` while a key waits for the server: one that Kovo found itself is not saved any more. One that the user gave stays.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {typeof import('./setup-deps.mjs').setupDeps} deps @returns {Promise<import('./setup-state.mjs').SetupState>}
 */
export async function declineWaitingKey(ctx, home, state, deps) {
  const record = pendingKeyRecord(home)
  if (record === null) return state
  const { key, source } = await deps.readStagedModel(ctx, home)
  if (GIVEN.includes(source)) return state
  passOver(ctx, home, key)
  dropPendingKey(home, record)
  return loadSetupState(home, ctx.now())
}

/**
 * Note in the setup state that the user wants neither the kept key nor the one in use.
 * @param {{ now: () => number }} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {ModelPlace} place of this call
 */
function saveRefusal(ctx, home, state, place) {
  const { passedKeys, keptKey, ...rest } = loadSetupState(home, ctx.now())
  // Without the kept key nothing else would say that the user has chosen its provider.
  const choice = keptKey === undefined || isOpenRouter(place) ? {} : { modelProvider: wantedPlace(state) }
  const refusedKept = keptKey === undefined ? {} : { declinedKey: keptKey }
  // The server still has that key, and uses it until there is another.
  const refused = keptKey ?? rest.steps.model_key.details
  const declinedKeyPlace = refused === undefined ? undefined : recordedPlace(refused)
  const declined = declinedKeyPlace === undefined
    ? rest
    : withUsedModel({ ...rest, declinedKeyPlace }, declinedKeyPlace.provider, String(refused?.profileId))
  saveSetupState(home, { ...choice, ...declined, ...refusedKept, ...(passedKeys === undefined ? {} : { passedKeys }) })
}

/**
 * A "later" after a no that was still open: nobody is asked for another key now, and the refused one does not come back.
 * @param {{ now: () => number }} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @returns {import('./setup-state.mjs').SetupState}
 */
export function settleRefusalForLater(ctx, home, state, flags) {
  if (!isGivenKey(state)) saveRefusal(ctx, home, state, placeOfCall(flags, state))
  forgetKeyRefusal(home)
  return loadSetupState(home, ctx.now())
}

/** @typedef {import('./setup-state.mjs').AskedKey} AskedKey */

/** The key a question is about, without the key. @param {import('./found-model-key.mjs').KeyThere} found @returns {AskedKey} */
const askedKeyOf = ({ key, from, place }) => ({ provider: place.provider, from, mark: keyMark(key) })
/** @param {AskedKey} a @param {AskedKey} b */
const sameKey = (a, b) => a.provider === b.provider && a.from === b.from && a.mark === b.mark

/**
 * `state` after a `--found-key yes` that takes back the no to the kept key: that key counts again, and its provider, which the no had
 * noted, is no wish any more: a key in the environment still comes first. A yes to the key of a later question is about that one only.
 * @param {import('./setup-state.mjs').SetupState} state
 */
function withKeptKeyBack(state) {
  const { declinedKey: keptKey, declinedKeyPlace: _, modelProvider: wish, ...rest } = state
  if (keptKey === undefined || state.askedKey !== undefined) return state
  const isMet = wish === undefined || (!wish.isAsked && samePlace(wish, recordedPlace(keptKey)))
  return { ...rest, keptKey, ...(isMet ? {} : { modelProvider: wish }) }
}

/**
 * The key step: the key Kovo was given, one that is there already (`found-model-key.mjs`), else the browser sign-in, which runs in the
 * background (never blocks, opens nothing), or for another provider the line with which the user types a key. A key that the provider
 * refuses is named, and the next one has its turn. Once a key is saved, only the provider the user chose is used.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} before
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @param {{ sink: import('./openrouter-signin.mjs').SignInSink, command: string, inChat: boolean,
 *   ask: ((question: string, onLeft: () => void) => Promise<string>) | null,
 *   show: (source: ReturnType<typeof modelKeySource>) => void, say: (text: string) => void }} how `sink`: `stage` while no server
 *   runs that can save a key; `command`: the call that takes the key up; `inChat`: the user's coding agent, not this
 *   call, explains what the user has to do; `ask`: the terminal of a person; `say`: what goes into the answer besides the outcome
 * @returns {Promise<{ kind: 'staged' } | { kind: 'once_kovo_runs' }
 *   | { kind: 'question' | 'outcome', outcome: ReturnType<typeof modelOutcome>, note: string | null }>} `once_kovo_runs`: only the server
 *   can tell whether it has the kept key; `question`: the user answers in the chat, with a yes or no to a key that Kovo found, or with the
 *   code of the sign-in; `note`: what the
 *   final message says besides, and nothing before it
 */
export async function modelKeyStep(ctx, home, before, flags, deps, how) {
  const state = flags['found-key'] === 'yes' ? withKeptKeyBack(before) : before
  if (state !== before) saveSetupState(home, state)
  // Only a server with data of before can have lost a key, and one that waits to be saved is newer.
  const asks = how.sink === 'save' && state.steps.model_key.status === 'done' && !keyReceived(home)
  const keys = asks ? await keyStanding(ctx, localConnection(ctx, home), state, deps) : { kind: /** @type {const} */ ('fine') }
  if (keys.kind === 'open') how.say(keys.said)
  const taken = await takeModelKey(ctx, home, state, flags, deps, { ...how, isGone: keys.kind !== 'fine' && keys.isGone })
  if (!('outcome' in taken)) return taken
  if (taken.kind !== 'outcome' || taken.outcome.kind !== 'done') {
    const { outcome } = taken
    const stands = keys.kind === 'open' ? { data: { ...outcome.data, modelKey: openKeyState(ctx, home) } } : {}
    return { ...taken, outcome: { ...outcome, ...stands }, note: null }
  }
  const { details } = taken.outcome
  if (details.source === 'kept') return { ...taken, note: null }
  // A new key in the environment shows that the user has changed it. Else an older one can still be there, and is not taken again.
  const older = ENVIRONMENT.includes(details.source) ? [] : savedKeys(state)
  const marks = [...older, ...(taken.mark === undefined ? [] : [taken.mark])]
  const note = details.source === 'saved_before' ? null : untestedNote(recordedPlace(details), placeInUse(state))
  await useOnly(ctx, home, state, details, taken.isAsked === true, deps, how.say)
  return { kind: taken.kind, outcome: completed({ ...details, ...(marks.length === 0 ? {} : { savedKeys: marks }) }), note }
}

/**
 * The key of {@link modelKeyStep}; `mark`: of the key it has saved, when Kovo has seen that one; `isAsked`: the user asked for the region of
 * its model.
 */
async function takeModelKey(ctx, home, state, flags, deps, { sink, command, inChat, ask, show, say, isGone }) {
  const place = placeOfCall(flags, state)
  const before = { state, say }
  const ends = (result, at = place) => ({
    kind: /** @type {const} */ ('outcome'),
    outcome: modelOutcome(result, liveSignInUrl(ctx, home, flags), command, at),
    isAsked: at.isAsked,
  })
  if (keyReceived(home)) {
    show(modelKeySource(home, flags, { kind: 'none' }))
    // It can be of another provider: the user typed it while a setup was at work.
    const at = pendingKeyPlace(home)
    const saved = await saveKeptKey(ctx, home, deps, before)
    // That key is the other one the user wanted.
    if (flags['found-key'] === 'no' && saved.kind === 'ready') forgetKeyRefusal(home)
    return { ...ends(saved, at), mark: saved.mark }
  }
  // A sign-in that is finished is newer than all that was there before.
  const signedIn = await savedBySignIn(ctx, home, state, deps, sink)
  const declines = flags['found-key'] === 'no'
  const another = declines || (Boolean(flags['model-key']) && state.steps.model_key.status === 'done')
  const chosen = state.modelProvider !== undefined
  let kept = !chosen && !flags['model-key'] && !declines
  // Only a server with data of before can have a model there.
  const hasModels = isPassed(state.steps.model_key) || state.keptKey !== undefined
  if ((chosen || flags['model-region'] !== undefined) && hasModels && sink === 'save' && !signedIn && !another) {
    const switched = await switchToSaved(ctx, home, state, place, deps, say)
    if (switched !== null) return { kind: 'outcome', outcome: switched, isAsked: place.isAsked }
  }
  /** @returns {Promise<import('./found-model-key.mjs').FoundKey>} */
  const look = async () => {
    if (signedIn) return { kind: 'none' }
    const { passedKeys: passed = [] } = loadSetupState(home, ctx.now())
    return keyThere(ctx, state, deps, { passed, kept: kept && serverMayHaveKey(home, state), asks: !inChat, isGone })
  }
  // The key a `--found-key yes` is about: the one of the last question, else the first that needs a yes. Never a second one.
  let agreed = loadSetupState(home, ctx.now()).askedKey
  if (flags['found-key'] !== undefined) {
    // A yes also takes back an earlier no to that key; a no is also about the kept key, and about the one in use.
    if (declines) saveRefusal(ctx, home, state, place)
    else {
      const { passedKeys, keptKey, ...rest } = loadSetupState(home, ctx.now())
      const stillPassed = passedAfterYes({ passedKeys, askedKey: agreed })
      saveSetupState(home, { ...rest, passedKeys: stillPassed, ...(keptKey === undefined ? {} : { keptKey }) })
    }
  }
  let found = await look()
  for (; declines && 'key' in found; found = await look()) passOver(ctx, home, found.key)
  if (declines) forgetKeyRefusal(home)
  for (; ; found = await look()) {
    // Another key, a question or a link comes before the key of the server, in later calls too.
    if (found.kind !== 'kept') noteKeyWord(home)
    if (found.kind !== 'kept') show(modelKeySource(home, flags, found))
    if (found.kind === 'none') break
    if (found.kind === 'kept') {
      if (sink === 'stage') return { kind: 'once_kovo_runs' }
      const outcome = await keptKeyOutcome(ctx, home, state, deps, say)
      if (outcome !== null) {
        deps.stopSignInListener(home)
        return { kind: 'outcome', outcome }
      }
      kept = false
      continue
    }
    const which = `${found.from} ${endsIn(found.key)}`
    // With the region the user chose.
    const at = found.place.provider === place.provider ? place : found.place
    const asked = askedKeyOf(found)
    if (found.kind !== 'environment') agreed ??= asked
    const saidYes = flags['found-key'] === 'yes' && agreed !== undefined && sameKey(agreed, asked)
    if (found.kind !== 'environment' && !saidYes) {
      const question = `Kovo found ${aKey(at)} ${which}. Use it for Kovo?`
      saveSetupState(home, { ...loadSetupState(home, ctx.now()), askedKey: asked })
      const answer = ask === null ? 'left' : await confirm(ask, question, 'yes')
      if (answer === 'left') return { kind: 'question', outcome: mayUse(question, found.yes) }
      if (answer === 'no') {
        passOver(ctx, home, found.key)
        continue
      }
    }
    const { name } = providerAt(at)
    const prepared = await deps.prepareOpenRouter(ctx, { found, place: at })
    if (prepared.kind === 'needs_human') {
      passOver(ctx, home, found.key)
      say(prepared.stage === 'key_input'
        ? `The value ${which} is not ${aKey(at)}, so Kovo does not use it.`
        : `${name} refused the key ${which}, so Kovo does not use it.`)
      continue
    }
    if (prepared.kind !== 'prepared') return ends(prepared, at)
    // Saved already or not, this key does not help a user who wants another one than a key without credit. One with credit does.
    if (flags['found-key'] !== 'yes' && prepared.credit.kind === 'low' && unmarkedWithoutCredit(state)) {
      passOver(ctx, home, found.key)
      say(`The key ${which} has too little credit for a scan, so Kovo does not take it in place of the saved one.`)
      continue
    }
    const saved = sink === 'stage' ? null : await deps.saveOpenRouter(ctx, localConnection(ctx, home), { ...prepared, place: at }, before)
    if (saved?.kind === 'blocked' && saved.answered && !isOpenRouter(at)) {
      // Only its test call shows what else is wrong with such a key, and setup would find it again each time.
      passOver(ctx, home, found.key)
      say(`${saved.reason} So Kovo does not use the key ${which}.`)
      continue
    }
    if (saved !== null && saved.kind !== 'ready') return ends(saved, at)
    if (saved === null) {
      await deps.stageModel(ctx, home, { ...prepared, place: at })
      // The yes to this key chose its provider, which setup has to know until it can save the key.
      if (at !== place) saveSetupState(home, { ...loadSetupState(home, ctx.now()), modelProvider: at })
    }
    deps.stopSignInListener(home)
    say(usesKey(at, which, prepared.credit))
    return saved === null ? { kind: 'staged' } : { ...ends(saved, at), mark: keyMark(found.key) }
  }
  if (!isOpenRouter(place)) {
    // A link that still waits is of an OpenRouter key.
    deps.stopSignInListener(home)
    if (inChat) return ends({ kind: 'in_chat' })
    noteKeyLine(home, ctx.now())
    return ends(typedKeyRequest(ctx, place))
  }
  const { url, origin } = localConnection(ctx, home)
  const signed = await deps.browserSignIn(ctx, home, {
    ...{ sink, conn: sink === 'stage' ? null : { url, origin }, inChat },
    ...{ forceBrowser: Boolean(flags['browser-signin']), forceCode: flags['signin-code'] !== undefined },
  })
  // The user brings the code into the chat, as they answer a question.
  if ('way' in signed && signed.way === 'code') return { ...ends(signed), kind: 'question' }
  if (signed.kind === 'ready') {
    if (signed.said === null) await sayLimitOfOlder(ctx, home, state, signed.profileId, deps, say)
    else signed.said.forEach(say)
  }
  if (signed.kind !== 'staged') return ends(signed)
  // The link was from before the server ran, and the user has just used it.
  if (sink === 'save') return takeModelKey(ctx, home, state, flags, deps, { sink, command, inChat, ask, show, say, isGone })
  return { kind: 'staged' }
}

/**
 * The key step before its turn: Kovo's server does not run yet, because Kovo works in the background or Windows has to restart, and the
 * user has time now. The key is kept until the step saves it.
 * @param {Pick<Parameters<typeof modelKeyStep>[5], 'ask' | 'show'>} how
 * @returns {Promise<{ said: string[], asks: { kind: 'question' | 'outcome', outcome: ReturnType<typeof modelOutcome> } | null }>}
 *   `said`: which key Kovo has found, or does not use; `asks`: null when there is nothing to ask the user for
 */
export async function keyAhead(ctx, home, state, flags, deps, { ask, show }) {
  /** @type {string[]} */
  const said = []
  if (isPassed(state.steps.model_key) || keyReceived(home) || flags['skip-model-key']) return { said, asks: null }
  // The record of that sign-in is for the step itself: a new link would replace it.
  if (await savedBySignIn(ctx, home, state, deps, 'stage')) return { said, asks: null }
  const taken = await modelKeyStep(ctx, home, state, flags, deps, {
    ...{ sink: 'stage', command: STEP_COMMAND_RESUME, inChat: false, ask, show, say: text => said.push(text) },
  })
  if (!('outcome' in taken)) return { said, asks: null }
  const { outcome } = taken
  if (outcome.kind !== 'failed') return { said, asks: taken }
  return { said, asks: { ...taken, outcome: { ...outcome, reason: redactText(outcome.reason) } } }
}

/**
 * Kovo works in the background, and the same answer asks for the key.
 * @param {Function} emit @param {import('./setup-state.mjs').SetupState} state
 * @param {Parameters<typeof emitRunning>[2]} step @param {Parameters<typeof emitRunning>[3]} poll
 * @param {Awaited<ReturnType<typeof keyAhead>>['asks']} asks
 */
export function emitRunningAndKey(emit, state, step, poll, asks) {
  if (asks === null) return emitRunning(emit, state, step, poll)
  const { kind, outcome } = asks
  const progress = runningText(step, poll)
  const job = runningJobData(poll)
  const running = { ...stoppedData(state, { kind: 'running', step, command: WAIT_COMMAND }), job }
  if (outcome.kind !== 'needs_human') {
    // The key step tries it again, so nothing has failed yet.
    const text = `${progress} ${outcome.reason} ${WAIT_UNTIL_OVER}`
    return emit('ok', text, running, [WAIT_FIX, ...outcome.remediation.filter(fix => fix.command !== STEP_COMMAND_RESUME)])
  }
  const { reason, action, fixes } = outcome
  const { next: _, ...data } = outcome.data
  const message = `${progress}\n\n${reason}`
  if (kind === 'question') {
    // The user answers in the chat, so the agent has nothing to wait for.
    const stopped = stoppedData(state, { kind: 'needs_human', step: 'model_key', reason, action, command: STEP_COMMAND_RESUME })
    return emit('needs_human', message, { ...stopped, job, ...data }, fixes)
  }
  return emit('needs_human', message, { ...running, ...data }, fixes.map(fix => (fix.command === WAIT_COMMAND ? WAIT_FIX : fix)))
}

/**
 * The one question about a key that is not Kovo's to take. Nothing is copied before the answer.
 * @param {string} question @param {string} yes
 */
const mayUse = (question, yes) => ({
  ...needsHuman(question, 'Say whether Kovo may use that key.'),
  fixes: [
    remediation(`Yes: ${yes}`, USE_IT),
    remediation('No: sign in to OpenRouter for another key', ANOTHER),
  ],
  data: { signInUrl: null },
})
