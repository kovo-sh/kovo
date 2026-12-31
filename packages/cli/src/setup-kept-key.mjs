// The model keys setup does not have to ask for (again).
// - The key the user just typed or piped is kept at once, before the server that saves it runs.
// - After a reinstall: a plain uninstall keeps the data of the Kovo server, and the OpenRouter key is in it, so setup asks the
//   server that runs on that data before it asks the user. The server never gives the key itself back.
// - One that is on this computer (`found-model-key.mjs`): in the environment, or saved by another tool.
import { findModelKey, keyEnding } from './found-model-key.mjs'
import { noteKeyLine } from './key-line.mjs'
import { creditWarning } from './model-credit.mjs'
import { OPENROUTER_DEFAULT_PROFILE } from './openrouter-auth.mjs'
import { readSignInState } from './openrouter-signin.mjs'
import { keyReceived } from './model-key-state.mjs'
import { rpcCall } from './rpc.mjs'
import { confirm } from './setup-host.mjs'
import {
  completed, FINISH_MODEL_KEY, liveSignInUrl, localConnection, modelKeySource, modelOutcome, needsHuman, remediation, saveKeptKey,
  STEP_COMMAND_RESUME,
} from './setup-recovery.mjs'
import { isPassed, loadSetupState, saveSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

/** The model profiles the server has, each with its key. @param {object} ctx @param {object} conn @returns {Promise<unknown>} */
export const listSavedModels = (ctx, conn) => rpcCall(ctx, conn, 'listModels', undefined)

/**
 * Check the key this call was given (typed or piped) with OpenRouter, and keep it until the model_key step saves it. This needs
 * neither the Kovo server nor the setup lock. The key is newer than any sign-in that still waits, so that one ends.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @returns {Promise<{ kind: 'kept' } | { kind: 'not_kept', outcome: ReturnType<typeof modelOutcome>,
 *   failure: { stage: import('./openrouter-auth.mjs').SignInStage, reason: string } }>}
 */
export async function keepGivenKey(ctx, home, state, flags, deps) {
  const prepared = await deps.prepareOpenRouter(ctx, { keyStdin: true })
  if (prepared.kind !== 'prepared') {
    const command = isPassed(state.steps.model_key) ? FINISH_MODEL_KEY : STEP_COMMAND_RESUME
    const outcome = modelOutcome(prepared, liveSignInUrl(ctx, home, flags), command)
    return { kind: 'not_kept', outcome, failure: { stage: prepared.stage, reason: prepared.reason } }
  }
  // In this order: a `kovo wait` never sees the link gone and no key.
  await deps.stageModel(ctx, home, prepared)
  deps.stopSignInListener(home)
  return { kind: 'kept' }
}

/**
 * The key step's outcome when the server still has the key an earlier install saved; null when it is gone (the data was deleted, or
 * the user removed the key).
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {{ listSavedModels: typeof listSavedModels }} deps @param {(text: string) => void} say
 */
export async function keptKeyOutcome(ctx, home, state, deps, say) {
  if (state.keptKey === undefined) return null
  const models = await deps.listSavedModels(ctx, localConnection(ctx, home))
  const usable = (Array.isArray(models) ? models : []).filter(model =>
    model?.enabled === true && typeof model.id === 'string' && model.endpoint === OPENROUTER_DEFAULT_PROFILE.endpoint)
  const [other] = usable
  if (other === undefined) return null
  const same = usable.some(({ id }) => id === state.keptKey?.profileId)
  // Another one was added in the dashboard since: nothing is known about its credit.
  const added = { profileId: other.id, profileName: other.name, model: other.model, credit: { kind: 'ok', balanceUsd: null } }
  const details = same ? state.keptKey : added
  say(usesKey('that an earlier install saved', details.credit))
  return completed({ ...details, source: 'kept' })
}

const USE_IT = 'kovo setup --json --found-key yes'
const ANOTHER = 'kovo setup --json --found-key no'
/** Where a key comes from that was not there already. */
const GIVEN = Object.freeze(['oauth', 'stdin'])

/** Which key Kovo uses without having asked. @param {string} which @param {any} credit */
const usesKey = (which, credit) =>
  `Kovo uses the OpenRouter key ${which}${credit?.kind === 'low' ? ', which has too little credit for a scan' : ''}. ` +
  `To sign in for another key: \`${ANOTHER}\`.`

/** `(ends in …ab12)`. @param {string} key */
const endsIn = key => `(ends in …${keyEnding(key)})`

/**
 * After the key step has passed: does this call want another key than the one that counts now? A skipped one, one without credit (a
 * new sign-in can pick a higher per-key limit), or one that was there already. The last also goes on once its sign-in is finished.
 * @param {string} home @param {import('./setup-state.mjs').SetupState} state @param {Record<string, unknown>} flags
 */
export function wantsOtherKey(home, state, flags) {
  const step = state.steps.model_key
  if (step.status === 'skipped') return Boolean(flags['model-key'] || flags['found-key'])
  if (step.status !== 'done') return false
  const declined = flags['found-key'] === 'no'
  if (creditWarning(state) !== null) return Boolean(flags['model-key']) || declined
  if (GIVEN.includes(String(step.details.source))) return false
  const signIn = readSignInState(home)
  return declined || signIn?.kind === 'saved' || (Boolean(flags['model-key']) && signIn !== null)
}

/** From now on this key does not count, whoever looks. @param {{ now: () => number }} ctx @param {string} home @param {string} key */
function passOver(ctx, home, key) {
  const state = loadSetupState(home, ctx.now())
  saveSetupState(home, { ...state, passedKeys: [...(state.passedKeys ?? []), keyEnding(key)] })
}

/**
 * The key step: the key Kovo was given, one that is there already (`found-model-key.mjs`), else the browser sign-in, which runs in the
 * background (never blocks, opens nothing). A key that OpenRouter refuses is named, and the next one has its turn.
 * @param {object} ctx @param {string} home @param {import('./setup-state.mjs').SetupState} state
 * @param {Record<string, unknown>} flags @param {typeof import('./setup-deps.mjs').setupDeps} deps
 * @param {{ sink: import('./openrouter-signin.mjs').SignInSink, command: string, inChat: boolean,
 *   ask: ((question: string, onLeft: () => void) => Promise<string>) | null,
 *   show: (source: ReturnType<typeof modelKeySource>) => void, say: (text: string) => void }} how `sink`: `stage` before a Windows
 *   restart, when no server can save a key; `command`: the call that takes the key up; `inChat`: the user's coding agent, not this
 *   call, explains what the user has to do; `ask`: the terminal of a person; `say`: what goes into the answer besides the outcome
 * @returns {Promise<{ kind: 'staged' } | { kind: 'after_restart' }
 *   | { kind: 'question' | 'outcome', outcome: ReturnType<typeof modelOutcome> }>} `after_restart`: only the server can tell whether it
 *   has the kept key; `question`: Kovo found a key that it may only use once the user has agreed
 */
export async function modelKeyStep(ctx, home, state, flags, deps, { sink, command, inChat, ask, show, say }) {
  const ends = result => ({
    kind: /** @type {const} */ ('outcome'),
    outcome: modelOutcome(result, liveSignInUrl(ctx, home, flags), command),
  })
  if (keyReceived(home)) {
    show(modelKeySource(home, flags, { kind: 'none' }))
    return ends(await saveKeptKey(ctx, home, deps))
  }
  // A sign-in that is finished is newer than all that was there before.
  const signedIn = readSignInState(home)?.kind === 'saved'
  const another = flags['found-key'] === 'no' || (Boolean(flags['model-key']) && state.steps.model_key.status === 'done')
  let kept = state.keptKey !== undefined && !flags['model-key'] && !another
  /** @returns {Promise<import('./found-model-key.mjs').FoundKey>} */
  const look = async () => {
    if (signedIn) return { kind: 'none' }
    const { passedKeys: passed = [] } = loadSetupState(home, ctx.now())
    return findModelKey(ctx, { passed, kept, tools: !inChat, windowsUserKey: deps.windowsUserKey })
  }
  if (flags['found-key'] !== undefined) {
    // A yes also takes back an earlier no; a no is also about the kept key.
    const { passedKeys, keptKey, ...rest } = loadSetupState(home, ctx.now())
    if (another) saveSetupState(home, { ...rest, ...(passedKeys === undefined ? {} : { passedKeys }) })
    else saveSetupState(home, { ...rest, ...(keptKey === undefined ? {} : { keptKey }) })
  }
  let found = await look()
  for (; another && 'key' in found; found = await look()) passOver(ctx, home, found.key)
  if (found.kind !== 'kept') show(modelKeySource(home, flags, found))
  for (; found.kind !== 'none'; found = await look()) {
    if (found.kind === 'kept') {
      if (sink === 'stage') return { kind: 'after_restart' }
      const outcome = await keptKeyOutcome(ctx, home, state, deps, say)
      if (outcome !== null) {
        deps.stopSignInListener(home)
        return { kind: 'outcome', outcome }
      }
      kept = false
      continue
    }
    const which = `${found.from} ${endsIn(found.key)}`
    if (found.kind === 'tool' && flags['found-key'] !== 'yes') {
      const question = `Kovo found an OpenRouter key ${which}. Use it for Kovo?`
      const answer = ask === null ? 'left' : await confirm(ask, question, 'yes')
      if (answer === 'left') return { kind: 'question', outcome: mayUse(question, found.tool) }
      if (answer === 'no') {
        passOver(ctx, home, found.key)
        continue
      }
    }
    const prepared = await deps.prepareOpenRouter(ctx, { found })
    if (prepared.kind === 'needs_human') {
      passOver(ctx, home, found.key)
      say(prepared.stage === 'key_input'
        ? `The value ${which} is not an OpenRouter key, so Kovo does not use it.`
        : `OpenRouter refused the key ${which}, so Kovo does not use it.`)
      continue
    }
    if (prepared.kind !== 'prepared') return ends(prepared)
    const saved = sink === 'stage' ? null : await deps.saveOpenRouter(ctx, localConnection(ctx, home), prepared)
    if (saved !== null && saved.kind !== 'ready') return ends(saved)
    if (saved === null) await deps.stageModel(ctx, home, prepared)
    deps.stopSignInListener(home)
    say(usesKey(which, prepared.credit))
    return saved === null ? { kind: 'staged' } : ends(saved)
  }
  const { url, origin } = localConnection(ctx, home)
  const signed = await deps.browserSignIn(ctx, home, {
    ...{ sink, conn: sink === 'stage' ? null : { url, origin }, forceBrowser: Boolean(flags['browser-signin']), inChat },
  })
  if (signed.kind === 'remote') noteKeyLine(home, ctx.now())
  if (signed.kind !== 'staged') return ends(signed)
  if (sink === 'save') throw new CliError('Unexpected staged OpenRouter sign-in.')
  return { kind: 'staged' }
}

/** The one question about a key another tool saved. Nothing is copied before the answer. @param {string} question @param {string} tool */
const mayUse = (question, tool) => ({
  ...needsHuman(question, 'Say whether Kovo may use that key.'),
  fixes: [
    remediation(`Yes: use the key that ${tool} saved`, USE_IT),
    remediation('No: sign in to OpenRouter for another key', ANOTHER),
  ],
  data: { signInUrl: null },
})
