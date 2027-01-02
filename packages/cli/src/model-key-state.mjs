// Where the model key of this install stands, worked out from what is on disk. Every answer of `kovo setup` and `kovo status`
// carries it (`setup-envelope.mjs`), so an agent sees at once that a key arrived, also while Kovo itself cannot run yet.
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { keyLine } from './key-line.mjs'
import { keyName, wantedPlace } from './model-providers.mjs'
import { listenerFailure, pendingKeyFile, pendingKeyPlace, signInNow, signInStatePath } from './openrouter-signin.mjs'
import { sessionPath } from './rpc.mjs'
import { activeSetupRun, mtimeOrNull } from './setup-lock.mjs'
import { isPassed, loadSetupState, setupStatePath } from './setup-state.mjs'
import { settleSkippedSignIn, signInFailureMessage } from './signin-failure.mjs'
import { isTold, nameEnd, toldMark } from './told.mjs'
import { assertNever, CliError } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {import('./told.mjs').End} End
 * @typedef {{ kind: 'missing' } | { kind: 'waiting' } | { kind: 'received' } | { kind: 'saved' } | { kind: 'skipped' }
 *   | { kind: 'earlier_install' } | { kind: 'refused', failure: SignInFailure } | { kind: 'unknown' }} ModelKeyState
 *   `waiting`: a sign-in link is open; `received`: the provider accepted the key, and Kovo keeps it until its server can save it;
 *   `earlier_install`: a server of before setup can have one, which setup looks for once Kovo runs; `refused`: the last key
 *   given did not get into Kovo, and `failure` says where and why; `unknown`: the setup state cannot be read
 * @typedef {{ kind: 'waiting' } | { kind: 'received' | 'saved', end: End } | { kind: 'failed', failure: SignInFailure, end: End }
 *   | { kind: 'nothing' }} KeyTurn whose turn it is with the key. `waiting`: the user's (a link is open, or they were given the line for
 *   a typed key), or a setup is taking the key; `failed`: refused, cancelled, or the link has ended; `nothing`: no key is
 *   asked for
 */

/** The sentence that goes with `received`, in the terminal and for an agent. @param {string} home */
export const keyReceivedText = home => `Your ${keyName(pendingKeyPlace(home))} was received; Kovo saves it as soon as it runs.`

/** Whose key this is about: the one that waits to be saved, else the one setup wants. @param {string} home @param {SetupState} state */
export const keyPlace = (home, state) => (keyReceived(home) ? pendingKeyPlace(home) : wantedPlace(state))

/** The key, as `told.mjs` knows it. */
export const MODEL_KEY = 'model_key'

/** The stages at which there was a key. Before them only a sign-in ended, so the key is still missing. */
const KEY_STAGES = Object.freeze(['key_input', 'key_check', 'key_save'])

/** Is a key kept for the server to save? @param {string} home */
export const keyReceived = home => existsSync(pendingKeyFile(home))

/**
 * A received key settles what an earlier attempt left in the key step (a failure, a link to click). Pure.
 * @param {SetupState} state @returns {SetupState} the same object when there is nothing to settle
 */
export function withReceivedKey(state) {
  const settled = settleSkippedSignIn(state)
  if (settled.steps.model_key.status !== 'needs_human') return settled
  return { ...settled, steps: { ...settled.steps, model_key: { status: 'pending' } } }
}

/** @param {{ now: () => number }} ctx @param {string} home @returns {ModelKeyState} */
export function modelKeyState(ctx, home) {
  // First: it is newer than anything setup has recorded.
  if (keyReceived(home)) return { kind: 'received' }
  let state
  try {
    state = loadSetupState(home, ctx.now())
  } catch (error) {
    // The answer that carries this is the error about that file.
    if (error instanceof CliError) return { kind: 'unknown' }
    throw error
  }
  const { model_key: step } = state.steps
  if (step.status === 'done') return { kind: 'saved' }
  const listener = signInNow(home, ctx.now())
  if (listener?.kind === 'saved') return { kind: 'saved' }
  const failure = (listener && listenerFailure(listener)) ?? (isPassed(step) ? undefined : state.signInFailure)
  if (failure !== undefined && KEY_STAGES.includes(failure.stage)) return { kind: 'refused', failure }
  if (listener?.kind === 'waiting') return { kind: 'waiting' }
  if (step.status === 'skipped' || state.modelKeyChoice === 'skip') return { kind: 'skipped' }
  return { kind: serverMayHaveKey(home, state) ? 'earlier_install' : 'missing' }
}

/** There once the user has said anything about a key in this home, in whatever call. Only a purge deletes it. @param {string} home */
const keyWordFile = home => join(home, 'key-word')

/** Needs no turn at setup. @param {string} home */
export function noteKeyWord(home) {
  try {
    if (!existsSync(keyWordFile(home))) writeFileDurable(keyWordFile(home), '', 0o600)
  } catch (error) {
    throw new CliError(`Kovo stopped, because it cannot write to its folder ${home}: ${/** @type {Error} */ (error).message}`)
  }
}

/** May a key count that the server has already: one of setup's own, or any? @param {string} home @param {SetupState} state */
export const serverMayHaveKey = (home, state) =>
  state.keptKey !== undefined || (state.isFirst === true && !existsSync(keyWordFile(home)) && existsSync(sessionPath(home)))

/** @param {string} kind @param {string | number | null} at when @returns {End} */
const keyEnd = (kind, at) => ({ thing: MODEL_KEY, mark: `${kind} ${at}` })

/** That the key has come: news once for each key. @param {string} home */
const receivedEnd = home => keyEnd('received', mtimeOrNull(pendingKeyFile(home)))

/** Whether the agent has told the user that a key came. @param {string} home */
export const toldReceived = home => toldMark(home, MODEL_KEY)?.startsWith('received ') === true

/**
 * An answer to the agent, with `text`, says where the key stands. That none is there yet is told as well: only an agent that has heard of
 * the key hears that it is saved. Nothing is noted while the setup state cannot be read: the answer is the error about that file.
 * @param {{ now: () => number } & import('./told.mjs').Names} ctx @param {string} home @param {string} text
 */
export function nameKeyTurn(ctx, home, text) {
  // Also while a setup takes it, which is no end for a wait yet.
  if (keyReceived(home) && text.includes(keyReceivedText(home))) return nameEnd(ctx, home, receivedEnd(home))
  let turn
  try {
    turn = keyTurn(ctx, home, false)
  } catch (error) {
    if (error instanceof CliError) return
    throw error
  }
  if (turn.kind === 'waiting' || turn.kind === 'nothing') {
    // Before setup has begun nobody asks for one, and a look at it leaves no file behind.
    if (existsSync(setupStatePath(home)) && toldMark(home, MODEL_KEY) === null) nameEnd(ctx, home, { thing: MODEL_KEY, mark: 'open' })
  } else if (turn.kind !== 'failed' || text.includes(turn.failure.reason)) nameEnd(ctx, home, turn.end)
}

/**
 * Whose turn it is with the key, for `kovo wait` and for an answer that could name it.
 * @param {{ now: () => number }} ctx @param {string} home
 * @param {boolean} waited a key was asked for before: while a setup is at work, that nothing is asked for any more is only half the story
 * @returns {KeyTurn} throws when the setup state cannot be read
 */
export function keyTurn(ctx, home, waited) {
  const { steps: { model_key: step } } = loadSetupState(home, ctx.now())
  const key = modelKeyState(ctx, home)
  // The setup that took it goes on for some seconds, and no other one can start before that.
  if (key.kind === 'received') {
    const end = receivedEnd(home)
    return activeSetupRun(home) !== null && !isTold(home, end) ? { kind: 'waiting' } : { kind: 'received', end }
  }
  const signIn = signInNow(home, ctx.now())
  // Of a new sign-in after the step has passed, too: the key of before still counts then.
  const ended = signIn && listenerFailure(signIn)
  // Whatever the step says: it may not be next yet, or have passed. One that passed after the line was given has settled it.
  const passedAt = step.status === 'done' || step.status === 'skipped' ? Date.parse(step.at) : 0
  const line = keyLine(home)
  // The newest of all, and no sign-in has brought a key since.
  const settledAt = ended ? Math.max(passedAt, Date.parse(ended.at)) : passedAt
  if (line?.kind === 'refused' && signIn?.kind !== 'saved' && Date.parse(line.failure.at) >= settledAt) {
    const end = keyEnd('failed', line.failure.at)
    if (!isTold(home, end)) return { kind: 'failed', failure: line.failure, end }
    return { kind: signIn?.kind === 'waiting' ? 'waiting' : 'nothing' }
  }
  if (ended) return { kind: 'failed', failure: ended, end: keyEnd('failed', ended.at) }
  if (line?.kind === 'given' && line.at >= passedAt) return { kind: 'waiting' }
  // A key was refused since setup last asked: setup asks again. Its `needs_human` is newer than the refusal.
  if (key.kind === 'refused' && step.status !== 'needs_human')
    return { kind: 'failed', failure: key.failure, end: keyEnd('failed', key.failure.at) }
  if (signIn?.kind === 'waiting') return { kind: 'waiting' }
  if (key.kind === 'saved') {
    // The browser sign-in has saved it, and no setup has taken that up yet.
    const isBySignIn = signIn?.kind === 'saved'
    return { kind: 'saved', end: keyEnd('saved', isBySignIn ? mtimeOrNull(signInStatePath(home)) : passedAt) }
  }
  return { kind: waited && activeSetupRun(home) !== null ? 'waiting' : 'nothing' }
}

/**
 * `data.modelKey` of an answer, and its message with the sentence the state of the key needs, if it does not have it yet.
 * The reason of a refused key is only in the message: each fact once. That a key came, an agent reads in one answer only.
 * @param {{ now: () => number }} ctx @param {string} home @param {string} message
 * @param {'agent' | 'person'} reader the person who gave a refused key has read about it already
 */
export function withModelKey(ctx, home, message, reader) {
  const key = modelKeyState(ctx, home)
  switch (key.kind) {
    case 'received': {
      const received = keyReceivedText(home)
      const isKnown = reader === 'agent' && isTold(home, receivedEnd(home))
      return { message: isKnown || message.includes(received) ? message : `${received} ${message}`, modelKey: key }
    }
    case 'refused': {
      const { stage, reason } = key.failure
      const said = reader === 'person' || message.includes(reason) ? message : `${signInFailureMessage(key.failure)} ${message}`
      return { message: said, modelKey: { kind: key.kind, stage } }
    }
    case 'missing':
    case 'waiting':
    case 'saved':
    case 'skipped':
    case 'earlier_install':
    case 'unknown':
      return { message, modelKey: key }
    default:
      return assertNever(key, 'model key state')
  }
}
