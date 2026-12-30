// Where the OpenRouter key of this install stands, worked out from what is on disk. Every answer of `kovo setup` and `kovo status`
// carries it (`setup-envelope.mjs`), so an agent sees at once that a key arrived, also while Kovo itself cannot run yet.
import { existsSync } from 'node:fs'
import { isRemoteSession } from './openrouter-auth.mjs'
import { listenerFailure, pendingKeyFile, signInNow } from './openrouter-signin.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { isPassed, loadSetupState } from './setup-state.mjs'
import { settleSkippedSignIn, signInFailureMessage } from './signin-failure.mjs'
import { assertNever, CliError } from './util.mjs'

/**
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {{ kind: 'missing' } | { kind: 'waiting' } | { kind: 'received' } | { kind: 'saved' } | { kind: 'skipped' }
 *   | { kind: 'earlier_install' } | { kind: 'refused', failure: SignInFailure } | { kind: 'unknown' }} ModelKeyState
 *   `waiting`: a sign-in link is open; `received`: OpenRouter accepted the key, and Kovo keeps it until its server can save it;
 *   `earlier_install`: the kept data of an earlier install has one, which setup looks for once Kovo runs; `refused`: the last key
 *   given did not get into Kovo, and `failure` says where and why; `unknown`: the setup state cannot be read
 * @typedef {{ kind: 'waiting' } | { kind: 'received' } | { kind: 'saved' } | { kind: 'failed', failure: SignInFailure }
 *   | { kind: 'nothing' }} KeyTurn whose turn it is with the key. `waiting`: the user's (a link is open, or a remote session was given
 *   the line for its key), or a setup is taking the key; `failed`: refused, cancelled, or the link has ended; `nothing`: no key is
 *   asked for
 */

/** The sentence that goes with `received`, in the terminal and for an agent. */
export const KEY_RECEIVED = 'Your OpenRouter key was received; Kovo saves it as soon as it runs.'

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
  return { kind: state.keptKey === undefined ? 'missing' : 'earlier_install' }
}

/**
 * Whose turn it is with the key, for `kovo wait` and for an answer that could name it.
 * @param {{ now: () => number, env: Record<string, string | undefined> }} ctx @param {string} home
 * @param {boolean} waited a key was asked for before: while a setup is at work, that nothing is asked for any more is only half the story
 * @returns {KeyTurn} throws when the setup state cannot be read
 */
export function keyTurn(ctx, home, waited) {
  const { restartPending, steps: { model_key: step } } = loadSetupState(home, ctx.now())
  const key = modelKeyState(ctx, home)
  // The setup that took it goes on for some seconds, and no other one can start before that.
  if (key.kind === 'received') return { kind: activeSetupRun(home) === null ? 'received' : 'waiting' }
  const signIn = signInNow(home, ctx.now())
  // Of a new sign-in after the step has passed, too: the key of before still counts then.
  const ended = signIn && listenerFailure(signIn)
  if (ended) return { kind: 'failed', failure: ended }
  // A key was refused since setup last asked: setup asks again. Its `needs_human` is newer than the refusal.
  if (key.kind === 'refused' && step.status !== 'needs_human') return { kind: 'failed', failure: key.failure }
  if (signIn?.kind === 'waiting') return { kind: 'waiting' }
  if (key.kind === 'saved') return { kind: 'saved' }
  // No file says that a line for the key was given: over SSH setup asks in no other way. Before a Windows restart its step is not next.
  const asked = step.status === 'needs_human' || (restartPending && step.status === 'pending')
  if (asked && isRemoteSession(ctx.env) && (key.kind === 'missing' || key.kind === 'refused')) return { kind: 'waiting' }
  return { kind: waited && activeSetupRun(home) !== null ? 'waiting' : 'nothing' }
}

/**
 * `data.modelKey` of an answer, and its message with the sentence the state of the key needs, if it does not have it yet.
 * The reason of a refused key is only in the message: each fact once.
 * @param {{ now: () => number }} ctx @param {string} home @param {string} message
 * @param {'agent' | 'person'} reader the person who gave a refused key has read about it already
 */
export function withModelKey(ctx, home, message, reader) {
  const key = modelKeyState(ctx, home)
  switch (key.kind) {
    case 'received':
      return { message: message.includes(KEY_RECEIVED) ? message : `${KEY_RECEIVED} ${message}`, modelKey: key }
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
      return assertNever(key, 'OpenRouter key state')
  }
}
