// Durable record of the last key that did not get into Kovo: a failed OpenRouter browser sign-in, or a typed or piped key (step
// `model_key`).
//
// The detached listener (`openrouter-signin.mjs`) only leaves its failure in `<kovoHome>/run/openrouter-signin.json`,
// which the next sign-in replaces. Whoever sees it first (`kovo status --json` or `kovo setup --json`) records it
// here: `signInFailure` in `<kovoHome>/setup-state.json` (cleared by `applyOutcome` once the key step is done or
// skipped, by `settleSkippedSignIn` as soon as the user chooses to skip the key, and by `supersedeSignInFailure` once
// a newer sign-in is waiting) plus one line in
// `<kovoHome>/logs/setup.log`. Non-secret text only: reasons are already redacted.
import { redactText } from './fix-prompt.mjs'
import { forgetKeyLine } from './key-line.mjs'
import { keyName, OPENROUTER_PLACE } from './model-providers.mjs'
import { appendSetupLog } from './setup-log.mjs'
import { applyOutcome, isPassed, loadSetupState, nextStep, saveSetupState } from './setup-state.mjs'

/**
 * @typedef {import('./openrouter-auth.mjs').SignInStage} SignInStage
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 */

/** How a failure names its provider; without a name it is about OpenRouter. @param {ModelPlace} place */
export const failedProvider = ({ provider }) => (provider === 'openrouter' ? {} : { provider })
/** @param {SignInFailure} failure @returns {ModelPlace} */
const placeOfFailure = ({ provider }) => (provider === undefined ? OPENROUTER_PLACE : { provider, region: 'any' })

/** @type {Record<Exclude<SignInStage, 'link_ended'>, string>} */
const STAGE_TEXT = {
  key_input: 'reading the key',
  callback: 'waiting for the browser',
  code_exchange: 'exchanging the sign-in code',
  key_check: 'checking the new key',
  key_save: 'saving the key to Kovo',
}

/** The failed step's remediation: retry first, then the two ways around the browser. */
const SIGN_IN_RETRY = Object.freeze([
  { text: 'Retry the OpenRouter sign-in', command: 'kovo setup --json' },
  { text: 'Give Kovo an existing OpenRouter key instead', command: 'kovo setup --json --key-stdin' },
  { text: 'Skip for now and add the OpenRouter key later in the dashboard', command: 'kovo setup --json --skip-model-key' },
])

/** @param {SignInFailure} failure */
const retryOf = failure => {
  if (failure.provider === undefined) return [...SIGN_IN_RETRY]
  const key = keyName(placeOfFailure(failure))
  return [
    { text: `Ask for the ${key} again`, command: 'kovo setup --json' },
    { text: `Skip for now and add the ${key} later in the dashboard`, command: 'kovo setup --json --skip-model-key' },
  ]
}

/** One plain sentence, reason first. @param {SignInFailure} failure */
export function signInFailureMessage(failure) {
  if (failure.provider !== undefined) return `The ${keyName(placeOfFailure(failure))} is not in Kovo: ${failure.reason}`
  // Nothing went wrong: the user read first, or was away.
  if (failure.stage === 'link_ended') return `${failure.reason} The next \`kovo setup --json\` gives a fresh one.`
  return `The OpenRouter sign-in failed while ${STAGE_TEXT[failure.stage]}: ${failure.reason}`
}

/**
 * The key step's record for a failed sign-in. When the key step is next it goes through `applyOutcome`. While a
 * Windows restart is pending (the key is front-loaded before the restart, so `runtime` is not passed yet) it is
 * recorded directly: still unpassed, so the step order is intact and the step runs again after the restart.
 * @param {SetupState} state @param {SignInFailure} safe @param {number} nowMs @returns {SetupState}
 */
function withFailedKeyStep(state, safe, nowMs) {
  const outcome = { kind: 'failed', reason: signInFailureMessage(safe), remediation: retryOf(safe) }
  if (nextStep(state) === 'model_key') return applyOutcome(state, 'model_key', outcome, nowMs)
  if (!state.restartPending || isPassed(state.steps.model_key)) return state
  const record = { status: 'failed', at: new Date(nowMs).toISOString(), reason: outcome.reason, remediation: outcome.remediation }
  return { ...state, steps: { ...state.steps, model_key: record } }
}

/**
 * `kovo status --json` while a Windows restart is pending: lead with a failed front-loaded sign-in and offer its
 * fixes before the restart choices, so the failure is not visible in `data.signInFailure` only.
 * @param {SetupState} state @param {string} message @param {readonly {text: string, command: string | null}[]} fixes
 * @returns {{ message: string, fixes: {text: string, command: string | null}[] }}
 */
export function restartStatusWithSignIn(state, message, fixes) {
  const failure = state.signInFailure
  if (!failure || isPassed(state.steps.model_key)) return { message, fixes: [...fixes] }
  return { message: `${signInFailureMessage(failure)} ${message}`, fixes: [...retryOf(failure), ...fixes] }
}

/**
 * The user chose to skip the key (`--skip-model-key`, persisted as `modelKeyChoice: 'skip'`): the recorded sign-in
 * failure is settled by that call itself, not only once the key step later records `skipped`. A failed key record
 * returns to pending (the step records `skipped` when it runs).
 * @param {SetupState} state @returns {SetupState} the same object when there is nothing to settle
 */
export function settleSkippedSignIn(state) {
  const failedKey = state.steps.model_key.status === 'failed'
  if (state.signInFailure === undefined && !failedKey) return state
  const { signInFailure, ...rest } = state
  return failedKey ? { ...rest, steps: { ...rest.steps, model_key: { status: 'pending' } } } : rest
}

/**
 * A fresh browser sign-in is waiting: it supersedes the recorded failure, so `kovo status --json` reports the new
 * sign-in rather than the old failure (a failed key record returns to pending, exactly as a skip settles it).
 * @param {string} home @param {number} nowMs @returns {SetupState}
 */
export function supersedeSignInFailure(home, nowMs) {
  const state = loadSetupState(home, nowMs)
  const next = settleSkippedSignIn(state)
  if (next === state) return state
  saveSetupState(home, next)
  appendSetupLog(home, 'step=model_key signin=superseded by a new browser sign-in')
  return next
}

/**
 * Persist `failure` once (same `at` + `reason` is a no-op) and log it. When the key step is the next one, or a
 * Windows restart is pending, the key step is recorded as `failed` so `kovo status --json` reports it at once.
 * @param {string} home @param {SignInFailure} failure @param {number} nowMs @returns {SetupState}
 */
export function recordSignInFailure(home, failure, nowMs) {
  const state = loadSetupState(home, nowMs)
  const known = state.signInFailure
  if (known && known.at === failure.at && known.reason === failure.reason) return state
  const { provider } = failure
  const safe = {
    stage: failure.stage, reason: redactText(failure.reason, { max: 500 }), at: failure.at, ...(provider === undefined ? {} : { provider }),
  }
  const next = withFailedKeyStep({ ...state, signInFailure: safe }, safe, nowMs)
  saveSetupState(home, next)
  forgetKeyLine(home)
  appendSetupLog(home, `step=model_key signin=failed stage=${safe.stage} at=${safe.at} reason=${JSON.stringify(safe.reason)}`)
  return next
}
