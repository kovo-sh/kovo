// Low-credit warning on a saved OpenRouter key (`kovo setup` step `model_key`).
//
// A valid key is saved even when it cannot pay for a scan yet: the step is `done` with `details.credit` low, setup
// continues to the app and lab boot, and every envelope carries a `model_credit_low` warning. Later
// `kovo setup --json`, `kovo status --json` and `kovo scan` runs re-check through the server's `testModel` function
// against the stored profile (the CLI never holds the key again); once a check passes the warning is cleared.
import { redactText } from './fix-prompt.mjs'
import { lowCreditNotice, OPENROUTER_DEFAULT_PROFILE } from './openrouter-auth.mjs'
import { rpcCall } from './rpc.mjs'
import { localConnection } from './setup-recovery.mjs'
import { isPassed, loadSetupState, saveSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

const LOW_CAUSES = Object.freeze(['balance', 'key_limit', 'free_tier'])

/**
 * @typedef {import('./openrouter-auth.mjs').CreditStatus} CreditStatus
 * @typedef {Extract<CreditStatus, {kind:'low'}>} LowCredit
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {(ctx: object, conn: {url:string, origin:string}, data: object) => Promise<unknown>} TestModel
 * @typedef {{kind:'none'} | {kind:'cleared'} | {kind:'still_low', reason:string}} CreditCheck
 */

/** The low-credit warning a done `model_key` step recorded, else null. @param {SetupState} state @returns {LowCredit|null} */
export function creditWarning(state) {
  const rec = state.steps.model_key
  if (rec.status !== 'done') return null
  const credit = /** @type {any} */ (rec.details.credit)
  const low = credit !== null && typeof credit === 'object' && credit.kind === 'low'
    && LOW_CAUSES.includes(credit.cause) && Number.isFinite(credit.amountUsd)
  return low ? { kind: 'low', cause: credit.cause, amountUsd: credit.amountUsd } : null
}

/** Real port: the dashboard's own connection test, run against the stored profile key. @type {TestModel} */
export const testModelProfile = (ctx, conn, data) => rpcCall(ctx, conn, 'testModel', data)

/**
 * Re-check a recorded low-credit warning (no sign-in: the server tests the saved profile). A passing check clears it
 * and persists the state; any failure (still unfunded, Kovo unreachable) keeps it.
 * @param {object} ctx @param {string} home @param {SetupState} state @param {TestModel} testModel
 * @returns {Promise<{state: SetupState, check: CreditCheck}>}
 */
export async function recheckModelCredit(ctx, home, state, testModel) {
  const rec = state.steps.model_key
  if (rec.status !== 'done' || creditWarning(state) === null || state.restartPending || !isPassed(state.steps.start))
    return { state, check: { kind: 'none' } }
  const profileId = rec.details.profileId
  if (typeof profileId !== 'string') throw new CliError('The saved model_key step has no OpenRouter profile id.')
  try {
    await testModel(ctx, localConnection(ctx, home), { ...OPENROUTER_DEFAULT_PROFILE, id: profileId, key: '', enabled: true })
  } catch (error) {
    return { state, check: { kind: 'still_low', reason: redactText(error?.message ?? error, { max: 300 }) } }
  }
  const credit = /** @type {CreditStatus} */ ({ kind: 'ok', balanceUsd: null })
  const next = { ...state, steps: { ...state.steps, model_key: { ...rec, details: { ...rec.details, credit } } } }
  saveSetupState(home, next)
  return { state: next, check: { kind: 'cleared' } }
}

/**
 * Every setup/status envelope names an open low-credit warning (read from disk at emit time, so a warning recorded
 * or cleared earlier in the same call is current) as a warning plus `data.modelCredit` (cause, amount, fix URL); a
 * complete setup also says it in `message`.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {string} home @param {() => number} now
 */
export function withCreditWarning(emit, home, now) {
  return (status, message, data = {}, fixes = [], warnings = []) => {
    const low = creditWarning(loadSetupState(home, now()))
    if (low === null) return emit(status, message, data, fixes, warnings)
    const notice = lowCreditNotice(low)
    const text = `${notice.reason} ${notice.action}`
    const shown = status === 'ok' && /** @type {any} */ (data).complete === true ? `${message} ${text}` : message
    const modelCredit = { ...low, url: notice.url }
    return emit(status, shown, { ...data, modelCredit }, fixes, [...warnings, { code: 'model_credit_low', message: text }])
  }
}

/**
 * `kovo scan` against the local Kovo: re-check an open warning first and stop with the plain cause while the key
 * still cannot pay (the scan would only fail on its first model call). A scan of another Kovo is not checked.
 * @param {object} ctx @param {string} home @param {{url: string}} conn the scan's connection
 * @param {TestModel} [testModel]
 */
export async function assertModelCredit(ctx, home, conn, testModel = testModelProfile) {
  const state = loadSetupState(home, ctx.now())
  if (creditWarning(state) === null || localConnection(ctx, home).url !== conn.url) return
  const { state: next, check } = await recheckModelCredit(ctx, home, state, testModel)
  const low = creditWarning(next)
  if (low === null) return
  const notice = lowCreditNotice(low)
  const detail = check.kind === 'still_low' ? ` (last check: ${check.reason})` : ''
  throw new CliError(`${notice.reason}${detail}`, { hint: notice.action })
}
