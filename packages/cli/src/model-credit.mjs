// Low-credit warning on a saved OpenRouter key (`kovo setup` step `model_key`).
//
// A valid key is saved even when it cannot pay for a scan yet: the step is `done` with `details.credit` low, setup
// continues to the app and lab boot, and every envelope carries a `model_credit_low` warning. Later
// `kovo setup --json`, `kovo status --json` and `kovo scan` runs re-check through the server's `testModel` function
// against the stored profile (the CLI never holds the key again); once a check passes the warning is cleared.
// A key with some credit, but less than the first scan's default cap, is not low: the same envelopes carry a
// `model_credit_below_cap` warning instead, from the key step on.
// Only OpenRouter tells a balance. A key of another provider is recorded with an unknown one, so nothing here speaks of it: when the
// money is gone, the scan says what that provider answered (`refusedCalls` in `model-in-use.mjs`).
import { redactText } from './fix-prompt.mjs'
import { listSavedModels, savedModels } from './model-in-use.mjs'
import { modelProfile, OPENROUTER_PLACE, placeInUse, providerAt, wantedPlace } from './model-providers.mjs'
import { lowCreditNotice, OPENROUTER_CREDITS_URL } from './openrouter-auth.mjs'
import { rpcCall } from './rpc.mjs'
import { BUDGET_PRESETS, LAB_DEFAULT_BUDGET_PRESET } from './scan-target.mjs'
import { localConnection } from './setup-recovery.mjs'
import { activeSetupRun } from './setup-lock.mjs'
import { isPassed, loadSetupState, saveSetupState } from './setup-state.mjs'
import { kovoCommand } from './user-command.mjs'
import { CliError } from './util.mjs'

const LOW_CAUSES = Object.freeze(['balance', 'key_limit', 'free_tier'])

/**
 * @typedef {import('./openrouter-auth.mjs').CreditStatus} CreditStatus
 * @typedef {Extract<CreditStatus, {kind:'low'}>} LowCredit
 * @typedef {import('./setup-state.mjs').SetupState} SetupState
 * @typedef {(ctx: object, conn: {url:string, origin:string}, data: object) => Promise<unknown>} TestModel
 * @typedef {{ testModel: TestModel, listSavedModels: typeof listSavedModels }} CreditPorts
 * @typedef {{kind:'none'} | {kind:'cleared'} | {kind:'still_low', reason:string}} CreditCheck `still_low`: the test call did not work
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

/** @type {CreditPorts} */
const CREDIT_PORTS = Object.freeze({ testModel: testModelProfile, listSavedModels })

/**
 * Does Kovo use another model now, because the user took the profile `id` away or switched it off? A server that does not say keeps
 * the warning. @param {object} ctx @param {string} home @param {string} id @param {CreditPorts} ports
 */
async function isReplaced(ctx, home, id, ports) {
  try {
    const inUse = (await savedModels(ctx, home, ports)).filter(({ enabled }) => enabled)
    return inUse.length > 0 && !inUse.some(model => model.id === id)
  } catch (error) {
    if (error instanceof CliError) return false
    throw error
  }
}

/** Can the server test the model that setup has saved? @param {SetupState} state */
export const canTestModel = state => state.steps.model_key.status === 'done' && !state.restartPending && isPassed(state.steps.start)

/**
 * Re-check a recorded low-credit warning (no sign-in: the server tests the saved profile).
 * @param {object} ctx @param {string} home @param {SetupState} state @param {CreditPorts} ports
 * @returns {Promise<{state: SetupState, check: CreditCheck}>}
 */
export async function recheckModelCredit(ctx, home, state, ports) {
  if (!canTestModel(state) || creditWarning(state) === null) return { state, check: { kind: 'none' } }
  const { profileId } = state.steps.model_key.details
  if (typeof profileId !== 'string') throw new CliError('The saved model_key step has no OpenRouter profile id.')
  return testSavedModel(ctx, home, { ...modelProfile(OPENROUTER_PLACE), id: profileId, key: '', enabled: true }, ports)
}

/**
 * One test call of the model that setup has saved, with the key the server has. One that passes clears a low-credit warning
 * and persists the state, and so does a profile that is no longer the one in use; any other failure (still unfunded, Kovo
 * unreachable) keeps it. The call takes a while, so what is saved is the state of after it, never the one of before.
 * @param {object} ctx @param {string} home @param {{ id: string }} model what the server's test takes @param {CreditPorts} ports
 * @returns {Promise<{state: SetupState, check: CreditCheck}>}
 */
export async function testSavedModel(ctx, home, model, ports) {
  const profileId = model.id
  try {
    await ports.testModel(ctx, localConnection(ctx, home), model)
  } catch (error) {
    const reason = redactText(error?.message ?? error, { max: 300 })
    if (!(await isReplaced(ctx, home, profileId, ports))) return { state: loadSetupState(home, ctx.now()), check: { kind: 'still_low', reason } }
  }
  const now = loadSetupState(home, ctx.now())
  const key = now.steps.model_key
  // Another command saved another key meanwhile, or cleared the warning: this check says nothing of that.
  if (key.status !== 'done' || key.details.profileId !== profileId || creditWarning(now) === null) return { state: now, check: { kind: 'none' } }
  const credit = /** @type {CreditStatus} */ ({ kind: 'ok', balanceUsd: null })
  const next = { ...now, steps: { ...now.steps, model_key: { ...key, details: { ...key.details, credit } } } }
  // A setup at work in another process owns the file; the next command checks again.
  if (activeSetupRun(home) === null) saveSetupState(home, next)
  return { state: next, check: { kind: 'cleared' } }
}

/**
 * Every setup/status envelope names an open low-credit warning (read from disk at emit time, so a warning recorded
 * or cleared earlier in the same call is current) as a warning plus `data.modelCredit` (cause, amount, fix URL); a
 * terminal prints the warning under the message. Credit that is not low but below the first (lab) scan's default cap is
 * named the same way, so the user hears it right after the key is saved and not only when setup is complete.
 * @param {(status: string, message: string, data?: object, fixes?: object[], warnings?: object[]) => number} emit
 * @param {string} home @param {() => number} now
 */
export function withCreditWarning(emit, home, now) {
  return (status, message, data = {}, fixes = [], warnings = []) => {
    const state = loadSetupState(home, now())
    const low = creditWarning(state)
    if (low === null) return emit(status, message, data, fixes, [...warnings, ...firstScanWarnings(state)])
    const notice = lowCreditNotice(low)
    const text = `${notice.reason} ${notice.action}`
    // The sentence is said once, as the warning (a terminal prints warnings under the message).
    const modelCredit = { ...low, url: notice.url }
    return emit(status, message, { ...data, modelCredit }, fixes, [...warnings, { code: 'model_credit_low', message: text }])
  }
}

/**
 * `kovo scan` against the local Kovo: re-check an open warning first and stop with the plain cause while the key
 * still cannot pay (the scan would only fail on its first model call). A scan of another Kovo is not checked.
 * @param {object} ctx @param {string} home @param {{url: string}} conn the scan's connection
 * @param {CreditPorts} [ports]
 */
export async function assertModelCredit(ctx, home, conn, ports = CREDIT_PORTS) {
  const state = loadSetupState(home, ctx.now())
  if (creditWarning(state) === null || localConnection(ctx, home).url !== conn.url) return
  const { state: next, check } = await recheckModelCredit(ctx, home, state, ports)
  const low = creditWarning(next)
  if (low === null) return
  const notice = lowCreditNotice(low)
  const detail = check.kind === 'still_low' ? ` (last check: ${check.reason})` : ''
  throw new CliError(`${notice.reason}${detail}`, { hint: notice.action })
}

/**
 * @typedef {{kind:'none'}
 *   | {kind:'below_cap', balanceUsd:number, capUsd:number, warning:{code:'model_credit_below_cap', message:string}}} CapCredit
 */

/**
 * On whose account Kovo's scans spend money: every sentence about that asks here. A provider the user has only asked for is not paid
 * yet, so that wish counts only where no key is in use. @param {SetupState} state
 */
const payerOf = state => providerAt(placeInUse(state) ?? wantedPlace(state)).name

/**
 * A saved key whose last known spendable credit (balance or per-key limit, whichever is lower) is below a scan's
 * spend cap: the scan still starts and stops when credit runs out. An unknown balance (OpenRouter did not report it,
 * or a re-check cleared an old low warning) and an open `model_credit_low` warning (said already) say nothing.
 * @param {SetupState} state @param {number} capUsd the scan's spend cap
 * @param {(usd: string) => string} lowerCommand the exact command that runs the scan with a lower cap
 * @returns {CapCredit}
 */
export function creditBelowCap(state, capUsd, lowerCommand) {
  const rec = state.steps.model_key
  if (rec.status !== 'done') return { kind: 'none' }
  const credit = /** @type {any} */ (rec.details.credit)
  const balanceUsd = credit !== null && typeof credit === 'object' && credit.kind === 'ok' ? credit.balanceUsd : null
  if (typeof balanceUsd !== 'number' || !Number.isFinite(balanceUsd) || balanceUsd >= capUsd) return { kind: 'none' }
  // `--budget-usd` takes at least 0.1: whole cents at or below the balance.
  const lower = Math.max(0.1, Math.floor(balanceUsd * 100) / 100).toFixed(2)
  const message =
    `Your ${payerOf(state)} balance ($${balanceUsd.toFixed(2)}) is below the scan's cap ($${capUsd.toFixed(2)}); the scan ` +
    `stops when credit runs out. Add credit at ${OPENROUTER_CREDITS_URL} or lower the cap with \`${lowerCommand(lower)}\`.`
  return { kind: 'below_cap', balanceUsd, capUsd, warning: { code: 'model_credit_below_cap', message } }
}

/**
 * Who is paid for a scan of the Kovo at `conn`, for a sentence that names them. Which provider another Kovo has, this computer does not know.
 * @param {object} ctx @param {string} home @param {{url: string}} conn the scan's connection
 */
export const paidProvider = (ctx, home, conn) =>
  localConnection(ctx, home).url === conn.url ? payerOf(loadSetupState(home, ctx.now())) : 'the AI model'

/** The below-cap warning for the first (lab) scan's default cap, if any. @param {SetupState} state */
function firstScanWarnings(state) {
  const credit = creditBelowCap(state, BUDGET_PRESETS[LAB_DEFAULT_BUDGET_PRESET], usd => kovoCommand(['scan', '--budget-usd', usd]))
  return credit.kind === 'below_cap' ? [credit.warning] : []
}

/**
 * `kovo scan` against the local Kovo (whose saved key setup checked): the below-cap warning for this scan's cap.
 * A scan of another Kovo uses that server's key, which this machine knows nothing about.
 * @param {object} ctx @param {string} home @param {{url: string}} conn the scan's connection @param {number} capUsd
 * @returns {CapCredit}
 */
export function scanCreditBelowCap(ctx, home, conn, capUsd) {
  if (localConnection(ctx, home).url !== conn.url) return { kind: 'none' }
  return creditBelowCap(loadSetupState(home, ctx.now()), capUsd, usd => kovoCommand(['scan', '--budget-usd', usd]))
}
