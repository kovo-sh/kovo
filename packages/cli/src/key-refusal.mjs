// @ts-check
// A `kovo setup --found-key no` that no key step has acted on yet. The call can end before its turn: another setup is at work, which alone
// may write the setup state, or Kovo starts again first. So the no is noted at the door of setup, and every call that has its turn takes it
// up as if it were given to that call, until the key step has dealt with it. Like `key-word`, an uninstall that keeps the data leaves it.
import { readFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { writeFileDurable } from './durable-write.mjs'
import { loadSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

/** @param {string} home */
const refusalFile = home => join(home, 'key-refusal')

/** Where a key comes from that the user gave, not one that was there already. */
export const GIVEN = Object.freeze(['oauth', 'stdin'])

/** Did the user give the key that setup has saved? @param {import('./setup-state.mjs').SetupState} state */
export const isGivenKey = ({ steps: { model_key: step } }) => step.status === 'done' && GIVEN.includes(String(step.details?.source))

/** The user has said no to the key that is there. Needs no turn at setup. @param {string} home @param {number} nowMs */
export function noteKeyRefusal(home, nowMs) {
  try {
    writeFileDurable(refusalFile(home), new Date(nowMs).toISOString(), 0o600)
  } catch (error) {
    throw new CliError(`Kovo stopped, because it cannot write to its folder ${home}: ${/** @type {Error} */ (error).message}`)
  }
}

/** The no is settled, or taken back. @param {string} home */
export const forgetKeyRefusal = home => rmSync(refusalFile(home), { force: true })

/** When the user said the no that is still open, in milliseconds; null: there is none. @param {string} home */
function refusedAt(home) {
  try {
    return Date.parse(readFileSync(refusalFile(home), 'utf8'))
  } catch (error) {
    if (/** @type {any} */ (error)?.code === 'ENOENT') return null
    throw error
  }
}

/**
 * The options of a call that has its turn at setup, with the no that is still open. A reset forgets a no of before, and a key that the user
 * gave since has settled it.
 * @template {Record<string, unknown>} F
 * @param {string} home @param {F} flags @param {number} nowMs @returns {F | F & { 'found-key': 'no' }}
 */
export function withOpenRefusal(home, flags, nowMs) {
  const at = refusedAt(home)
  if (at === null || flags['found-key'] === 'no') return flags
  const state = flags.reset ? null : loadSetupState(home, nowMs)
  const step = state?.steps.model_key
  if (state === null || (step?.status === 'done' && isGivenKey(state) && Date.parse(step.at) > at)) {
    forgetKeyRefusal(home)
    return flags
  }
  return { ...flags, 'found-key': 'no' }
}
