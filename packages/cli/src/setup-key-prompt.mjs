// `kovo setup --key-prompt`: the person at the keyboard types the model key into a hidden prompt. What happens
// next is decided before any other setup work (also before a pending Windows restart is handled): with an agent
// driving setup the key is saved, or kept while Kovo cannot run yet, and setup stops; with no agent, setup continues in this terminal. Messages printed
// in the terminal speak to that person, never in the agent's `kovo setup --json` hints.
import { AGENT_GOES_ON, agentWaits } from './agent-wait.mjs'
import { noteKeyLine } from './key-line.mjs'
import { keyReceived, keyReceivedText } from './model-key-state.mjs'
import { aKey, keyName, providerAt, wantedPlace } from './model-providers.mjs'
import { keyPromptCommand } from './openrouter-auth.mjs'
import { keyRedoData, remediation } from './setup-recovery.mjs'
import { agentDriven, isPassed, statusData } from './setup-state.mjs'
import { CliError } from './util.mjs'

const STEP_COMMAND_RESUME = 'kovo setup --json'

/**
 * @typedef {{ kind: 'none' } | { kind: 'save_and_stop' } | { kind: 'continue' }} KeyPromptMode
 *   `none`: no `--key-prompt`; `save_and_stop`: an agent drives setup (or no terminal shows the later steps), so the
 *   prompt only takes the key; `continue`: no agent, so setup goes on in this terminal like plain `kovo setup`
 */

/**
 * @param {{ 'key-prompt'?: unknown }} flags @param {import('./setup-state.mjs').SetupState} state
 * @param {boolean} interactive @returns {KeyPromptMode}
 */
export function keyPromptMode(flags, state, interactive) {
  if (!flags['key-prompt']) return { kind: 'none' }
  return agentDriven(state) || !interactive ? { kind: 'save_and_stop' } : { kind: 'continue' }
}

/**
 * `--key-prompt` gave no key: no TTY (an agent ran it), the user cancelled, or the input was not a key.
 * @param {import('./model-providers.mjs').ModelPlace} place whose key it asked for
 */
export function emitKeyPromptIssue(ctx, emit, home, got, place) {
  const command = keyPromptCommand(ctx, place)
  const relay = remediation('The user (not the agent) runs this in their own terminal', command)
  switch (got.kind) {
    case 'no_tty':
      noteKeyLine(home, ctx.now())
      return emit(
        'needs_human',
        `--key-prompt reads the ${keyName(place)} from the keyboard, `
          + 'so the user must run it in their own terminal. '
          + 'Agents: relay the line below to the user in full and wait for them; never run it yourself, ask for the '
          + `key in chat, or pipe a pasted key. The line: ${command}`,
        {},
        [relay],
      )
    case 'cancelled':
      return emit('needs_human', `Cancelled: no ${keyName(place)} was entered.`, {}, [relay])
    case 'invalid':
      return emit(
        'needs_human',
        `That is not ${aKey(place)} (expected 8-512 printable characters, no spaces). Copy the key again and retry.`,
        {},
        [relay],
      )
    default:
      throw new CliError(`Unexpected key prompt result: ${String(got?.kind)}`)
  }
}

/**
 * The model key is saved, or kept until Kovo runs (the line says which): stop and hand the user back to
 * their coding agent, which resumes setup (with no agent driving setup, the line names `kovo setup` instead). The
 * An agent whose `kovo wait` is there needs no word from the user. The
 * user's terminal gets one plain line; the `--json` envelope names the agent's next command.
 * @param {string} home @param {ReturnType<typeof statusData>} data of `state`
 */
export function emitKeySaved(emit, flags, home, state, data) {
  const next = agentDriven(state)
    ? agentWaits(home, 'model_key') ? AGENT_GOES_ON : "Go back to your coding agent and tell it you're done."
    : 'Run `kovo setup` to continue setup.'
  return emit(
    'ok',
    `${keyReceived(home) ? keyReceivedText(home) : `${keyName(wantedPlace(state))} saved.`} ${next}`,
    data,
    flags.json ? [remediation('The agent continues setup', STEP_COMMAND_RESUME)] : [],
  )
}

/**
 * The key given to this call was not saved: its provider rejected it (`needs_human`), or the check or the save failed (`failed`).
 * The person at the keyboard reads: run this line again (with a valid key), or go back to the agent that drives
 * setup; never the agent's `kovo setup --json` hints or a browser link. A `--json` caller is an agent and keeps the
 * agent-facing `outcome`, like whoever pipes a key.
 * @param {{ kind: 'needs_human' | 'failed', reason: string, fixes?: object[], remediation?: object[], data?: object }}
 *   outcome the model_key outcome
 */
export function emitTypedKeyIssue(ctx, emit, flags, home, state, outcome) {
  const place = wantedPlace(state)
  const status = outcome.kind === 'needs_human' ? 'needs_human' : 'error'
  // The key step is still open, so the lab is not next.
  const data = isPassed(state.steps.model_key) ? keyRedoData(state, outcome) : { ...statusData(state, 'boot'), ...outcome.data }
  if (flags.json || !flags['key-prompt']) return emit(status, outcome.reason, data, outcome.fixes ?? outcome.remediation ?? [])
  // Kovo has the key but did not get it to its server: typing it again would change nothing.
  if (keyReceived(home)) return emit(status, outcome.reason, { ...data, signInUrl: null }, outcome.fixes ?? outcome.remediation ?? [])
  const again = outcome.kind === 'needs_human'
    ? `${providerAt(place).name} did not accept that key. Run this line again with a valid key:`
    : `${outcome.reason} Run this line again:`
  const back = agentDriven(state) ? '\nOr go back to your coding agent and tell it the key did not work.' : ''
  return emit(status, `${again}\n  ${keyPromptCommand(ctx, place)}${back}`, { ...data, signInUrl: null }, [])
}
