// @ts-check
// Kovo's commands for a person who set Kovo up without a coding agent, which the setup state has on record (`driver`): sentences for
// a person (`person-words.mjs`), commands in the form people type, and no "run this again" where Kovo can go on by itself.
import { keyReceived } from './model-key-state.mjs'
import { isPidAlive, listenerFailure, readSignInState } from './openrouter-signin.mjs'
import { PERSON_WORDS } from './person-words.mjs'
import { agentDriven, loadSetupState } from './setup-state.mjs'
import { CliError } from './util.mjs'

/** @typedef {{ text: string, command: string | null }} Fix */

/** How often a waiting setup looks whether the browser sign-in is over. */
const SIGN_IN_POLL_MS = 500

/** Whether no agent has driven setup so far. A state file nobody can read says nothing. @param {string} home @param {number} now */
export function setUpByPerson(home, now) {
  try {
    return !agentDriven(loadSetupState(home, now))
  } catch (error) {
    if (error instanceof CliError) return false
    throw error
  }
}

/**
 * Whether a person reads an answer without `--json`: no agent has driven setup, or the command found a person's terminal.
 * @param {{ now: () => number, terminal?: boolean }} ctx @param {string} home
 */
export const isReadByPerson = (ctx, home) => ctx.terminal === true || setUpByPerson(home, ctx.now())

/** A person has no `--json`, needs no `--resume`, and types a key at the hidden prompt. @param {string} command */
const personCommand = command =>
  command.replace(/ --(?:json|resume)(?= |$)/g, '').replace(/ --key-stdin(?= |$)/, ' --key-prompt')

/** A `kovo` command for agents in a text: up to three words, then options with at most one value each. */
const AGENT_COMMAND = /\bkovo(?: [a-z][\w-]*){1,3}(?: --[a-z-]+(?: [^\s`-][^\s`]*)?)*? --json(?: --[a-z-]+)*/g

/** `text` for a person: the sentences, and the commands as people type them. @param {string} text */
export const personText = text =>
  PERSON_WORDS.reduce((said, [agent, person]) => said.replaceAll(agent, () => person), text).replace(AGENT_COMMAND, personCommand)

/** @param {Fix} fix @returns {Fix} */
export const personFix = ({ text, command }) => ({
  text: personText(text),
  command: command?.startsWith('kovo ') ? personCommand(command) : command,
})

/**
 * Whether this answer of setup asks for the browser sign-in and its link is still open.
 * @param {string} home @param {{ status: string, data: Record<string, any> }} stop
 */
export const asksToSignIn = (home, { status, data }) =>
  status === 'needs_human' && data.next?.step === 'model_key' && Boolean(data.signInUrl) && readSignInState(home)?.kind === 'waiting'

/** What else a person can do while Kovo waits for the sign-in: all but the call that would look for it. @param {Fix[]} fixes @param {Record<string, any>} data */
export const otherWays = (fixes, data) => fixes.filter(fix => fix.command !== data.next.command)

/** @param {boolean} window the window after a Windows restart, which takes no commands */
export const waitsForSignIn = window =>
  'Kovo waits for the sign-in and then goes on by itself. For another way, ' +
  `${window ? 'close this window and run its command in a terminal' : 'press Ctrl+C and run its command'}.`

export const SIGN_IN_ENDED = 'That sign-in link has ended. Run `kovo setup` for a fresh one.'

/**
 * Wait until the browser sign-in is over: at the latest when its link ends.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<unknown> }} ctx @param {string} home
 * @param {AbortSignal} [signal] nobody waits any more
 * @returns {Promise<boolean>} whether setup has something to go on with: a key, or a sign-in that failed. False when the link ended.
 */
export async function signInOver(ctx, home, signal) {
  for (;;) {
    if (signal?.aborted) return false
    if (keyReceived(home)) return true
    const first = readSignInState(home)
    // A listener writes how it ended and then exits: read again once it is gone.
    const listener = first?.kind === 'waiting' && !isPidAlive(first.pid) ? readSignInState(home) : first
    if (listener === null) return false
    if (listener.kind !== 'waiting') return listenerFailure(listener)?.stage !== 'link_ended'
    if (listener !== first || ctx.now() >= listener.expiresAt) return false
    await ctx.sleep(SIGN_IN_POLL_MS)
  }
}

/**
 * The options of the call that a person would type next. The first one has used up the others: the state remembers the app, the
 * sandbox and the choice about the key. Who wanted another key or provider than the one that was there goes on with the sign-in.
 * @param {Record<string, unknown>} flags
 */
export const nextCallFlags = flags => ({
  ...(flags['model-key'] || flags['found-key'] === 'no' || flags['model-provider'] ? { 'model-key': true } : {}),
  ...(flags['browser-signin'] === undefined ? {} : { 'browser-signin': flags['browser-signin'] }),
  ...(flags['signin-code'] === undefined ? {} : { 'signin-code': '' }),
})
