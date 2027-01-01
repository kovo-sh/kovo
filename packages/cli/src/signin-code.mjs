// @ts-check
// The code that OpenRouter's page shows when the sign-in link has no way back to this computer: from the chat (`kovo setup --signin-code
// <code>`) or a prompt to the background process that holds the verifier. The code may go through the chat, because without that verifier
// it is worth nothing, and it works once. A key may not: what looks like one goes nowhere and is not repeated.
import { redactText } from './fix-prompt.mjs'
import { modelKeyState } from './model-key-state.mjs'
import { OPENROUTER_KEYS_URL } from './openrouter-auth.mjs'
import { dropSignInCode, giveSignInCode, isPidAlive, listenerFailure, readSignInState, signInNow } from './openrouter-signin.mjs'
import { signInOver } from './setup-person.mjs'
import { signInFailureMessage } from './signin-failure.mjs'
import { assertNever, CliError } from './util.mjs'

/** How often the command looks whether the background process is done with the code. */
const LOOK_MS = 250
/** What follows `sk-or-v1-` in an OpenRouter key. OpenRouter gives its codes no length; one as long as this is taken for a key. */
const KEY_SECRET_CHARS = 64

/**
 * @typedef {import('./setup-state.mjs').SignInFailure} SignInFailure
 * @typedef {{ kind: 'key' } | { kind: 'failed', failure: SignInFailure } | { kind: 'none_waits' } | { kind: 'taken' }} CodeEnd
 *   `key`: OpenRouter gave a key for it; `none_waits`: no sign-in was there to take it; `taken`: another setup has gone on with what
 *   became of it, and tells it
 * @typedef {{ now: () => number, sleep: (ms: number) => Promise<unknown>, err: (line: string) => void }} CodeCtx
 */

/** @param {string} text */
export const looksLikeKey = text => /^sk-|sk-or-/i.test(text) || text.length >= KEY_SECRET_CHARS

export const KEY_IN_PLACE_OF_CODE = 'That was a key, not a code. Kovo does not use keys from the chat, and sent it nowhere. ' +
  `Please delete that key at ${OPENROUTER_KEYS_URL}: others may have read it.`

/** @param {Record<string, unknown>} flags */
export function checkCodeFlags(flags) {
  const code = flags['signin-code']
  if (code === undefined) return
  const others = ['skip-model-key', 'key-stdin', 'key-prompt', 'found-key', 'browser-signin']
  const provider = flags['model-provider']
  if (others.some(flag => flags[flag]) || (provider !== undefined && provider !== 'openrouter'))
    throw new CliError('Choose either --signin-code or another option for the key.', { exitCode: 8 })
  if (code !== '' && flags.reset) throw new CliError('--reset ends the sign-in that the code is for.', { exitCode: 8 })
}

/**
 * Give the code to the sign-in that waits, and wait until that one is over: it ends with the code, or when its link does.
 * @param {Omit<CodeCtx, 'err'>} ctx @param {string} home @param {string} code @returns {Promise<CodeEnd>}
 */
export async function submitSignInCode(ctx, home, code) {
  const open = signInNow(home, ctx.now())
  if (open?.kind !== 'waiting' || open.way !== 'code') return { kind: 'none_waits' }
  const record = giveSignInCode(home, open.pid, code)
  try {
    for (;;) {
      const isAlive = isPidAlive(open.pid)
      // Read after that: a listener writes how it ended and then exits.
      const state = readSignInState(home)
      if (state?.pid !== open.pid) return { kind: 'taken' }
      if (state.kind === 'saved' || state.kind === 'staged') return { kind: 'key' }
      const failure = listenerFailure(state)
      if (failure !== null) return { kind: 'failed', failure }
      if (!isAlive) return { kind: 'none_waits' }
      await ctx.sleep(LOOK_MS)
    }
  } finally {
    dropSignInCode(home, record)
  }
}

/**
 * The answers of setup after a code: each says what became of it.
 * @template {(status: any, message: string, ...rest: any[]) => any} E
 * @param {E} emit @param {{ now: () => number }} ctx @param {string} home @param {CodeEnd} end
 */
export function withCodeNews(emit, ctx, home, end) {
  const news = codeNews(ctx, home, end)
  if (news === null) return emit
  const isSaid = (/** @type {string} */ message) => end.kind === 'failed' && message.includes(end.failure.reason)
  return (/** @type {any} */ status, /** @type {string} */ message, /** @type {any[]} */ ...rest) =>
    emit(status, isSaid(message) ? message : `${news} ${message}`, ...rest)
}

/** @param {{ now: () => number }} ctx @param {string} home @param {CodeEnd} end */
function codeNews(ctx, home, end) {
  switch (end.kind) {
    case 'key':
      return 'That code worked: OpenRouter gave Kovo a key.'
    case 'failed':
      return redactText(signInFailureMessage(end.failure))
    case 'none_waits':
      return hasKey(ctx, home)
        ? 'Kovo did not need that code: it has a key already.'
        : 'Kovo did not use that code: no sign-in waits for one. Its link has ended, or a newer link took its place.'
    case 'taken':
      return null
    default:
      return assertNever(end, 'sign-in code')
  }
}

/** @param {{ now: () => number }} ctx @param {string} home */
export const hasKey = (ctx, home) => ['received', 'saved'].includes(modelKeyState(ctx, home).kind)

/**
 * Ask the person at this terminal for the code, until the sign-in is over in whatever way.
 * @param {CodeCtx} ctx @param {string} home
 * @param {(signal: AbortSignal) => Promise<{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' }>} prompt
 * @returns {Promise<'over' | 'link_ended' | 'cancelled'>} `over`: setup has something to go on with
 */
export async function askSignInCode(ctx, home, prompt) {
  const asks = new AbortController()
  const over = signInOver(ctx, home, asks.signal).finally(() => asks.abort())
  for (;;) {
    const got = await prompt(asks.signal)
    if (asks.signal.aborted) break
    if (got.kind === 'cancelled') {
      asks.abort()
      await over
      return 'cancelled'
    }
    const code = got.kind === 'line' ? got.text.trim() : null
    if (code === '') continue
    if (code === null || looksLikeKey(code)) ctx.err(KEY_IN_PLACE_OF_CODE)
    else {
      await submitSignInCode(ctx, home, code)
      break
    }
  }
  return (await over) ? 'over' : 'link_ended'
}
