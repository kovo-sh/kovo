// The model key of `kovo setup` (step `model_key`): the one-click OpenRouter sign-in, and for each provider of `model-providers.mjs`
// the check of a key that was typed, piped or found, and its save.
//
// What OpenRouter's "OAuth PKCE" docs allow (openrouter.ai/docs/guides/overview/auth/oauth, read 2026-12-31):
//   - Auth page: `https://openrouter.ai/auth?callback_url=…&code_challenge=…&code_challenge_method=S256` (+ optional
//     `state`, echoed on success only, and `key_label`). Only `S256` is documented.
//   - Callback: "Localhost callbacks are supported on any port" (e.g. `http://localhost:51423/callback`). We listen
//     on 127.0.0.1 on an ephemeral port and advertise `http://localhost:<port>/callback`.
//   - Without `callback_url` ("headless") the page shows the code, and the user brings it back. `state` is not returned then. The docs
//     give the code no shape and no length.
//   - Exchange: `POST https://openrouter.ai/api/v1/auth/keys` JSON `{ code, code_verifier, code_challenge_method }`
//     -> `{ key }`. 403 = invalid/expired code (one works once, for 10 minutes) or another verifier, 400 = method mismatch.
//   - Balance: `GET /api/v1/credits` -> `{ data: { total_credits, total_usage } }` answers only owner/admin keys
//     (403 otherwise). `GET /api/v1/key` answers any key: `{ data: { limit_remaining, is_free_tier, … } }` (the
//     per-key cap, never the account balance).
// The other providers have no such sign-in and tell no balance. Each refuses a wrong key with 401 at `GET <address>/models`
// (measured 2026-12-30), which is all the CLI asks; the server makes the test call when it saves the key.
//
// The key is never written to disk here, never put on argv, and never printed: it goes to the running Kovo server through
// the dashboard's own `saveModel` server function (authenticated `rpc.mjs` path). `openrouter-signin.mjs` keeps it until then.
import { createHash, randomBytes } from 'node:crypto'
import { createServer } from 'node:http'
import { AGENT_GOES_ON } from './agent-wait.mjs'
import { redactText } from './fix-prompt.mjs'
import {
  aKey,
  isOpenRouter,
  keyName,
  OPENROUTER_PLACE,
  placeArgs,
  placeRecord,
  providerAt,
} from './model-providers.mjs'
import { keptLimits, profileForKey } from './model-region.mjs'
import { outsideRequest } from './outside-request.mjs'
import { RpcError, RpcServerError, rpcCall } from './rpc.mjs'
import { userKovoCommand } from './user-command.mjs'
import { assertNever, CliError } from './util.mjs'

export const OPENROUTER_ORIGIN = 'https://openrouter.ai'
export const OPENROUTER_CREDITS_URL = 'https://openrouter.ai/settings/credits'
/** Where a key's spending limit is raised. */
export const OPENROUTER_KEYS_URL = providerAt(OPENROUTER_PLACE).keysUrl
/** Below this USD balance a scan cannot make progress; ask the user to top up first. */
export const MIN_CREDIT_USD = 0.5
/** Lifetime of the background sign-in listener (`openrouter-signin.mjs`). */
export const SIGN_IN_TIMEOUT_MS = 15 * 60_000
/** Why a sign-in is over that nobody used. */
export const LINK_ENDED = 'The OpenRouter sign-in link ended before it was used.'
const CODE_REFUSED =
  'OpenRouter rejected the sign-in code: it has ended, was used already, or is from an earlier link.'
const CALLBACK_PATH = '/callback'
const KEY_RE = /^[\x21-\x7e]{8,512}$/ // server-side `requireProviderKey` shape

/**
 * @typedef {import('./model-providers.mjs').ModelPlace} ModelPlace
 * @typedef {{ title: string, command: string }} Remediation
 * @typedef {'oauth' | 'stdin' | import('./found-model-key.mjs').FoundSource} KeySource
 * @typedef {{ kind: 'ready', source: KeySource, profileId: string, profileName: string, model: string,
 *   credit: CreditStatus, provider?: ModelPlace['provider'], region?: ModelPlace['region'] }} ConnectReady `provider` and `region`:
 *   absent for OpenRouter (`placeRecord`)
 * @typedef {'key_input' | 'callback' | 'link_ended' | 'code_exchange' | 'key_check' | 'key_save'} SignInStage where a key
 *   attempt failed; `link_ended`: nobody used the sign-in link in its lifetime
 * @typedef {{ kind: 'needs_human', stage: SignInStage, reason: string, action: string, url: string | null }} ConnectNeedsHuman
 * @typedef {{ kind: 'blocked', stage: SignInStage, reason: string, remediation: Remediation[] }} ConnectBlocked
 * @typedef {ConnectBlocked & { answered: boolean }} SaveBlocked `answered`: the server itself did not take the key, so trying the
 *   same one again is no use; else the server was not reached
 * @typedef {{ kind: 'connected', agentWaits: boolean } | { kind: 'replaced' } | { kind: 'failed', reason: string }} PageOutcome
 *   `agentWaits`: a `kovo wait` of the coding agent is there, which sees the key by itself; `replaced`: the link had lost its place
 *   when it was used, and its key is not saved
 * @typedef {(outcome: PageOutcome) => void} AnswerPage answers the browser tab still waiting on the OAuth callback
 *   (idempotent; a no-op for a piped or found key)
 * @typedef {{ kind: 'key', key: string, source: KeySource, answer: AnswerPage } | ConnectNeedsHuman | ConnectBlocked} KeyResult
 * @typedef {'balance' | 'key_limit' | 'free_tier'} LowCreditCause `balance`: the account balance; `key_limit`: the
 *   per-key spending cap chosen on OpenRouter's authorize page; `free_tier`: the account never bought credits
 * @typedef {{ kind: 'ok', balanceUsd: number | null } | { kind: 'low', cause: LowCreditCause, amountUsd: number }}
 *   CreditStatus a valid key's spendable credit
 * @typedef {CreditStatus | { kind: 'invalid_key' }} CreditResult
 */

/** PKCE pair: 43-char base64url verifier and its S256 challenge. */
export function createPkcePair() {
  const verifier = randomBytes(32).toString('base64url')
  const challenge = createHash('sha256').update(verifier).digest('base64url')
  return { verifier, challenge }
}

/** Every string leaving this module passes here: the CLI redactor plus the literal secrets (key, code, verifier), wherever they appear. */
function scrub(text, ...secrets) {
  const raw = secrets
    .filter(Boolean)
    .reduce((said, secret) => said.split(secret).join('[redacted]'), String(text ?? ''))
  return redactText(raw, { max: 500 })
}

const RETRY_OAUTH =
  'Run `kovo setup --json` again for a fresh OpenRouter sign-in link, ' +
  'or give Kovo an existing key with `kovo setup --json --key-stdin`.'
const REJECTED_KEY = 'OpenRouter rejected that key; sign in again or paste a different key.'
const RETRY_KEY =
  'Sign in again with `kovo setup --json`, or give Kovo a different key with `kovo setup --json --key-stdin`.'
/** What to say of a refused key. @param {ModelPlace} place */
const rejectedKey = place =>
  isOpenRouter(place)
    ? REJECTED_KEY
    : `${providerAt(place).name} rejected that key; paste a different key.`
/** @param {ModelPlace} place */
const retryKey = place =>
  isOpenRouter(place)
    ? RETRY_KEY
    : `Run \`kovo setup --json\` again and give Kovo a different ${keyName(place)}.`

/** True when Kovo runs over SSH: a localhost sign-in link or dashboard would land on another computer. */
export const isRemoteSession = env =>
  Boolean(String(env.SSH_CONNECTION ?? '').trim() || String(env.SSH_TTY ?? '').trim())

/**
 * The one line a user types in their own terminal, shaped for their shell (see user-command.mjs).
 * @param {Parameters<typeof userKovoCommand>[0]} ctx @param {ModelPlace} [place]
 */
export const keyPromptCommand = (ctx, place = OPENROUTER_PLACE) =>
  userKovoCommand(ctx, ['setup', ...placeArgs(place), '--key-prompt']).command

/**
 * The route of a typed key: the keys page, the hidden-prompt command on a line of its own, then the environment variable.
 * @param {ModelPlace} [place]
 */
export function remoteKeySteps(ctx, place = OPENROUTER_PLACE) {
  const {
    keysUrl,
    variables: [variable],
  } = providerAt(place)
  return (
    `Create a key at ${keysUrl}, then run this in your own terminal (not through the agent):\n` +
    `  ${keyPromptCommand(ctx, place)}\nIt asks for the key without showing it and saves it to Kovo. ` +
    'Your agent notices when it is done. Fallback: ' +
    (ctx.platform === 'win32'
      ? `set ${isOpenRouter(place) ? 'an' : 'a'} ${variable} user environment variable`
      : `add export ${variable}=<key> to your shell profile`) +
    ', restart the agent from a new shell, and run setup again.'
  )
}

/** Why Kovo asks for the key of a provider without a sign-in, and how the user gives it. @param {ModelPlace} place */
export function typedKeyRequest(ctx, place) {
  const { name } = providerAt(place)
  const steps = remoteKeySteps(ctx, place)
  return {
    kind: /** @type {const} */ ('key_line'),
    reason: `Kovo needs access to an AI model to test your app. ${name} provides it and bills your own ${name} account. ${steps}`,
    action: steps,
    command: keyPromptCommand(ctx, place),
    remote: isRemoteSession(ctx.env),
  }
}

/** @typedef {ReturnType<typeof typedKeyRequest>} KeyLine */

/** @param {SignInStage} stage @returns {ConnectNeedsHuman} */
function needsHuman(stage, reason, action, url = null) {
  return { kind: 'needs_human', stage, reason, action, url }
}

/** @param {SignInStage} stage @returns {ConnectBlocked} */
function blocked(stage, reason, remediation) {
  return { kind: 'blocked', stage, reason, remediation }
}

/** @type {AnswerPage} */
const NO_PAGE = () => {}

const escapeHtml = text =>
  String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
const PAGE = (title, body) =>
  `<!doctype html><meta charset="utf-8"><title>${title}</title>` +
  '<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:15vh auto;text-align:center">' +
  `<h1>${title}</h1><p>${body}</p></body>`
/** Plain wording for the tab the user is looking at; `reason` is already redacted. @param {PageOutcome} outcome */
export function callbackPage(outcome) {
  switch (outcome.kind) {
    case 'connected':
      return {
        title: 'Connected',
        body: `Kovo is connected to OpenRouter. You can close this tab.${outcome.agentWaits ? ` ${AGENT_GOES_ON}` : ''}`,
      }
    case 'replaced':
      return {
        title: 'This link is no longer in use',
        body:
          'A newer sign-in or another choice in Kovo took the place of this link, so the key from it was not saved. ' +
          'You can close this tab and go on in your terminal or coding agent.',
      }
    case 'failed':
      return {
        title: 'Sign-in failed',
        body:
          `Kovo could not finish the OpenRouter sign-in: ${escapeHtml(outcome.reason)} ` +
          'Go back to your terminal or coding agent to try again.',
      }
    default:
      return assertNever(outcome, 'sign-in page')
  }
}

/** The auth page's address; it carries only public PKCE values, so it is safe to show. @param {Record<string, string>} more */
function authPage(authOrigin, challenge, more) {
  const url = new URL('/auth', authOrigin)
  url.search = new URLSearchParams({
    ...more,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    key_label: 'Kovo',
  }).toString()
  return url.href
}

/** How often the listener looks for a code that the user has brought back. */
const CODE_LOOK_MS = 250

/**
 * The same for a link without a way back to this computer: its page shows the code, and `takeCode` has it once the user brought it.
 * @param {{ now: () => number, sleep: (ms: number) => Promise<unknown> }} ctx
 * @param {{ publishUrl: (url: string) => void, timeoutMs: number, authOrigin: string, takeCode: () => string | null }} options
 * @returns {Promise<{ kind: 'code', code: string, verifier: string, answer: AnswerPage } | ConnectNeedsHuman>}
 */
async function waitForPastedCode(ctx, { publishUrl, timeoutMs, authOrigin, takeCode }) {
  const { verifier, challenge } = createPkcePair()
  const endsAt = ctx.now() + timeoutMs
  publishUrl(authPage(authOrigin, challenge, {}))
  for (;;) {
    const code = takeCode()
    if (code !== null) return { kind: 'code', code, verifier, answer: NO_PAGE }
    if (ctx.now() >= endsAt) return needsHuman('link_ended', LINK_ENDED, RETRY_OAUTH)
    await ctx.sleep(CODE_LOOK_MS)
  }
}

/**
 * Run the browser half of the PKCE flow: loopback server on 127.0.0.1, publish the link to the auth page, wait for `?code=`.
 * Kovo never opens that page itself: the user does, once they know what it is for.
 * @param {{ publishUrl: (url: string) => void, timeoutMs: number, authOrigin: string }} options
 * The tab that delivered the code stays open until the caller calls `answer` with the final result (key saved or
 * the reason it failed), so the user sees a failure where they are looking.
 * @returns {Promise<{ kind: 'code', code: string, verifier: string, answer: AnswerPage } | ConnectNeedsHuman>}
 */
export function waitForOAuthCode({ publishUrl, timeoutMs, authOrigin }) {
  const { verifier, challenge } = createPkcePair()
  const state = randomBytes(16).toString('base64url')
  return new Promise(resolve => {
    let timer
    /** @param {boolean} holdOpen keep the code tab's connection until `answer` */
    const finish = (result, holdOpen = false) => {
      clearTimeout(timer)
      server.close()
      if (!holdOpen) server.closeAllConnections?.()
      resolve(result)
    }
    const server = createServer((req, res) => {
      const url = new URL(req.url ?? '/', 'http://localhost')
      const reply = (status, title, body) => {
        res.writeHead(status, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
          connection: 'close',
        })
        res.end(PAGE(title, body))
      }
      if (req.method !== 'GET' || url.pathname !== CALLBACK_PATH)
        return reply(404, 'Not found', 'Unknown Kovo sign-in path.')
      const code = url.searchParams.get('code')
      if (!code) {
        // OpenRouter does not echo `state` on denial, so a code-less callback is the user cancelling.
        reply(
          200,
          'Sign-in cancelled',
          'Kovo did not get an OpenRouter key. You can close this tab.',
        )
        return finish(needsHuman('callback', 'The OpenRouter sign-in was cancelled.', RETRY_OAUTH))
      }
      if (url.searchParams.get('state') !== state)
        return reply(400, 'Sign-in link mismatch', 'Restart the sign-in from Kovo.')
      let answered = false
      /** @type {AnswerPage} */
      const answer = outcome => {
        if (answered) return
        answered = true
        const page = callbackPage(outcome)
        reply(200, page.title, page.body)
        server.closeAllConnections?.()
      }
      finish({ kind: 'code', code, verifier, answer }, true)
    })
    server.on('error', error =>
      finish(
        needsHuman(
          'callback',
          `Kovo could not open a local sign-in callback (${scrub(error?.code ?? error?.message)}).`,
          RETRY_OAUTH,
        ),
      ),
    )
    server.listen(0, '127.0.0.1', () => {
      const { port } = /** @type {import('node:net').AddressInfo} */ (server.address())
      const url = authPage(authOrigin, challenge, {
        callback_url: `http://localhost:${port}${CALLBACK_PATH}`,
        state,
      })
      timer = setTimeout(() => finish(needsHuman('link_ended', LINK_ENDED, RETRY_OAUTH)), timeoutMs)
      try {
        publishUrl(url)
      } catch (error) {
        finish(
          needsHuman(
            'callback',
            `Kovo could not show the sign-in link (${scrub(error?.message ?? error)}).`,
            RETRY_OAUTH,
          ),
        )
      }
    })
  })
}

/** POST /api/v1/auth/keys -> the user-owned key. @returns {Promise<Exclude<KeyResult, {answer: AnswerPage}> | {kind:'key', key:string, source:'oauth'}>} */
export async function exchangeCode(ctx, { code, verifier, apiOrigin }) {
  const request = ctx.request ?? outsideRequest
  const body = JSON.stringify({ code, code_verifier: verifier, code_challenge_method: 'S256' })
  let res
  try {
    res = await request(`${apiOrigin}/api/v1/auth/keys`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        'content-length': String(Buffer.byteLength(body)),
      },
      body,
      timeoutMs: 30_000,
    })
  } catch (error) {
    const why = scrub(error?.code ?? error?.message, code, verifier)
    return blocked('code_exchange', `Cannot reach OpenRouter (${why}).`, [
      { title: 'Retry the model key step', command: 'kovo setup' },
    ])
  }
  if (res.status === 403) return needsHuman('code_exchange', CODE_REFUSED, RETRY_OAUTH)
  let key
  try {
    key = JSON.parse(res.text)?.key
  } catch {
    key = undefined
  }
  if (res.status !== 200 || typeof key !== 'string' || !KEY_RE.test(key)) {
    return blocked('code_exchange', `OpenRouter key exchange failed (HTTP ${res.status}).`, [
      { title: 'Retry the model key step', command: 'kovo setup' },
    ])
  }
  return { kind: 'key', key, source: 'oauth' }
}

/** @param {string} url @param {string} key */
const getWithKey = (ctx, url, key) =>
  (ctx.request ?? outsideRequest)(url, {
    method: 'GET',
    headers: { authorization: `Bearer ${key}`, accept: 'application/json' },
    timeoutMs: 15_000,
  })

async function getJson(ctx, url, key) {
  const res = await getWithKey(ctx, url, key)
  let body = null
  try {
    body = JSON.parse(res.text)
  } catch {
    body = null
  }
  return {
    status: res.status,
    data: body?.data && typeof body.data === 'object' ? body.data : null,
  }
}

const finite = v => (typeof v === 'number' && Number.isFinite(v) ? v : null)

/**
 * Balance check. `/key` validates the key and reports the per-key cap + free tier; `/credits` adds the account
 * balance when the key may read it. Throws (redacted) on transport errors.
 * @returns {Promise<CreditResult>}
 */
export async function checkOpenRouterCredit(ctx, key, { apiOrigin, minUsd = MIN_CREDIT_USD }) {
  const info = await getJson(ctx, `${apiOrigin}/api/v1/key`, key)
  if (info.status === 401 || info.status === 403) return { kind: 'invalid_key' }
  if (info.status !== 200 || !info.data)
    throw new CliError(`OpenRouter key check failed (HTTP ${info.status}).`)
  const capRemaining = finite(info.data.limit_remaining)
  const credits = await getJson(ctx, `${apiOrigin}/api/v1/credits`, key)
  const total = finite(credits.data?.total_credits)
  const used = finite(credits.data?.total_usage)
  const balance = credits.status === 200 && total !== null && used !== null ? total - used : null
  // The account balance first: raising the key's limit cannot help an empty account.
  if (balance !== null && balance < minUsd)
    return { kind: 'low', cause: 'balance', amountUsd: balance }
  if (capRemaining !== null && capRemaining < minUsd)
    return { kind: 'low', cause: 'key_limit', amountUsd: capRemaining }
  const known = [balance, capRemaining].filter(v => v !== null)
  // A free-tier account never bought credits; the paid default model cannot run on it.
  if (!known.length && info.data.is_free_tier === true)
    return { kind: 'low', cause: 'free_tier', amountUsd: 0 }
  return { kind: 'ok', balanceUsd: known.length ? Math.min(...known) : null }
}

const usd = n => `$${n.toFixed(2)}`

/**
 * Plain wording for a saved key that cannot pay for a scan yet, naming the cause and the page that fixes it.
 * @param {Extract<CreditStatus, {kind:'low'}>} credit @returns {{ reason: string, action: string, url: string }}
 */
export function lowCreditNotice(credit) {
  const need = `Kovo needs at least ${usd(MIN_CREDIT_USD)} to scan`
  switch (credit.cause) {
    case 'balance':
      return {
        reason: `Your OpenRouter key is saved, but your OpenRouter balance is ${usd(credit.amountUsd)} (${need}).`,
        action: `Add credit on OpenRouter at ${OPENROUTER_CREDITS_URL}; Kovo notices on the next check.`,
        url: OPENROUTER_CREDITS_URL,
      }
    case 'key_limit':
      return {
        reason: `Your OpenRouter key is saved, but its spending limit has ${usd(credit.amountUsd)} left (${need}).`,
        action:
          `Raise the "Kovo" key's limit at ${OPENROUTER_KEYS_URL}, ` +
          'or run kovo setup --json --model-key and choose a higher limit when you approve Kovo.',
        url: OPENROUTER_KEYS_URL,
      }
    case 'free_tier':
      return {
        reason: `Your OpenRouter key is saved, but the account has no purchased credit (${need}).`,
        action: `Add credit on OpenRouter at ${OPENROUTER_CREDITS_URL}; Kovo notices on the next check.`,
        url: OPENROUTER_CREDITS_URL,
      }
    default:
      throw new CliError(
        `Unexpected OpenRouter credit cause: ${String(/** @type {any} */ (credit).cause)}`,
      )
  }
}

/** Read all of stdin as UTF-8 (default `readStdin`). */
export async function readProcessStdin() {
  const chunks = []
  for await (const chunk of process.stdin) chunks.push(chunk)
  return Buffer.concat(chunks).toString('utf8')
}

/** A key typed at the hidden prompt can never be longer than this (KEY_RE's maximum); one more byte flags overflow. */
const PROMPT_BYTES = 513

/**
 * Read one line from a TTY with echo off (raw mode: the terminal shows nothing while the user types or pastes).
 * Bytes collect in one fixed buffer that is zeroed before returning.
 * `maxBytes` sizes that buffer (default: a model key); one more byte reads as `too_long`. `signal` takes the question back.
 * @param {{ input: NodeJS.ReadStream, output: { write: (text: string) => unknown }, prompt: string, maxBytes?: number,
 *   signal?: AbortSignal }} io
 * @returns {Promise<{ kind: 'line', text: string } | { kind: 'too_long' } | { kind: 'cancelled' }>}
 */
export function readHiddenLine({ input, output, prompt, maxBytes = PROMPT_BYTES, signal }) {
  return new Promise(resolve => {
    const buf = Buffer.alloc(maxBytes)
    let len = 0
    let overflow = false
    const takenBack = () => finish({ kind: 'cancelled' })
    const finish = result => {
      signal?.removeEventListener('abort', takenBack)
      input.removeListener('data', onData)
      input.setRawMode(false)
      input.pause()
      buf.fill(0)
      output.write('\n')
      resolve(result)
    }
    const onData = chunk => {
      const bytes = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : chunk
      for (const byte of bytes) {
        if (byte === 0x0d || byte === 0x0a) {
          const result = overflow
            ? { kind: 'too_long' }
            : { kind: 'line', text: buf.toString('utf8', 0, len) }
          if (typeof chunk !== 'string') chunk.fill(0)
          return finish(result)
        }
        if (byte === 0x03 || (byte === 0x04 && len === 0)) return finish({ kind: 'cancelled' }) // Ctrl-C, Ctrl-D
        if (byte === 0x7f || byte === 0x08) len = Math.max(0, len - 1)
        else if (len < maxBytes) buf[len++] = byte
        else overflow = true
      }
      if (typeof chunk !== 'string') chunk.fill(0)
    }
    output.write(prompt)
    input.setRawMode(true)
    input.on('data', onData)
    input.resume()
    if (signal?.aborted) return takenBack()
    signal?.addEventListener('abort', takenBack)
  })
}

/**
 * `kovo setup --key-prompt`: ask for the key on the user's own terminal with echo off and validate it with KEY_RE.
 * @param {{ input: NodeJS.ReadStream, output: { write: (text: string) => unknown }, place?: ModelPlace }} io
 * @returns {Promise<{ kind: 'key', key: string } | { kind: 'no_tty' } | { kind: 'invalid' } | { kind: 'cancelled' }>}
 */
export async function promptOpenRouterKey({ input, output, place = OPENROUTER_PLACE }) {
  if (!input.isTTY || typeof input.setRawMode !== 'function') return { kind: 'no_tty' }
  const read = await readHiddenLine({ input, output, prompt: `${keyName(place)}: ` })
  switch (read.kind) {
    case 'cancelled':
      return { kind: 'cancelled' }
    case 'too_long':
      return { kind: 'invalid' }
    case 'line': {
      const key = read.text.trim()
      return KEY_RE.test(key) ? { kind: 'key', key } : { kind: 'invalid' }
    }
    default:
      throw new CliError(`Unexpected prompt result: ${String(/** @type {any} */ (read).kind)}`)
  }
}

/**
 * The key of this call: `--key-stdin`, one that was there already (`found-model-key.mjs`), or the browser sign-in.
 * @returns {Promise<KeyResult>}
 */
async function obtainOpenRouterKey(ctx, options) {
  const {
    place,
    found,
    keyStdin,
    readStdin,
    publishUrl,
    takeCode,
    timeoutMs,
    authOrigin,
    apiOrigin,
  } = options
  if (keyStdin) {
    const key = String(await readStdin()).trim()
    if (!KEY_RE.test(key)) {
      return needsHuman(
        'key_input',
        `${rejectedKey(place)} (stdin had no 8-512 character key.)`,
        retryKey(place),
      )
    }
    return { kind: 'key', key, source: 'stdin', answer: NO_PAGE }
  }
  if (found !== undefined) {
    if (!KEY_RE.test(found.key))
      return needsHuman('key_input', `That is not ${aKey(place)}.`, retryKey(place))
    return { kind: 'key', key: found.key, source: found.source, answer: NO_PAGE }
  }
  // Only the background listener has a place for the link; every other caller brings a key.
  if (publishUrl === undefined) throw new CliError('No OpenRouter key was given.')
  const got =
    takeCode === undefined
      ? await waitForOAuthCode({ publishUrl, timeoutMs, authOrigin })
      : await waitForPastedCode(ctx, { publishUrl, timeoutMs, authOrigin, takeCode })
  if (got.kind !== 'code') return got
  const exchanged = await exchangeCode(ctx, { code: got.code, verifier: got.verifier, apiOrigin })
  if (exchanged.kind === 'key') return { ...exchanged, answer: got.answer }
  got.answer({ kind: 'failed', reason: exchanged.reason })
  return exchanged
}

/**
 * Acquire and validate a key before the local server is available.
 * @param {object} ctx
 * @param {{ publishUrl?: (url: string) => void, takeCode?: () => string | null, keyStdin?: boolean, readStdin?: () => Promise<string>,
 *   found?: { key: string, source: KeySource }, timeoutMs?: number, openRouterOrigin?: string, place?: ModelPlace }} options
 *   `publishUrl` takes the browser sign-in's link; without it and without a key this throws; `takeCode`: the user brings the code back,
 *   and no callback does; `place`: whose key it is
 * @returns {Promise<{kind:'prepared', key:string, source:KeySource, credit:CreditStatus, place:ModelPlace, answer:AnswerPage}
 *   | ConnectNeedsHuman | ConnectBlocked>} `answer` reports the save (or staging) result to the
 *   waiting browser tab
 *   (already answered for every failure returned here)
 */
export async function prepareOpenRouter(ctx, options) {
  const origin = options.openRouterOrigin ?? OPENROUTER_ORIGIN
  const place = options.place ?? OPENROUTER_PLACE
  const got = await obtainOpenRouterKey(ctx, {
    place,
    found: options.found,
    keyStdin: options.keyStdin === true,
    readStdin: options.readStdin ?? readProcessStdin,
    publishUrl: options.publishUrl,
    takeCode: options.takeCode,
    timeoutMs: options.timeoutMs ?? SIGN_IN_TIMEOUT_MS,
    authOrigin: origin,
    apiOrigin: origin,
  })
  if (got.kind !== 'key') return got
  const checked = isOpenRouter(place)
    ? await checkKey(ctx, got, origin)
    : await checkOtherKey(ctx, got, place)
  if (checked.kind !== 'prepared') got.answer({ kind: 'failed', reason: checked.reason })
  return checked
}

/** @param {{key:string, source:KeySource, answer:AnswerPage}} got */
async function checkKey(ctx, { key, source, answer }, origin) {
  let credit
  try {
    credit = await checkOpenRouterCredit(ctx, key, { apiOrigin: origin })
  } catch (error) {
    return blocked(
      'key_check',
      `Cannot check the OpenRouter balance (${scrub(error?.message ?? error, key)}).`,
      [{ title: 'Retry the model key step', command: 'kovo setup' }],
    )
  }
  if (credit.kind === 'invalid_key') {
    return source === 'oauth'
      ? needsHuman('key_check', 'OpenRouter did not accept the new key.', RETRY_OAUTH)
      : needsHuman('key_check', REJECTED_KEY, RETRY_KEY)
  }
  // A valid key is kept even when it cannot pay yet: setup records the warning and re-checks it later.
  return { kind: 'prepared', key, source, credit, place: OPENROUTER_PLACE, answer }
}

/**
 * Only a 401 says that the key is wrong. What else is the matter (no money, a key that may not run models), the provider says when
 * the server makes its test call.
 * @param {{key:string, source:KeySource, answer:AnswerPage}} got @param {ModelPlace} place
 */
async function checkOtherKey(ctx, { key, source, answer }, place) {
  const { name, endpoint } = providerAt(place)
  let status
  try {
    ;({ status } = await getWithKey(ctx, `${endpoint}/models`, key))
  } catch (error) {
    const retry = [{ title: 'Retry the model key step', command: 'kovo setup' }]
    return blocked(
      'key_check',
      `Cannot reach ${name} to check the key (${scrub(error?.message ?? error, key)}).`,
      retry,
    )
  }
  if (status === 401) return needsHuman('key_check', rejectedKey(place), retryKey(place))
  return { kind: 'prepared', key, source, credit: { kind: 'ok', balanceUsd: null }, place, answer }
}

/**
 * Save a validated key through the authenticated Kovo server. Where the server has the model of an earlier key, region, prompt storage and
 * choice of hosts stay as the user set them there.
 * @param {object} ctx @param {{url:string, origin:string, token?:string}} conn
 * @param {{key:string, source:KeySource, credit:CreditStatus, place?:ModelPlace}} prepared
 * @param {{ state: import('./setup-state.mjs').SetupState, say: (text: string) => void }} before `state`: which model is of the key
 *   before; `say`: takes what the user has to know of it
 * @returns {Promise<ConnectReady | SaveBlocked>}
 */
export async function saveOpenRouter(ctx, conn, prepared, { state, say }) {
  const { key, source, credit, place = OPENROUTER_PLACE } = prepared
  const { name } = providerAt(place)
  /** @type {(ReturnType<typeof profileForKey> & ReturnType<typeof keptLimits>['limits']) | undefined} */
  let profile
  /** @type {string | null} */
  let lifted = null
  let saved
  try {
    const models = await rpcCall(ctx, conn, 'listModels', undefined)
    if (!Array.isArray(models)) throw new CliError('The server does not say which AI models it has.')
    const next = keptLimits(models, place, state)
    profile = { ...profileForKey(models, place, state), ...next.limits }
    next.said.forEach(say)
    lifted = next.lifted
    saved = await rpcCall(ctx, conn, 'saveModel', { ...profile, key, enabled: true })
  } catch (error) {
    const failure = error instanceof RpcError ? error.failure : null
    const signIn =
      failure?.kind === 'signed_out' || (failure?.kind === 'gate' && failure.status === 401)
    const failed = blocked(
      'key_save',
      `Kovo could not save the ${name} profile: ${scrub(error?.message ?? error, key)}`,
      [
        signIn
          ? { title: 'Sign the CLI in to Kovo', command: 'kovo login' }
          : { title: 'Check the Kovo stack', command: 'kovo status' },
      ],
    )
    // Without a profile, the server was only asked for its models, and has not seen the key.
    return { ...failed, answered: profile !== undefined && error instanceof RpcServerError }
  }
  if (typeof saved?.id !== 'string') {
    const fixes = [{ title: 'Check the Kovo stack', command: 'kovo status' }]
    return {
      ...blocked('key_save', `Kovo returned no profile id for the saved ${keyName(place)}.`, fixes),
      answered: true,
    }
  }
  if (lifted !== null) say(lifted)
  return {
    kind: 'ready',
    source,
    profileId: saved.id,
    profileName: profile.name,
    model: profile.model,
    credit,
    ...placeRecord({ provider: place.provider, region: profile.region === 'us' ? 'us' : 'any' }),
  }
}
