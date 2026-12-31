/**
 * The dashboard's OpenRouter sign-in (https://openrouter.ai/docs/guides/overview/auth/oauth): PKCE with S256 and a
 * `state`. The browser comes back with a code, the server swaps it for the key and saves it; the key is in no answer to
 * the browser. One sign-in is open at a time, so a forgotten one lasts until the next begins.
 */
import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto'
import {
  OPENROUTER_ORIGIN,
  OPENROUTER_RETURN_PATH,
  openRouterReturnOrigin,
  type OpenRouterSignInProgress,
  type OpenRouterSignInTarget,
  type SignedInKey,
} from '../../../domain.ts'
import { redact } from '../../redact.ts'
import { assertNever } from '../../run-status.ts'
import { defaultFirstEventTimeoutMs, noProviderTestSeams } from './provider-core-options.ts'
import { providerWireFetch } from './provider-wire-fetch.ts'

/** Swaps a sign-in code for the key; throws a sentence for the user. */
export type CodeExchange = (code: string, verifier: string) => Promise<string>
export type SaveSignedInKey = (target: OpenRouterSignInTarget, key: string) => Promise<SignedInKey>

interface SignIn {
  readonly id: string
  readonly state: string
  readonly verifier: string
  readonly target: OpenRouterSignInTarget
  progress: OpenRouterSignInProgress
}

/** What the tab that came back shows. */
type ReturnOutcome =
  | Exclude<OpenRouterSignInProgress, { kind: 'waiting' }>
  | { kind: 'wrong_state' }

export interface OpenRouterSignIn {
  start(
    dashboardOrigin: string,
    target: OpenRouterSignInTarget,
  ): { readonly signInId: string; readonly url: string }
  progress(signInId: string): OpenRouterSignInProgress
  /** Answers the tab OpenRouter sent back. The sign-in's id and `state` admit it: it carries no session. */
  finish(signInId: string, answer: URLSearchParams, save: SaveSignedInKey): Promise<Response>
}

async function exchangeCode(code: string, verifier: string): Promise<string> {
  const send = providerWireFetch({}, noProviderTestSeams, defaultFirstEventTimeoutMs)
  const response = await send(`${OPENROUTER_ORIGIN}/api/v1/auth/keys`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({ code, code_verifier: verifier, code_challenge_method: 'S256' }),
    redirect: 'error',
  }).catch((error: unknown) => {
    const why = error instanceof Error ? error.message : String(error)
    throw new Error(`Kovo could not reach OpenRouter (${why}).`, { cause: error })
  })
  if (response.status === 403)
    throw new Error('OpenRouter did not accept the sign-in code (too old or already used).')
  if (!response.ok) throw new Error(`OpenRouter gave no key (HTTP ${response.status}).`)
  const { key } = (await response.json()) as { key?: unknown }
  if (typeof key !== 'string' || key === '') throw new Error('OpenRouter answered without a key.')
  return key
}

const sameText = (a: string, b: string): boolean => {
  const [left, right] = [Buffer.from(a), Buffer.from(b)]
  return left.length === right.length && timingSafeEqual(left, right)
}

export function createOpenRouterSignIn(exchange: CodeExchange = exchangeCode): OpenRouterSignIn {
  let current: SignIn | null = null
  const find = (signInId: string): SignIn | null => (current?.id === signInId ? current : null)

  /** Swap the code and save the key. A failure names what went wrong, never the key. */
  async function redeem(
    signIn: SignIn,
    code: string,
    save: SaveSignedInKey,
  ): Promise<Extract<OpenRouterSignInProgress, { kind: 'saved' | 'failed' }>> {
    let key = ''
    try {
      key = await exchange(code, signIn.verifier)
      return { kind: 'saved', saved: await save(signIn.target, key) }
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error)
      const reason = redact(key === '' ? message : message.replaceAll(key, '[redacted]'))
      return { kind: 'failed', reason }
    }
  }

  return {
    start(dashboardOrigin, target) {
      const returnOrigin = openRouterReturnOrigin(dashboardOrigin)
      if (returnOrigin === null)
        throw new Error('OpenRouter cannot send you back to this address. Paste a key instead.')
      const signIn: SignIn = {
        id: randomUUID(),
        state: randomBytes(32).toString('base64url'),
        verifier: randomBytes(32).toString('base64url'),
        target,
        progress: { kind: 'waiting' },
      }
      current = signIn
      const url = new URL('/auth', OPENROUTER_ORIGIN)
      url.search = new URLSearchParams({
        callback_url: `${returnOrigin}${OPENROUTER_RETURN_PATH}${signIn.id}`,
        code_challenge: createHash('sha256').update(signIn.verifier).digest('base64url'),
        code_challenge_method: 'S256',
        state: signIn.state,
        key_label: 'Kovo',
      }).toString()
      return { signInId: signIn.id, url: url.href }
    },
    progress: signInId => find(signInId)?.progress ?? { kind: 'gone' },
    async finish(signInId, answer, save) {
      const signIn = find(signInId)
      if (signIn === null) return returnPage({ kind: 'gone' })
      // A code that comes a second time changes nothing: the tab shows how the sign-in ended.
      if (signIn.progress.kind !== 'waiting') return returnPage(signIn.progress)
      const code = answer.get('code')
      if (!code) {
        // OpenRouter leaves `state` out when the user says no.
        signIn.progress = { kind: 'refused' }
        return returnPage(signIn.progress)
      }
      if (!sameText(answer.get('state') ?? '', signIn.state))
        return returnPage({ kind: 'wrong_state' })
      signIn.progress = { kind: 'saving' }
      const ended = await redeem(signIn, code, save)
      signIn.progress = ended
      return returnPage(ended)
    },
  }
}

// --- The page of the tab that came back -------------------------------------------------------------------------

const escapeHtml = (text: string): string =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')

const AGAIN = 'Close this tab and start again from Kovo.'

function wordsOf(outcome: ReturnOutcome): {
  status: number
  title: string
  text: string
} {
  switch (outcome.kind) {
    case 'saved':
      return {
        status: 200,
        title: 'Kovo has your OpenRouter key',
        text: 'Close this tab and go back to Kovo.',
      }
    case 'saving':
      return {
        status: 200,
        title: 'Kovo is saving your key',
        text: 'Close this tab and go back to Kovo.',
      }
    case 'refused':
      return {
        status: 200,
        title: 'No key was made',
        text: `OpenRouter sent you back without a key. ${AGAIN}`,
      }
    case 'failed':
      return { status: 502, title: 'Kovo did not get a key', text: `${outcome.reason} ${AGAIN}` }
    case 'wrong_state':
      return {
        status: 400,
        title: 'This is not the sign-in Kovo started',
        text: `Nothing was saved. ${AGAIN}`,
      }
    case 'gone':
      return {
        status: 410,
        title: 'This sign-in is no longer open',
        text: `A newer sign-in took its place, or Kovo was restarted. ${AGAIN}`,
      }
    default:
      return assertNever(outcome, 'ReturnOutcome')
  }
}

/** A page of its own, without scripts or data of the dashboard: the tab that asks for it is not signed in. */
function returnPage(outcome: ReturnOutcome): Response {
  const { status, title, text } = wordsOf(outcome)
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escapeHtml(title)} · Kovo</title><link rel="icon" type="image/svg+xml" href="/favicon.svg"><style>
:root{color-scheme:light dark;font-family:Inter,ui-sans-serif,system-ui,-apple-system,"Segoe UI",sans-serif;--bg:#fbfbfa;--card:#fff;--line:#e4e4e7;--fg:#18181b;--muted:#71717a}
@media(prefers-color-scheme:dark){:root{--bg:#141416;--card:#1c1c20;--line:#2e2e34;--fg:#f4f4f5;--muted:#a1a1aa}}
body{margin:0;min-height:100vh;display:grid;grid-template-columns:minmax(0,460px);place-content:center;padding:24px 16px;box-sizing:border-box;background:var(--bg);color:var(--fg)}
main{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px}
h1{margin:0 0 8px;font-size:20px;font-weight:600}
p{margin:0;font-size:14px;line-height:1.5;color:var(--muted);overflow-wrap:anywhere}
</style></head><body><main><h1>${escapeHtml(title)}</h1><p>${escapeHtml(text)}</p></main></body></html>`
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'content-security-policy':
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    },
  })
}
