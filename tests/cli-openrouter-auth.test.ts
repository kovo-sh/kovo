/**
 * `kovo setup` model_key step (packages/cli/src/openrouter-auth.mjs). Hermetic: OpenRouter is a loopback fake
 * (auth-code exchange, /key, /credits), the "browser" is an injected openUrl that follows the callback, and Kovo is
 * a loopback fake speaking the real seroval Web-RPC wire format. No real network, browser or home dir.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { createServer } from 'node:http'
import type { IncomingMessage, Server, ServerResponse } from 'node:http'
import { join, resolve } from 'node:path'
import test from 'node:test'
import { pathToFileURL } from 'node:url'

const PKG_DIR = join(resolve(import.meta.dirname, '..'), 'packages', 'cli')
// Dynamic imports keep the zero-dep `.mjs` package out of the TS type graph.
const load = (rel: string): Promise<any> => import(pathToFileURL(join(PKG_DIR, rel)).href)
const auth = await load('src/openrouter-auth.mjs')
const wire = await load('src/wire.mjs')
const util = await load('src/util.mjs')

const TOKEN = 'a'.repeat(64)
// Deliberately not a known token shape: only the literal-key scrub can hide it.
const KEY = 'orkey-Zq7Wp3Lm9Xc2Vb8Nt4'
const PROFILE_ID = '55555555-5555-4555-8555-555555555555'

type Closer = { after: (fn: () => void | Promise<void>) => void }

async function listen(
  t: Closer,
  handler: (req: IncomingMessage, body: string, res: ServerResponse) => void,
) {
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c))
    req.on('end', () => handler(req, Buffer.concat(chunks).toString('utf8'), res))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  t.after(
    () =>
      new Promise<void>(r => {
        server.closeAllConnections()
        server.close(() => r())
      }),
  )
  return `http://127.0.0.1:${(server.address() as { port: number }).port}`
}

const json = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}

interface FakeOpenRouterOptions {
  credits?: { status: number; total?: number; usage?: number }
  keyStatus?: number
  limitRemaining?: number | null
  freeTier?: boolean
}

async function fakeOpenRouter(t: Closer, opts: FakeOpenRouterOptions = {}) {
  const challenges = new Map<string, string>() // code -> challenge
  const exchanges: any[] = []
  const bearers: string[] = []
  const origin = await listen(t, (req, body, res) => {
    const url = new URL(req.url ?? '/', 'http://x')
    if (req.method === 'POST' && url.pathname === '/api/v1/auth/keys') {
      const parsed = JSON.parse(body)
      exchanges.push(parsed)
      const challenge = challenges.get(parsed.code)
      const ok =
        challenge &&
        parsed.code_challenge_method === 'S256' &&
        createHash('sha256').update(parsed.code_verifier).digest('base64url') === challenge
      return ok
        ? json(res, 200, { key: KEY, user_id: 'u1' })
        : json(res, 403, { error: 'Invalid code or code_verifier' })
    }
    bearers.push(String(req.headers.authorization))
    if (req.headers.authorization !== `Bearer ${KEY}`) return json(res, 401, { error: 'bad key' })
    if (url.pathname === '/api/v1/key') {
      if (opts.keyStatus) return json(res, opts.keyStatus, {})
      return json(res, 200, {
        data: {
          label: 'Kovo',
          limit_remaining: opts.limitRemaining ?? null,
          is_free_tier: opts.freeTier ?? false,
          usage: 0,
        },
      })
    }
    if (url.pathname === '/api/v1/credits') {
      const c = opts.credits ?? { status: 200, total: 20, usage: 5 }
      return c.status === 200
        ? json(res, 200, { data: { total_credits: c.total, total_usage: c.usage } })
        : json(res, c.status, {})
    }
    json(res, 404, {})
  })
  return { origin, challenges, exchanges, bearers }
}

async function fakeKovo(t: Closer, saveModel: (data: any) => unknown) {
  const id = wire.serverFnId('saveModel')
  const calls: any[] = []
  const url = await listen(t, (req, body, res) => {
    if (req.url !== `/_serverFn/${id}` || req.method !== 'POST') return json(res, 404, {})
    if (req.headers.cookie !== `kovo_local=${TOKEN}`) return json(res, 401, {})
    const data = wire.decodePayload(JSON.parse(body)).data
    calls.push(data)
    let payload: unknown
    try {
      payload = { result: saveModel(data) }
    } catch (error) {
      payload = { error: { message: (error as Error).message } }
    }
    json(res, 200, wire.encodePayload(payload).t)
  })
  return { conn: { url, origin: url, token: TOKEN }, calls }
}

function makeCtx(env: Record<string, string> = {}) {
  const output: string[] = []
  const ctx = util.createContext({
    env,
    homedir: '/nonexistent-home',
    stdout: (s: string) => output.push(s),
    stderr: (s: string) => output.push(s),
  })
  return { ctx, output }
}

/** A browser that "approves" on the fake: registers the PKCE challenge for a code and follows the callback. */
function approvingBrowser(
  or: { challenges: Map<string, string> },
  pages: string[],
  { cancel = false, wrongStateFirst = false } = {},
) {
  const opened: string[] = []
  const pending: Promise<void>[] = []
  const openUrl = (href: string) => {
    opened.push(href)
    const run = follow(href)
    pending.push(run)
    return run
  }
  const follow = async (href: string) => {
    const u = new URL(href)
    assert.equal(u.searchParams.get('code_challenge_method'), 'S256')
    const callback = new URL(u.searchParams.get('callback_url')!)
    assert.equal(callback.hostname, 'localhost', 'docs allow localhost callbacks on any port')
    callback.hostname = '127.0.0.1'
    if (cancel) {
      callback.searchParams.set('error', 'access_denied')
    } else {
      or.challenges.set('code-1', u.searchParams.get('code_challenge')!)
      callback.searchParams.set('code', 'code-1')
      if (wrongStateFirst) {
        const bad = new URL(callback)
        bad.searchParams.set('state', 'forged')
        const r = await fetch(bad)
        assert.equal(r.status, 400)
        pages.push(await r.text())
      }
      callback.searchParams.set('state', u.searchParams.get('state')!)
    }
    const r = await fetch(callback)
    pages.push(await r.text())
  }
  return { openUrl, opened, settled: () => Promise.all(pending) }
}

function assertNoKey(...values: unknown[]) {
  for (const value of values) {
    const text = typeof value === 'string' ? value : JSON.stringify(value)
    assert.ok(!text.includes(KEY), `key leaked: ${text}`)
  }
}

test('openrouter oauth: PKCE sign-in saves the default profile through Kovo saveModel and never prints the key', async t => {
  const or = await fakeOpenRouter(t)
  const kovo = await fakeKovo(t, () => ({ ok: true, id: PROFILE_ID }))
  const pages: string[] = []
  const browser = approvingBrowser(or, pages, { wrongStateFirst: true })
  const { ctx, output } = makeCtx()
  const result = await auth.connectOpenRouter(ctx, kovo.conn, {
    openUrl: browser.openUrl,
    openRouterOrigin: or.origin,
    timeoutMs: 10_000,
  })
  await browser.settled()
  assert.deepEqual(result, {
    kind: 'ready',
    source: 'oauth',
    profileId: PROFILE_ID,
    profileName: 'OpenRouter DeepSeek V4.1 Flash',
    model: 'deepseek/deepseek-v4.1-flash-1017',
    credit: { kind: 'ok', balanceUsd: 15 },
  })
  assert.equal(browser.opened.length, 1)
  assert.ok(browser.opened[0]!.startsWith(`${or.origin}/auth?callback_url=`))
  assert.match(pages.at(-1)!, /Connected/)
  assert.match(pages.at(-1)!, /close this tab/)
  assert.equal(or.exchanges.length, 1, 'forged-state callback never reaches the exchange')
  assert.deepEqual(kovo.calls, [
    {
      name: 'OpenRouter DeepSeek V4.1 Flash',
      endpoint: 'https://openrouter.ai/api/v1',
      model: 'deepseek/deepseek-v4.1-flash-1017',
      protocol: 'responses',
      key: KEY,
      enabled: true,
    },
  ])
  assertNoKey(result, output.join(''), ...pages)
})

test('openrouter oauth: a cancelled sign-in returns needs_human', async t => {
  const or = await fakeOpenRouter(t)
  const kovo = await fakeKovo(t, () => assert.fail('must not save'))
  const pages: string[] = []
  const { ctx } = makeCtx()
  const browser = approvingBrowser(or, pages, { cancel: true })
  const result = await auth.connectOpenRouter(ctx, kovo.conn, {
    openUrl: browser.openUrl,
    openRouterOrigin: or.origin,
    timeoutMs: 10_000,
  })
  await browser.settled()
  assert.equal(result.kind, 'needs_human')
  assert.match(result.reason, /cancelled/)
  assert.match(pages[0]!, /cancelled/)
  assert.equal(kovo.calls.length, 0)
})

test('openrouter oauth: no callback before the deadline times out with a needs_human carrying the auth link', async t => {
  const or = await fakeOpenRouter(t)
  const kovo = await fakeKovo(t, () => assert.fail('must not save'))
  const { ctx, output } = makeCtx()
  const result = await auth.connectOpenRouter(ctx, kovo.conn, {
    openUrl: () => {},
    openRouterOrigin: or.origin,
    timeoutMs: 150,
  })
  assert.equal(result.kind, 'needs_human')
  assert.match(result.reason, /Timed out/)
  assert.match(result.action, /kovo setup --json --key-stdin/)
  assert.ok(result.url.startsWith(`${or.origin}/auth?`))
  assert.match(output.join(''), /Opening OpenRouter sign-in/)
})

/** Connect with OPENROUTER_API_KEY against a fake whose credit is low; the key must still be saved. */
async function connectLow(t: Closer, opts: FakeOpenRouterOptions) {
  const or = await fakeOpenRouter(t, opts)
  const kovo = await fakeKovo(t, () => ({ ok: true, id: PROFILE_ID }))
  const { ctx, output } = makeCtx({ OPENROUTER_API_KEY: KEY })
  const result = await auth.connectOpenRouter(ctx, kovo.conn, {
    openUrl: () => assert.fail('no browser'),
    openRouterOrigin: or.origin,
  })
  assert.equal(result.kind, 'ready', 'a valid key with low credit is saved, not thrown away')
  assert.deepEqual(
    kovo.calls.map(c => c.key),
    [KEY],
  )
  assertNoKey(result, output.join(''))
  return result.credit
}

test('openrouter credit: a low account balance saves the key and names the balance', async t => {
  const credit = await connectLow(t, { credits: { status: 200, total: 1, usage: 0.9 } })
  assert.equal(credit.kind, 'low')
  assert.equal(credit.cause, 'balance')
  assert.ok(Math.abs(credit.amountUsd - 0.1) < 1e-9)
  const notice = auth.lowCreditNotice(credit)
  assert.equal(
    notice.reason,
    'Your OpenRouter key is saved, but your OpenRouter balance is $0.10 (Kovo needs at least $0.50 to scan).',
  )
  assert.equal(
    notice.action,
    'Add credit on OpenRouter at https://openrouter.ai/settings/credits; Kovo notices on the next check.',
  )
  assert.equal(notice.url, auth.OPENROUTER_CREDITS_URL)
})

test('openrouter credit: a $0 per-key spending limit saves the key and says how to raise the limit', async t => {
  // A non-admin key cannot read /credits (403); the account may be funded, only the key's cap is $0.
  const credit = await connectLow(t, { credits: { status: 403 }, limitRemaining: 0 })
  assert.deepEqual(credit, { kind: 'low', cause: 'key_limit', amountUsd: 0 })
  const notice = auth.lowCreditNotice(credit)
  assert.equal(
    notice.reason,
    'Your OpenRouter key is saved, but its spending limit has $0.00 left (Kovo needs at least $0.50 to scan).',
  )
  assert.equal(
    notice.action,
    'Raise the "Kovo" key\'s limit at https://openrouter.ai/settings/keys, ' +
      'or run kovo setup --json --model-key and choose a higher limit when you approve Kovo.',
  )
  assert.equal(notice.url, auth.OPENROUTER_KEYS_URL)
})

test('openrouter credit: an empty balance wins over a low key cap (raising the limit cannot help)', async t => {
  const credit = await connectLow(t, {
    credits: { status: 200, total: 0, usage: 0 },
    limitRemaining: 0,
  })
  assert.deepEqual(credit, { kind: 'low', cause: 'balance', amountUsd: 0 })
})

test('openrouter credit: a free-tier account saves the key and asks for credit', async t => {
  const credit = await connectLow(t, { credits: { status: 403 }, freeTier: true })
  assert.deepEqual(credit, { kind: 'low', cause: 'free_tier', amountUsd: 0 })
  const notice = auth.lowCreditNotice(credit)
  assert.equal(
    notice.reason,
    'Your OpenRouter key is saved, but the account has no purchased credit (Kovo needs at least $0.50 to scan).',
  )
  assert.equal(notice.url, auth.OPENROUTER_CREDITS_URL)
})

test('openrouter fallbacks: OPENROUTER_API_KEY and --key-stdin skip the browser', async t => {
  const or = await fakeOpenRouter(t)
  const kovo = await fakeKovo(t, () => ({ ok: true, id: PROFILE_ID }))
  const env = makeCtx({ OPENROUTER_API_KEY: KEY })
  const fromEnv = await auth.connectOpenRouter(env.ctx, kovo.conn, {
    openUrl: () => assert.fail('no browser'),
    openRouterOrigin: or.origin,
  })
  assert.equal(fromEnv.kind, 'ready')
  assert.equal(fromEnv.source, 'env')
  const stdin = makeCtx({ OPENROUTER_API_KEY: 'ignored-when-stdin-key' })
  const fromStdin = await auth.connectOpenRouter(stdin.ctx, kovo.conn, {
    keyStdin: true,
    readStdin: async () => `${KEY}\n`,
    openUrl: () => assert.fail('no browser'),
    openRouterOrigin: or.origin,
  })
  assert.equal(fromStdin.source, 'stdin')
  assert.deepEqual(
    kovo.calls.map(c => c.key),
    [KEY, KEY],
  )
  assert.equal(or.exchanges.length, 0)
  assertNoKey(fromEnv, fromStdin, env.output.join(''), stdin.output.join(''))
})

test('openrouter redaction: rejected keys and server errors echoing the key stay redacted', async t => {
  const or = await fakeOpenRouter(t)
  const kovo = await fakeKovo(t, data => {
    throw new Error(`provider refused key ${data.key} (Bearer ${data.key})`)
  })
  const { ctx, output } = makeCtx({ OPENROUTER_API_KEY: KEY })
  const saveFail = await auth.connectOpenRouter(ctx, kovo.conn, {
    openUrl: () => {},
    openRouterOrigin: or.origin,
  })
  assert.equal(saveFail.kind, 'blocked')
  assert.match(saveFail.reason, /could not save/)
  assert.equal(saveFail.remediation[0].command, 'kovo status')
  const bad = makeCtx({ OPENROUTER_API_KEY: 'not-the-right-key-123' })
  const rejected = await auth.connectOpenRouter(bad.ctx, kovo.conn, {
    openUrl: () => {},
    openRouterOrigin: or.origin,
  })
  assert.equal(
    rejected.kind,
    'needs_human',
    'a rejected key asks the user, it does not stop the agent',
  )
  assert.match(rejected.reason, /rejected the key from OPENROUTER_API_KEY/)
  assert.match(rejected.action, /Unset OPENROUTER_API_KEY/)
  const piped = await auth.connectOpenRouter(makeCtx().ctx, kovo.conn, {
    keyStdin: true,
    readStdin: async () => 'sk-or-v1-fake-but-well-formed',
    openUrl: () => assert.fail('no browser'),
    openRouterOrigin: or.origin,
  })
  assert.equal(piped.kind, 'needs_human')
  assert.equal(
    piped.reason,
    'OpenRouter rejected that key; sign in again or paste a different key.',
  )
  assert.match(piped.action, /kovo setup --json --key-stdin/)
  const empty = makeCtx()
  const noStdin = await auth.connectOpenRouter(empty.ctx, kovo.conn, {
    keyStdin: true,
    readStdin: async () => '',
    openUrl: () => {},
    openRouterOrigin: or.origin,
  })
  assert.equal(noStdin.kind, 'needs_human')
  assert.match(noStdin.reason, /rejected that key/)
  assertNoKey(saveFail, rejected, noStdin, output.join(''), bad.output.join(''))
})

test('openrouter pkce: the challenge is base64url(sha256(verifier))', () => {
  const { verifier, challenge } = auth.createPkcePair()
  assert.match(verifier, /^[A-Za-z0-9_-]{43}$/)
  assert.equal(challenge, createHash('sha256').update(verifier).digest('base64url'))
})
