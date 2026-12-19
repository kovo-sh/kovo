/**
 * `persona-auth.ts` trim: the manager is a facade subclass over `PersonaAuthManagerBase`, and the JSON and
 * `imported` custody strategies run as `persona-auth-*.ts` functions over `PersonaAuthStrategyDeps`. These cases
 * drive the extracted seams with fake deps: binding identity, the shared exact-origin allowlist helper, the hoisted
 * JSON bearer refresh loop, and the imported credential's structural form / JWT expiry classification.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import * as facade from '../src/server/boundary/auth/persona-auth.ts'
import { PersonaAuthManagerBase } from '../src/server/boundary/auth/persona-auth-manager-base.ts'
import { isExactAllowlistedOrigin } from '../src/server/boundary/auth/persona-auth-cookies.ts'
import { importedLoginStrategy } from '../src/server/boundary/auth/persona-auth-imported.ts'
import { jsonLoginStrategy } from '../src/server/boundary/auth/persona-auth-json.ts'
import type {
  PersonaAuthStrategyDeps,
  ValidatedCredentialTarget,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { globalKillSwitch } from '../src/server/kill-switch.ts'

const ORIGIN = 'https://app.split.example'

interface FetchCall {
  url: string
  body: string
}

function jwt(payload: Record<string, unknown>): string {
  const enc = (v: unknown) => Buffer.from(JSON.stringify(v)).toString('base64url')
  return `${enc({ alg: 'none' })}.${enc(payload)}.sig`
}

/** Token replay probe: only a bearer whose claims name a subject (never a random decoy) reaches the user view. */
function replayProbeAnswer(headers: RequestInit['headers']): Response {
  const bearer = new Headers(headers).get('authorization')?.replace(/^Bearer /, '') ?? ''
  const payload = bearer.split('.')[1]
  let sub: unknown
  try {
    sub = payload
      ? (JSON.parse(Buffer.from(payload, 'base64url').toString()) as { sub?: unknown }).sub
      : undefined
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err
  }
  return typeof sub === 'string'
    ? Response.json({ id: sub })
    : new Response('denied', { status: 401 })
}

function fakeDeps(respond: (url: string, call: number) => Response): {
  deps: PersonaAuthStrategyDeps
  calls: FetchCall[]
} {
  const calls: FetchCall[] = []
  const deps: PersonaAuthStrategyDeps = {
    killSwitch: globalKillSwitch,
    timeoutMs: 5_000,
    resolveHost: async () => ['93.184.216.34'],
    launchBrowser: async () => {
      throw new Error('browser not used')
    },
    launchBrowserSession: undefined,
    mfaAbortMessage: email => `mfa:${email}`,
    assertCredentialTarget: async rawUrl =>
      ({
        url: new URL(rawUrl),
        addresses: [],
        exactAllowlisted: true,
      }) as ValidatedCredentialTarget,
    credentialFetch: async (url, init) => {
      if ((init.method ?? 'GET').toUpperCase() === 'GET') return replayProbeAnswer(init.headers)
      calls.push({ url, body: typeof init.body === 'string' ? init.body : '' })
      return respond(url, calls.length)
    },
    finishSession: (sessionPath, session, persist) => {
      if (persist && sessionPath) recordSessionWrite(sessionPath, session)
      return session
    },
    browserHostSafety: async () => ({ safe: true, addresses: [] }),
    createFormLoopbackProxy: async () => {
      throw new Error('proxy not used')
    },
    resolveBrowserRefresherHostInputs: () => {
      throw new Error('refresher inputs not used')
    },
  }
  return { deps, calls }
}

const sessionWrites = new Map<string, unknown>()
function recordSessionWrite(path: string, session: unknown): void {
  sessionWrites.set(path, session)
}

function persona(sessionPath: string, allowlist: readonly string[] = [ORIGIN]): ResolvedPersona {
  return {
    id: 'p-1',
    handle: 'split_user',
    originAllowlist: [...allowlist],
    sessionPath,
  } as unknown as ResolvedPersona
}

test('facade manager extends the base layer', () => {
  const manager = new facade.PersonaAuthManager()
  try {
    assert.ok(manager instanceof PersonaAuthManagerBase)
    assert.equal(manager.getKillSwitch(), globalKillSwitch)
    assert.equal(manager.cloneSession('nobody'), null)
  } finally {
    manager.stopAll()
  }
})

test('exact allowlisted origin matches scheme, host, and port and ignores malformed entries', () => {
  const allowlist = ['not a url', 'https://app.example.com', 'http://127.0.0.1:8080']
  assert.equal(isExactAllowlistedOrigin('https://app.example.com', allowlist), true)
  assert.equal(isExactAllowlistedOrigin('http://127.0.0.1:8080', allowlist), true)
  assert.equal(isExactAllowlistedOrigin('http://app.example.com', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('http://127.0.0.1:8081', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('https://sub.app.example.com', allowlist), false)
  assert.equal(isExactAllowlistedOrigin('https://app.example.com', []), false)
})

test('JSON strategy mints a bearer session and its hoisted refresh loop rotates the refresh token', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-json-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const exp = Math.floor(Date.now() / 1000) + 3_600
  const first = jwt({ sub: 'u', exp })
  const second = jwt({ sub: 'u', exp: exp + 60 })
  const { deps, calls } = fakeDeps((url, n) => {
    if (n === 1) return Response.json({ access_token: first, refresh_token: 'r-1' })
    assert.equal(url, `${ORIGIN}/api/auth/refresh`)
    return Response.json({ access_token: second, refresh_token: 'r-2' })
  })
  const config = {
    adapter: 'json',
    loginUrl: `${ORIGIN}/api/auth/login`,
    refreshUrl: `${ORIGIN}/api/auth/refresh`,
  } as unknown as PersonaLoginConfig
  const result = await jsonLoginStrategy(
    deps,
    persona(sessionPath),
    config,
    'u@split.example',
    'pw-1',
    ORIGIN,
    undefined,
    null,
    true,
    'run-json',
  )
  assert.equal(result.adapterUsed, 'json')
  assert.equal(result.headerType, 'bearer')
  assert.equal(result.session?.value, first)
  assert.equal(result.expiresAt, exp * 1000)
  assert.equal(sessionWrites.get(sessionPath) !== undefined, true)
  assert.equal(typeof result.refresh, 'function')
  assert.equal(typeof result.refreshIntervalSec, 'number')

  await result.refresh!()
  assert.equal(calls.length, 2)
  assert.deepEqual(JSON.parse(calls[1]!.body), { refresh_token: 'r-1' })
  const persisted = JSON.parse(readFileSync(sessionPath, 'utf8')) as {
    value?: string
    adapterUsed?: string
  }
  assert.equal(persisted.value, second)
  assert.equal(persisted.adapterUsed, 'json')
})

test('JSON strategy without a refresh URL returns no refresh loop and persist=false skips the session write', async () => {
  const token = jwt({ sub: 'u', exp: Math.floor(Date.now() / 1000) + 600 })
  const { deps } = fakeDeps(() => Response.json({ data: { accessToken: token } }))
  const sessionPath = join(tmpdir(), `kovo-persona-json-none-${process.pid}.json`)
  const result = await jsonLoginStrategy(
    deps,
    persona(sessionPath),
    { adapter: 'json' } as unknown as PersonaLoginConfig,
    'u@split.example',
    'pw-1',
    ORIGIN,
    undefined,
    null,
    false,
  )
  assert.equal(result.session?.value, token)
  assert.equal(result.refresh, undefined)
  assert.equal(sessionWrites.has(sessionPath), false)
})

test('imported strategy fails closed on a malformed credential and an expired JWT without minting', async () => {
  const config = { adapter: 'imported' } as unknown as PersonaLoginConfig
  const sessionPath = join(tmpdir(), `kovo-persona-imported-none-${process.pid}.json`)
  const run = (secret: string) => {
    const { deps, calls } = fakeDeps(() => {
      throw new Error('imported custody never fetches')
    })
    const pending = importedLoginStrategy(
      deps,
      persona(sessionPath),
      config,
      () => ({ secret, sessionPath }),
      ORIGIN,
    )
    return { pending, calls }
  }
  const malformed = run('not a cookie header or token')
  await assert.rejects(
    malformed.pending,
    err => err instanceof facade.PersonaAuthError && err.code === 'INVALID_CREDENTIALS',
  )
  assert.equal(malformed.calls.length, 0)
  const expired = jwt({ sub: 'u', exp: Math.floor(Date.now() / 1000) - 60 })
  await assert.rejects(
    run(`Bearer ${expired}`).pending,
    err =>
      err instanceof facade.PersonaAuthError &&
      err.code === 'AUTH_FAILED' &&
      !err.message.includes(expired),
  )
  assert.equal(sessionWrites.has(sessionPath), false)
})

test('imported strategy mints a cookie session and schedules a custody re-read refresh from the JWT exp', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-imported-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const sessionPath = join(dir, 'session.json')
  const now = Math.floor(Date.now() / 1000)
  const first = jwt({ sub: 'u', iat: now, exp: now + 600 })
  const second = jwt({ sub: 'u', iat: now + 1, exp: now + 1_200 })
  let custody = `sid=${first}; theme=dark`
  const { deps, calls } = fakeDeps(() => {
    throw new Error('imported custody never fetches')
  })
  const result = await importedLoginStrategy(
    deps,
    persona(sessionPath),
    { adapter: 'imported' } as unknown as PersonaLoginConfig,
    () => ({ secret: custody, sessionPath }),
    ORIGIN,
  )
  assert.equal(result.adapterUsed, 'imported')
  assert.equal(result.headerType, 'cookie')
  assert.equal(result.session?.value, `sid=${first}; theme=dark`)
  assert.equal(result.expiresAt, (now + 600) * 1000)
  assert.ok(result.session?.scrubTokens?.includes(first))
  assert.equal(typeof result.refresh, 'function')
  assert.equal(typeof result.refreshIntervalSec, 'number')

  custody = `Bearer ${second}`
  await result.refresh!()
  assert.equal(calls.length, 0)
  const persisted = sessionWrites.get(sessionPath) as {
    value?: string
    headerType?: string
    adapterUsed?: string
  }
  assert.equal(persisted.value, second)
  assert.equal(persisted.headerType, 'bearer')
  assert.equal(persisted.adapterUsed, 'imported')
})
