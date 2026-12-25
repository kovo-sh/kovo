/**
 * DJ-BL3 Stream 3: one auth credential codec, one auth-document normalizer, one refresh cadence.
 *
 * - `collectRunModifiedPaths`: a page-routed RPC (`POST /page` + `Next-Action`, 200) never locks out refresh on that
 *   page, while its twin write without the RPC header does.
 * - `PersonaSessionKeeper.refresh`: a caller that waited out an aborted flight and then ran its own task is the leader
 *   (`joined: false`), never a joiner.
 * - `cookieCodec.jarKey` is the session pool's jar identity; `stableAuthDocument(.., 'diff')` keeps digits and drops
 *   per-response tokens; the sign-in probe reads signed-out state only through `classifyAuthState`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import {
  bearerOf,
  cookieCodec,
  earliestJwtExpMs,
} from '../src/server/boundary/auth/auth-credential-codec.ts'
import { PersonaSessionPool } from '../src/server/boundary/auth/persona-auth-pool.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  refreshIntervalSecOf,
  resolveRefreshCadence,
} from '../src/server/boundary/auth/persona-refresh-flight.ts'
import { collectRunModifiedPaths } from '../src/server/boundary/auth/run-modified-paths.ts'
import {
  detectSessionExpiry,
  PersonaSessionKeeper,
} from '../src/server/boundary/auth/session-liveness.ts'
import { stableAuthDocument } from '../src/server/boundary/auth/stable-auth-document.ts'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

const APP = 'https://app.example.test'

function jwt(claims: Record<string, unknown>): string {
  const seg = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url')
  return `${seg({ alg: 'HS256', typ: 'JWT' })}.${seg(claims)}.c2lnbmF0dXJlX3NlZ21lbnQ`
}

test('Next-Action page RPC (200) is not a route write; its clean twin without Next-Action is', () => {
  const row = {
    origin: APP,
    method: 'POST',
    pathAndQuery: '/page',
    status: 200,
    mediaType: 'text/x-component',
  }
  const rpc = { ...row, reqHeaders: { 'Next-Action': '7f3a', 'Content-Type': 'text/plain' } }
  const twin = { ...row, reqHeaders: { 'Content-Type': 'text/plain' } }
  assert.deepEqual(collectRunModifiedPaths([rpc]), [])
  assert.deepEqual(collectRunModifiedPaths([twin]), [`${APP}/page`])
  assert.deepEqual(collectRunModifiedPaths([rpc, twin]), [`${APP}/page`])
})

test('a waiter that outlives an aborted flight and runs its own task is the leader, not a joiner', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  const key = 'run\0alice'
  let finishFirst: (value: string) => void = () => {}
  let firstRuns = 0
  let secondRuns = 0
  // The first task ignores its flight signal, so the aborted flight stays registered until `finishFirst`.
  const first = (): Promise<string> => {
    firstRuns += 1
    return new Promise<string>(resolve => (finishFirst = resolve))
  }
  const second = async (signal: AbortSignal): Promise<string> => {
    secondRuns += 1
    assert.equal(signal.aborted, false)
    return 'own-refresh'
  }
  const a = new AbortController()
  const starter = keeper.refresh(key, first, a.signal)
  // The last waiter detaching pre-send aborts the flight (no longer joinable) while its task is still running.
  a.abort(new Error('caller gone'))
  // The aborted flight is not joinable: this caller waits it out, then runs `second` as the new leader.
  const waiter = keeper.refresh(key, second, undefined)
  finishFirst('stale')
  // The starter ran the first task itself, whichever way its own detach settles.
  assert.equal((await starter).joined, false)
  assert.deepEqual(await waiter, { kind: 'settled', result: 'own-refresh', joined: false })
  assert.deepEqual([firstRuns, secondRuns], [1, 1])
  assert.equal(keeper.stats().joined, 0)
  assert.equal(keeper.stats().refreshes, 2)
})

test('a caller that joins a live flight is still classified joined', async () => {
  const keeper = new PersonaSessionKeeper({ now: () => 0 })
  const key = 'run\0bob'
  let finish: (value: string) => void = () => {}
  const run = (): Promise<string> => new Promise<string>(resolve => (finish = resolve))
  const leader = keeper.refresh(key, run, undefined)
  const joiner = keeper.refresh(key, run, undefined)
  finish('fresh')
  assert.deepEqual(await leader, { kind: 'settled', result: 'fresh', joined: false })
  assert.deepEqual(await joiner, { kind: 'settled', result: 'fresh', joined: true })
  assert.equal(keeper.stats().joined, 1)
})

test('the session pool jar keys cookies by cookieCodec.jarKey (case / trailing dot fold; host-only stays apart)', () => {
  const host = new URL(APP).hostname
  const forms = [`${host}.`, '.app.example.test', 'APP.Example.test']
  const keyOf = (domain: string) => cookieCodec.jarKey({ name: 'sid', domain, path: '/' })
  const shared = ['.app.example.test', '.APP.Example.test', '.app.example.test.']
  assert.equal(new Set(shared.map(keyOf)).size, 1)
  assert.equal(new Set([host, `${host}.`, 'APP.Example.test'].map(keyOf)).size, 1)
  assert.notEqual(keyOf(host), keyOf(`.${host}`), 'host-only and Domain cookies are two slots')

  const pool = new PersonaSessionPool()
  pool.register('carol', {
    session: { headerType: 'cookie', value: 'theme=dark', adapterUsed: 'imported' },
    allowlist: [APP],
  })
  const clone = pool.clone('carol')!
  for (const [index, domain] of [...forms, ...forms].entries()) {
    clone.applySetCookie(APP, [`sid=rotation_${index}; Domain=${domain}; Path=/`])
  }
  const jar = (clone as unknown as { localCookies: readonly PersonaCookieRecord[] }).localCookies
  assert.equal(jar.length, 1, 'one jar record per canonical (name, domain, path) identity')
  assert.equal(jar[0]!.value, `rotation_${forms.length * 2 - 1}`)
  const sids = clone.cookiesFor(APP).filter(cookie => cookie.name === 'sid')
  assert.deepEqual(
    sids.map(cookie => cookie.value),
    [`rotation_${forms.length * 2 - 1}`],
  )
})

test("stableAuthDocument('diff') keeps digits and principal payload, drops nonce / anti-forgery tokens", () => {
  const page = (nonce: string, csrf: string, balance: number) =>
    `<html><head><meta name="csrf-token" content="${csrf}"><script nonce="${nonce}">boot()</script></head>` +
    `<body><input type="hidden" name="authenticity_token" value="${csrf}">` +
    `<p>Balance: ${balance}</p><script>window.__STATE__={"token":"${csrf}${nonce}"}</script></body></html>`
  const a = page('n0nceAAAA1111', 'Zk3d9QwLx7Vb2Nm8Pq4Rt6Yu1Io0', 100)
  const b = page('n0nceBBBB2222', 'Hy5s2LkPq9Wv3Bn7Mz1Xc4Df8Gh0', 100)
  assert.equal(stableAuthDocument(a, 'diff'), stableAuthDocument(b, 'diff'))
  const richer = page('n0nceBBBB2222', 'Hy5s2LkPq9Wv3Bn7Mz1Xc4Df8Gh0', 200)
  assert.notEqual(stableAuthDocument(a, 'diff'), stableAuthDocument(richer, 'diff'))
  // The fingerprint mode collapses digits (calibration shells match across clocks and builds).
  assert.equal(stableAuthDocument(a, 'fingerprint'), stableAuthDocument(richer, 'fingerprint'))
})

test('the sign-in probe signal: a 200 is never expiry on a vendor header alone; an RPC redirect to the login URL is', () => {
  const request = { method: 'GET', pathAndQuery: '/api/me' }
  const vendorHeader = detectSessionExpiry({
    status: 200,
    request,
    headers: { 'X-Clerk-Auth-Status': ' Signed-Out ' },
    body: '{"user":null}',
    requestOrigin: APP,
  })
  assert.deepEqual(vendorHeader, { expired: false, reason: null })
  const signedOut = detectSessionExpiry({
    status: 200,
    request,
    headers: { 'x-action-redirect': '/login;push' },
    body: '{"user":null}',
    requestOrigin: APP,
    loginUrl: `${APP}/login`,
  })
  assert.equal(signedOut.reason, 'rpc_login_redirect')
  const alive = detectSessionExpiry({
    status: 200,
    request,
    headers: { 'content-type': 'application/json' },
    body: '{"user":"alice"}',
    requestOrigin: APP,
    loginUrl: `${APP}/login`,
  })
  assert.equal(alive.expired, false)
  assert.equal(alive.reason, null)
})

function probeFixture(
  t: { after: (fn: () => void) => void },
  signedInHeaders: Record<string, string>,
) {
  const origin = 'http://127.0.0.1:4496'
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-djbl3-probe-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Probe',
    seeds: [origin],
    environment: 'local-lab',
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'alice',
    roleLabel: 'Member',
    originAllowlist: [origin],
    authKind: 'cookie',
    secret: 'sid=session_alice_77',
    canaryMarkers: [],
  })
  const broker = new RequestBroker({
    transport: async (_url, _addr, _sig, opts) => {
      const cookie =
        Object.entries(opts?.headers ?? {}).find(([k]) => k.toLowerCase() === 'cookie')?.[1] ?? ''
      return cookie.includes('session_alice_77')
        ? {
            status: 200,
            headers: { 'content-type': 'application/json', ...signedInHeaders },
            body: '{"user":"alice"}',
          }
        : {
            status: 401,
            headers: { 'content-type': 'application/json' },
            body: '{"error":"unauthenticated"}',
          }
    },
  })
  return { storage, broker, input: { projectId, personaId: created.id, origin, path: '/api/me' } }
}

test('testPersonaAuth: a signed-in 200 carrying a vendor signed-out header still signs in, like its twin', async t => {
  const answers: Record<string, string>[] = [{ 'x-clerk-auth-status': 'signed-out' }, {}]
  for (const headers of answers) {
    const { storage, broker, input } = probeFixture(t, headers)
    const res = await testPersonaAuth(storage, broker, input)
    assert.equal(res.ok, true)
    assert.equal(res.outcome, 'ok')
    assert.match(res.authHint, /diff vs anonymous \(HTTP 401\)/)
  }
})

test('codec: bearerOf is the RFC 6750 token68 grammar; earliestJwtExpMs reads the earliest exp', () => {
  assert.equal(bearerOf('Bearer abc.def-ghi'), 'abc.def-ghi')
  assert.equal(bearerOf('Basic dXNlcjpwYXNz'), null)
  assert.equal(bearerOf(undefined), null)
  const nowSec = Math.floor(Date.now() / 1000)
  const early = jwt({ sub: 'u1', iat: nowSec, exp: nowSec + 600 })
  const late = jwt({ sub: 'u1', iat: nowSec, exp: nowSec + 3600 })
  assert.equal(
    earliestJwtExpMs([late, `Bearer ${early}`, 'opaque_session_value']),
    (nowSec + 600) * 1000,
  )
  assert.equal(earliestJwtExpMs(['opaque_session_value']), null)
})

test('resolveRefreshCadence: configured wins; exp clamps into the strategy band; imported without exp has no loop', () => {
  const nowMs = Date.now()
  const nowSec = Math.floor(nowMs / 1000)
  const token = jwt({ iat: nowSec, exp: nowSec + 3600 })
  const configured = resolveRefreshCadence('json', {
    credentials: [token],
    configuredSec: 35,
    nowMs,
  })
  assert.deepEqual(configured, { kind: 'fixed', intervalMs: 35_000 })
  const exp = resolveRefreshCadence('browser_session', { credentials: [token], nowMs })
  assert.equal(exp.kind, 'exp')
  assert.equal(refreshIntervalSecOf('browser_session', exp), 240)
  assert.equal(
    refreshIntervalSecOf('json', resolveRefreshCadence('json', { credentials: [token], nowMs })),
    900,
  )
  assert.equal(
    refreshIntervalSecOf('json', resolveRefreshCadence('json', { credentials: ['opaque'], nowMs })),
    60,
  )
  const imported = resolveRefreshCadence('imported', {
    credentials: ['opaque'],
    configuredSec: 120,
    nowMs,
  })
  assert.deepEqual(imported, { kind: 'none' })
  assert.equal(refreshIntervalSecOf('imported', imported), undefined)
})
