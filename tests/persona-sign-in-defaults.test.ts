/**
 * Persona sign-in defaults the CLI guide promises (hermetic: temp store, fake strategy deps, no browser or network):
 *   - without `--login-url` the browser login opens the app root, never a guessed sign-in path;
 *   - a sign-in the adapter refused as wrong credentials (`credentials_refused`) is a `rejected` verdict from
 *     `persona test`, not an untyped failure, and its hint never carries the secret;
 *   - every check is recorded on the persona, a header persona is checked on its stored `--verify-path`, and two
 *     credentials the app answers with one user id carry the same account key.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { runSignInPair } from '../src/server/boundary/auth/sign-in-pair.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import type { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import {
  CLOSE_AFTER_SIGN_IN,
  PersonaAuthError,
} from '../src/server/boundary/auth/persona-auth-types.ts'
import type { PersonaAuthStrategyDeps } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'
import { succeeded } from './helpers/sign-in-result.ts'
import { err } from '../src/server/core/fx/result.ts'

const ORIGIN = 'http://127.0.0.1:4496'
const PASSWORD = 'lab-password-7f31'

test('without a configured login URL the browser login opens the app root', async () => {
  const opened: string[] = []
  const deps = {
    killSwitch: { assertAllowed: () => {} },
    assertCredentialTarget: async (rawUrl: string) => {
      opened.push(rawUrl)
      throw new PersonaAuthError('AUTH_FAILED', 'stop after the login URL is chosen')
    },
  } as unknown as PersonaAuthStrategyDeps
  const persona = { id: 'p1', originAllowlist: [ORIGIN] } as unknown as ResolvedPersona
  const NO_SIGN_IN = {
    idpOrigins: [],
    assetOrigins: [],
    listedOrigins: [],
    emailCode: { kind: 'none' },
    vendorRoutes: { kind: 'none' },
    publicHeaders: [],
    gateway: { kind: 'none' },
  } as const
  for (const [config, want] of [
    [{ adapter: 'browser_session', email: 'ada@app-a.test' }, `${ORIGIN}/`],
    [
      { adapter: 'browser_session', email: 'ada@app-a.test', loginUrl: `${ORIGIN}/account/login` },
      `${ORIGIN}/account/login`,
    ],
  ] as const) {
    await assert.rejects(
      runSignInPair(
        deps,
        {
          persona,
          config,
          email: 'ada@app-a.test',
          password: PASSWORD,
          targetOrigin: ORIGIN,
          plaintext: 'local_lab',
          signIn: NO_SIGN_IN,
          afterSignIn: CLOSE_AFTER_SIGN_IN,
          changeTurns: OUTSIDE_SCAN,
          signal: undefined,
          tenantId: null,
          persist: false,
          peerCredentials: () => new Set(),
        },
        { kind: 'no_run' },
        () => {},
      ).then(succeeded),
      /stop after the login URL is chosen/,
    )
    assert.equal(opened.at(-1), want)
  }
})

test('persona test reports credentials the sign-in refused as rejected, with the secret scrubbed', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-rejected-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Rejected',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const created = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'ada',
    roleLabel: 'Admin',
    originAllowlist: [ORIGIN],
    authKind: 'login',
    loginConfig: { adapter: 'browser_session', email: 'ada@app-a.test' },
    secret: PASSWORD,
    canaryMarkers: [],
  })
  const personaAuth = {
    custodyTelemetry: () => ({}),
    authenticatePersona: async () =>
      err({
        kind: 'credentials_refused',
        message: `Browser login on ${ORIGIN}/ did not complete (credentials rejected; tried ${PASSWORD}).`,
        observation: null,
      }),
  } as unknown as PersonaAuthManager
  const broker = new RequestBroker({
    transport: async () => assert.fail('a refused sign-in sends no probe request'),
  })
  const check = await testPersonaAuth(
    storage,
    broker,
    { projectId, personaId: created.id },
    personaAuth,
  )
  assert.equal(check.outcome, 'rejected')
  assert.equal(check.ok, false)
  assert.match(check.authHint, /did not complete \(credentials rejected/)
  assert.ok(!check.authHint.includes(PASSWORD), check.authHint)
  const [recorded] = listProjectPersonas(storage, projectId)
  assert.deepEqual(
    [recorded?.signInCheck?.outcome, recorded?.signInCheck?.accountKeys],
    ['rejected', []],
  )
})

test('persona test reports a throttled sign-in and a throttled page as rate_limited with the wait', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const { origin } = await listenDisposable(t, (req, res) => {
    res.writeHead(429, { 'retry-after': req.method === 'POST' ? '3600' : '2' })
    res.end('slow down')
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-throttled-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Throttled',
    seeds: [origin],
    environment: 'local-lab',
  })
  const check = async (handle: string, adapter: 'json' | 'imported') => {
    const { id: personaId } = createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: 'Member',
      originAllowlist: [origin],
      authKind: 'login',
      loginConfig: { adapter, email: `${handle}@app-a.test`, loginUrl: `${origin}/login` },
      secret: adapter === 'imported' ? 'sid=session_bob_77' : PASSWORD,
      canaryMarkers: [],
    })
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const result = await testPersonaAuth(storage, broker, { projectId, personaId })
    const stored = listProjectPersonas(storage, projectId).find(p => p.id === personaId)
    assert.equal(stored?.signInCheck?.outcome, 'rate_limited')
    return [result.outcome, result.retryAfterSec]
  }
  assert.deepEqual(await check('ada', 'json'), ['rate_limited', 3_600])
  assert.deepEqual(await check('bob', 'imported'), ['rate_limited', 2])
})

test('a header persona is checked on its stored verify path; one user behind two tokens shares an account key', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const userOf: Record<string, number> = { 'token-ada-1': 1, 'token-ada-2': 1, 'token-bob-1': 2 }
  const seen: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    seen.push(req.url ?? '')
    const user = userOf[String(req.headers['x-api-key'])]
    const status = req.url === '/api/me' && user === undefined ? 401 : 200
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(req.url === '/api/me' && user !== undefined ? { id: user } : {}))
  })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-header-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Header accounts',
    seeds: [origin],
    environment: 'local-lab',
  })
  const broker = new RequestBroker({ rejectUnauthorized: false })
  const base = {
    projectId,
    roleLabel: 'Member',
    originAllowlist: [origin],
    authKind: 'header' as const,
    headerName: 'X-Api-Key',
    canaryMarkers: [],
  }
  const check = async (handle: string, secret: string, verifyPath?: string) => {
    const { id: personaId } = createProjectPersona(storage, {
      ...base,
      requestId: randomUUID(),
      handle,
      secret,
      ...(verifyPath ? { verifyPath } : {}),
    })
    const { outcome } = await testPersonaAuth(storage, broker, { projectId, personaId })
    const stored = listProjectPersonas(storage, projectId).find(p => p.id === personaId)
    return { personaId, outcome, check: stored?.signInCheck }
  }
  const ada = await check('ada', 'token-ada-1', '/api/me')
  assert.equal(ada.outcome, 'ok')
  assert.deepEqual([ada.check?.outcome, ada.check?.path], ['ok', '/api/me'])
  assert.ok(seen.includes('/api/me'))
  assert.ok(!JSON.stringify(ada.check).includes('token-ada-1'), 'only digests are recorded')
  const adaAgain = await check('ada2', 'token-ada-2', '/api/me')
  const bob = await check('bob', 'token-bob-1', '/api/me')
  const user = (r: typeof ada) => r.check?.accountKeys.find(key => key.startsWith('user:'))
  assert.ok(user(ada))
  assert.equal(user(adaAgain), user(ada))
  assert.notEqual(user(bob), user(ada))
  // Without a verify path the app root looks the same signed out.
  assert.equal((await check('carol', 'token-bob-1')).check?.outcome, 'inconclusive')
  // An edited account has not signed in yet; its verify path stays.
  updateProjectPersona(storage, { ...base, requestId: randomUUID(), personaId: ada.personaId })
  const edited = listProjectPersonas(storage, projectId).find(p => p.id === ada.personaId)
  assert.deepEqual([edited?.signInCheck, edited?.verifyPath], [null, '/api/me'])
})

test('persona test opens the verify path saved with the persona; --verify-path and another verify origin win', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-verify-path-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Verify path',
    seeds: [ORIGIN],
    environment: 'local-lab',
  })
  const issued: string[] = []
  const add = (handle: string, saved: { verifyPath?: string; verifyOrigin?: string }) => {
    const secret = `sid=session_${handle}_77`
    issued.push(secret)
    return createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'imported', ...saved },
      secret,
      canaryMarkers: [],
    }).id
  }
  // A single-page app: every page is the same shell signed in or out; only the API tells them apart.
  const broker = new RequestBroker({
    transport: async (url, _addr, _sig, opts) => {
      const sent = JSON.stringify(opts?.headers ?? {})
      const signedIn = issued.some(cookie => sent.includes(`"${cookie}"`))
      if (!new URL(url).pathname.startsWith('/api/'))
        return { status: 200, headers: { 'content-type': 'text/html' }, body: '<div id="root">' }
      return {
        status: signedIn ? 200 : 401,
        headers: { 'content-type': 'application/json' },
        body: signedIn ? '{"user":"ada"}' : '{"error":"unauthenticated"}',
      }
    },
  })
  const check = async (personaId: string, path?: string) => {
    const res = await testPersonaAuth(storage, broker, { projectId, personaId, path })
    return [res.path, res.outcome]
  }

  const saved = add('ada', { verifyPath: '/api/users/me' })
  assert.deepEqual(await check(saved), ['/api/users/me', 'ok'])
  assert.deepEqual(await check(saved, '/account'), ['/account', 'inconclusive'])
  assert.deepEqual(await check(add('bob', {})), ['/', 'inconclusive'])
  const elsewhere = { verifyPath: '/dashboard', verifyOrigin: 'http://127.0.0.1:4497' }
  assert.deepEqual(await check(add('cy', elsewhere)), ['/', 'inconclusive'])
})
