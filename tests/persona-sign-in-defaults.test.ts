/**
 * Persona sign-in defaults the CLI guide promises (hermetic: temp store, fake strategy deps, no browser or network):
 *   - without `--login-url` the browser login opens the app root, never a guessed sign-in path;
 *   - a sign-in the adapter refused as wrong credentials (`INVALID_CREDENTIALS`) is a `rejected` verdict from
 *     `persona test`, not an untyped failure, and its hint never carries the secret.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { browserLoginStrategy } from '../src/server/boundary/auth/persona-auth-login.ts'
import type { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { PersonaAuthStrategyDeps } from '../src/server/boundary/auth/persona-auth-types.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { Store } from '../src/server/store.ts'
import { withEnv } from './helpers/with-env.ts'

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
    emailCode: { kind: 'none' },
    vendorRoutes: { kind: 'none' },
  } as const
  for (const [config, want] of [
    [{ adapter: 'browser_session', email: 'ada@app-a.test' }, `${ORIGIN}/`],
    [
      { adapter: 'browser_session', email: 'ada@app-a.test', loginUrl: `${ORIGIN}/account/login` },
      `${ORIGIN}/account/login`,
    ],
  ] as const) {
    await assert.rejects(
      browserLoginStrategy(
        deps,
        persona,
        config,
        'ada@app-a.test',
        PASSWORD,
        ORIGIN,
        'local_lab',
        NO_SIGN_IN,
      ),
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
    authenticatePersona: async () => {
      throw new PersonaAuthError(
        'INVALID_CREDENTIALS',
        `Browser login on ${ORIGIN}/ did not complete (credentials rejected; tried ${PASSWORD}).`,
      )
    },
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
  const add = (handle: string, saved: { verifyPath?: string; verifyOrigin?: string }) =>
    createProjectPersona(storage, {
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: 'Member',
      originAllowlist: [ORIGIN],
      authKind: 'login',
      loginConfig: { adapter: 'imported', ...saved },
      secret: `sid=session_${handle}_77`,
      canaryMarkers: [],
    }).id
  // A single-page app: every page is the same shell signed in or out; only the API tells them apart.
  const broker = new RequestBroker({
    transport: async (url, _addr, _sig, opts) => {
      const signedIn = JSON.stringify(opts?.headers ?? {}).includes('_77')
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
