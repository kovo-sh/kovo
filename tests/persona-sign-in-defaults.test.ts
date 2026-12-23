/**
 * Persona sign-in defaults the CLI guide promises (hermetic: temp store, fake strategy deps, no browser or network):
 *   - without `--login-url` the browser login opens the app root, never a guessed sign-in path;
 *   - a sign-in the adapter refused as wrong credentials (`INVALID_CREDENTIALS`) is a `rejected` verdict from
 *     `persona test`, not an untyped failure, and its hint never carries the secret;
 *   - every check is recorded on the persona, a header persona is checked on its stored `--verify-path`, and two
 *     credentials the app answers with one user id carry the same account key.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { browserLoginStrategy } from '../src/server/boundary/auth/persona-auth-login.ts'
import type { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import type { PersonaAuthStrategyDeps } from '../src/server/boundary/auth/persona-auth-types.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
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
  const [recorded] = listProjectPersonas(storage, projectId)
  assert.deepEqual(
    [recorded?.signInCheck?.outcome, recorded?.signInCheck?.accountKeys],
    ['rejected', []],
  )
})

test('a header persona is checked on its stored verify path; one user behind two tokens shares an account key', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const userOf: Record<string, number> = { 'token-ada-1': 1, 'token-ada-2': 1, 'token-bob-1': 2 }
  const seen: string[] = []
  const app = createServer((req, res) => {
    seen.push(req.url ?? '')
    const user = userOf[String(req.headers['x-api-key'])]
    const status = req.url === '/api/me' && user === undefined ? 401 : 200
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(JSON.stringify(req.url === '/api/me' && user !== undefined ? { id: user } : {}))
  })
  await new Promise<void>(resolve => app.listen(0, '127.0.0.1', resolve))
  t.after(() => new Promise<void>(resolve => app.close(() => resolve())))
  const origin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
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
