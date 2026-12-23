/**
 * Persona sign-in defaults the CLI guide promises (hermetic: temp store, fake strategy deps, no browser or network):
 *   - without `--login-url` the browser login opens the app root, never a guessed sign-in path;
 *   - a sign-in the adapter refused as wrong credentials (`INVALID_CREDENTIALS`) is a `rejected` verdict from
 *     `persona test`, not an untyped failure, and its hint never carries the secret;
 *   - a browser sign-in that failed on a step returns what it saw there (`signIn`), never a bare thrown message.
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
  const NO_SIGN_IN = { idpOrigins: [], assetOrigins: [], emailCode: { kind: 'none' } } as const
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

/** A local-lab project with one login persona whose sign-in `authenticatePersona` throws `error`. */
function signInFailure(t: { after(fn: () => void): void }, error: () => Error) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-persona-observed-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const storage = new Store(dir)
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Observed',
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
      throw error()
    },
  } as unknown as PersonaAuthManager
  const broker = new RequestBroker({
    transport: async () => assert.fail('a failed sign-in sends no probe request'),
  })
  return testPersonaAuth(storage, broker, { projectId, personaId: created.id }, personaAuth)
}

test('persona test returns what a failed browser sign-in saw: step, page, status and rendered inputs', async t => {
  const observation = {
    step: 'open_sign_in',
    url: `${ORIGIN}/sign-in`,
    httpStatus: 200,
    inputs: { identifier: false, password: false, oneTimeCode: false, ssoLink: false },
  } as const
  const failed = await signInFailure(
    t,
    () =>
      new PersonaAuthError(
        'AUTH_FAILED',
        `Could not locate an email/username or password input on ${ORIGIN}/sign-in.`,
        observation,
      ),
  )
  assert.equal(failed.outcome, 'failed')
  assert.equal(failed.status, 200)
  assert.deepEqual(failed.signIn, observation)
  assert.match(failed.authHint, /Could not locate an email\/username or password input/)

  const coded = await signInFailure(
    t,
    () =>
      new PersonaAuthError('MFA_REQUIRED', 'A one-time code is required.', {
        ...observation,
        step: 'one_time_code',
        inputs: { ...observation.inputs, oneTimeCode: true },
      }),
  )
  assert.equal(coded.outcome, 'blocked', 'a code step Kovo may not answer is the app blocking the sign-in')
  assert.equal(coded.signIn?.step, 'one_time_code')

  // A sign-in error without an observation (any non-browser adapter) is still the thrown, redacted message.
  await assert.rejects(
    signInFailure(t, () => new PersonaAuthError('AUTH_FAILED', 'JSON login failed (500).')),
    /JSON login failed \(500\)/,
  )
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
