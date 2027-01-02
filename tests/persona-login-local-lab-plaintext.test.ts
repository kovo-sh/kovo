/**
 * Kovo's own local lab over plain HTTP: a persona on a local-lab project signs in at its lab
 * service origin `http://app:<port>` (a single-label name only the lab network resolves) through the real credential
 * egress, for both the JSON and the form-login adapters. Plaintext stays refused, before any DNS lookup, browser
 * launch, or credential send, for the same origin on a project that is no local lab and for a public `http:` name on a lab
 * project; the sign-in check reports that as a typed `refused` verdict (never a wrong-secret failure).
 */
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { testPersonaAuth } from '../src/server/boundary/auth/persona-auth-probe.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { createProjectPersona } from '../src/server/boundary/custody/vault.ts'
import type { PersonaLoginConfig } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import {
  AUTH_STACK_EMAIL,
  AUTH_STACK_PASSWORD,
  startAuthStack,
} from './fixtures/auth-stack-loopback.ts'
import {
  loopbackLoginApp,
  viaProxy,
  type ProxyConfig,
} from './helpers/persona-loopback-login-lab.ts'
import { storeAsPublicProject, storeLegacyLabScope } from './helpers/legacy-lab-scope.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

/** `http://127.0.0.1:<port>` → the lab service origin `http://app:<port>` (resolved by the injected lab DNS). */
const labOrigin = (loopback: string) => `http://app:${new URL(loopback).port}`

function labProject(
  t: TestContext,
  origin: string,
  loginConfig: PersonaLoginConfig,
  secret: string,
) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lab-plaintext-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Lab plaintext login',
    seeds: ['http://app:3000'],
  })
  storeLegacyLabScope(storage, projectId, origin)
  const persona = createProjectPersona(storage, {
    requestId: randomUUID(),
    projectId,
    handle: 'lab_user',
    roleLabel: 'User A',
    originAllowlist: [origin],
    authKind: 'login',
    loginConfig,
    secret,
    canaryMarkers: [],
  })
  return { storage, projectId, personaId: persona.id }
}

/** Lab DNS: only the lab service name resolves (to the loopback fixture); every lookup is recorded. */
function labResolver() {
  const lookups: string[] = []
  return {
    lookups,
    resolveHost: async (host: string) => {
      lookups.push(host)
      return host === 'app' ? ['127.0.0.1'] : []
    },
  }
}

test('lab project + lab service origin over http: the JSON adapter signs in', async t => {
  const fixture = await startAuthStack({ kind: 'dual', bearerSource: 'token' })
  t.after(fixture.close)
  const origin = labOrigin(fixture.origin)
  const { storage, projectId, personaId } = labProject(
    t,
    origin,
    {
      adapter: 'json',
      email: AUTH_STACK_EMAIL,
      loginUrl: fixture.loginUrl.replace(fixture.origin, origin),
      verifyPath: '/me',
      headers: { 'content-type': fixture.contentType },
    },
    AUTH_STACK_PASSWORD,
  )
  const dns = labResolver()
  const manager = new PersonaAuthManager({ timeoutMs: 2_000, resolveHost: dns.resolveHost })
  t.after(() => manager.stopAll())
  const result = succeeded(
    await manager.authenticatePersona(storage, projectId, personaId, t.signal),
  )
  assert.equal(result.adapterUsed, 'json')
  assert.equal(result.headerType, 'bearer')
  assert.ok(dns.lookups.includes('app'))
})

test('lab project + lab service origin over http: the form-login proxy admits only the exact lab origin', async t => {
  const origin = labOrigin(await loopbackLoginApp(t))
  const { storage, projectId, personaId } = labProject(
    t,
    origin,
    { adapter: 'browser_session', email: 'alice@lab.test', loginUrl: `${origin}/login` },
    'loopback-pass-1',
  )
  const observed: Array<{ target: string; status: number; denied: string | undefined }> = []
  const browser: AuthBrowserDriver = {
    async newContext(options) {
      const proxy = (options as { proxy: ProxyConfig }).proxy
      const port = new URL(origin).port
      for (const target of [
        `${origin}/login`,
        'http://app-b.example/login',
        `http://other:${port}/login`,
      ]) {
        const res = await viaProxy(proxy, target)
        observed.push({ target, status: res.status, denied: res.headers['x-kovo-egress-denied'] })
      }
      throw new PersonaAuthError('AUTH_FAILED', 'probe-complete')
    },
    async close() {},
  }
  const manager = new PersonaAuthManager({
    launchBrowser: async () => browser,
    resolveHost: labResolver().resolveHost,
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    /probe-complete/,
  )
  assert.deepEqual(observed[0], { target: `${origin}/login`, status: 200, denied: undefined })
  for (const row of observed.slice(1)) {
    assert.equal(row.status, 403, row.target)
    assert.ok(row.denied, `${row.target} must carry x-kovo-egress-denied`)
  }
})

/** A project with a plain-HTTP sign-in, stored as `environment`, whose sign-in must end before anything is sent. */
const refusedBeforeAnyCredential = async (
  t: TestContext,
  origin: string,
  adapter: PersonaLoginConfig['adapter'],
  environment: 'public' | 'local-lab' = 'local-lab',
) => {
  const { storage, projectId, personaId } = labProject(
    t,
    origin,
    { adapter, email: 'alice@lab.test', loginUrl: `${origin}/login` },
    'lab-pass-1',
  )
  if (environment === 'public') storeAsPublicProject(storage, projectId)
  const dns = labResolver()
  let launched = false
  const manager = new PersonaAuthManager({
    launchBrowser: async () => {
      launched = true
      throw new Error('must not launch')
    },
    resolveHost: dns.resolveHost,
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    (err: unknown) =>
      err instanceof Error &&
      // A browser sign-in that opened no page has no observation to name its failure with, and throws.
      (adapter === 'json'
        ? err instanceof SignInFailed && err.kind === 'origin_refused'
        : err instanceof PersonaAuthError && err.code === 'ORIGIN_REFUSED') &&
      /^(Browser|JSON) login URL must use HTTPS; credentials are never sent over plaintext HTTP\./.test(
        err.message,
      ) &&
      /local-lab project for a lab origin/.test(err.message),
  )
  assert.equal(launched, false)
  assert.deepEqual(dns.lookups, [], 'refused before any DNS lookup or credential send')
  return { storage, projectId, personaId, manager }
}

test('the lab origin on a project that is no local lab is refused for both adapters', async t => {
  for (const adapter of ['browser_session', 'json'] as const) {
    await refusedBeforeAnyCredential(t, 'http://app:3000', adapter, 'public')
  }
})

test('a public http origin on a lab project is refused and the check reports a typed refusal', async t => {
  for (const adapter of ['browser_session', 'json'] as const) {
    await refusedBeforeAnyCredential(t, 'http://app-a.example', adapter)
  }
  const { storage, projectId, personaId, manager } = await refusedBeforeAnyCredential(
    t,
    'http://app-a.example',
    'browser_session',
  )
  const broker = new RequestBroker()
  t.after(() => broker.closeTransport())
  const check = await testPersonaAuth(storage, broker, { projectId, personaId }, manager)
  assert.equal(check.ok, false)
  assert.equal(check.outcome, 'refused')
  assert.match(
    check.authHint,
    /only an app on this computer or in a local lab, not http:\/\/app-a\.example\./,
  )
  assert.doesNotMatch(check.authHint, /testPersonaAuthAction/)
})
