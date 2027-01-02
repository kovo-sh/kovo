/**
 * Form-login egress proxy on a plaintext loopback lab (`http://127.0.0.1:<port>`): the exact allowlisted loopback
 * origin is admitted over `http:` (the JSON-login loopback grant) while every non-loopback `http:` destination stays
 * denied, and a proxy denial (`403` + `x-kovo-egress-denied`) surfaces as the login error instead of a misleading
 * "no credential inputs" failure. The real-Chromium login twin lives in `tests/ui/persona-browser-login-loopback-http`.
 */
import { asAuthBrowserDriver } from './helpers/auth-browser-driver-fake.ts'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import assert from 'node:assert/strict'
import test from 'node:test'
import { PersonaAuthError, PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  loopbackLoginApp,
  loopbackLoginProject as project,
  viaProxy,
  type ProxyConfig,
} from './helpers/persona-loopback-login-lab.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { SignInFailed, succeeded } from './helpers/sign-in-result.ts'

test('form-login proxy admits the allowlisted loopback http origin and denies non-loopback http', async t => {
  const origin = await loopbackLoginApp(t)
  const { storage, projectId, personaId } = project(t, origin)
  const observed: Array<{ target: string; status: number; denied: string | undefined }> = []
  const browser = asAuthBrowserDriver({
    async newContext(options) {
      const proxy = (options as { proxy: ProxyConfig }).proxy
      for (const target of [
        `${origin}/login`,
        'http://app.northstar.example/login',
        'http://10.0.0.7/login',
      ]) {
        const res = await viaProxy(proxy, target)
        observed.push({ target, status: res.status, denied: res.headers['x-kovo-egress-denied'] })
      }
      throw new PersonaAuthError('AUTH_FAILED', 'probe-complete')
    },
    async close() {},
  })
  const manager = new PersonaAuthManager({
    launchBrowser: async () => browser,
    resolveHost: async () => ['127.0.0.1'],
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

test('non-loopback http login URL stays blocked before any browser launch', async t => {
  const origin = 'http://app.northstar.example'
  const { storage, projectId, personaId } = project(t, origin)
  let launched = false
  const manager = new PersonaAuthManager({
    launchBrowser: async () => {
      launched = true
      throw new Error('must not launch')
    },
    resolveHost: async () => ['93.184.216.34'],
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    PersonaAuthError,
  )
  assert.equal(launched, false)
})

test('a 403 x-kovo-egress-denied login navigation surfaces the denial code, not a missing-input error', async t => {
  const origin = await loopbackLoginApp(t)
  const { storage, projectId, personaId } = project(t, origin)
  const browser = asAuthBrowserDriver({
    async newContext(options) {
      const proxy = (options as { proxy: ProxyConfig }).proxy
      return {
        async route() {},
        async addInitScript() {},
        async routeWebSocket() {},
        newPage: async () => ({
          // The navigation hop lands on an origin the proxy denies: the real proxy 403 is the goto response.
          goto: async () => {
            const res = await viaProxy(proxy, 'http://app.northstar.example/login')
            return {
              status: () => res.status,
              headers: () => res.headers,
              text: async () => res.body,
            }
          },
          waitForTimeout: async () => undefined,
          waitForLoadState: async () => undefined,
          url: () => `${origin}/login`,
          frames: () => [],
          evaluate: async <T>() => ({}) as T,
          locator: () => {
            throw new Error('a denied navigation must fail before probing inputs')
          },
          getByRole: fakeRoleButtons,
          close: async () => undefined,
        }),
        storageState: async () => ({ cookies: [], origins: [] }),
        cookies: async () => [],
        async close() {},
      }
    },
    async close() {},
  })
  const manager = new PersonaAuthManager({
    launchBrowser: async () => browser,
    resolveHost: async () => ['127.0.0.1'],
  })
  await assert.rejects(
    manager.authenticatePersona(storage, projectId, personaId).then(succeeded),
    (err: unknown) =>
      err instanceof SignInFailed &&
      err.kind === 'not_completed' &&
      /Blocked while loading/.test(err.message) &&
      /HTTP 403, x-kovo-egress-denied: scope_denied/.test(err.message),
  )
})
