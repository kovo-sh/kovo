/**
 * The tenant kill switch inside a scripted browser login: a trip while the sign-in is under way severs the login proxy and
 * closes the browser, so no password leaves and no session is stored. A trip of another tenant changes nothing.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import test, { type TestContext } from 'node:test'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { LOGIN_AFFORDANCES } from '../src/server/boundary/auth/login-affordances.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { defaultCustodyVault } from '../src/server/boundary/custody/spi.ts'
import type { LoopbackProxyOpenPolicy } from '../src/server/boundary/egress/gateway.ts'
import { createEgressBoundary, defaultEgressBoundary } from '../src/server/boundary/egress/spi.ts'
import { GlobalKillSwitch, KillSwitchTrippedError } from '../src/server/kill-switch.ts'
import { asAuthBrowserDriver, inFormField } from './helpers/auth-browser-driver-fake.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import {
  loopbackLoginProject,
  viaProxy,
  type ProxyConfig,
} from './helpers/persona-loopback-login-lab.ts'
import { succeeded } from './helpers/sign-in-result.ts'

type Moment = 'page_requested' | 'email_typed' | 'password_posted' | 'page_hangs'

/** The one-form sign-in page of `origin`, every request of which goes through the login's own proxy. */
function proxiedFormBrowser(
  origin: string,
  at: (moment: Moment) => void,
  hangs: boolean,
): { browser: AuthBrowserDriver; typed: string[] } {
  const typed: string[] = []
  const fields = new URLSearchParams()
  const closed = Promise.withResolvers<never>()
  closed.promise.catch(() => undefined)
  let signedIn = false
  const browser = asAuthBrowserDriver({
    async newContext(options) {
      const { proxy } = options as { proxy: ProxyConfig }
      const submit = async () => {
        const res = await viaProxy(proxy, `${origin}/login`, fields)
        signedIn = res.status === 200
      }
      const field = (name: string | null) => {
        const shown = () => name !== null && !signedIn
        const self = {
          ...{ first: () => self, and: () => self, filter: () => self, ...inFormField },
          count: async () => (shown() ? 1 : 0),
          isVisible: async () => shown(),
          waitFor: async ({ state }: { state: string }) => {
            if (shown() !== (state === 'visible')) throw new Error(`not ${state}`)
          },
          fill: async (value: string) => {
            typed.push(value)
            fields.set(name!, value)
            if (name === 'email') at('email_typed')
          },
          ...{ click: submit, press: submit },
        }
        return self
      }
      return {
        ...{ route: async () => {}, addInitScript: async () => {}, routeWebSocket: async () => {} },
        newPage: async () => ({
          goto: async () => {
            if (hangs) {
              at('page_hangs')
              return await closed.promise
            }
            const { status, headers, body } = await viaProxy(proxy, `${origin}/login`)
            return { status: () => status, headers: () => headers, text: async () => body }
          },
          ...{ waitForTimeout: async () => {}, waitForLoadState: async () => {} },
          url: () => `${origin}/${signedIn ? 'home' : 'login'}`,
          locator: selector =>
            field(
              selector === LOGIN_AFFORDANCES.identifier
                ? 'email'
                : selector === LOGIN_AFFORDANCES.password
                  ? 'password'
                  : null,
            ),
          ...{ getByRole: fakeRoleButtons, frames: () => [] },
          evaluate: async <T>() => [] as T,
          close: async () => {},
        }),
        storageState: async () => ({ cookies: [], origins: [] }),
        cookies: async () =>
          signedIn
            ? [{ name: 'sid', value: 'session_0123456789', domain: '127.0.0.1', path: '/' }]
            : [],
        close: async () => {},
      }
    },
    close: async () => closed.reject(new Error('Target page, context or browser has been closed')),
  })
  return { browser, typed }
}

/** Sign `tenant-a`'s persona in; the switch, not the process-wide one, trips for `trip.tenantId` at `trip.at`. */
async function signIn(t: TestContext, trip: { at: Moment; tenantId: string | null }) {
  const killSwitch = new GlobalKillSwitch()
  const at = (moment: Moment) => {
    if (moment === trip.at) killSwitch.trip({ reason: 'contain', tenantId: trip.tenantId })
  }
  let posts = 0
  const app = createServer((req, res) => {
    const post = req.method === 'POST'
    if (post) posts += 1
    at(post ? 'password_posted' : 'page_requested')
    req.resume()
    res.writeHead(200, { 'content-type': 'text/html' }).end('<form method="post"></form>')
  })
  app.listen(0, '127.0.0.1')
  await once(app, 'listening')
  t.after(() => app.close())
  t.after(() => app.closeAllConnections())
  const origin = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
  const { storage, projectId, personaId } = loopbackLoginProject(t, origin)
  storage.setProjectTenant(projectId, 'tenant-a')
  const { browser, typed } = proxiedFormBrowser(origin, at, trip.at === 'page_hangs')
  const opened: LoopbackProxyOpenPolicy[] = []
  const manager = new PersonaAuthManager({
    killSwitch,
    launchBrowser: async () => browser,
    resolveHost: async () => ['127.0.0.1'],
    egressBoundary: createEgressBoundary({
      createLoopbackProxy: async policy => {
        opened.push(policy)
        return await defaultEgressBoundary.createLoopbackProxy(policy)
      },
    }),
  })
  t.after(() => manager.stopAll())
  const outcome: unknown = await manager
    .authenticatePersona(storage, projectId, personaId)
    .then(succeeded)
    .then(
      result => result.adapterUsed,
      (error: unknown) => error,
    )
  const persona = defaultCustodyVault.resolvePersonas(storage, projectId, [personaId])
  const stored = [...persona.values()][0]?.session ?? null
  return { outcome, posts, typed, stored, opened, killSwitch }
}

function assertContained({ outcome, stored }: Awaited<ReturnType<typeof signIn>>): void {
  assert.ok(outcome instanceof KillSwitchTrippedError, String(outcome))
  assert.equal(stored, null, 'a contained sign-in stores no session')
}

for (const tenantId of ['tenant-a', null])
  test(`a trip of ${tenantId ?? 'every tenant'} while the sign-in page loads: nothing is typed or posted`, async t => {
    const run = await signIn(t, { at: 'page_requested', tenantId })
    assertContained(run)
    assert.deepEqual([run.posts, run.typed], [0, []])
  })

test('a trip after the email was typed: the password is neither typed nor posted', async t => {
  const run = await signIn(t, { at: 'email_typed', tenantId: 'tenant-a' })
  assertContained(run)
  assert.deepEqual([run.posts, run.typed], [0, ['alice@lab.test']])
})

test('a trip while the app answers the password: its session is not stored', async t => {
  const run = await signIn(t, { at: 'password_posted', tenantId: 'tenant-a' })
  assertContained(run)
  assert.equal(run.posts, 1)
})

test('a trip closes the browser, which ends a navigation that never answers', async t => {
  assertContained(await signIn(t, { at: 'page_hangs', tenantId: 'tenant-a' }))
})

test('a trip of another tenant leaves the sign-in alone, and the proxy is bound to its own switch and tenant', async t => {
  const run = await signIn(t, { at: 'page_requested', tenantId: 'tenant-b' })
  assert.equal(run.outcome, 'browser_session', String(run.outcome))
  assert.equal(run.posts, 1)
  assert.notEqual(run.stored, null)
  assert.equal(run.opened.length, 1)
  assert.equal(run.opened[0]!.killSwitch, run.killSwitch)
  assert.equal(run.opened[0]!.tenantId, 'tenant-a')
})
