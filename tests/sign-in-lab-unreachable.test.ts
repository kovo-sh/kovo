/**
 * A sign-in page that cannot open because its lab app is down, told apart from a page that loaded and lost a request to
 * Kovo. The production driver, route guard and egress proxy run for real; the scripted browser does what Chromium does
 * with them: it asks the router about each request and sends the admitted ones through the proxy.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { pathToFileURL } from 'node:url'
import type { AuthBrowserDriver } from '../src/server/boundary/auth/auth-browser-driver.ts'
import { PersonaAuthError } from '../src/server/boundary/auth/persona-auth-types.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import type { ProxyConfig } from './helpers/persona-loopback-login-lab.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const cli = await import(
  pathToFileURL(resolve(import.meta.dirname, '../packages/cli/src/persona-sign-in-observed.mjs'))
    .href
)

interface Answer {
  readonly status: number
  readonly headers: Record<string, string>
}

function throughProxy(proxy: ProxyConfig, url: string): Promise<Answer> {
  const { hostname, port } = new URL(proxy.server)
  const basic = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  const headers = { host: new URL(url).host, 'proxy-authorization': `Basic ${basic}` }
  return new Promise((done, fail) => {
    const req = httpRequest({ hostname, port, path: url, headers }, res => {
      res.resume()
      const said = Object.entries(res.headers).map(([name, value]) => [name, String(value)])
      done({ status: res.statusCode ?? 0, headers: Object.fromEntries(said) })
    })
    req.on('error', fail)
    req.end()
  })
}

/** A browser whose page shows no control and, once it loaded, fetches each of `subrequests`. */
function browserOf(subrequests: readonly string[]) {
  type OnRoute = (route: unknown) => Promise<void>
  const newContext = async (options: { proxy: ProxyConfig }) => {
    let onRoute: OnRoute = async () => assert.fail('no router is installed')
    const listeners: Array<(value: unknown) => void> = []
    const send = async (url: string, resourceType: string): Promise<Answer> => {
      const navigates = resourceType === 'document'
      const request = {
        ...{ url: () => url, method: () => 'GET', resourceType: () => resourceType },
        ...{ headers: () => ({}), isNavigationRequest: () => navigates },
        ...{
          postDataBuffer: () => null,
          frame: () => ({ parentFrame: () => null, page: () => page }),
        },
      }
      for (const listener of listeners) listener(request)
      const { promise, resolve: told } = Promise.withResolvers<string>()
      await onRoute({
        request: () => request,
        abort: async (code: string) => told(code),
        continue: async () => told('continue'),
      })
      const ruling = await promise
      if (ruling !== 'continue') throw new Error(`net::ERR_BLOCKED_BY_CLIENT at ${url}`)
      return await throughProxy(options.proxy, url)
    }
    const hidden = {
      ...{ first: () => hidden, and: () => hidden, filter: () => hidden },
      ...{ count: async () => 0, isVisible: async () => false },
      waitFor: async () => {
        throw new Error('not visible')
      },
    }
    let at = 'about:blank'
    const page: object = {
      goto: async (url: string) => {
        const { status, headers } = await send(url, 'document')
        at = url
        for (const sub of subrequests) await send(sub, 'fetch').catch(() => null)
        return {
          url: () => url,
          status: () => status,
          headers: () => headers,
          text: async () => '',
        }
      },
      ...{ url: () => at, locator: () => hidden, getByRole: () => fakeRoleButtons() },
      ...{ waitForTimeout: async () => {}, waitForLoadState: async () => {} },
      ...{ mainFrame: () => null, frames: () => [], evaluate: async () => [] },
      on: (event: string, listener: (value: unknown) => void) => {
        if (event === 'request') listeners.push(listener)
      },
      close: async () => {},
    }
    return {
      route: async (_url: string, handler: OnRoute) => void (onRoute = handler),
      ...{ addInitScript: async () => {}, routeWebSocket: async () => {} },
      ...{ newPage: async () => page, close: async () => {}, cookies: async () => [] },
      storageState: async () => ({ cookies: [], origins: [] }),
    }
  }
  return async () => ({ newContext, close: async () => {} }) as unknown as AuthBrowserDriver
}

async function failedSignIn(
  origin: string,
  resolveHost: (host: string) => Promise<string[]>,
  /** One more origin of the account, which the loaded page asks for its configuration. */
  gateway?: string,
) {
  const launchBrowser = browserOf(gateway === undefined ? [] : [`${gateway}/config`])
  const failed = await signInAt(origin, {
    ...{ timeoutMs: 1_000, launchBrowser, resolveHost },
    ...(gateway === undefined ? {} : { gateway: { origin: gateway, publicHeaders: [] } }),
  })
  assert.ok(failed instanceof PersonaAuthError, String(failed))
  assert.ok(failed.observation)
  const said = cli.parseSignInObservation(JSON.parse(JSON.stringify(failed.observation)))
  return { error: failed, observation: failed.observation, said }
}

/** What the CLI makes of a lab that is down: its own reason, and the one command that restores it. */
function assertRestores(said: { notRunning: unknown }, notRunning: object) {
  assert.deepEqual(said.notRunning, notRunning)
  assert.equal(cli.blockedByKovo(said), false)
  assert.doesNotMatch(cli.describeSignInObservation(said, 'refer'), /refused|non-web page/)
  const [fix, ...more] = cli.signInObservationFix(said, ['ada'], 'project-1', { kind: 'unknown' })
  assert.deepEqual([fix.command, more], ['kovo setup', []])
  assert.doesNotMatch(fix.text, /remove the persona|kovo upgrade/)
}

/** A loopback port nothing listens on. */
async function closedPort(): Promise<number> {
  const server = createServer()
  try {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    return (server.address() as AddressInfo).port
  } finally {
    server.closeAllConnections()
    await new Promise(done => server.close(done))
  }
}

describe('a sign-in page whose lab app is down', () => {
  test('a host that no longer resolves is refused by the router, and reads as an app that is not running', async () => {
    const origin = 'http://app-a-web:3000'
    const { error, observation, said } = await failedSignIn(origin, async () => [])
    // The refusal behind the browser's ERR_BLOCKED_BY_CLIENT: the router found no address for the page's own host.
    const [refused, ...others] = observation.blockedRequests
    assert.deepEqual([refused?.resourceType, refused?.url], ['document', `${origin}/login`])
    assert.match(refused?.reason ?? '', /does not resolve/)
    assert.deepEqual(others, [])
    assert.equal(error.code, 'AUTH_FAILED')
    assert.equal(
      error.message,
      `The lab app at ${origin} is not running (its host name does not resolve). Run \`kovo setup --json\` to restore it.`,
    )
    const notRunning = { reason: 'lab_app_not_running', origin, observed: 'host_unresolved' }
    assert.deepEqual(observation.notRunning, notRunning)
    assertRestores(said, notRunning)
  })

  test('a host that resolves but does not answer is not running either', async () => {
    const origin = `http://app-a-web:${await closedPort()}`
    const { error, observation, said } = await failedSignIn(origin, async () => ['127.0.0.1'])
    assert.equal(
      error.message,
      `The lab app at ${origin} is not running (it did not answer). Run \`kovo setup --json\` to restore it.`,
    )
    assert.equal(observation.httpStatus, null, "the proxy's 502 is not the app's status")
    assertRestores(said, { reason: 'lab_app_not_running', origin, observed: 'no_answer' })
  })
})

describe('a failure that is not a lab app being down', () => {
  test('a loaded page whose sub-request to an unresolved lab host was refused keeps the refused wording', async t => {
    const { origin: loopback } = await signInFlowApp(t, {})
    const origin = `http://app-a-web:${new URL(loopback).port}`
    const gateway = 'http://app-a-gateway:4000'
    const resolveHost = async (host: string) => (host === 'app-a-web' ? ['127.0.0.1'] : [])
    const { error, observation, said } = await failedSignIn(origin, resolveHost, gateway)
    assert.match(
      error.message,
      /^Kovo's sign-in browser refused 1 request the page sent before it showed a sign-in control\. Could not locate/,
    )
    assert.deepEqual([observation.notRunning, observation.httpStatus], [null, 200])
    assert.equal(observation.blockedRequests[0]?.url, `${gateway}/config`)
    assert.equal(said.notRunning, null)
    assert.match(cli.describeSignInObservation(said, 'refer'), /stopped opening the sign-in page/)
  })

  test('an address the sign-in may not reach is a refusal, not an app that is down', async () => {
    const { error, observation } = await failedSignIn('http://app-a-web:3000', async () => [
      '169.254.169.254',
    ])
    assert.equal(observation.notRunning, null)
    assert.match(error.message, /refused 1 request/)
  })

  test('a public site that does not resolve is not a lab app', async () => {
    const { error, observation } = await failedSignIn('https://app-a.example.com', async () => [])
    assert.equal(observation.notRunning, null)
    assert.doesNotMatch(error.message, /lab app/)
  })
})
