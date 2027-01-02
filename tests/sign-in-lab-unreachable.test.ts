/**
 * A sign-in page that cannot open because its lab app is down, told apart from a page that loaded and lost a request to
 * Kovo. The production driver, route guard and egress proxy run for real; the scripted browser does what Chromium does
 * with them: it asks the router about each request and sends the admitted ones through the proxy.
 */
import assert from 'node:assert/strict'
import { request as httpRequest } from 'node:http'
import type { Socket } from 'node:net'
import { resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import type {
  AuthBrowserContext,
  AuthBrowserDriver,
  AuthBrowserPage,
} from '../src/server/boundary/auth/auth-browser-driver.ts'
import { defaultResolveHost } from '../src/server/boundary/egress/gateway-address.ts'
import { claimPort } from './helpers/claimed-port.ts'
import { fakeRoleButtons } from './helpers/fake-sign-in-page.ts'
import { locatorStandIn } from './helpers/sign-in-browser-stand-in.ts'
import { signInAt } from './helpers/form-login-driver.ts'
import type { ProxyConfig } from './helpers/persona-loopback-login-lab.ts'
import { signInFlowApp } from './helpers/sign-in-flow-app.ts'
import { dnsError, systemDns } from './helpers/system-dns.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'
import { SignInFailed } from './helpers/sign-in-result.ts'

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
  type OnRoute = (route: any) => Promise<void>
  const newContext = async (options: { proxy: ProxyConfig }): Promise<AuthBrowserContext> => {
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
    const hidden = locatorStandIn({
      ...{ count: async () => 0, isVisible: async () => false },
      waitFor: async () => {
        throw new Error('not visible')
      },
    })
    let at = 'about:blank'
    const page: AuthBrowserPage = {
      goto: async url => {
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
      ...{ mainFrame: () => null, frames: () => [], evaluate: async (): Promise<any> => [] },
      on: (event, listener) => {
        if (event === 'request') listeners.push(listener)
      },
      close: async () => {},
    }
    return {
      route: async (_url, handler) => void (onRoute = async route => await handler(route)),
      ...{ addInitScript: async () => {}, routeWebSocket: async () => {} },
      ...{ newPage: async () => page, close: async () => {}, cookies: async () => [] },
      storageState: async () => ({ cookies: [], origins: [] }),
    }
  }
  return async (): Promise<AuthBrowserDriver> => ({ newContext, close: async () => {} })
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
  assert.ok(failed instanceof SignInFailed, String(failed))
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

describe('a sign-in page whose lab app is down', () => {
  test('a host that no longer resolves is refused by the router, and reads as an app that is not running', async () => {
    const origin = 'http://app-a-web:3000'
    const { error, observation, said } = await failedSignIn(origin, async () => [])
    // The refusal behind the browser's ERR_BLOCKED_BY_CLIENT: the router found no address for the page's own host.
    const [refused, ...others] = observation.blockedRequests
    assert.deepEqual([refused?.resourceType, refused?.url], ['document', `${origin}/login`])
    assert.match(refused?.reason ?? '', /does not resolve/)
    assert.deepEqual(others, [])
    assert.equal(error.kind, 'unreachable')
    assert.equal(
      error.message,
      `The lab app at ${origin} is not running (its host name does not resolve). Run \`kovo setup --json\` to restore it.`,
    )
    const notRunning = { reason: 'lab_app_not_running', origin, observed: 'host_unresolved' }
    assert.deepEqual(observation.notRunning, notRunning)
    assertRestores(said, notRunning)
  })

  test('a host that resolves but does not answer is not running either', async t => {
    const origin = `http://app-a-web:${await claimPort(t)}`
    const { error, observation, said } = await failedSignIn(origin, async () => ['127.0.0.1'])
    assert.equal(
      error.message,
      `The lab app at ${origin} is not running (it did not answer). Run \`kovo setup --json\` to restore it.`,
    )
    assert.equal(observation.httpStatus, null, "the proxy's 502 is not the app's status")
    assertRestores(said, { reason: 'lab_app_not_running', origin, observed: 'no_answer' })
  })
})

/** The port of an app that does `app` with each raw connection. */
async function rawApp(t: TestContext, app: (socket: Socket) => void): Promise<number> {
  const onConnection = (socket: Socket) => {
    socket.on('error', () => {}) // the proxy may hang up first
    app(socket)
  }
  const server = await listenDisposableStream(fromTest(t), onConnection, { port: 0 })
  assert.ok(server.kind === 'tcp')
  return server.port
}

/** Apps that run and take the connection, yet give no page: what each does with it, and what Kovo says. */
const RUNNING_WITHOUT_ANSWER: ReadonlyArray<{
  name: string
  app: (socket: Socket) => void
  said: (url: string) => string
  pageLoad: 'timed_out' | 'failed'
  kind: SignInFailed['kind']
}> = [
  {
    name: 'resets the connection',
    app: socket => void socket.once('data', () => socket.resetAndDestroy()),
    said: url => `The app closed the connection before it answered GET ${url}.`,
    pageLoad: 'failed',
    kind: 'unreachable',
  },
  {
    name: 'answers with something that is no HTTP',
    app: socket =>
      void socket.once('data', () => socket.end('nonsense, not a status line\r\n\r\n')),
    said: url => `The app's answer to GET ${url} was not readable as HTTP.`,
    pageLoad: 'failed',
    kind: 'not_completed',
  },
  {
    name: 'never answers',
    app: socket => void socket.resume(),
    said: url => `The app did not answer GET ${url} within Kovo's own time limit.`,
    pageLoad: 'timed_out',
    kind: 'not_completed',
  },
]

describe('a lab app that runs, and gives the sign-in page no answer', () => {
  for (const { name, app, said, pageLoad, kind } of RUNNING_WITHOUT_ANSWER) {
    test(`an app that ${name} is not called "not running", and its own log is named`, async t => {
      const origin = `http://app-a-web:${await rawApp(t, app)}`
      const seen = await failedSignIn(origin, async () => ['127.0.0.1'])
      assert.equal(seen.error.kind, kind)
      assert.equal(
        seen.error.message,
        `${said(`${origin}/login`)} The app's own log may say why: \`kovo lab logs\`.`,
      )
      const { notRunning, httpStatus, blockedRequests } = seen.observation
      assert.deepEqual([notRunning, httpStatus, blockedRequests], [null, null, []])
      assert.equal(seen.observation.pageLoad, pageLoad)
      const update = { kind: 'unknown' }
      const [fix, ...more] = cli.signInObservationFix(seen.said, ['ada'], 'project-1', update)
      assert.deepEqual(more, [])
      assert.equal(fix.command, 'kovo persona test ada --project project-1')
      assert.match(fix.text, /check the app's log with `kovo lab logs`/)
      assert.doesNotMatch(fix.text, /502|remove the persona|kovo setup/)
    })
  }

  test('an app outside a lab has no lab log to read', async t => {
    const port = await rawApp(t, socket => void socket.once('data', () => socket.destroy()))
    const origin = `http://127.0.0.1:${port}`
    const failed = await signInAt(origin, {
      ...{ timeoutMs: 1_000, launchBrowser: browserOf([]), plaintext: 'https_only' },
    })
    assert.ok(failed instanceof SignInFailed, String(failed))
    assert.equal(
      failed.message,
      `The app closed the connection before it answered GET ${origin}/login.`,
    )
    assert.deepEqual([failed.observation?.httpStatus, failed.observation?.notRunning], [null, null])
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

describe("the sign-in page's host, by Kovo's own name lookup", () => {
  // `EAI_AGAIN` is what Docker's DNS gives for the name of a stopped service, and it never fails for a running one.
  for (const code of ['ENOTFOUND', 'EAI_AGAIN'])
    test(`${code} for the name of a lab's service is an app that is not running`, async t => {
      systemDns(t, dnsError(code))
      const origin = 'http://app-a-web:3000'
      const { observation, said } = await failedSignIn(origin, defaultResolveHost)
      const notRunning = { reason: 'lab_app_not_running', origin, observed: 'host_unresolved' }
      assert.deepEqual(observation.notRunning, notRunning)
      assertRestores(said, notRunning)
    })

  for (const [origin, code] of [
    ['http://app-a-web:3000', 'EAI_FAIL'],
    ['https://app-a.example.com', 'EAI_AGAIN'],
  ] as const)
    test(`${code} for ${origin} is told as a lookup that failed`, async t => {
      systemDns(t, dnsError(code))
      const { error, observation } = await failedSignIn(origin, defaultResolveHost)
      assert.equal(observation.notRunning, null)
      assert.doesNotMatch(error.message, /not running/)
      const reasons = observation.blockedRequests.map(({ reason }) => reason)
      assert.equal(reasons.length, 1)
      assert.match(reasons[0] ?? '', new RegExp(`name lookup failed \\(getaddrinfo ${code}\\)`))
    })
})
