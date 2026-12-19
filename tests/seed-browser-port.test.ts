import assert from 'node:assert/strict'
import { createServer, request, type IncomingMessage } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import type { PlaywrightChromiumLaunchOptions } from '../src/server/boundary/browser/launch.ts'
import {
  resolveSeedBrowserPort,
  SEED_BROWSER_HOST,
  type SeedBrowser,
  type SeedBrowserContext,
  type SeedBrowserHost,
  type SeedBrowserPage,
} from '../src/server/app/cli/seed-browser-port.ts'
import type { SeedBrowserPort } from '../src/server/runtime/lab/seed-apply.ts'

// ------------------------------------------------------------------ loopback stub lab (+ an off-lab sibling)

interface Stub {
  readonly origin: string
  readonly hits: Array<{ path: string; cookie: string | undefined }>
  close(): void
}

async function startStub(): Promise<Stub> {
  const hits: Stub['hits'] = []
  const server = createServer((req, res) => {
    hits.push({ path: req.url ?? '', cookie: req.headers.cookie })
    res.setHeader('set-cookie', 'sid=lab-session; Path=/; HttpOnly')
    res.end('<form><input id="email"><button id="go"></button></form>')
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const close = (): void => {
    server.closeAllConnections()
    server.close()
  }
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits, close }
}

let lab: Stub
let offLab: Stub
before(async () => {
  lab = await startStub()
  offLab = await startStub()
})
after(() => {
  lab.close()
  offLab.close()
})

/** GET `url` through the context's loopback proxy (the wire Chromium uses), returning status + headers. */
function viaProxy(
  proxy: { server: string; username: string; password: string },
  url: string,
  cookie: string,
): Promise<IncomingMessage> {
  const at = new URL(proxy.server)
  const auth = Buffer.from(`${proxy.username}:${proxy.password}`).toString('base64')
  return new Promise((resolve, reject) => {
    const req = request({
      host: at.hostname,
      port: Number(at.port),
      method: 'GET',
      path: url,
      headers: {
        host: new URL(url).host,
        'proxy-authorization': `Basic ${auth}`,
        ...(cookie ? { cookie } : {}),
      },
    })
    req.on('response', res => {
      res.resume()
      res.on('end', () => resolve(res))
    })
    req.on('error', reject)
    req.end()
  })
}

// ------------------------------------------------------------------ canonical fake Playwright factory

interface FakeChromium {
  readonly host: SeedBrowserHost
  readonly events: string[]
  readonly launches: PlaywrightChromiumLaunchOptions[]
  readonly contextOptions: Array<Record<string, unknown>>
  readonly offLabStatuses: number[]
}

function fakeChromium(
  opts: { loadError?: Error; launchError?: Error; onWait?: () => void } = {},
): FakeChromium {
  const events: string[] = []
  const launches: PlaywrightChromiumLaunchOptions[] = []
  const contextOptions: Array<Record<string, unknown>> = []
  const offLabStatuses: number[] = []
  const pending = new Set<(err: Error) => void>()

  const newContext = async (options: Record<string, unknown> = {}): Promise<SeedBrowserContext> => {
    contextOptions.push(options)
    const proxy = options.proxy as { server: string; username: string; password: string }
    const jar = new Map<string, string>()
    let gate: ((route: never) => Promise<void> | void) | null = null
    const page: SeedBrowserPage = {
      goto: async url => {
        let decision: 'continue' | 'abort' | null = null
        await gate?.({
          request: () => ({ url: () => url, method: () => 'GET' }),
          continue: async () => void (decision = 'continue'),
          abort: async () => void (decision = 'abort'),
        } as never)
        if (decision !== 'continue') throw new Error(`net::ERR_BLOCKED_BY_CLIENT at ${url}`)
        const cookie = [...jar].map(([k, v]) => `${k}=${v}`).join('; ')
        const res = await viaProxy(proxy, url, cookie)
        for (const line of [res.headers['set-cookie'] ?? []].flat()) {
          const [pair = ''] = line.split(';')
          const eq = pair.indexOf('=')
          jar.set(pair.slice(0, eq), pair.slice(eq + 1))
        }
        events.push(`goto ${res.statusCode}`)
        return res
      },
      fill: async (selector, value) => void events.push(`fill ${selector}=${value}`),
      click: async selector => {
        events.push(`click ${selector}`)
        // Bypass the route gate: the proxy alone must refuse an off-lab origin.
        if (selector === '#offlab')
          offLabStatuses.push((await viaProxy(proxy, `${offLab.origin}/x`, '')).statusCode ?? 0)
      },
      waitForSelector: selector =>
        selector === '#never'
          ? new Promise((_, reject) => {
              pending.add(reject)
              opts.onWait?.()
            })
          : Promise.resolve(events.push(`wait_for ${selector}`)),
    }
    return {
      addInitScript: async () => undefined,
      route: async (_pattern, handler) => void (gate = handler as never),
      addCookies: async cookies => {
        for (const c of cookies) jar.set(c.name, c.value)
        events.push(`addCookies ${cookies.map(c => `${c.name}@${c.url}`).join(',')}`)
      },
      cookies: async () => [...jar].map(([name, value]) => ({ name, value })),
      newPage: async () => page,
      close: async () => void events.push('context.close'),
    }
  }
  const browser: SeedBrowser = {
    newContext,
    close: async () => {
      events.push('browser.close')
      for (const reject of pending)
        reject(new Error('Target page, context or browser has been closed'))
      pending.clear()
    },
  }
  const host: SeedBrowserHost = {
    loadChromium: async () => {
      if (opts.loadError) throw opts.loadError
      return {
        launch: async options => {
          launches.push(options)
          if (opts.launchError) throw opts.launchError
          return browser
        },
      }
    },
    createProxy: async target => {
      const proxy = await SEED_BROWSER_HOST.createProxy(target)
      return {
        ...proxy,
        registerContextPolicy: p => proxy.registerContextPolicy(p),
        updatePolicy: p => proxy.updatePolicy(p),
        close: async () => {
          events.push('proxy.close')
          await proxy.close()
        },
      }
    },
  }
  return { host, events, launches, contextOptions, offLabStatuses }
}

function available(port: SeedBrowserPort): Extract<SeedBrowserPort, { kind: 'available' }> {
  assert.equal(port.kind, 'available')
  return port as Extract<SeedBrowserPort, { kind: 'available' }>
}

// ------------------------------------------------------------------ tests

describe('kovo seed browser port', () => {
  it('runs a login step against the loopback lab and hands back the lab session cookie', async () => {
    const fake = fakeChromium()
    const port = available(await resolveSeedBrowserPort(fake.host, `${lab.origin}/`))
    const out = await port.run({
      as: 'alice',
      actions: [
        { op: 'goto', url: `${lab.origin}/login` },
        { op: 'fill', selector: '#email', value: 'alice@lab.test' },
        { op: 'click', selector: '#go' },
        { op: 'wait_for', selector: '#dashboard' },
      ],
      cookies: [{ name: 'csrf', value: 'c1' }],
      signal: AbortSignal.timeout(4000),
    })
    assert.deepEqual(out, {
      kind: 'completed',
      cookies: [
        { name: 'csrf', value: 'c1' },
        { name: 'sid', value: 'lab-session' },
      ],
    })
    assert.deepEqual(lab.hits.at(-1), { path: '/login', cookie: 'csrf=c1' })
    // Sandboxed hardened launch + context over the loopback proxy.
    const sandboxed = process.env.KOVO_INSECURE_NO_SANDBOX !== '1'
    assert.equal(fake.launches[0]?.chromiumSandbox, sandboxed)
    assert.equal(fake.launches[0]?.args.includes('--no-sandbox'), !sandboxed)
    assert.equal(fake.contextOptions[0]?.serviceWorkers, 'block')
    assert.equal(fake.contextOptions[0]?.bypassCSP, false)
    assert.ok(fake.contextOptions[0]?.proxy)
    // Deterministic teardown, reverse acquisition order.
    assert.deepEqual(fake.events.slice(-3), ['context.close', 'browser.close', 'proxy.close'])
  })

  it('refuses off-lab origins at both the route gate and the loopback proxy, and still tears down', async () => {
    const fake = fakeChromium()
    const port = available(await resolveSeedBrowserPort(fake.host, lab.origin))
    const before = offLab.hits.length
    const proxied = await port.run({
      as: 'alice',
      actions: [{ op: 'click', selector: '#offlab' }],
      cookies: [],
      signal: AbortSignal.timeout(4000),
    })
    assert.equal(proxied.kind, 'completed')
    assert.equal(fake.offLabStatuses[0], 403)
    const gated = await port.run({
      as: 'alice',
      actions: [{ op: 'goto', url: `${offLab.origin}/steal` }],
      cookies: [],
      signal: AbortSignal.timeout(4000),
    })
    assert.equal(gated.kind, 'failed')
    assert.match(
      (gated as { detail: string }).detail,
      /actions\[0\] goto: net::ERR_BLOCKED_BY_CLIENT/,
    )
    assert.equal(offLab.hits.length, before)
    assert.deepEqual(fake.events.slice(-3), ['context.close', 'browser.close', 'proxy.close'])
  })

  it('fails closed as unavailable when Playwright cannot be loaded', async () => {
    const fake = fakeChromium({ loadError: new Error("Cannot find package 'playwright-core'") })
    const port = await resolveSeedBrowserPort(fake.host, lab.origin)
    assert.equal(port.kind, 'unavailable')
    assert.match(
      (port as { reason: string }).reason,
      /Playwright Chromium is unavailable.*playwright-core/,
    )
  })

  it('fails the step with the launcher diagnostic when Chromium cannot launch (never a no-sandbox retry)', async () => {
    const fake = fakeChromium({ launchError: new Error('No usable sandbox!') })
    const port = available(await resolveSeedBrowserPort(fake.host, lab.origin))
    const out = await port.run({
      as: 'bob',
      actions: [{ op: 'goto', url: `${lab.origin}/` }],
      cookies: [],
      signal: AbortSignal.timeout(4000),
    })
    assert.equal(out.kind, 'failed')
    assert.match(
      (out as { detail: string }).detail,
      /as bob\) launch: Chromium sandbox failed to start/,
    )
    assert.equal(fake.launches.length, 1)
    assert.deepEqual(fake.events, ['proxy.close'])
  })

  it('operator abort closes the browser mid-action, tears everything down, and rejects with the abort reason', async () => {
    const controller = new AbortController()
    const fake = fakeChromium({ onWait: () => controller.abort(new Error('operator SIGINT')) })
    const port = available(await resolveSeedBrowserPort(fake.host, lab.origin))
    const running = port.run({
      as: 'alice',
      actions: [{ op: 'wait_for', selector: '#never' }],
      cookies: [],
      signal: controller.signal,
    })
    await assert.rejects(running, /operator SIGINT/)
    assert.ok(fake.events.includes('context.close'))
    assert.equal(fake.events.at(-1), 'proxy.close')
  })
})
