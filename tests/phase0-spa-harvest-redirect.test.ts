/**
 * SPA browser wire truthfulness: document 3xx passthrough (Chromium follows the scope-validated redirect so
 * SPA routers hydrate at the real URL), Set-Cookie-gated jar mirroring, the per-run immutable JS chunk cache with
 * page-stamped chunks, and opaque-origin-safe snapshots that drain the router-history trail.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  capturePooledSnapshot,
  captureProbeSnapshot,
} from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser-request-policy.ts'
import type { PlaywrightPage } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type {
  WireTapContext,
  WireTapDeps,
  WireTapJsChunk,
  WireTapRoute,
  WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import type {
  BrokerExchangeResult,
  Grant,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'

const APP = 'https://app.redirect.example'
const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const noopContext: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}
const mirrorContext: WireTapContext = { ...noopContext, addCookies: async () => undefined }

function exchange(
  init: Partial<BrokerExchangeResult> & { pathAndQuery: string },
): BrokerExchangeResult {
  return {
    origin: APP,
    method: 'GET',
    status: 200,
    mediaType: 'text/html',
    respHeaders: {},
    reqHeaders: {},
    body: '',
    setCookies: [],
    redirectOrigins: [APP],
    ...init,
  } as unknown as BrokerExchangeResult
}

function fakeRoute(init: { url: string; resourceType: string; headers?: Record<string, string> }) {
  const out: {
    fulfilled: { status?: number; headers?: Record<string, string>; body?: string | Buffer } | null
    aborted: string | null
  } = { fulfilled: null, aborted: null }
  const route: WireTapRoute = {
    request: () => ({
      url: () => init.url,
      method: () => 'GET',
      headers: () => init.headers ?? {},
      postData: () => null,
      resourceType: () => init.resourceType,
    }),
    abort: async code => {
      out.aborted = code ?? 'aborted'
    },
    fulfill: async response => {
      out.fulfilled = response
    },
  }
  return { route, out }
}

function tapSite(respond: (pathAndQuery: string) => BrokerExchangeResult, runId?: string) {
  const calls: Array<{ pathAndQuery: string; followRedirects: boolean | undefined }> = []
  const chunks: WireTapJsChunk[] = []
  const denied: string[] = []
  let cookieMirrors = 0
  const broker = {
    executeHttp: async (req: { pathAndQuery: string; followRedirects?: boolean }) => {
      calls.push({ pathAndQuery: req.pathAndQuery, followRedirects: req.followRedirects })
      return respond(req.pathAndQuery)
    },
    sessionCookiesForBrowser: () => {
      cookieMirrors += 1
      return []
    },
  } as unknown as RequestBroker
  const grant = {
    canRead: (origin: string) => origin === APP,
    audit: () => undefined,
    scopePolicy: undefined,
  } as unknown as Grant
  const site: WireTapSite = {
    broker,
    grant,
    tier: 2,
    allowLocalLab: false,
    assetScope: undefined,
    pageOrigin: APP,
    persona: 'owner',
    brokerScope: runId ? { runId } : {},
    secrets: [],
    timeoutMs: 5_000,
    signal: AbortSignal.timeout(5_000),
    xhrBodyBudget: { chars: 0 },
    onJsChunk: chunk => {
      chunks.push(chunk)
    },
    onDenied: origin => {
      denied.push(origin)
    },
    onRecord: () => undefined,
  }
  return { site, calls, chunks, denied, mirrors: () => cookieMirrors }
}

describe('WireTap document redirect passthrough + jar mirroring + chunk cache', () => {
  test('a document 3xx reaches Chromium with its scope-validated location; XHR keeps broker-followed redirects', async () => {
    const { site, calls, denied } = tapSite(path =>
      path === '/'
        ? exchange({ pathAndQuery: '/', status: 302, respHeaders: { location: '/app/dashboard' } })
        : path === '/away'
          ? exchange({
              pathAndQuery: '/away',
              status: 302,
              respHeaders: { location: 'https://evil.example/x' },
            })
          : path === '/api/items'
            ? exchange({
                pathAndQuery: path,
                status: 201,
                respHeaders: { location: '/api/items/9' },
              })
            : exchange({ pathAndQuery: path, mediaType: 'application/json', body: '{}' }),
    )
    const doc = fakeRoute({ url: `${APP}/`, resourceType: 'document' })
    await interceptBrowserRequest(doc.route, noopContext, deps, site)
    assert.equal(calls[0]!.followRedirects, false, 'documents keep their 3xx')
    assert.equal(doc.out.fulfilled?.status, 302)
    assert.equal(doc.out.fulfilled?.headers?.location, `${APP}/app/dashboard`)

    const away = fakeRoute({ url: `${APP}/away`, resourceType: 'document' })
    await interceptBrowserRequest(away.route, noopContext, deps, site)
    assert.equal(
      away.out.fulfilled?.headers?.location,
      undefined,
      'out-of-grant targets never pass',
    )
    assert.deepEqual(denied, ['https://evil.example'])

    const xhr = fakeRoute({ url: `${APP}/api/me`, resourceType: 'fetch' })
    await interceptBrowserRequest(xhr.route, noopContext, deps, site)
    assert.equal(calls[2]!.followRedirects, true)

    const created = fakeRoute({ url: `${APP}/api/items`, resourceType: 'fetch' })
    await interceptBrowserRequest(created.route, noopContext, deps, site)
    assert.equal(
      created.out.fulfilled?.headers?.location,
      '/api/items/9',
      'non-redirect Location stays readable',
    )
  })

  test('jar cookies mirror only for responses that rotate the jar', async () => {
    const { site, mirrors } = tapSite(path =>
      path === '/login-done'
        ? exchange({ pathAndQuery: path, respHeaders: { 'set-cookie': 'sid=[redacted]' } })
        : exchange({ pathAndQuery: path, mediaType: 'application/javascript', body: 'self.a=1' }),
    )
    for (let i = 0; i < 5; i += 1) {
      const { route } = fakeRoute({ url: `${APP}/static/c${i}.js`, resourceType: 'script' })
      await interceptBrowserRequest(route, mirrorContext, deps, site)
    }
    assert.equal(mirrors(), 0, 'static chunks never trigger a Playwright cookie mirror')
    const { route } = fakeRoute({ url: `${APP}/login-done`, resourceType: 'fetch' })
    await interceptBrowserRequest(route, mirrorContext, deps, site)
    assert.equal(mirrors(), 1)
  })

  test('immutable same-origin chunks are fetched once per run and every emission carries its page URL', async () => {
    const runId = 'run-chunk-cache'
    try {
      const { site, calls, chunks } = tapSite(
        path =>
          exchange({
            pathAndQuery: path,
            mediaType: 'application/javascript',
            body: `self.chunk=${JSON.stringify(path)}`,
            respHeaders: {
              'cache-control': path.includes('private')
                ? 'private, max-age=60'
                : 'public, max-age=31536000, immutable',
            },
          }),
        runId,
      )
      for (const page of ['/projects', '/settings']) {
        for (const chunk of ['/_next/static/chunks/app.js', '/config/private.js']) {
          const { route, out } = fakeRoute({
            url: `${APP}${chunk}`,
            resourceType: 'script',
            headers: { referer: `${APP}${page}` },
          })
          await interceptBrowserRequest(route, noopContext, deps, site)
          assert.equal(out.fulfilled?.status, 200)
        }
      }
      assert.deepEqual(
        calls.map(c => c.pathAndQuery),
        ['/_next/static/chunks/app.js', '/config/private.js', '/config/private.js'],
        'the immutable chunk is replayed locally; private responses always re-fetch',
      )
      const app = chunks.filter(c => c.url.endsWith('/app.js'))
      assert.deepEqual(
        app.map(c => c.pageUrl),
        [`${APP}/projects`, `${APP}/settings`],
      )
    } finally {
      runAllRunDisposers(runId)
    }
  })
})

// ---------------------------------------------------------------------------------------------
// Minimal fake DOM (no browser binary in the unit gate).

class FakeEl {
  readonly nodeType = 1
  attrs: Record<string, string>
  children: FakeEl[] = []
  parentElement: FakeEl | null = null
  ownText: string
  clicks = 0
  submits = 0
  checked?: boolean
  value = ''
  onClick?: () => void
  readonly tagName: string
  constructor(tagName: string, attrs: Record<string, string> = {}, text = '', kids: FakeEl[] = []) {
    this.tagName = tagName.toUpperCase()
    this.attrs = attrs
    this.ownText = text
    for (const kid of kids) this.append(kid)
  }
  append(kid: FakeEl): void {
    kid.parentElement = this
    this.children.push(kid)
  }
  remove(): void {
    const parent = this.parentElement
    if (parent) parent.children = parent.children.filter(c => c !== this)
    this.parentElement = null
  }
  get textContent(): string {
    return [this.ownText, ...this.children.map(c => c.textContent)].join(' ').trim()
  }
  getAttribute(name: string): string | null {
    return this.attrs[name] ?? null
  }
  setAttribute(name: string, value: string): void {
    this.attrs[name] = value
  }
  hasAttribute(name: string): boolean {
    return name in this.attrs
  }
  getBoundingClientRect() {
    return { width: 10, height: 10 }
  }
  dispatchEvent(): boolean {
    return true
  }
  click(): void {
    this.clicks += 1
    this.onClick?.()
  }
  requestSubmit(): void {
    this.submits += 1
  }
  closest(sel: string): FakeEl | null {
    for (let node: FakeEl | null = this; node; node = node.parentElement)
      if (matchesCompound(node, sel)) return node
    return null
  }
  descendants(): FakeEl[] {
    return this.children.flatMap(c => [c, ...c.descendants()])
  }
  querySelectorAll(sel: string): FakeEl[] {
    return querySelectorAllFrom(this, sel)
  }
  querySelector(sel: string): FakeEl | null {
    return this.querySelectorAll(sel)[0] ?? null
  }
  get options() {
    return []
  }
}

function matchesCompound(el: FakeEl, compound: string): boolean {
  const m = /^([a-z]*)(?:#([\w-]+))?((?:\[[^\]]+\])*)$/i.exec(compound.trim())
  if (!m) throw new Error(`unsupported selector ${compound}`)
  if (m[1] && el.tagName.toLowerCase() !== m[1].toLowerCase()) return false
  if (m[2] && el.attrs.id !== m[2]) return false
  for (const attr of (m[3] ?? '').match(/\[[^\]]+\]/g) ?? []) {
    const a = /^\[([\w-]+)(?:(\*?=)"([^"]*)"(?:\s+i)?)?\]$/.exec(attr)
    if (!a) throw new Error(`unsupported attribute selector ${attr}`)
    const actual = el.attrs[a[1]!]
    if (actual === undefined) return false
    if (a[2] === '=' && actual !== a[3]) return false
    if (a[2] === '*=' && !actual.toLowerCase().includes(a[3]!.toLowerCase())) return false
  }
  return true
}

function querySelectorAllFrom(root: FakeEl, selector: string): FakeEl[] {
  return selector.split(',').flatMap(group => {
    const parts = group
      .trim()
      .split(/\s*>\s*|\s+/)
      .filter(Boolean)
    return root.descendants().filter(el => {
      if (!matchesCompound(el, parts[parts.length - 1]!)) return false
      let node = el.parentElement
      for (let i = parts.length - 2; i >= 0; i -= 1) {
        while (node && !matchesCompound(node, parts[i]!)) node = node.parentElement
        if (!node) return false
        node = node.parentElement
      }
      return true
    })
  })
}

function installGlobals(values: Record<string, unknown>): () => void {
  const g = globalThis as Record<string, unknown>
  const saved = Object.keys(values).map(k => [k, Object.getOwnPropertyDescriptor(g, k)] as const)
  for (const [k, v] of Object.entries(values))
    Object.defineProperty(g, k, { value: v, configurable: true, writable: true })
  return () => {
    for (const [k, d] of saved) {
      if (d) Object.defineProperty(g, k, d)
      else delete g[k]
    }
  }
}

function fakePage(body: FakeEl, url = `${APP}/app`): PlaywrightPage & { clicked: string[] } {
  const clicked: string[] = []
  return {
    clicked,
    on: () => undefined,
    goto: async () => null,
    waitForTimeout: async () => undefined,
    waitForLoadState: async () => undefined,
    click: async (selector: string) => {
      const el = querySelectorAllFrom(body, selector)[0]
      if (!el) throw new Error('missing')
      el.click()
      clicked.push(el.attrs.id ?? selector)
    },
    url: () => url,
    title: async () => '',
    evaluate: async (fn: (arg: never) => unknown, arg?: unknown) => fn(arg as never),
    close: async () => undefined,
  } as unknown as PlaywrightPage & { clicked: string[] }
}

describe('opaque-origin-safe snapshots + router-history trail', () => {
  function opaqueDocument(): Record<string, unknown> {
    const doc = {
      documentElement: { outerHTML: '<html><body>sandboxed</body></html>' },
      querySelectorAll: () => [],
      querySelector: () => null,
    }
    Object.defineProperty(doc, 'cookie', {
      get() {
        throw Object.assign(
          new Error('The document is sandboxed and lacks the allow-same-origin flag.'),
          {
            name: 'SecurityError',
          },
        )
      },
    })
    return doc
  }

  test('a document.cookie SecurityError never fails the pooled or probe snapshot', async () => {
    const trail = [
      { kind: 'pushState', path: '/app/projects', hashRoute: '' },
      { kind: 'pushState', path: '/app/projects', hashRoute: '' },
      { kind: 'hashchange', path: '/app', hashRoute: '#/billing' },
    ]
    const restore = installGlobals({
      document: opaqueDocument(),
      window: { __kovoRouterTrail: trail, localStorage: {}, sessionStorage: {} },
    })
    try {
      const page = fakePage(new FakeEl('body'))
      const pooled = await capturePooledSnapshot(page)
      assert.deepEqual(pooled.cookieNames, [])
      assert.deepEqual(pooled.routerTrail, ['/app/projects', '/app#/billing'])
      assert.equal(
        trail.length,
        0,
        'the trail is drained so the next snapshot only sees new navigations',
      )
      const probe = await captureProbeSnapshot(page, {
        canaryToken: null,
        selector: null,
        postMessageOrigin: null,
        postMessagePayload: undefined,
        hasCustomPostMessage: false,
        sameSiteFetch: null,
      })
      assert.deepEqual(probe.cookieNames, [])
    } finally {
      restore()
    }
  })
})
