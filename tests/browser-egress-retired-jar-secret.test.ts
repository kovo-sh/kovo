/**
 * Rung-1 (<5s, $0) C-REDACT-DOM: browser egress re-redaction covers every jar secret the broker redacted during the
 * visit, including ones retired mid-visit or only ever transient.
 *
 * P1 failure class: Chromium is fulfilled from the broker's pre-redaction bytes, and the visit sanitized
 * domHtml/actionResults with only the visit-start snapshot plus the secrets still registered at assembly. A CSRF token
 * bound by the document (T1) and then rotated out by a later response (T2) was in neither set, so the raw T1 the page
 * still held reached the persisted visit report. The wire tap now folds every served exchange's broker redaction set
 * into the visit's redaction collector (`WireTapSite.secrets`), which the egress sanitizer reads.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapDeps,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { createEgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { NamedSecret } from '../src/server/redact.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const [T1, T2, T3] = [
  'f3a91c07d2e84b56a1c9e0d7',
  'b0c1d2e3f4a5b6c7d8e9f0a1',
  '7c6b5a4f3e2d1c0b9a8f7e6d',
]
const formPage = (token: string | undefined, field = 'csrfmiddlewaretoken'): string =>
  '<html><body><form method="post" action="/profile">' +
  (token === undefined ? '' : `<input type="hidden" name="${field}" value="${token}">`) +
  '<input type="text" name="bio" value="plain visible bio"></form></body></html>'

const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const context: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

async function startServer(t: TestContext, handler: RequestListener): Promise<string> {
  const server = createServer(handler)
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  )
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

/** A Rails-shaped origin: every response renders a fresh masked anti-forgery token, all valid for the session. */
interface Page {
  readonly body: string
  readonly setCookie?: string[]
}

async function visitHarness(
  t: TestContext,
  pages: Record<string, Page>,
  brokerOptions: { maxRedactedSecretsPerRun?: number } = {},
) {
  const origin = await startServer(t, (req, res) => {
    req.resume()
    const page = pages[`${req.method} ${req.url}`] ?? { body: formPage(undefined) }
    res.writeHead(200, {
      'content-type': 'text/html',
      'cache-control': 'no-store',
      ...(page.setCookie ? { 'set-cookie': page.setCookie } : {}),
    })
    res.end(page.body)
  })
  const broker = new RequestBroker({ rejectUnauthorized: false, ...brokerOptions })
  const runId = `run-${randomUUID()}`
  const grant = makeLabGrant(origin, { tier: 3 }) as unknown as Grant
  // The visit collector: `runIsolatedVisit` hands the same array to the wire tap and to the egress sanitizer.
  const visitSecrets: NamedSecret[] = []
  const startSnapshot = [...visitSecrets, ...broker.getRegisteredSecrets()]
  const site: WireTapSite = {
    broker,
    grant,
    tier: 3,
    allowLocalLab: true,
    assetScope: undefined,
    pageOrigin: origin,
    persona: undefined,
    brokerScope: { session: 'r1-alice', runId },
    quiesceOf: HOP_LEASE_ONLY,
    requestGuard: { kind: 'unguarded' },
    secrets: visitSecrets,
    timeoutMs: 4_000,
    signal: AbortSignal.timeout(4_000),
    xhrBodyBudget: { chars: 0 },
    onDenied: () => undefined,
    onRecord: () => undefined,
  }
  async function load(path: string, resourceType: string, method = 'GET'): Promise<string> {
    let body: string | Buffer | undefined
    const post = method === 'POST'
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}${path}`,
        method: () => method,
        headers: (): Record<string, string> =>
          post ? { 'content-type': 'application/x-www-form-urlencoded' } : {},
        postData: () => (post ? 'bio=hello' : null),
        resourceType: () => resourceType,
        isNavigationRequest: () => resourceType === 'document',
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async code => assert.fail(`page resource aborted: ${code ?? 'aborted'}`),
      fulfill: async opts => {
        body = opts.body
      },
    }
    await interceptBrowserRequest(route, context, deps, site)
    return typeof body === 'string' ? body : (body?.toString('utf8') ?? '')
  }
  /** Mirrors `runIsolatedVisit` -> `assembleProbeVisitResult`: collector + still-registered secrets at assembly. */
  const persistDom = (dom: string): string =>
    createEgressSanitizer({
      secrets: [...startSnapshot, ...visitSecrets, ...broker.getRegisteredSecrets()],
    }).redactText(dom, 'browser_result')
  return { broker, load, persistDom }
}

describe('C-REDACT-DOM: egress redaction covers secrets retired during a visit', () => {
  it('a CSRF token bound by the document and rotated out by a frame never reaches the persisted DOM', async t => {
    const { broker, load, persistDom } = await visitHarness(t, {
      'GET /profile': { body: formPage(T1) },
      'GET /frame': { body: formPage(T2) },
    })
    const doc = await load('/profile', 'document')
    assert.ok(doc.includes(T1), 'precondition: Chromium executes the raw document bytes')
    assert.ok(
      broker.getRegisteredSecrets().some(s => s.value === T1),
      'precondition: T1 bound',
    )
    const frame = await load('/frame', 'fetch')
    assert.ok(frame.includes(T2), 'precondition: the frame reaches the page raw')
    assert.ok(
      !broker.getRegisteredSecrets().some(s => s.value === T1),
      'precondition: T2 retired T1 from the registered set',
    )

    // The page DOM still holds the document's T1 next to the frame's T2.
    const persisted = persistDom(`${doc}\n${frame}`)
    assert.ok(!persisted.includes(T1), 'the retired token is redacted at egress')
    assert.ok(!persisted.includes(T2), 'the live token is redacted at egress')
    assert.ok(
      persisted.includes('plain visible bio'),
      'clean twin: non-secret page text is kept verbatim',
    )
  })

  it('a token only ever transient (run redaction set saturated) never reaches the persisted DOM', async t => {
    const { broker, load, persistDom } = await visitHarness(
      t,
      {
        'GET /profile': { body: formPage(T1) },
        // The mutating response fills the run registry with T3, so the echoed session cookie T2 stays transient-only.
        'POST /profile': {
          body: `${formPage(undefined)}<p>session ${T2}</p>`,
          setCookie: [`pref=${T3}; Path=/`, `sid=${T2}; Path=/`],
        },
      },
      { maxRedactedSecretsPerRun: 2 },
    )
    const doc = await load('/profile', 'document')
    const saved = await load('/profile', 'document', 'POST')
    assert.ok(saved.includes(T2), 'precondition: the mutating response reaches the page raw')
    assert.ok(
      !broker.getRegisteredSecrets().some(s => s.value === T2),
      'precondition: T2 was transient, never registered (or mirrored)',
    )
    const persisted = persistDom(`${doc}\n${saved}`)
    assert.ok(
      !persisted.includes(T1) && !persisted.includes(T2),
      'both tokens are redacted at egress',
    )
  })

  it('clean twin: a visit with no jar secrets persists its DOM verbatim', async t => {
    const { load, persistDom } = await visitHarness(t, {})
    const doc = await load('/profile', 'document')
    assert.equal(persistDom(doc), doc)
  })
})
