/**
 * Rung-1 (<5s, $0) C-REDACT-DOM: the scoped-browser wire tap fulfils Chromium with the exact upstream bytes while every
 * persisted / LLM-facing projection of the same exchange stays redacted.
 *
 * P0 failure class: the tap fulfilled `route.fulfill` from the broker's redacted body, so heuristic redaction rewrote
 * executable JS/HTML (`password: /^[a-z]+$/` -> `password: [redacted]`) and Chromium threw `Unexpected token '['`,
 * crashing SPAs and inline scripts. The page now reads the broker's host-only pre-redaction capture.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { createServer, type RequestListener } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import { Script } from 'node:vm'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import {
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapDeps,
  type WireTapEvent,
  type WireTapJsChunk,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// Built at runtime: a Stripe-shaped literal trips GitHub push protection; the redactor only sees the joined value.
const SECRET = ['sk', 'live', '9f8e7d6c5b4a39281706f5e4'].join('_')
const BUNDLE =
  'const rules = { password: /^[a-z]+$/ };\n' +
  `const apiToken = "${SECRET}";\n` +
  'export function valid(v) { return rules.password.test(v) }\n'
const PAGE =
  '<html><body><script>const rules = { password: /^[a-z]+$/ };</script>' +
  `<p>key: ${SECRET}</p></body></html>`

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

const deps: WireTapDeps = {
  classify: classifyBrowserHttpRequest,
  resolvePersona: resolvePersonaForBrowserRequest,
}
const context: WireTapContext = {
  addInitScript: async () => undefined,
  route: async () => undefined,
}

interface Visit {
  readonly body: string | Buffer | undefined
  readonly headers: Record<string, string> | undefined
  readonly events: WireTapEvent[]
  readonly chunks: WireTapJsChunk[]
}

async function harness(t: TestContext) {
  let hits = 0
  const origin = await startServer(t, (req, res) => {
    hits++
    const script = req.url === '/app.js'
    res.writeHead(200, {
      'content-type': script ? 'application/javascript' : 'text/html',
      'cache-control': script ? 'public, max-age=31536000, immutable' : 'no-store',
      'x-api-key': SECRET,
    })
    res.end(script ? BUNDLE : PAGE)
  })
  const grant = makeLabGrant(origin, { tier: 2 }) as unknown as Grant
  const runId = `run-${randomUUID()}`
  const broker = new RequestBroker({ rejectUnauthorized: false })
  async function visit(path: string, resourceType: string): Promise<Visit> {
    const events: WireTapEvent[] = []
    const chunks: WireTapJsChunk[] = []
    const site: WireTapSite = {
      broker,
      grant,
      tier: 2,
      allowLocalLab: true,
      assetScope: undefined,
      pageOrigin: origin,
      persona: undefined,
      brokerScope: { runId },
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: { kind: 'unguarded' },
      secrets: [{ value: SECRET, placeholder: '[redacted:api_key]' }],
      timeoutMs: 4_000,
      signal: AbortSignal.timeout(4_000),
      xhrBodyBudget: { chars: 0 },
      onDenied: () => undefined,
      onRecord: (_rec, ev) => events.push(ev),
      onJsChunk: chunk => chunks.push(chunk),
    }
    let fulfilled: { body?: string | Buffer; headers?: Record<string, string> } | null = null
    const route: WireTapRoute = {
      request: () => ({
        url: () => `${origin}${path}`,
        method: () => 'GET',
        headers: () => ({}),
        postData: () => null,
        resourceType: () => resourceType,
        isNavigationRequest: () => resourceType === 'document',
        frame: () => ({ parentFrame: () => null }),
      }),
      abort: async code => assert.fail(`page resource aborted: ${code ?? 'aborted'}`),
      fulfill: async opts => {
        fulfilled = opts
      },
    }
    await interceptBrowserRequest(route, context, deps, site)
    const out = fulfilled as { body?: string | Buffer; headers?: Record<string, string> } | null
    return { body: out?.body, headers: out?.headers, events, chunks }
  }
  return { visit, hits: () => hits }
}

const text = (body: string | Buffer | undefined): string =>
  typeof body === 'string' ? body : (body?.toString('utf8') ?? '')

describe('C-REDACT-DOM: Chromium gets raw wire bytes, records stay redacted', () => {
  it('a JS bundle with a regex-literal credential key reaches Chromium verbatim and parses', async t => {
    const { visit } = await harness(t)
    const out = await visit('/app.js', 'script')
    assert.equal(text(out.body), BUNDLE, 'the page executes the exact upstream bundle')
    assert.ok(
      !text(out.body).includes('[redacted'),
      'zero redaction placeholders in executable bytes',
    )
    assert.doesNotThrow(
      () => new Script(BUNDLE.replace('export ', '')),
      'the delivered bundle is valid JS',
    )
    assert.equal(out.headers?.['x-api-key'], SECRET, 'the page sees the upstream headers too')

    const exchange = out.events.at(-1)?.exchange
    assert.ok(exchange, 'the broker exchange was recorded')
    assert.ok(!exchange.body.includes(SECRET), 'the recorded body never holds the secret')
    assert.ok(!exchange.bodyPreview.includes(SECRET))
    assert.ok(exchange.body.includes('[redacted'), 'the recorded body is the redacted projection')
    assert.ok(
      !Object.values(exchange.respHeaders).includes(SECRET),
      'recorded headers stay redacted',
    )
    assert.equal(out.chunks.length, 1)
    assert.ok(!out.chunks[0]!.body.includes(SECRET), 'the LLM-facing chunk sink stays redacted')
  })

  it('a cached immutable chunk replays raw bytes to the page and redacted bytes to the sink', async t => {
    const { visit, hits } = await harness(t)
    await visit('/app.js', 'script')
    const replay = await visit('/app.js', 'script')
    assert.equal(hits(), 1, 'the second visit is served from the run-scoped chunk cache')
    assert.equal(text(replay.body), BUNDLE)
    assert.equal(replay.chunks.length, 1)
    assert.ok(!replay.chunks[0]!.body.includes(SECRET), 'a cache hit never leaks to the chunk sink')
    assert.ok(!Object.values(replay.headers ?? {}).includes('[redacted]'))
  })

  it('an HTML document with an inline script is fulfilled verbatim while its record is redacted', async t => {
    const { visit } = await harness(t)
    const out = await visit('/page', 'document')
    assert.equal(text(out.body), PAGE)
    const exchange = out.events.at(-1)?.exchange
    assert.ok(
      exchange && !exchange.body.includes(SECRET),
      'the recorded document never holds the secret',
    )
  })
})
