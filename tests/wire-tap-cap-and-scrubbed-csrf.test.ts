/**
 * Rung-1 (<5s, $0) browser response-body ceiling + host-attested scrubbed CSRF tokens.
 *
 * P0 failure class: the scoped-browser wire tap fetched every page resource at the broker's 1 MiB default window and
 * fulfilled the clipped body to the page with zero telemetry (a 1.34 MB SPA bundle silently broke hydration). The tap
 * now requests the registered broker ceiling (pinned to the write-time redaction window, so a body the wire delivered
 * whole is never clipped by redaction either) and fails closed past it: aborted, warned, ledgered, never fulfilled.
 *
 * P1 failure class: once the broker registers an anti-forgery token as a run secret, recorded bodies show the token as
 * its redaction placeholder, so the `csrf_bypass` carrier labeller could not attest the live token the control posted.
 * The placeholder now carries the value's SHA-256 (never the plaintext), and the labeller compares token identity.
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
  BrowserResponseTruncated,
  HOP_LEASE_ONLY,
  interceptBrowserRequest,
  type WireTapContext,
  type WireTapDeps,
  type WireTapRoute,
  type WireTapSite,
} from '../src/server/boundary/browser/wire-tap.ts'
import { operationLedgerForRun } from '../src/server/boundary/ledger/operation-ledger.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  attestedCsrfDigestOf,
  brokerCsrfSecretLabel,
  csrfTokenDigest,
} from '../src/server/boundary/transport/broker-csrf-attestation.ts'
import {
  defaultMaxBodyBytes,
  hardMaxBodyBytes,
} from '../src/server/boundary/transport/broker-types.ts'
import { MAX_REDACT_INPUT_BYTES } from '../src/server/core/redact/redact-heuristic.ts'
import { redact } from '../src/server/redact.ts'
import { BROKER_RESPONSE_BODY_HARD_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BUNDLE_BYTES = 1_400_000 // the autopsied SPA bundle class (> the old 1 MiB default window)
const OVERSIZED_BYTES = BROKER_RESPONSE_BODY_HARD_MAX_BYTES + 64 * 1024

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

describe('broker response-body ceiling registration', () => {
  it('the broker hard ceiling is the registered one and never exceeds the redaction window', () => {
    assert.equal(hardMaxBodyBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
    assert.ok(BROKER_RESPONSE_BODY_HARD_MAX_BYTES <= MAX_REDACT_INPUT_BYTES)
    assert.ok(BROKER_RESPONSE_BODY_HARD_MAX_BYTES > BUNDLE_BYTES)
    assert.equal(
      defaultMaxBodyBytes,
      BROKER_RESPONSE_BODY_HARD_MAX_BYTES,
      'non-browser callers default to the registered 4 MiB hard ceiling',
    )
  })
})

describe('wire tap: whole page resources or a fail-closed abort (real broker, loopback origin)', () => {
  const deps: WireTapDeps = {
    classify: classifyBrowserHttpRequest,
    resolvePersona: resolvePersonaForBrowserRequest,
  }
  const context: WireTapContext = {
    addInitScript: async () => undefined,
    route: async () => undefined,
  }

  async function tap(t: TestContext, path: string, resourceType: string) {
    const origin = await startServer(t, (req, res) => {
      const size = req.url === '/app.js' ? BUNDLE_BYTES : OVERSIZED_BYTES
      res.writeHead(200, {
        'content-type': req.url === '/app.js' ? 'application/javascript' : 'text/html',
        'content-length': String(size),
      })
      res.end(Buffer.alloc(size, 0x61))
    })
    const runId = `run-${randomUUID()}`
    const grant = makeLabGrant(origin, { tier: 2 }) as unknown as Grant
    const recorded: { error: unknown }[] = []
    const site: WireTapSite = {
      broker: new RequestBroker({ rejectUnauthorized: false }),
      grant,
      tier: 2,
      allowLocalLab: true,
      assetScope: undefined,
      pageOrigin: origin,
      persona: undefined,
      brokerScope: { runId },
      quiesceOf: HOP_LEASE_ONLY,
      requestGuard: { kind: 'unguarded' },
      secrets: [],
      timeoutMs: 4_000,
      signal: AbortSignal.timeout(4_000),
      xhrBodyBudget: { chars: 0 },
      onDenied: () => undefined,
      onRecord: (_rec, ev) => recorded.push({ error: ev.error }),
    }
    let fulfilled: { body?: string | Buffer } | null = null
    let aborted: string | null = null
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
      abort: async code => {
        aborted = code ?? 'aborted'
      },
      fulfill: async opts => {
        fulfilled = opts as { body?: string | Buffer }
      },
    }
    const warnings = t.mock.method(process, 'emitWarning', () => undefined)
    await interceptBrowserRequest(route, context, deps, site)
    const codes = warnings.mock.calls.map(
      c => (c.arguments[1] as { code?: string } | undefined)?.code,
    )
    return {
      fulfilled,
      aborted,
      recorded,
      codes,
      rows: operationLedgerForRun(runId).snapshot().rows,
    }
  }

  it('a 1.4 MB script bundle reaches the page whole (no 1 MiB clip)', async t => {
    const out = await tap(t, '/app.js', 'script')
    assert.equal(out.aborted, null)
    const body = (out.fulfilled as { body?: string | Buffer } | null)?.body
    assert.equal(typeof body === 'string' ? Buffer.byteLength(body) : body?.length, BUNDLE_BYTES)
    assert.ok(!out.codes.includes('KOVO_BROWSER_RESPONSE_TRUNCATED'))
  })

  it('a document past the ceiling is aborted with telemetry and a ledger row, never half-fulfilled', async t => {
    const out = await tap(t, '/huge', 'document')
    assert.equal(out.fulfilled, null, 'a clipped body is never fulfilled to the page')
    assert.equal(out.aborted, 'blockedbyclient')
    assert.ok(out.codes.includes('KOVO_BROWSER_RESPONSE_TRUNCATED'))
    const err = out.recorded.at(-1)?.error
    assert.ok(err instanceof BrowserResponseTruncated)
    assert.equal(err.ceilingBytes, BROKER_RESPONSE_BODY_HARD_MAX_BYTES)
    assert.equal(err.resourceType, 'document')
    assert.deepEqual(
      out.rows.map(r => [r.disposition, r.denyReason]),
      [['failed_network', 'response_body_ceiling']],
    )
  })
})

const [TOKEN, OTHER, CANARY] = [
  'f3a91c07d2e84b56a1c9e0d7',
  'b0c1d2e3f4a5b6c7d8e9f0a1',
  'cnry_5e2d1a',
]
const FIELD = 'csrfmiddlewaretoken'
const formPage = (token: string): string =>
  '<html><body><form method="post" action="/profile">' +
  `<input type="hidden" name="${FIELD}" value="${token}">` +
  '<input type="text" name="bio" value=""></form></body></html>'

/** The stored HTML once the broker registered `value` under the label `labelOf(value)` (exact-value redaction). */
const scrubbed = (value: string, label: string): string =>
  redact(formPage(value), [{ value, placeholder: `[redacted:${label}]` }])

describe('broker-attested scrubbed CSRF tokens', () => {
  it('the redaction placeholder attests the digest and never stores the plaintext', () => {
    const html = scrubbed(TOKEN, brokerCsrfSecretLabel('r1-alice', FIELD, TOKEN))
    assert.ok(!html.includes(TOKEN))
    const value = /value="([^"]*)"/.exec(html)?.[1] ?? ''
    assert.equal(attestedCsrfDigestOf(value), csrfTokenDigest(TOKEN))
    assert.equal(attestedCsrfDigestOf(`[redacted:csrf:r1-alice:${FIELD}]`), null)
    assert.equal(attestedCsrfDigestOf(TOKEN), null)
  })

  it('the real broker jar registers a harvested form token under its attested label', async t => {
    const origin = await startServer(t, (_req, res) => {
      res.writeHead(200, { 'content-type': 'text/html' })
      res.end(formPage(TOKEN))
    })
    const broker = new RequestBroker({ rejectUnauthorized: false })
    const grant = makeLabGrant(origin, { tier: 3 }) as unknown as Grant
    const send = () =>
      broker.executeHttp(
        {
          origin,
          method: 'GET',
          pathAndQuery: '/profile',
          session: 'r1-alice',
          runId: `run-${randomUUID()}`,
        },
        grant,
        AbortSignal.timeout(4_000),
      )
    await send()
    const page = await send()
    assert.ok(!page.body.includes(TOKEN), 'the recorded body never holds the live token')
    const value = /value="([^"]*)"/.exec(page.body)?.[1] ?? ''
    assert.equal(attestedCsrfDigestOf(value), csrfTokenDigest(TOKEN))
  })

  /** GET renders the scrubbed form, the control posts the LIVE token, then the cross-origin probe. */
  function stateOf(html: string, probeForm: string): ReturnType<typeof csrfTokenStateOf> {
    const base = {
      pathAndQuery: '/profile',
      query: {},
      status: 200,
      responseJson: undefined,
      actorPersona: 'alice',
      wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
    }
    const get = {
      ...base,
      exchangeId: 'ex-1',
      seq: 1,
      method: 'GET',
      requestHeaders: {},
      requestBody: '',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: html,
    }
    const post = (seq: number, form: string) => ({
      ...base,
      exchangeId: `ex-${seq}`,
      seq,
      method: 'POST',
      requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: form,
      responseHeaders: {},
      responseBody: '',
    })
    const control = post(2, `${FIELD}=${TOKEN}&bio=hello`)
    const probe = post(3, probeForm)
    return csrfTokenStateOf({
      state: { exchanges: [get, control, probe] } as never,
      control: control as never,
      probe: probe as never,
      canary: CANARY,
      resourceData: [] as never,
    })
  }

  it('a control presenting the live token of a broker-scrubbed form field is attested (0 FN)', () => {
    const html = scrubbed(TOKEN, brokerCsrfSecretLabel('r1-alice', FIELD, TOKEN))
    assert.equal(stateOf(html, `bio=${CANARY}`), 'missing')
    assert.equal(stateOf(html, `${FIELD}=${TOKEN}&bio=${CANARY}`), 'valid')
    assert.equal(stateOf(html, `${FIELD}=000000000000000000000000&bio=${CANARY}`), 'mismatched')
  })

  it('an unattested or foreign-digest placeholder never attests the control token (0 FP)', () => {
    assert.equal(stateOf(scrubbed(TOKEN, `csrf:r1-alice:${FIELD}`), `bio=${CANARY}`), null)
    const foreign = formPage(`[redacted:${brokerCsrfSecretLabel('r1-alice', FIELD, OTHER)}]`)
    assert.equal(stateOf(foreign, `bio=${CANARY}`), null)
  })
})
