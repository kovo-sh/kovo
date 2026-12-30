/**
 * Clipped-preview redaction: the exact secret matcher only masks a needle that ends inside the text, so a secret cut
 * by a preview clip used to leak its leading chars. `redactPreview(text, clipped)` masks any needle-prefix tail of a
 * clipped preview (fail closed, every offset) and leaves unclipped text exactly as `redact` does.
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser-attestor.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import { assembleProbeVisitResult } from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import type {
  ProbeSnapshot,
  ProbeVisitResultInput,
} from '../src/server/boundary/browser/scoped-browser-probe-snapshot.ts'
import { DOM_SINK_TRACE_PREVIEW_CHARS } from '../src/server/boundary/browser/scoped-browser-launch-guards.ts'
import type { PlaywrightPage } from '../src/server/boundary/browser/scoped-browser-types.ts'
import { compileSecretMatcher, redactWithMatcher } from '../src/server/redact.ts'
import { MAX_REDACT_INPUT_BYTES } from '../src/server/core/redact/redact-heuristic.ts'
import { withEnv } from './helpers/with-env.ts'

const ORIGIN = 'https://app.fixture.test'
const SECRET = 'Zq7Kp2Wm9Rt4Vx8Ny3Lb6Hc1'
const PLACEHOLDER = '[persona:alice:secret]'
const SECRETS = [{ value: SECRET, placeholder: PLACEHOLDER }]
const FETCH_CLIP = 4096
const SELECTOR_CLIP = 1000

function snapshot(patch: Partial<ProbeSnapshot>): ProbeSnapshot {
  return {
    domHtml: '<html></html>',
    links: [],
    linkTotal: 0,
    forms: [],
    formTotal: 0,
    cookieNames: [],
    localStorageKeys: [],
    sessionStorageKeys: [],
    postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0 },
    postMessageCanary: null,
    sinkTraces: [],
    selectorResult: null,
    fetchResult: null,
    ...patch,
  }
}

function fetchSnapshot(bodyPreview: string, bodyBytes: number): ProbeSnapshot {
  return snapshot({
    fetchResult: {
      url: `${ORIGIN}/account`,
      origin: ORIGIN,
      method: 'GET',
      credentials: 'include',
      ok: true,
      status: 200,
      contentType: 'text/plain',
      bodyPreview,
      bodyBytes,
      error: null,
    },
  })
}

function input(snap: ProbeSnapshot): ProbeVisitResultInput {
  const attestor = createHostExecutionAttestor({ priorNonces: NO_PRIOR_NONCES, now: Date.now })
  return {
    page: { url: () => `${ORIGIN}/`, title: async () => 'Account' } as unknown as PlaywrightPage,
    snapshot: snap,
    runtimeSecrets: SECRETS,
    origin: ORIGIN,
    initialHref: `${ORIGIN}/`,
    identity: {},
    secondOrderStorage: undefined,
    canaryToken: null,
    status: () => 200,
    takeAttestation: () => attestor.snapshot(),
    verifyTraceSinks: () => [],
    exchanges: [],
    exchangeIds: [],
    xhrRequests: [],
    allRequests: [],
    blockedOrigins: new Set(),
    consoleMessages: [],
    actions: { actionResults: [] },
    startedAt: Date.now(),
  }
}

/** Text whose `clip`-char window cuts SECRET after `k` visible chars (filler never starts a needle variant). */
function straddling(clip: number, k: number): string {
  return '.'.repeat(clip - k) + SECRET + ' trailing'
}

describe('SecretMatcher.redactPreview', () => {
  const matcher = compileSecretMatcher(SECRETS)

  test('a needle straddling the clip is fully masked at every offset', () => {
    for (let k = 1; k <= SECRET.length; k += 1) {
      const clipped = straddling(64, k).slice(0, 64)
      assert.equal(
        matcher.redactPreview(clipped, true),
        '.'.repeat(64 - k) + PLACEHOLDER,
        `offset ${k}`,
      )
    }
  })

  test('an encoded variant cut by the clip is masked too', () => {
    const encoded = Buffer.from(SECRET).toString('base64')
    for (let k = 1; k < encoded.length; k += 1) {
      const out = matcher.redactPreview(`..${encoded.slice(0, k)}`, true)
      assert.equal(out, `..${PLACEHOLDER}`, `offset ${k}`)
    }
  })

  test('a full match overlapping the clipped tail is masked with it', () => {
    const out = matcher.redactPreview(`..${SECRET}${SECRET.slice(0, 5)}`, true)
    assert.equal(out.includes(SECRET.slice(0, 3)), false)
    assert.ok(out.startsWith('..['))
  })

  test('unclipped text is unchanged (clean twin)', () => {
    const tail = `..${SECRET.slice(0, 6)}`
    assert.equal(matcher.redactPreview(tail, false), tail)
    assert.equal(matcher.redactPreview(`a ${SECRET} b`, false), `a ${PLACEHOLDER} b`)
    assert.equal(matcher.redactPreview('.....', true), '.....')
  })

  test('redactWithMatcher masks a secret cut by the input ceiling', () => {
    const text = straddling(MAX_REDACT_INPUT_BYTES, 7)
    const out = redactWithMatcher(text, matcher)
    assert.ok(out.endsWith(`${PLACEHOLDER}…[truncated]`))
    assert.equal(out.includes(SECRET.slice(0, 7)), false)
  })
})

describe('assembleProbeVisitResult clipped previews', () => {
  test('a fetch body preview cut mid-secret never ships the prefix (every offset)', async () => {
    for (let k = 1; k < SECRET.length; k += 1) {
      const body = straddling(FETCH_CLIP, k)
      const r = await assembleProbeVisitResult(
        input(fetchSnapshot(body.slice(0, FETCH_CLIP), body.length)),
      )
      assert.equal(
        r.fetchResult?.bodyPreview,
        '.'.repeat(FETCH_CLIP - k) + PLACEHOLDER,
        `offset ${k}`,
      )
    }
  })

  test('an unclipped fetch body keeps a needle-prefix tail (clean twin)', async () => {
    const body = `ok ${SECRET.slice(0, 5)}`
    const r = await assembleProbeVisitResult(input(fetchSnapshot(body, body.length)))
    assert.equal(r.fetchResult?.bodyPreview, body)
  })

  test('selector, handler, and sink previews cut mid-secret are masked', async () => {
    const k = 4
    const r = await assembleProbeVisitResult(
      input(
        snapshot({
          selectorResult: {
            selector: '#key',
            matched: true,
            count: 1,
            textPreview: straddling(SELECTOR_CLIP, k).slice(0, SELECTOR_CLIP),
            textPreviewTruncated: true,
          },
          postMessageListeners: {
            count: 1,
            hasOnMessage: true,
            handlers: [
              { preview: `..${SECRET.slice(0, k)}`, sourceChars: 900, previewTruncated: true },
            ],
            observedEvents: 0,
          },
          sinkTraces: [
            {
              sink: 'innerHTML',
              preview: straddling(DOM_SINK_TRACE_PREVIEW_CHARS, k).slice(
                0,
                DOM_SINK_TRACE_PREVIEW_CHARS,
              ),
              containsCanary: false,
              timestamp: 1,
            },
          ],
        }),
      ),
    )
    const leaked = SECRET.slice(0, k)
    assert.equal(r.selectorResult?.textPreview.includes(leaked), false)
    assert.equal(r.postMessageListeners.handlers[0]?.preview, `..${PLACEHOLDER}`)
    assert.equal(r.domSinkTraces[0]?.preview.includes(leaked), false)
  })

  test('unclipped selector and sink previews are unchanged (clean twin)', async () => {
    const text = `name ${SECRET.slice(0, 4)}`
    const r = await assembleProbeVisitResult(
      input(
        snapshot({
          selectorResult: {
            selector: '#n',
            matched: true,
            count: 1,
            textPreview: text,
            textPreviewTruncated: false,
          },
          sinkTraces: [{ sink: 'innerHTML', preview: text, containsCanary: false, timestamp: 1 }],
        }),
      ),
    )
    assert.equal(r.selectorResult?.textPreview, text)
    assert.equal(r.domSinkTraces[0]?.preview, text)
  })
})

describe('broker response cut at the body cap (real 127.0.0.1 server)', () => {
  const CAP = 256
  let server: Server
  let origin = ''
  let pad = 0
  before(async () => {
    server = createServer((_req, res) => {
      res
        .writeHead(200, { 'content-type': 'text/plain' })
        .end(`${'.'.repeat(pad)}${SECRET} trailing`)
    })
    await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(async () => {
    server.closeAllConnections()
    await new Promise<void>(resolve => server.close(() => resolve()))
  })

  async function fetchBody(maxBodyBytes: number) {
    return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const broker = new RequestBroker({
        resolve: async () => [{ address: '127.0.0.1', family: 4 }],
        transportConfig: { http2: false },
      })
      const grant: Grant = {
        origin,
        tier: 3,
        allowLocalLab: true,
        maxRpsPerOrigin: 1000,
        personas: new Map([['alice', persona(origin)]]),
        isStateChangeApproved: () => ({ kind: 'approved' as const }),
        canRead: o => o === origin,
        audit: () => {},
      }
      try {
        return await broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            origin,
            method: 'GET',
            pathAndQuery: '/account',
            persona: 'alice',
            maxBodyBytes,
          },
          grant,
          AbortSignal.timeout(4_000),
        )
      } finally {
        await broker.closeTransport()
      }
    })
  }

  test('a secret straddling the cap never ships its prefix in body or preview', async () => {
    for (const k of [1, 5, SECRET.length - 1]) {
      pad = CAP - k
      const res = await fetchBody(CAP)
      assert.equal(res.bodyTruncated, true)
      for (const text of [res.body, res.bodyPreview]) {
        assert.equal(text.includes(SECRET.slice(0, k)), false, `offset ${k}: ${text.slice(-30)}`)
      }
    }
  })

  test('an uncapped body ending in a needle prefix is unchanged (clean twin)', async () => {
    pad = 8
    const res = await fetchBody(4096)
    assert.equal(res.bodyTruncated, false)
    assert.equal(res.body, `${'.'.repeat(8)}${PLACEHOLDER} trailing`)
  })
})

function persona(origin: string): ResolvedPersona {
  return {
    id: 'persona-alice',
    handle: 'alice',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: SECRET,
    canaryMarkers: [],
  }
}
