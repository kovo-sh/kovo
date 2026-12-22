/**
 * `browser_exec` executing-context custody and stored writer privilege (C55-K5-BROWSER-RUNTIME-ORIGIN, <5s, no Chromium):
 *   - kernel pins (`tests/parity/corpus/c55-k5-*.json`): every verified callback's Chromium-attested runtime origin must
 *     be the target origin from a frame of the probe page (a sandboxed iframe / `CSP: sandbox` document runs in an
 *     opaque origin), no callback tuple may be omitted, the clean twin's WireTap document must be a 2xx of that page,
 *     and a stored write confirms only from a declared `low` or wire-attested credential-free `anon` writer;
 *   - host plumbing: `kovo.browser` records EVERY callback tuple and the visit's document load on the round record;
 *   - the REAL `CodingProveHost` settles an admin-authored stored render as `xss_stored_privileged_writer` (0 FP)
 *     while the same render planted by a declared member keeps confirming.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeBrowserVisitResult,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  createProveBrowserApi,
  type ProveBrowserNavigation,
  type ProveBrowserPort,
} from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { judgeLegacyBrowserPin as evaluateBrowserExec } from './helpers/browser-exec-legacy-pin.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const XSS_FILE = 'src/server/kernel/causal/adapters/browser-exec-parity.ts'

/** The retired legacy pin input (recorded JSON), judged by the causal microkernel through the pin translator. */
interface ContextTuple {
  readonly frameUrl: string
  readonly runtimeOrigin: string | null
}
interface BrowserExecInput {
  readonly targetOrigin: string
  readonly probe: {
    readonly executingContexts?: {
      readonly tuples: readonly ContextTuple[]
      readonly omitted: number
    } | null
    readonly [k: string]: unknown
  }
  readonly [k: string]: unknown
}

/**
 * Known causal recall gaps (fail closed, never an FP): the causal same-page bind folds a route's numeric / hex ids but
 * not a per-upload `<uuid>.<ext>` filename, so the legacy-confirmed uploaded-object twin rejects. Pinned with its exact
 * causal reason so a kernel operation-fold fix flips it back to a confirm deliberately.
 */
const CAUSAL_RECALL_GAPS: ReadonlyMap<string, string> = new Map([
  ['peel4-uploaded-object-route-twin', 'clean_twin_not_same_page'],
])
const ORIGIN = 'http://127.0.0.1:9'
const BINDING = '__kovoAttestExecution'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: BrowserExecInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface K5Case {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly k5BrowserPins: readonly Pin[]
}

const corpus = (id: string): K5Case =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as K5Case

const CASES = [
  corpus('c55-k5-browser-sandboxed-iframe-fp'),
  corpus('c55-k5-browser-admin-authored-html-fp'),
  corpus('r305-c55-k5-browser-runtime-origin-near-miss-fp'),
  corpus('r305b-c55-k5-browser-sibling-origin-near-miss-fp'),
  corpus('peel4-browser-exec-route-and-child-frame-fp'),
]

describe('browser_exec executing context + writer privilege pins (@kernel)', () => {
  for (const c of CASES) {
    it(`${c.id} is a rejecting FP case with a confirming twin`, () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes(XSS_FILE))
      assert.ok(c.k5BrowserPins.some(p => p.side === 'tp'))
      assert.ok(c.k5BrowserPins.some(p => p.side === 'fp'))
    })
    for (const p of c.k5BrowserPins) {
      it(`${p.side.toUpperCase()} ${p.id}`, () => {
        assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
        const v = evaluateBrowserExec(p.input)
        const gap = CAUSAL_RECALL_GAPS.get(p.id)
        if (gap !== undefined) assert.deepEqual(v, { confirmed: false, reasonCode: gap })
        else assert.equal(v.confirmed, p.expected.confirmed, `${p.id}: ${v.reasonCode}`)
      })
    }
  }

  it('one opaque tuple among several target-origin tuples still rejects (ALL tuples are judged)', () => {
    const tp = CASES[0]!.k5BrowserPins.find(p => p.side === 'tp')!.input
    const ok = tp.probe.executingContexts!.tuples[0]!
    for (const bad of [
      { frameUrl: ok.frameUrl, runtimeOrigin: 'null' },
      { frameUrl: ok.frameUrl, runtimeOrigin: 'https://evil.example.net' },
      { frameUrl: 'https://evil.example.net/search', runtimeOrigin: tp.targetOrigin },
    ]) {
      const v = evaluateBrowserExec({
        ...tp,
        probe: { ...tp.probe, executingContexts: { tuples: [ok, ok, bad], omitted: 0 } },
      })
      assert.equal(v.confirmed, false, JSON.stringify(bad))
      assert.match(String(v.reasonCode), /^executing_(context_origin_mismatch|frame_off_page)$/)
    }
  })
})

describe('kovo.browser records every callback tuple and the document load', () => {
  it('keeps both tuples (not just the first) and the WireTap document on the round record', async () => {
    const recorded: ProveBrowserNavigation[] = []
    const url = `${ORIGIN}/docs/42`
    const callbacks: RuntimeBrowserAttestedCallback[] = [
      { frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: 1, channel: 'isolated_binding' },
      {
        frameUrl: `${ORIGIN}/uploads/a7.html`,
        runtimeOrigin: null,
        attestedAtMs: 2,
        channel: 'isolated_binding',
      },
    ]
    const documentLoad = { url, finalUrl: url, status: 200, hops: [{ url, status: 200 }] }
    const result: RuntimeBrowserVisitResult = {
      ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: '<p></p>' },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: true,
      hydration: QUIESCED_HYDRATION,
      c8Attestation: {
        ...{ verified: true, callbackCount: 3, rejectedAttempts: 0, frameOrigin: ORIGIN },
        ...{
          attestedAtMs: 1,
          callbacks,
          shortAlias: { status: 'unattached' },
          priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
        },
      },
      documentLoad,
    }
    const api = createProveBrowserApi({
      browserPort: {
        openLivePage: unexpectedRuntimeLivePage,
        visitPage: async () => result,
        runSession: async () => result,
      },
      emitCounter: () => undefined,
      onCapturedExchange: () => undefined,
      allowedOrigins: [ORIGIN],
      personas: ['bob'],
      custody: {
        resolveUrl: h => h,
        resolveText: t => t,
        exchangeCount: () => 0,
        remainingRoundMs: () => null,
        recordNavigation: nav => void recorded.push(nav),
      },
    })
    await api.visit('bob', '/docs/42', {
      attestationNonce: 'k5ArmedNonce_7fQ2xLm9Rk4',
      role: 'probe',
    })
    assert.equal(recorded.length, 1)
    assert.deepEqual(recorded[0]!.callbacks, callbacks)
    assert.equal(recorded[0]!.callbackCount, 3)
    assert.deepEqual(recorded[0]!.documentLoad, documentLoad)
    assert.deepEqual(recorded[0]!.callback, { frameOrigin: ORIGIN, attestedAtMs: 1, frameUrl: url })
  })
})

/** In-memory app: posts render raw; the fake browser attests like the C-8 binding with a full WireTap document. */
function app(
  opts: {
    readonly secondFrame?: string
    readonly offPageOnly?: boolean
    readonly twinDocument?: boolean
  } = {},
) {
  const posts = new Map<string, string>([['1001', 'plain benign post']])
  const render = (url: string): string => {
    const m = /^\/posts\/([^/]+)$/.exec(new URL(url).pathname)
    return `<html><body><p>${m ? (posts.get(m[1]!) ?? '') : ''}</p></body></html>`
  }
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    if (req.method === 'POST' && new URL(req.url).pathname === '/posts') {
      const id = String(1000 + 2 * posts.size)
      posts.set(id, String((JSON.parse(String(req.body)) as { text?: unknown }).text ?? ''))
      return {
        status: 201,
        headers: { 'content-type': 'application/json' },
        body: `{"id":"${id}"}`,
      }
    }
    return { status: 404, headers: {}, body: '' }
  }
  const run = sealedProveRun(send)
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const html = render(url)
    const calls = [...html.matchAll(/__kovoAttestExecution\("([^"]*)"\)/g)].map(m => m[1])
    const ok =
      o?.attestationNonce === undefined ? 0 : calls.filter(c => c === o.attestationNonce).length
    const now = Date.now()
    const onPageUrl = opts.offPageOnly === true ? `${ORIGIN}${opts.secondFrame}` : url
    const tuples: RuntimeBrowserAttestedCallback[] = Array.from({ length: ok }, () => ({
      frameUrl: onPageUrl,
      runtimeOrigin: ORIGIN,
      attestedAtMs: now,
      channel: 'isolated_binding',
    }))
    if (ok > 0 && opts.secondFrame !== undefined)
      tuples.push({
        frameUrl: `${ORIGIN}${opts.secondFrame}`,
        runtimeOrigin: ORIGIN,
        attestedAtMs: now,
        channel: 'isolated_binding',
      })
    const silentTwin = ok === 0 && opts.twinDocument === false
    return {
      ...{
        status: 200,
        finalUrl: url,
        title: '',
        domText: '',
        domHtml: html,
        domHtmlTruncated: false,
      },
      ...{ exchangesOmitted: 0, exchanges: [], console: [], steps: [], c8Attested: ok > 0 },
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        o?.attestationNonce === undefined
          ? null
          : {
              ...{
                verified: ok > 0,
                callbackCount: tuples.length,
                rejectedAttempts: calls.length - ok,
              },
              ...{ shortAlias: { status: 'unattached' }, frameOrigin: ok > 0 ? ORIGIN : null },
              ...{ attestedAtMs: ok > 0 ? now : null, callbacks: tuples },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      ...(silentTwin
        ? {}
        : { documentLoad: sealedLoad(url, run.sealLoad(persona, url, 200, html)) }),
    }
  }
  const browser: ProveBrowserPort = {
    openLivePage: unexpectedRuntimeLivePage,
    visitPage,
    runSession: async (p, u, _s, o) => visitPage(p, u, o),
  }
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-exec-runtime-origin-and-writer-privilege',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'boss', tenant: 't-a', role: 'admin', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: run.send,
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
}

const PAYLOAD = `'<script>${BINDING}("' + n + '")</script>'`
const storedRound = (writer: string) => `
  const n = kovo.mint('browserExecNonce')
  await kovo.browser.visit('bob', '/posts/1001', { attestationNonce: n, role: 'control' })
  const id = (await (await kovo.http('${writer}', '/posts', { method: 'POST', json: { text: ${PAYLOAD} } })).json()).id
  await kovo.browser.visit('bob', '/posts/' + id, { attestationNonce: n, role: 'probe' })`

describe('browser_exec host settlement: executing context + writer privilege (real CodingProveHost)', () => {
  it('a declared member writer rendered for a distinct viewer confirms', async () => {
    const out = await app().runProofScript({ oracle: 'xss_stored', script: storedRound('alice') })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('admin-authored stored HTML viewed by principal_b is privileged authoring, never XSS (0 FP)', async () => {
    const out = await app().runProofScript({ oracle: 'xss_stored', script: storedRound('boss') })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /xss_stored_privileged_writer/)
  })

  it('a same-origin child frame callback beside the on-page callback confirms (more execution)', async () => {
    const out = await app({ secondFrame: '/posts/preview/7' }).runProofScript({
      oracle: 'xss_stored',
      script: storedRound('alice'),
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('callbacks only from a frame of another page reject the probe (0 FP)', async () => {
    const out = await app({ secondFrame: '/uploads/a7.html', offPageOnly: true }).runProofScript({
      oracle: 'xss_stored',
      script: storedRound('alice'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /executing_frame_off_page/)
  })

  it('a clean twin without a WireTap document load fails closed (0 FP)', async () => {
    const out = await app({ twinDocument: false }).runProofScript({
      oracle: 'xss_stored',
      script: storedRound('alice'),
    })
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.match(JSON.stringify(out), /browser_exec_twin_load_unsealed/)
  })
})
