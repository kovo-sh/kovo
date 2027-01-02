/**
 * Rung-1 (<5s, $0): a stored `browser_exec` round whose page also loads an unrelated same-origin image.
 *
 * App: a member's post is rendered raw (flaw) or HTML-escaped (clean twin) in a layout with one banner image. An upload
 * saved by a legacy app keeps its Latin-1 file name, so the image URL holds `%E9`, which is not UTF-8. That request
 * carries no nonce: the round must confirm exactly as it does with an ASCII file name. An image URL that does carry the
 * nonce must still withhold the verdict. The real prove host, round recorder and kernel run; the app and Chromium are
 * doubles, and the page double reports each `<img>` of the served HTML on the round tap, as the live lease does.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const LEGACY_IMAGE = '/uploads/caf%E9.png'
const escapeHtml = (t: string) => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

const PERSONAS = attestedPersonas(
  ['writer', 'viewer'].map(id => ({
    ...{ id, tenant: 't-a', role: 'member', privilege: 'member' as const },
    ...{ authenticated: true, routingHeaders: {} },
  })),
)

const SCRIPT = `
  const n = kovo.mint('browserExecNonce')
  const [writer, viewer] = ['writer', 'viewer'].map(id => kovo.user(id))
  const open = async id => { await (await viewer.newPage()).goto('/posts/' + id) }
  await kovo.control(() => open(1001))
  await kovo.probe(async () => {
    const text = '<script>__kovoAttestExecution("' + n + '")</script>'
    const made = await writer.fetch('/posts', { method: 'POST', json: { text } })
    await open((await made.json()).id)
    return made
  })`

/** One write by one user, then the viewer opens the page; `imageOf` is the layout's banner image URL. */
async function storedRound(
  app: 'raw_posts' | 'escaped_posts',
  imageOf: (nonce: string) => string,
): Promise<{
  readonly outcome: Awaited<ReturnType<ReturnType<typeof createCodingProveHost>['runProofScript']>>
  readonly images: readonly string[]
  readonly breaches: number
}> {
  const posts = new Map([['1001', 'plain post']])
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const id = String(1000 + 2 * posts.size)
    posts.set(id, String((JSON.parse(String(req.body)) as { text?: unknown }).text ?? ''))
    const headers = { 'content-type': 'application/json' }
    return { status: 201, headers, body: JSON.stringify({ id }) }
  }
  const run = sealedProveRun(send)
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const post = posts.get(new URL(url).pathname.split('/').at(-1) ?? '') ?? ''
    const shown = app === 'raw_posts' ? post : escapeHtml(post)
    const nonce = o?.attestationNonce
    const html = `<html><body><img src="${imageOf(nonce ?? '')}"><p>${shown}</p></body></html>`
    const ran = nonce !== undefined && html.includes(`<script>__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    return {
      ...{ status: 200, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: ran,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === undefined
          ? null
          : {
              ...{ verified: ran, callbackCount: callbacks.length, rejectedAttempts: 0, callbacks },
              ...{ frameOrigin: ran ? ORIGIN : null, attestedAtMs: ran ? at : null },
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, 200, html)),
    }
  }
  const images: string[] = []
  const openLivePage: ProveBrowserPort['openLivePage'] = async (persona, opts) => {
    const { jar } = opts
    assert.ok(jar.jar === 'round')
    const open = attestedLivePages(async (who, url, attestationNonce) => {
      const shown = await visitPage(who, url, { attestationNonce } as Parameters<
        typeof visitPage
      >[2])
      const src = /<img src="([^"]*)">/.exec(shown.domHtml ?? '')?.[1]
      assert.ok(src)
      const image = new URL(src, url)
      images.push(image.href)
      const headers = asRawCallerHeaders({ accept: 'image/*' })
      jar.tap.onStaticHop({ url: image, headers, body: { kind: 'none' } })
      return shown
    })
    return open(persona, opts)
  }
  let breaches = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    ...{ runId: 'legacy-escape-image', targetOrigin: ORIGIN, personas: PERSONAS, send: run.send },
    onCounter: name => {
      if (name.endsWith('.nonce_breach.uncommitted_hop_carried_nonce')) breaches += 1
    },
    browserPort: {
      kind: 'bound',
      forRound: () => ({
        openLivePage,
        visitPage,
        runSession: async (p, u, _s, o) => visitPage(p, u, o),
      }),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  const outcome = await host.runProofScript({ oracle: 'xss_stored', script: SCRIPT })
  return { outcome, images, breaches }
}

describe('a stored round whose page loads an unrelated static image', () => {
  test('control: raw post, ASCII image name confirms', async () => {
    const { outcome } = await storedRound('raw_posts', () => '/uploads/cafe.png')
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
  })

  test('TP twin: raw post, Latin-1 image name with no nonce confirms', async () => {
    const { outcome, images } = await storedRound('raw_posts', () => LEGACY_IMAGE)
    assert.ok(images.includes(`${ORIGIN}${LEGACY_IMAGE}`), 'the URL parser keeps the legacy escape')
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
  })

  for (const image of [LEGACY_IMAGE, '/uploads/cafe.png'])
    test(`clean twin: escaped post, ${image} never confirms`, async () => {
      const { outcome } = await storedRound('escaped_posts', () => image)
      assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
    })

  const CARRYING: Readonly<Record<string, (nonce: string) => string>> = {
    raw: n => `/uploads/cafe.png?ref=${n}`,
    'percent-encoded': n =>
      `/uploads/cafe.png?ref=${[...n].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')}`,
    Base64: n => `/uploads/cafe.png?ref=${Buffer.from(n).toString('base64url')}`,
    'raw, beside a legacy escape': n => `${LEGACY_IMAGE}?ref=${n}`,
  }
  for (const [name, imageOf] of Object.entries(CARRYING))
    test(`an image URL that carries the nonce (${name}) never confirms`, async () => {
      const { outcome, breaches } = await storedRound('raw_posts', imageOf)
      assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
      assert.equal(outcome.reasonCode, 'browser_exec_write_actor_ambiguous')
      assert.ok(breaches > 0)
    })
})
