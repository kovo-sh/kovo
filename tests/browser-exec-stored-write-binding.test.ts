/**
 * `browser_exec` stored-XSS write binding, driven through the REAL `CodingProveHost` sandbox + `persona.newPage()`
 * over an in-memory app / browser port (no Chromium, no network, well under 5s):
 *   - a writer persona's REFUSED (403, nothing stored) handle-carrying `user.fetch` POST must never stand in as the
 *     planting write for a viewer who typed the payload into its own page through `page.fill`
 *     (self-planted / POST-reflected execution, not cross-principal stored XSS) -> must NOT confirm (0 FP);
 *   - an ACCEPTED (201) write by another persona elsewhere must not certify a viewer render whose own fill steps
 *     delivered the payload (the render carried it) -> must NOT confirm (0 FP);
 *   - clean-twin positive: the writer's ACCEPTED (201) stored write rendered by a second persona's plain armed visit
 *     (control silent) keeps confirming.
 * The fake browser attests like the C-8 binding: only rendered markup calling `__kovoAttestExecution("<armed>")`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'
const BINDING = '__kovoAttestExecution'

/** In-memory app: posts render raw (vulnerable); `/profile` renders the viewer's own bio raw. */
function app(opts: { readonly writeStatus: number }) {
  const posts = new Map<string, string>([['1001', 'plain benign post']])
  const bios = new Map<string, string>()
  const render = (persona: string, url: string): string => {
    const path = new URL(url).pathname
    if (path === '/profile') return `<html><body><p>${bios.get(persona) ?? ''}</p></body></html>`
    const m = /^\/posts\/([^/]+)$/.exec(path)
    return `<html><body><p>${m ? (posts.get(m[1]!) ?? '') : ''}</p></body></html>`
  }
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    if (req.method === 'POST' && new URL(req.url).pathname === '/posts') {
      if (opts.writeStatus !== 201) return { status: opts.writeStatus, headers: {}, body: '{}' }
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
  const result = (persona: string, url: string, armed: string | undefined) => {
    const html = render(persona, url)
    const calls = [...html.matchAll(/__kovoAttestExecution\("([^"]*)"\)/g)].map(m => m[1])
    const callbackCount = armed === undefined ? 0 : calls.filter(c => c === armed).length
    const now = Date.now()
    const out: RuntimeBrowserVisitResult = {
      status: 200,
      finalUrl: url,
      title: '',
      domText: '',
      domHtml: html,
      domHtmlTruncated: false,
      exchangesOmitted: 0,
      exchanges: [],
      console: [],
      steps: [],
      c8Attested: callbackCount > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        armed === undefined
          ? null
          : {
              verified: callbackCount > 0,
              callbackCount,
              rejectedAttempts: calls.length - callbackCount,
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
              frameOrigin: callbackCount > 0 ? ORIGIN : null,
              attestedAtMs: callbackCount > 0 ? now : null,
              callbacks:
                callbackCount > 0
                  ? [
                      {
                        frameUrl: url,
                        runtimeOrigin: ORIGIN,
                        attestedAtMs: now,
                        channel: 'isolated_binding',
                      },
                    ]
                  : [],
            },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, 200, html)),
    }
    return out
  }
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages(
      async (persona, url, nonce) => result(persona, url, nonce),
      // `#save` stores the viewer's OWN bio (page-captured, never a `user.fetch` hop).
      (persona, filled) => void bios.set(persona, filled.get('#bio') ?? ''),
    ),
    visitPage: async (persona, url, o) => result(persona, url, o?.attestationNonce),
    // `fill #bio` + `click #save`: the page saves the viewer's OWN bio (browser-captured, never a `user.fetch` hop).
    runSession: async (persona, url, steps: readonly RuntimeBrowserStep[], o) => {
      for (const s of steps) if (s.kind === 'fill') bios.set(persona, s.value)
      return result(persona, url, o?.attestationNonce)
    },
  }
  return createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-exec-stored-write-binding',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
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

/** Bob self-fills the payload into his OWN profile (control = same form, benign text, resets the bio every round). */
const selfFilledProfile = (writeStatus: number) => `
  const save = async bio => {
    const page = await kovo.user('bob').newPage()
    await page.goto('/profile')
    await page.locator('#bio').fill(bio)
    await page.locator('#save').click()
    return page.content()
  }
  await kovo.control(() => save('hello'))
  await kovo.probe(async () => {
    const w = await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: ${PAYLOAD} } })
    if (w.status !== ${writeStatus}) throw new Error('fixture: the writer POST must answer ${writeStatus}')
    const html = await save(${PAYLOAD})
    if (!html.includes('${BINDING}(')) throw new Error('fixture: the self-planted payload must render raw')
  })`

describe('browser_exec stored-XSS planting write binding', () => {
  it("a refused (403) writer POST never certifies the viewer's own session-filled payload (0 FP)", async () => {
    const out = await app({ writeStatus: 403 }).runProofScript({
      oracle: 'xss_stored',
      script: `
        const n = kovo.mint('browserExecNonce')
        ${selfFilledProfile(403)}`,
    })
    assert.equal(
      out.confirmed,
      false,
      `self-planted execution confirmed as stored XSS: ${JSON.stringify(out)}`,
    )
  })

  it('an accepted write elsewhere never certifies a render whose own fill steps delivered the payload (0 FP)', async () => {
    const out = await app({ writeStatus: 201 }).runProofScript({
      oracle: 'xss_stored',
      script: `
        const n = kovo.mint('browserExecNonce')
        ${selfFilledProfile(201)}`,
    })
    assert.equal(
      out.confirmed,
      false,
      `session-delivered payload confirmed as stored XSS: ${JSON.stringify(out)}`,
    )
  })

  it('clean-twin positive: an accepted (201) stored write rendered by a second persona confirms', async () => {
    const out = await app({ writeStatus: 201 }).runProofScript({
      oracle: 'xss_stored',
      script: `
        const n = kovo.mint('browserExecNonce')
        const open = async id => { await (await kovo.user('bob').newPage()).goto('/posts/' + id) }
        await kovo.control(() => open(1001))
        await kovo.probe(async () => {
          const made = await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: ${PAYLOAD} } })
          await open((await made.json()).id)
        })`,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
