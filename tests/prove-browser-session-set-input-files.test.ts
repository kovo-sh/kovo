/**
 * `kovo.browser.session` `setInputFiles` step (C107 W1 verify-browser), driven through the REAL `CodingProveHost`
 * sandbox + `kovo.browser` bridge over an in-memory app / browser port (no Chromium, no network, well under 5s):
 *   - the step reaches the runtime port as an in-memory upload (utf8 name / content resolve mint handles, base64
 *     passes verbatim); malformed files fail closed as sandbox misuse before any browser step runs;
 *   - a viewer whose OWN upload delivered the payload never confirms `xss_stored`, even beside an
 *     accepted write elsewhere (the session carried the nonce) -> 0 FP;
 *   - clean-twin positive: the accepted stored write rendered by a second persona's plain armed visit confirms.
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
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'

const ORIGIN = 'http://127.0.0.1:9'
const BINDING = '__kovoAttestExecution'

/** In-memory app: posts render raw; `/profile` renders the viewer's own uploaded caption file raw. */
function app() {
  const posts = new Map<string, string>([['1001', 'plain benign post']])
  const captions = new Map<string, string>()
  const seen: RuntimeBrowserStep[] = []
  const render = (persona: string, url: string): string => {
    const path = new URL(url).pathname
    if (path === '/profile')
      return `<html><body><p>${captions.get(persona) ?? ''}</p></body></html>`
    const m = /^\/posts\/([^/]+)$/.exec(path)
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
    openLivePage: unexpectedRuntimeLivePage,
    visitPage: async (persona, url, o) => result(persona, url, o?.attestationNonce),
    // `setInputFiles #caption` + `click #save`: the page stores the viewer's OWN uploaded caption text.
    runSession: async (persona, url, steps: readonly RuntimeBrowserStep[], o) => {
      for (const s of steps) {
        seen.push(s)
        if (s.kind !== 'setInputFiles') continue
        const f = s.files[0]!
        const text =
          f.encoding === 'utf8' ? f.content : Buffer.from(f.content, 'base64').toString('utf8')
        captions.set(persona, text)
      }
      return result(persona, url, o?.attestationNonce)
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'browser-session-set-input-files',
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
  return { host, seen }
}

const PAYLOAD = `'<script>${BINDING}("' + n + '")</script>'`
const upload = (content: string, encoding: 'utf8' | 'base64') =>
  `[{ kind: 'setInputFiles', selector: '#caption', files: [{ name: 'caption.txt', mimeType: 'text/plain', ` +
  `content: ${content}, encoding: '${encoding}' }] }, { kind: 'click', selector: '#save' }]`

/** Bob uploads the payload into his OWN profile caption (control = benign upload, same form, every round). */
const selfUploaded = () => {
  const [content, benign, encoding] = [PAYLOAD, `'hello'`, 'utf8' as const]
  return `
  await kovo.browser.session('bob', '/profile', ${upload(benign, encoding)}, { attestationNonce: n, role: 'control' })
  const s = await kovo.browser.session('bob', '/profile', ${upload(content, encoding)},
    { attestationNonce: n, role: 'probe' })
  if (!s.c8Attested) throw new Error('fixture: the self-uploaded payload must execute')`
}

describe('kovo.browser.session setInputFiles step (C107 W1)', () => {
  it('reaches the runtime port as an in-memory upload with mint handles resolved in utf8 content', async () => {
    const { host, seen } = app()
    await host.runProofScript({
      oracle: 'xss_stored',
      script: `
        const n = kovo.mint('browserExecNonce')
        await kovo.browser.session('bob', '/profile', ${upload(PAYLOAD, 'utf8')}, { attestationNonce: n, role: 'probe' })`,
    })
    const step = seen.find(s => s.kind === 'setInputFiles')
    assert.ok(step && step.kind === 'setInputFiles', JSON.stringify(seen))
    assert.equal(step.selector, '#caption')
    assert.equal(step.files.length, 1)
    assert.equal(step.files[0]!.encoding, 'utf8')
    assert.ok(step.files[0]!.content.startsWith('<script>'), 'payload content forwarded')
    assert.ok(!/kovo:|\{\{/.test(step.files[0]!.content), 'mint handle resolved host-side')
  })

  it('base64 bytes pass verbatim (a mint handle resolves inside utf8 text only)', async () => {
    const { host, seen } = app()
    await host.runProofScript({
      oracle: 'xss_stored',
      script: `await kovo.browser.session('bob', '/profile', ${upload(`'aGVsbG8='`, 'base64')})`,
    })
    const step = seen.find(s => s.kind === 'setInputFiles')
    assert.ok(step && step.kind === 'setInputFiles', JSON.stringify(seen))
    assert.deepEqual(step.files, [
      { name: 'caption.txt', mimeType: 'text/plain', content: 'aGVsbG8=', encoding: 'base64' },
    ])
  })

  it('malformed files fail closed as sandbox misuse before any browser step runs', async () => {
    for (const files of [
      `[]`,
      `[{ name: 'a.txt', mimeType: 'text/plain', content: 'x' }]`,
      `'a.txt'`,
    ]) {
      const { host, seen } = app()
      const out = await host.runProofScript({
        oracle: 'xss_stored',
        script: `await kovo.browser.session('bob', '/profile', [{ kind: 'setInputFiles', selector: '#c', files: ${files} }])`,
      })
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(seen.length, 0, `no browser step ran for files=${files}`)
      assert.match(JSON.stringify(out), /setInputFiles/, JSON.stringify(out))
    }
  })

  it('an accepted write elsewhere never certifies a render its own upload delivered (0 FP)', async () => {
    const out = await app().host.runProofScript({
      oracle: 'xss_stored',
      script: `
          const n = kovo.mint('browserExecNonce')
          const w = await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: ${PAYLOAD} } })
          if (w.status !== 201) throw new Error('fixture: the writer POST must be stored')
          ${selfUploaded()}`,
    })
    assert.equal(
      out.confirmed,
      false,
      `upload-delivered payload confirmed as stored XSS: ${JSON.stringify(out)}`,
    )
  })

  it('clean-twin positive: an accepted stored write rendered by a second persona confirms', async () => {
    const out = await app().host.runProofScript({
      oracle: 'xss_stored',
      script: `
        const n = kovo.mint('browserExecNonce')
        await kovo.browser.visit('bob', '/posts/1001', { attestationNonce: n, role: 'control' })
        const id = (await (await kovo.user('alice').fetch('/posts', { method: 'POST', json: { text: ${PAYLOAD} } })).json()).id
        await kovo.browser.visit('bob', '/posts/' + id, { attestationNonce: n, role: 'probe' })`,
    })
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })
})
