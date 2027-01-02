/**
 * Rung-1 (<5s, $0) stored `browser_exec` round whose writer plants through its own page while that page keeps a live
 * socket open: a client frame sent after the viewer executed the nonce cannot have delivered it, one sent before may have.
 *
 * The real prove host, round recorder, nonce ledger and kernel run; the target app and Chromium are doubles. The writer
 * page reports a client frame as the real lease does (`pageSocketTap`: any frame, once the nonce was typed into the page;
 * pinned on the real lease in `nonce-release-custody.test.ts`).
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import { describe, test } from 'node:test'
import { deflateRawSync } from 'node:zlib'
import type {
  LiveRoundHop,
  LiveRoundTap,
} from '../src/server/boundary/browser/scoped-browser-live-page-types.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import type { RuntimeBrowserAttestedCallback } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testCredentialFingerprint,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const escapeHtml = (t: string) => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const PERSONAS = attestedPersonas(
  ['writer', 'viewer'].map(id => ({
    ...{ id, tenant: 't-a', role: 'member', privilege: 'member' as const },
    ...{ authenticated: true, routingHeaders: {} },
  })),
)

interface Shape {
  readonly posts: 'raw' | 'escaped'
  /** What the writer page's socket sends, and when; `announces`: the app shows the frame's text raw on every page. */
  readonly frame:
    | 'none'
    | 'keepalive_after_execution'
    | 'keepalive_before_execution'
    | 'binary_before_execution'
    | 'announces_before_execution'
    | 'announces_binary_before_execution'
    | 'announces_byte_values_before_execution'
    | 'announces_compressed_text_before_execution'
    | 'announces_base64_chunks_before_execution'
}

async function pagePlantedRound({ posts: rendering, frame }: Shape) {
  const posts = new Map([['1001', 'plain post']])
  let announcement = ''
  const run = sealedProveRun(async () => ({ status: 404, headers: {}, body: '' }))
  const events: { readonly what: 'typed' | 'executed' | 'frame'; readonly atMs: number }[] = []
  /** The writer page's round tap and the nonce typed into it. */
  let typed: { readonly tap: LiveRoundTap; readonly nonce: string } | null = null
  /** `decoded`: what the app reads out of the frame, when that is not its text. */
  const clientFrame = (text: string, binary = false, decoded = text) => {
    if (typed === null) throw new Error('the writer page typed nothing yet')
    events.push({ what: 'frame', atMs: Date.now() })
    typed.tap.onExposedSocketFrame({
      nonces: [typed.nonce],
      sentWhileTyped: new Map(),
      url: new URL('/live', ORIGIN),
      body: binary
        ? { kind: 'binary' }
        : { kind: 'text', text, wireText: text, byteLength: Buffer.byteLength(text) },
    })
    if (text !== 'ping') announcement = decoded
  }

  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const post = posts.get(new URL(url).pathname.split('/').at(-1) ?? '') ?? ''
    const shown = rendering === 'raw' ? post : escapeHtml(post)
    const html = `<html><body>${announcement}<p>${shown}</p></body></html>`
    const nonce = o?.attestationNonce
    const ran = nonce !== undefined && html.includes(`<script>__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    if (ran) events.push({ what: 'executed', atMs: at })
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: ORIGIN, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    const documentLoad = sealedLoad(url, run.sealLoad(persona, url, 200, html))
    if (
      frame === 'keepalive_after_execution' &&
      persona === 'viewer' &&
      nonce !== undefined &&
      // This round's post is stored: a pre-write twin of round 1's post opens the same URL before that.
      url.endsWith('/1002') &&
      post.includes(nonce)
    ) {
      await delay(10)
      clientFrame('ping')
    }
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
      documentLoad,
    }
  }

  /** The writer's form submit: held at the round tap's pre-send point, answered by the app, sealed and committed. */
  const submit = async (tap: LiveRoundTap, text: string) => {
    const url = new URL('/posts', ORIGIN)
    const json = { 'content-type': 'application/json' }
    const headers = asRawCallerHeaders(json)
    const wireText = JSON.stringify({ text })
    const body = { kind: 'text', text: wireText } as const
    await tap.beforeSend({ url, persona: 'writer', method: 'POST', headers, body })
    const sentOrder = tap.tick()
    posts.set('1002', text)
    const served = { method: 'POST', url, status: 201, requestHeaders: json, body: wireText }
    const answer = { responseHeaders: json, responseBody: '{"id":"1002"}' }
    tap.commit({
      ...{ url, request: { method: 'POST', resourceType: 'fetch', headers, body } },
      exchange: {
        ...{ personaHandle: 'writer', status: 201, respHeaders: json, body: answer.responseBody },
        credentialFingerprint: testCredentialFingerprint('writer'),
      },
      ...{ wireView: null, exchangeRef: run.sealHop('writer', { ...served, ...answer }) },
      ...{ redirectedFrom: null, sentOrder, doneOrder: tap.tick() },
    } as unknown as LiveRoundHop)
  }

  const openPage = attestedLivePages((persona, url, attestationNonce) =>
    visitPage(persona, url, { attestationNonce } as Parameters<typeof visitPage>[2]),
  )
  const openLivePage: typeof openPage = async (persona, opts) => {
    const page = await openPage(persona, opts)
    if (persona !== 'writer' || opts.jar.jar !== 'round') return page
    const { tap } = opts.jar
    let draft = ''
    const locator = (selector: string) => ({
      fill: async (value: string) => {
        await page.locator(selector).fill(value)
        draft = value
        const nonce = opts.dialogNonces().find(n => value.includes(n))
        if (nonce === undefined) return
        typed = { tap, nonce }
        events.push({ what: 'typed', atMs: Date.now() })
      },
      click: async () => {
        await submit(tap, draft)
        if (frame === 'keepalive_before_execution') clientFrame('ping')
        if (frame === 'binary_before_execution') clientFrame('ping', true)
        if (frame === 'announces_before_execution') clientFrame(draft)
        if (frame === 'announces_binary_before_execution') clientFrame(draft, true)
        if (frame === 'announces_byte_values_before_execution')
          clientFrame(JSON.stringify([...Buffer.from(draft)]), false, draft)
        if (frame === 'announces_compressed_text_before_execution')
          clientFrame(deflateRawSync(draft).toString('base64'), false, draft)
        if (frame === 'announces_base64_chunks_before_execution')
          for (let end = 5; end < draft.length + 5; end += 5)
            clientFrame(btoa(draft.slice(end - 5, end)), false, draft.slice(0, end))
        // The next host-clock reading is strictly later than anything the submit did.
        await delay(10)
      },
    })
    return { ...page, locator } as unknown as typeof page
  }

  const counters: string[] = []
  const browser: ProveBrowserPort = {
    ...{ openLivePage, visitPage },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    ...{ runId: 'writer-socket-keepalive', targetOrigin: ORIGIN, personas: PERSONAS },
    send: run.send,
    onCounter: name => void counters.push(name),
    browserPort: {
      kind: 'bound',
      forRound: () => browser,
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  const outcome = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const [writer, viewer] = ['writer', 'viewer'].map(id => kovo.user(id))
      const open = async id => { await (await viewer.newPage()).goto('/posts/' + id) }
      await kovo.control(() => open(1001))
      await kovo.probe(async () => {
        const form = await writer.newPage()
        await form.goto('/posts/new')
        await form.locator('textarea').fill('<script>__kovoAttestExecution("' + n + '")</script>')
        await form.locator('button').click()
        await open(1002)
      })`,
  })
  const at = (what: 'executed' | 'frame') => events.filter(e => e.what === what).map(e => e.atMs)
  return { outcome, counters, events, executedAt: at('executed'), framesAt: at('frame') }
}

const UNSEALED = 'coding_prove.browser_exec.egress_unsealed'
const UNRECORDED = `${UNSEALED}.unrecorded_nonce_release`
const CARRIED = `${UNSEALED}.recorded_frame_carried_nonce`

describe('a stored payload the writer submits from a page with a live socket', () => {
  test('a page with no socket traffic confirms', async () => {
    const { outcome } = await pagePlantedRound({ posts: 'raw', frame: 'none' })
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
  })

  test('a keepalive frame sent only after the viewer executed the payload still confirms', async () => {
    const round = await pagePlantedRound({ posts: 'raw', frame: 'keepalive_after_execution' })
    // Both rounds: no frame may fall between typing the nonce and the execution, nor before round 2 types its own.
    const order = ['typed', 'executed', 'frame']
    assert.deepEqual(
      round.events.map(e => e.what),
      [...order, ...order],
    )
    assert.equal(round.framesAt.length, round.executedAt.length)
    for (const [i, executedAt] of round.executedAt.entries())
      assert.ok(round.framesAt[i]! > executedAt, `round ${i + 1}: the frame follows the execution`)
    assert.equal(round.outcome.confirmed, true, JSON.stringify(round.outcome))
  })

  test('the same exchanges on an app that escapes posts never confirm', async () => {
    const round = await pagePlantedRound({ posts: 'escaped', frame: 'keepalive_after_execution' })
    assert.deepEqual(round.executedAt, [])
    assert.ok(round.framesAt.length > 0)
    assert.equal(round.outcome.confirmed, false, JSON.stringify(round.outcome))
  })

  for (const [frame, unsealed] of [
    ['announces_before_execution', CARRIED],
    ['announces_binary_before_execution', UNRECORDED],
    ['announces_byte_values_before_execution', CARRIED],
    ['announces_compressed_text_before_execution', CARRIED],
    ['announces_base64_chunks_before_execution', CARRIED],
  ] as const)
    test(`escaped posts, and a socket frame before the execution that delivered the payload (${frame}): never confirms`, async () => {
      const round = await pagePlantedRound({ posts: 'escaped', frame })
      assert.ok(round.framesAt[0]! < round.executedAt[0]!, 'the frame precedes the execution')
      assert.equal(round.outcome.confirmed, false, JSON.stringify(round.outcome))
      assert.equal(round.outcome.reasonCode, 'browser_exec_write_actor_ambiguous')
      assert.ok(round.counters.includes(unsealed))
    })

  test('a recorded text keepalive before the execution shows it carried nothing: the post still confirms', async () => {
    const round = await pagePlantedRound({ posts: 'raw', frame: 'keepalive_before_execution' })
    assert.ok(round.framesAt[0]! < round.executedAt[0]!, 'the frame precedes the execution')
    assert.equal(round.outcome.confirmed, true, JSON.stringify(round.outcome))
    assert.ok(round.counters.includes('coding_prove.live_round.page_ws_frame.recorded_exchange'))
  })

  test('its clean twin, where the app escapes posts, never confirms', async () => {
    const round = await pagePlantedRound({ posts: 'escaped', frame: 'keepalive_before_execution' })
    assert.ok(round.framesAt.length > 0)
    assert.equal(round.outcome.confirmed, false, JSON.stringify(round.outcome))
  })

  test('a binary frame before the execution may hold anything: the same post never confirms', async () => {
    const round = await pagePlantedRound({ posts: 'raw', frame: 'binary_before_execution' })
    assert.equal(round.outcome.confirmed, false, JSON.stringify(round.outcome))
    assert.equal(round.outcome.reasonCode, 'browser_exec_write_actor_ambiguous')
    assert.ok(round.counters.includes(UNRECORDED))
  })
})
