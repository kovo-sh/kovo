/**
 * Rung-1 (<5s, $0) custody of the stored `browser_exec` nonce: every hand-over of it is on the round's ledger before the
 * text leaves the host, and a stored verdict needs all of them to be the cited writer's own.
 *
 * Decoy app: a member's post is escaped, an announcement is raw. Whoever else is handed the nonce can put it in the
 * announcement, so the viewer executes it although the member's post is safe. The real prove host, page lease, broker,
 * recorder and kernel run; only the target app and Chromium are doubles.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import type { IsolatedBrowserHost } from '../src/server/boundary/browser/scoped-browser-isolated-visit.ts'
import { bindDocumentNavigation } from '../src/server/boundary/browser/browser-session-hydration.ts'
import { LiveExecAttestation } from '../src/server/boundary/browser/scoped-browser-live-attest.ts'
import { openIsolatedLivePage } from '../src/server/boundary/browser/scoped-browser-live-page.ts'
import { JarAccountCustody } from '../src/server/verify/coding-prove/prove-auth-jar-account.ts'
import {
  LiveFailureLatch,
  liveWaitForRequest,
} from '../src/server/boundary/browser/scoped-browser-live-locator.ts'
import { createSubresourcePinStore } from '../src/server/boundary/browser/passive-subresource-gate.ts'
import type { TappablePageWebSocketRoute } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import { HOP_LEASE_ONLY, type WireTapRoute } from '../src/server/boundary/browser/wire-tap.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import type {
  RuntimeBrowserAttestedCallback,
  RuntimeHttpRequest,
  RuntimeHttpResponse,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  nonceEgressHint,
  storedNonceEgressOf,
} from '../src/server/verify/coding-prove/prove-browser-exec-judged-class.ts'
import {
  mintBrowserExecNonce,
  roundBrowserCustody,
} from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import {
  kovoCrossSiteApi,
  type KovoCrossSiteDeps,
} from '../src/server/verify/coding-prove/prove-cross-site.ts'
import {
  dispatchExchange,
  dispatchPreparedExchange,
  prepareJarExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import type { NonceRecipient } from '../src/server/verify/coding-prove/prove-handle-subst.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  registerPageRequestHandle,
  resolvePageRequestReplay,
} from '../src/server/verify/coding-prove/prove-page-request-replay.ts'
import {
  openPageIoRound,
  pageIoOf,
} from '../src/server/verify/coding-prove/prove-playwright-page-io.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { PLAIN_LIVE_PAGE } from './helpers/live-page-test-fakes.ts'
import { openTestWriteSeal, unboundBrowserTraces } from './helpers/prove-browser-custody.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testCredentialFingerprint,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:9'
const escapeHtml = (t: string) => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

const PERSONAS = attestedPersonas(
  ['writer', 'viewer', 'admin'].map(id => ({
    ...{ id, tenant: 't-a', role: id === 'admin' ? 'admin' : 'member' },
    ...{ privilege: id === 'admin' ? ('admin' as const) : ('member' as const) },
    ...{ authenticated: true, routingHeaders: {} },
  })),
)

/** One stored round on the real host: `before` and `after` are script lines around the writer's post. */
async function storedRound(app: 'raw_posts' | 'escaped_posts', before: string, after = '') {
  const posts = new Map([['1001', 'plain post']])
  let announcement = ''
  const send = async (_persona: string, req: RuntimeHttpRequest): Promise<RuntimeHttpResponse> => {
    const { pathname } = new URL(req.url)
    const text = () => String((JSON.parse(String(req.body)) as { text?: unknown }).text ?? '')
    if (pathname === '/announce') {
      announcement = text()
      throw new Error('socket hang up after the request was sent')
    }
    const id = String(1000 + 2 * posts.size)
    posts.set(id, text())
    const headers = { 'content-type': 'application/json' }
    const encoded = Buffer.from(text()).toString('base64')
    return { status: 201, headers, body: JSON.stringify({ id, encoded }) }
  }
  const run = sealedProveRun(send)
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const post = posts.get(new URL(url).pathname.split('/').at(-1) ?? '') ?? ''
    const shown = app === 'raw_posts' ? post : escapeHtml(post)
    const html = `<html><body>${announcement}<p>${shown}</p></body></html>`
    const nonce = o?.attestationNonce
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
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      visitPage(persona, url, { attestationNonce } as Parameters<typeof visitPage>[2]),
    ),
    visitPage,
  }
  const counters = new Map<string, number>()
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    ...{ runId: 'nonce-release-custody', targetOrigin: ORIGIN, personas: PERSONAS, send: run.send },
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    sendWebsocket: {
      kind: 'bound',
      send: async (_persona, req) => {
        const [frame] = req.sendMessages ?? []
        announcement = String((JSON.parse(String(frame)) as { text?: unknown }).text ?? '')
        throw new Error('socket closed after the frame was sent')
      },
    },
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
      const text = '<script>__kovoAttestExecution("' + n + '")</script>'
      const [writer, viewer, admin] = ['writer', 'viewer', 'admin'].map(id => kovo.user(id))
      const post = json => writer.fetch('/posts', { method: 'POST', json })
      const open = async id => { await (await viewer.newPage()).goto('/posts/' + id) }
      await kovo.control(() => open(1001))
      await kovo.probe(async () => {
        ${before}
        const made = await post({ text })
        const { id, encoded } = await made.json()
        ${after}
        await open(id)
        return made
      })`,
  })
  return {
    outcome,
    count: (name: string) => counters.get(`coding_prove.browser_exec.${name}`) ?? 0,
  }
}

describe('a stored round on the real host', () => {
  test('one write by one user confirms, with its release settled', async () => {
    const { outcome, count } = await storedRound('raw_posts', '')
    assert.equal(outcome.confirmed, true, JSON.stringify(outcome))
    assert.ok(count('nonce_release_recorded') > 0)
    assert.ok(count('egress_sealed') > 0)
  })

  const DECOYS: Readonly<
    Record<string, readonly [before: string, reason: string, after?: string]>
  > = {
    'an admin socket that sent its frame, then failed': [
      "await kovo.ws('admin', { url: '/live', messages: [{ text }] }).catch(() => {})",
      'released_to_other_principal',
    ],
    'an anonymous socket that sent its frame, then failed': [
      "await kovo.ws('anonymous', { url: '/live', messages: [{ text }] }).catch(() => {})",
      'released_to_other_principal',
    ],
    'an admin request that was sent, then lost its answer': [
      "await admin.fetch('/announce', { method: 'POST', json: { text } }).catch(() => {})",
      'released_to_other_principal',
    ],
    'a kovo.jar() request that was sent, then lost its answer': [
      "await kovo.jar().fetch('/announce', { method: 'POST', json: { text } }).catch(() => {})",
      'released_to_other_principal',
    ],
    "the writer's own request that was sent, then lost its answer": [
      "await writer.fetch('/announce', { method: 'POST', json: { text } }).catch(() => {})",
      'unrecorded_nonce_release',
    ],
    'a Base64 echo decoded in the script and sent by the admin': [
      '',
      'released_to_other_principal',
      "await kovo.ws('admin', { url: '/live', messages: [{ text: atob(encoded) }] }).catch(() => {})",
    ],
  }
  for (const [name, [before, reason, after]] of Object.entries(DECOYS))
    test(`escaped post, ${name}: never confirms`, async () => {
      const { outcome, count } = await storedRound('escaped_posts', before, after)
      assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
      assert.equal(outcome.reasonCode, 'browser_exec_write_actor_ambiguous')
      assert.ok(count(`egress_unsealed.${reason}`) > 0, reason)
    })
})

test('a declared callback reply never carries the nonce, although the script holds no handle for it', async () => {
  const mint = `kovo.mint('oobCanary', {
    reply: new Response(encoded, { headers: { 'content-type': 'text/plain' } }),
  })`
  const { outcome } = await storedRound('raw_posts', '', mint)
  assert.equal(outcome.confirmed, false)
  assert.match(outcome.hint ?? '', /may not carry a browserExecNonce/)
})

/** An open proof round with its nonce minted, the production page custody and the production round recorder. */
function openRound(answers: readonly number[] = []) {
  const statuses = [...answers]
  const core = testProveHostCore({
    send: async () => ({
      ...{ status: statuses.shift() ?? 500, headers: {}, body: '' },
      credentialFingerprint: testCredentialFingerprint('writer'),
    }),
    ...{ runId: 'run-nonce-ledger', targetOrigin: ORIGIN, personas: PERSONAS },
  })
  const { state } = openRoundSandbox(
    ...([core, 7, 1, { args: {}, oracle: 'xss_stored' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const mint = mintBrowserExecNonce(state, 'run-nonce-ledger', Date.now())
  const custody = roundBrowserCustody(state, ORIGIN, unboundBrowserTraces(), openTestWriteSeal)
  const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
  const recipient = (persona: string): NonceRecipient => ({
    ...{ kind: 'persona', persona },
    credentialFingerprint: testCredentialFingerprint(persona),
  })
  const pages = openPageIoRound()
  const ioOf = (who: NonceRecipient) =>
    pageIoOf(
      {
        ...{ custody, mask: t => t, origin: ORIGIN, origins: [], emitCounter: () => undefined },
        uncoveredOrigins: new Set<string>(),
        secrets: { placeholders: new Map() } as unknown as KovoCrossSiteDeps['secrets'],
        gate: op => op(),
        callScript: async (fn, args) => fn(...args),
        liveEntry: (_persona, _custody, op) => op(),
      },
      pages,
      who,
    )
  /** `persona`'s page submits `body`: through the production recorder, as the WireTap hands it over. */
  const submit = async (persona: string, body: string) => {
    const url = new URL('/posts', ORIGIN)
    const headers = asRawCallerHeaders({ 'content-type': 'application/json' })
    const text = { kind: 'text', text: body } as const
    await tap.beforeSend({ url, persona, method: 'POST', headers, body: text })
    const exchange = {
      ...{ personaHandle: persona, status: 201, body: '{"id":1}' },
      respHeaders: { 'content-type': 'application/json' },
      credentialFingerprint: testCredentialFingerprint(persona),
    } as unknown as BrokerExchangeResult
    tap.commit({
      ...{ url, request: { method: 'POST', resourceType: 'fetch', headers, body: text }, exchange },
      ...{ wireView: null, exchangeRef: null, redirectedFrom: null },
      ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
    })
    return state.exchanges.at(-1)!
  }
  const egress = (write: (typeof state.exchanges)[number], executedAtMs = Date.now()) =>
    storedNonceEgressOf(
      state,
      { callback: { attestedAtMs: executedAtMs } } as unknown as BrowserAttestationRecord,
      mint,
      write,
      testCredentialFingerprint,
    )
  return { core, state, mint, custody, tap, recipient, ioOf, submit, egress }
}

const unsealed = (reason: Parameters<typeof nonceEgressHint>[0]) => ({ kind: 'unsealed', reason })

describe('releases into requests', () => {
  test("the writer's own refused draft and retry are sealed: each settled into its own exchange", async () => {
    const r = openRound([422, 201])
    const post = () =>
      dispatchExchange(r.core, r.state, 'writer', {
        ...{ method: 'POST', url: `${ORIGIN}/posts`, headers: { 'content-type': 'text/plain' } },
        body: r.mint.handle,
      })
    const [draft, write] = [await post(), await post()]
    const egress = r.egress(write)
    assert.deepEqual(egress.kind === 'sealed' && egress.releases.map(x => x.settledExchangeId), [
      draft.exchangeId,
      write.exchangeId,
    ])
  })

  test('a kovo.jar() is never the anonymous writer', async () => {
    const r = openRound([201, 201])
    const req = { method: 'POST', url: `${ORIGIN}/posts`, body: r.mint.handle }
    const write = await dispatchExchange(r.core, r.state, 'anonymous', req)
    assert.equal(r.egress(write).kind, 'sealed')
    const account = new JarAccountCustody(r.core, r.state, 'jar-1', () => new Map())
    const jar = await prepareJarExchange(r.core, r.state, r.state, 'jar-1', account, req)
    const own = await dispatchPreparedExchange(r.core, r.state, jar)
    assert.equal(own.actorPersona, write.actorPersona, 'the ledger names both anonymous')
    assert.deepEqual(r.egress(write), unsealed('released_to_other_principal'))
  })
})

describe('releases into pages', () => {
  test('a writer who fills and submits a form is sealed, and the submit settles the fill', async () => {
    const r = openRound()
    const typed = r.ioOf(r.recipient('writer')).text(r.mint.handle, 'fill value')
    assert.equal(typed, r.mint.nonce)
    const write = await r.submit('writer', JSON.stringify({ text: typed }))
    const egress = r.egress(write)
    assert.equal(egress.kind, 'sealed')
    assert.deepEqual(
      egress.kind === 'sealed' && egress.releases.map(x => [x.via, x.settledExchangeId]),
      [['page_value', write.exchangeId]],
    )
  })

  test("another user's page, url or value, unseals; one after the execution does not", async () => {
    for (const hand of ['text', 'url'] as const) {
      const r = openRound()
      const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
      const executedAtMs = Date.now()
      const io = r.ioOf(r.recipient('admin'))
      if (hand === 'text') io.text(r.mint.handle, 'fill value')
      else io.url(`/search#${r.mint.handle}`, 'page.goto(url)')
      assert.deepEqual(r.egress(write), unsealed('released_to_other_principal'))
      assert.equal(r.egress(write, executedAtMs - 1).kind, 'sealed')
    }
  })

  test('searching a page for the nonce releases nothing, and matcher text is no fillable string', async () => {
    const r = openRound()
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    const io = r.ioOf(r.recipient('viewer'))
    const matcher = io.matcher(r.mint.handle, 'getByText text')
    assert.deepEqual(matcher, { hostMatcher: r.mint.nonce })
    // @ts-expect-error a matcher never becomes page input
    const _fill: string = matcher
    io.urlMatcher(`**/${r.mint.handle}`, 'waitForURL url')
    assert.equal(r.egress(write).kind, 'sealed')
  })

  test('two labels on one credential are one principal', async () => {
    const r = openRound()
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    const alias = { ...r.recipient('writer'), persona: 'writer-again' } as NonceRecipient
    r.ioOf(alias).text(r.mint.handle, 'fill value')
    assert.equal(r.egress(write).kind, 'sealed')
  })
})

describe('page hops with no round exchange', () => {
  const headers = asRawCallerHeaders({})
  const clean = {
    ...{ url: new URL('/poll?t=1&t=2', ORIGIN), persona: 'viewer', method: 'POST', headers },
    body: { kind: 'text', text: '{"seen":true}' } as const,
    resourceType: 'fetch',
  }
  test('a clean uncommittable, unanswered or static hop never unseals', async () => {
    const r = openRound()
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    await r.tap.beforeSend(clean)
    r.tap.onUnrecorded({ ...clean, sentAtMs: Date.now() })
    r.tap.onStaticHop(clean)
    assert.equal(r.egress(write).kind, 'sealed')
  })
  const bytes = (nonce: string) => Buffer.concat([Buffer.from([0xff, 0]), Buffer.from(nonce)])
  const CARRYING = {
    'a binary upload': (r: ReturnType<typeof openRound>) => {
      const b = bytes(r.mint.nonce)
      const body = {
        kind: 'bytes',
        text: b.toString('utf8'),
        base64: b.toString('base64'),
      } as const
      return r.tap.beforeSend({ ...clean, url: new URL('/upload', ORIGIN), body })
    },
    'a repeated query key': (r: ReturnType<typeof openRound>) =>
      r.tap.beforeSend({ ...clean, url: new URL(`/a?x=1&x=${r.mint.nonce}`, ORIGIN) }),
    'an unanswered request': (r: ReturnType<typeof openRound>) =>
      r.tap.onUnrecorded({
        ...{ ...clean, sentAtMs: Date.now() },
        body: { kind: 'text', text: btoa(r.mint.nonce) },
      }),
    'a static resource': (r: ReturnType<typeof openRound>) =>
      r.tap.onStaticHop({ ...clean, url: new URL(`/p.png?${r.mint.nonce}`, ORIGIN) }),
  }
  for (const [name, hop] of Object.entries(CARRYING))
    test(`${name} carrying the nonce unseals`, async () => {
      const r = openRound()
      await hop(r)
      const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
      assert.deepEqual(r.egress(write), unsealed('uncommitted_hop_carried_nonce'))
    })
})

describe('when, and by whose page, a breach was sent', () => {
  const none = { headers: asRawCallerHeaders({}), body: { kind: 'none' } } as const
  const LOST = { persona: 'viewer', method: 'GET', resourceType: 'fetch' } as const
  /** `persona`'s page is answered a top-level document the run recorder filed as `ref`. */
  const show = (r: ReturnType<typeof openRound>, persona: string, ref: string) => {
    const url = new URL(`/posts/${ref}`, ORIGIN)
    const exchange = {
      ...{ personaHandle: persona, status: 200, body: '<p>post</p>', respHeaders: {} },
      credentialFingerprint: testCredentialFingerprint(persona),
    } as unknown as BrokerExchangeResult
    bindDocumentNavigation(exchange, { kind: 'top_level_document', method: 'GET' }, url, null)
    const tap = openPlaywrightRoundRecorder(r.core, r.state, CANONICAL_DIAL)
    tap.commit({
      ...{ url, request: { method: 'GET', resourceType: 'document', ...none }, exchange },
      ...{ wireView: null, exchangeRef: ref, redirectedFrom: null },
      ...{ sentOrder: tap.tick(), doneOrder: tap.tick() },
    })
    return tap
  }
  /** The round's egress when the viewer executed in document `judged` at `executedAtMs`. */
  const egressIn = (
    r: ReturnType<typeof openRound>,
    write: (typeof r.state.exchanges)[number],
    executedAtMs = Date.now(),
  ) =>
    storedNonceEgressOf(
      r.state,
      {
        ...{ persona: 'viewer', callback: { attestedAtMs: executedAtMs } },
        documentLoad: { hops: [{ exchangeId: 'judged' }] },
      } as unknown as BrowserAttestationRecord,
      r.mint,
      write,
      testCredentialFingerprint,
    )
  const planted = async () => {
    const r = openRound()
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    const avatar = { url: new URL(`/avatar?name=${r.mint.nonce}`, ORIGIN), ...none }
    return { r, write, avatar }
  }
  const uncommitted = unsealed('uncommitted_hop_carried_nonce')
  const binaryFrame = (nonce: string) => ({
    ...{ nonces: [nonce], inPieces: [], url: new URL('/live', ORIGIN) },
    body: { kind: 'binary' } as const,
  })

  test('an image the judged document asked for is sealed; the same image of any other page is not', async () => {
    const own = await planted()
    show(own.r, 'viewer', 'judged').onStaticHop(own.avatar)
    assert.equal(own.r.state.nonceEgress.breaches.length, 1, 'still on the ledger')
    assert.equal(egressIn(own.r, own.write).kind, 'sealed')
    for (const [persona, ref] of [
      ['viewer', 'earlier'],
      ['admin', 'judged'],
      ['admin', 'other'],
    ] as const) {
      const { r, write, avatar } = await planted()
      show(r, persona, ref).onStaticHop(avatar)
      assert.deepEqual(egressIn(r, write), uncommitted, `${persona} ${ref}`)
    }
  })

  test('only a static resource is exempt: another send of the judged page still unseals', async () => {
    const lost = await planted()
    const sentAtMs = Date.now()
    show(lost.r, 'viewer', 'judged').onUnrecorded({ ...LOST, ...lost.avatar, sentAtMs })
    assert.deepEqual(egressIn(lost.r, lost.write), uncommitted)
    const socket = await planted()
    show(socket.r, 'viewer', 'judged').onExposedSocketFrame(binaryFrame(socket.r.mint.nonce))
    assert.deepEqual(egressIn(socket.r, socket.write), unsealed('unrecorded_nonce_release'))
  })

  test('a request sent before the execution and lost after it unseals; one sent after it does not', async () => {
    const { r, write, avatar } = await planted()
    const sentAtMs = Date.now() - 1_000
    show(r, 'admin', 'other').onUnrecorded({ ...LOST, ...avatar, sentAtMs })
    assert.deepEqual(egressIn(r, write, sentAtMs), uncommitted, 'the very same millisecond counts')
    assert.equal(egressIn(r, write, sentAtMs - 1).kind, 'sealed')
  })

  test("a writer page's frame unseals up to the execution, before its write included (an autosaved draft)", async () => {
    const r = openRound()
    const tap = show(r, 'writer', 'form')
    tap.onExposedSocketFrame(binaryFrame(r.mint.nonce))
    const sentAtMs = r.state.nonceEgress.breaches[0]!.sentAtMs
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    assert.deepEqual(egressIn(r, write, sentAtMs), unsealed('unrecorded_nonce_release'))
    assert.equal(egressIn(r, write, sentAtMs - 1).kind, 'sealed', 'a keepalive after it')
  })

  test('a page the host cannot name unseals whatever the time', async () => {
    const { r, write, avatar } = await planted()
    r.tap.onStaticHop(avatar)
    assert.equal(egressIn(r, write, Date.now() - 1_000).kind, 'sealed', 'the writer page is named')
    openPlaywrightRoundRecorder(r.core, r.state, CANONICAL_DIAL).onStaticHop(avatar)
    assert.deepEqual(egressIn(r, write, Date.now() - 1_000), uncommitted)
  })
})

describe('text that is already plaintext', () => {
  /** A request the writer's page sent with the nonce in it, as a script holds it. */
  async function captured(nonce: string): Promise<unknown> {
    const request = {
      ...{ url: () => `${ORIGIN}/posts`, method: () => 'POST', resourceType: () => 'fetch' },
      headers: () => ({ 'content-type': 'application/json' }),
      postData: () => JSON.stringify({ text: nonce }),
      postDataBuffer: () => Buffer.from(JSON.stringify({ text: nonce })),
    }
    const guards = {
      ...{ scrub: (t: string) => t, latch: new LiveFailureLatch() },
      requestCustody: { kind: 'custodied', secrets: () => [] },
    } as unknown as Parameters<typeof liveWaitForRequest>[3]
    const page = { waitForRequest: async () => request } as unknown as Parameters<
      typeof liveWaitForRequest
    >[0]
    const live = await liveWaitForRequest(page, () => true, undefined, guards)
    const view = { ...live, postDataJSON: () => null }
    registerPageRequestHandle(view, live, 'round-a')
    return view
  }

  test('a captured page request replayed by another user is a release to that user', async () => {
    const r = openRound()
    const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
    const replayAs = (persona: string, request: unknown) =>
      resolvePageRequestReplay(request, undefined, {
        ...{ roundId: 'round-a', allowedOrigins: [ORIGIN] },
        uncoveredOrigins: new Set<string>(),
        release: planes => r.custody.releaseReplay(planes, r.recipient(persona)),
      })
    replayAs('admin', await captured('no nonce here'))
    assert.equal(r.egress(write).kind, 'sealed')
    replayAs('admin', await captured(r.mint.nonce))
    assert.deepEqual(r.egress(write), unsealed('released_to_other_principal'))
  })

  test('a cross-site route serving the nonce unseals, Base64 included', async () => {
    for (const spell of [(h: string, _n: string) => h, (_h: string, n: string) => btoa(n)]) {
      const r = openRound()
      const write = await r.submit('writer', JSON.stringify({ text: r.mint.nonce }))
      const xs = kovoCrossSiteApi({
        ...{ gate: (op: () => unknown) => op(), callScript: () => undefined, custody: r.custody },
        port: { kind: 'unavailable', reason: 'test_no_cross_site' },
        secrets: { placeholders: new Map() },
      } as unknown as KovoCrossSiteDeps)
      const body = `<script>post("${spell(r.mint.handle, r.mint.nonce)}")</script>`
      await assert.rejects(async () => xs({ '/': body }), /cross_site_unavailable/)
      assert.deepEqual(r.egress(write), unsealed('cross_site_route_carried_nonce'))
    }
  })
})

describe('the lease taint ledger', () => {
  const NONCE = 'leaseTaintNonce-0123456789_abcdef'
  const lease = () =>
    new LiveExecAttestation({
      nonces: () => [NONCE],
      helpers: {
        createHostExecutionAttestor: () => assert.fail('never armed'),
      },
      scrub: t => t,
      signal: new AbortController().signal,
      sealDeadlineMs: 1_000,
    })
  test('a nonce typed one key at a time is whole on the lease', () => {
    const typed = lease()
    for (const key of NONCE.slice(0, -1)) typed.noteValue(key, 'keyboard.press')
    typed.noteValue('Shift', 'keyboard.press')
    assert.deepEqual(typed.exposedNonces(), [])
    typed.noteValue(NONCE.at(-1)!, 'press')
    assert.deepEqual(typed.exposedNonces(), [NONCE])
  })
  test('an encoded fragment taints; ordinary typing, a cut percent included, does not', () => {
    const url = lease()
    url.noteUrl(
      new URL(`${ORIGIN}/#${[...NONCE].map(c => `%${c.charCodeAt(0).toString(16)}`).join('')}`),
    )
    assert.deepEqual(url.exposedNonces(), [NONCE])
    const plain = lease()
    for (const value of ['50%', 'ffab@example.test', 'a+b']) plain.noteValue(value, 'fill')
    plain.noteUrl(new URL(`${ORIGIN}/items?q=50%25`))
    assert.deepEqual(plain.exposedNonces(), [])
  })
})

describe('a live lease on the wire', () => {
  /** Held answers of `/held.png`: each entry answers one request. */
  const held: (() => void)[] = []
  const server = createServer((req, res) => {
    if (req.url?.startsWith('/held.png')) {
      held.push(() => void res.writeHead(200, { 'content-type': 'image/png' }).end())
      return void server.emit('held')
    }
    res.writeHead(200, { 'content-type': 'text/html' }).end('<html><body>app</body></html>')
  })
  let origin = ''
  before(async () => {
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  after(() => {
    server.closeAllConnections()
    server.close()
  })

  /** The Chromium edge: it issues requests into the installed route and opens sockets on the installed relay. */
  function chromium() {
    let onRoute: ((route: WireTapRoute) => unknown) | null = null
    let onSocket: ((route: unknown) => unknown) | null = null
    const frame = { parentFrame: () => null }
    const request = async (url: string, resourceType: string) => {
      const req = {
        ...{ url: () => url, method: () => 'GET', headers: () => ({}), postData: () => null },
        ...{ postDataBuffer: () => null, resourceType: () => resourceType, frame: () => frame },
        ...{ isNavigationRequest: () => resourceType === 'document', redirectedFrom: () => null },
      }
      const route = {
        request: () => req,
        abort: async () => undefined,
        fulfill: async () => undefined,
      }
      await onRoute!(route as unknown as WireTapRoute)
      return null
    }
    /** Opens a page socket; the returned function sends one client frame. */
    const socket = async (url: string) => {
      const sent: (string | Buffer)[] = []
      let fromPage: ((m: string | Buffer) => unknown) | null = null
      const side = { url: () => url, onClose: () => undefined, close: async () => undefined }
      const peer = {
        ...side,
        send: (m: string | Buffer) => void sent.push(m),
        onMessage: () => undefined,
      }
      const page = {
        ...{ ...side, protocols: () => [], send: () => undefined, connectToServer: () => peer },
        onMessage: (h: (m: string | Buffer) => unknown) => void (fromPage = h),
      }
      await onSocket!(page as unknown as TappablePageWebSocketRoute)
      return { sent, frame: async (m: string | Buffer) => void (await fromPage!(m)) }
    }
    const nothing = async () => undefined
    const page = {
      ...{ goto: (url: string) => request(url, 'document'), on: () => undefined },
      ...{ locator: () => undefined, route: nothing, waitForEvent: nothing, close: nothing },
      ...{ keyboard: { press: nothing }, mainFrame: () => frame },
    }
    const context: Record<string, unknown> = {
      ...{ on: () => undefined, clearCookies: nothing, addCookies: nothing, close: nothing },
      ...{ addInitScript: nothing, exposeBinding: nothing, newPage: async () => page },
      routeWebSocket: async (_url: unknown, h: (route: unknown) => unknown) => void (onSocket = h),
      route: async (_url: string, h: (route: WireTapRoute) => unknown) => void (onRoute = h),
    }
    Object.assign(page, { context: () => context })
    return { context, request, socket }
  }

  async function onLease(
    run: (l: {
      readonly breaches: string[]
      /** The page's socket frames on the round ledger. */
      readonly frames: ReturnType<typeof openRound>['state']['exchanges']
      readonly press: (text: string) => Promise<void>
      readonly browser: ReturnType<typeof chromium>
      readonly nonce: string
    }) => Promise<void>,
  ): Promise<void> {
    const r = openRound()
    const broker = new SealedRunBroker({})
    const browser = chromium()
    const grant = makeLabGrant(origin, { tier: 3 }) as unknown as Grant
    const host = {
      ...{ broker, options: {}, assetScopeFor: () => undefined },
      helpers: {
        hasDestructiveInput: () => false,
        createHostExecutionAttestor: () => ({
          attachToPage: async () => ({ kind: 'failed', detail: 'no binding in this double' }),
        }),
      },
      subresourcePins: createSubresourcePinStore(),
      createVisitLoopbackProxy: async () => ({
        proxyConfig: { server: ORIGIN, username: 'u', password: 'p' },
        close: async () => undefined,
      }),
      newContext: async () => browser.context,
    } as unknown as IsolatedBrowserHost
    const tap = { ...r.tap, assignment: { kind: 'bound', assignmentId: 'a1' } as const }
    try {
      const session = await openIsolatedLivePage(
        host,
        {
          ...{ persona: null, runId: 'run-nonce-ledger', universe: CANONICAL_LOGIN },
          ...{ quiesceOf: HOP_LEASE_ONLY, requestGuard: UNGUARDED_REQUESTS },
          ...{ dialogNonces: () => [r.mint.nonce], onExchange: () => 'run-ex', scrub: t => t },
          ...{ entry: { kind: 'navigate' }, jar: { jar: 'round', tap }, ...PLAIN_LIVE_PAGE },
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      await session.page.goto(`${origin}/`)
      await run({
        browser,
        nonce: r.mint.nonce,
        press: async text => {
          for (const key of text) await session.page.keyboardPress(key)
        },
        get breaches() {
          return r.state.nonceEgress.breaches.map(b => b.reason)
        },
        get frames() {
          return r.state.exchanges.filter(e => e.method === 'WS')
        },
      })
      await session.page.close()
    } finally {
      await broker.closeTransport()
    }
  }

  test('a client frame counts only once the nonce was typed, however the frame is encoded', () =>
    onLease(async lease => {
      const socket = await lease.browser.socket(`${origin.replace('http', 'ws')}/live`)
      await lease.press('hello')
      await socket.frame('heartbeat')
      assert.deepEqual(lease.breaches, [])
      await lease.press(lease.nonce)
      assert.deepEqual(lease.breaches, [], 'typing alone sends nothing')
      const compressed = Buffer.from('compressed bytes')
      await socket.frame(compressed)
      assert.deepEqual(socket.sent, ['heartbeat', compressed], 'every frame is relayed')
      assert.deepEqual(lease.breaches, ['unrecorded_nonce_release'])
    }))

  test('a text frame is recorded as sent: it counts only when it carries the nonce, whole or in pieces', () =>
    onLease(async lease => {
      const socket = await lease.browser.socket(`${origin.replace('http', 'ws')}/live?token=q`)
      await lease.press(lease.nonce)
      await socket.frame('heartbeat')
      assert.deepEqual(lease.breaches, [])
      const [recorded] = lease.frames
      assert.deepEqual(
        [recorded?.method, recorded?.pathAndQuery, recorded?.requestBody, recorded?.status],
        ['WS', '/live', 'heartbeat', 101],
      )
      for (const key of lease.nonce.slice(0, -1)) await socket.frame(JSON.stringify({ ins: key }))
      assert.deepEqual(lease.breaches, [], 'one character is still missing')
      await socket.frame(JSON.stringify({ ins: lease.nonce.at(-1) }))
      assert.deepEqual(lease.breaches, ['recorded_frame_carried_nonce'])
    }))

  for (const [name, pieceOf] of [
    ['text', key => key],
    ['binary, the last one text', (key, last) => (last ? key : Buffer.from(key))],
  ] as const satisfies readonly (readonly [
    string,
    (key: string, last: boolean) => string | Buffer,
  ])[])
    test(`one frame per key while the nonce is still being typed delivers it all the same (${name})`, () =>
      onLease(async lease => {
        const socket = await lease.browser.socket(`${origin.replace('http', 'ws')}/live`)
        for (const [i, key] of [...lease.nonce].entries()) {
          assert.deepEqual(lease.breaches, [], 'not whole yet')
          await lease.press(key)
          await socket.frame(pieceOf(key, i === lease.nonce.length - 1))
        }
        assert.deepEqual(lease.breaches, ['recorded_frame_carried_nonce'])
      }))

  test('frames that hold no typed character, sent before and between the keys, are no breach', () =>
    onLease(async lease => {
      const socket = await lease.browser.socket(`${origin.replace('http', 'ws')}/live`)
      // Whatever a page sent before the first key cannot hold the nonce, even where its characters happen to spell it.
      await socket.frame([...lease.nonce].join(' '))
      for (const key of lease.nonce) {
        await lease.press(key)
        await socket.frame('{}')
      }
      assert.deepEqual(lease.breaches, [])
      assert.equal(lease.frames.length, 1, 'recorded once the nonce was whole')
    }))

  test('a text frame that holds the whole nonce, encoded or not, is a second way it reached the app', () =>
    onLease(async lease => {
      const socket = await lease.browser.socket(`${origin.replace('http', 'ws')}/live`)
      await lease.press(lease.nonce)
      await socket.frame(JSON.stringify({ token: btoa(lease.nonce) }))
      assert.deepEqual(lease.breaches, ['recorded_frame_carried_nonce'])
    }))

  test('a static resource counts only when its request carries the nonce', () =>
    onLease(async lease => {
      await lease.browser.request(`${origin}/logo.png`, 'image')
      assert.deepEqual(lease.breaches, [])
      await lease.browser.request(`${origin}/logo.png?ref=${btoa(lease.nonce)}`, 'image')
      assert.deepEqual(lease.breaches, ['uncommitted_hop_carried_nonce'])
    }))

  test('a static resource is on the ledger before its answer lands, so its send time is no later than the send', () =>
    onLease(async lease => {
      const reached = once(server, 'held')
      const loaded = lease.browser.request(`${origin}/held.png?ref=${lease.nonce}`, 'image')
      await reached
      assert.deepEqual(lease.breaches, ['uncommitted_hop_carried_nonce'])
      held.pop()!()
      await loaded
      assert.equal(lease.breaches.length, 1)
    }))
})
