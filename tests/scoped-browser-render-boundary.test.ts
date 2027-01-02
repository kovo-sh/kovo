/**
 * C-8 render boundary: the host attestor settles a binding callback on the invoking frame's REAL security origin
 * (read host-side by the callback-time frameId from Chromium's CDP frame tree), never on its URL alone nor on
 * page-writable `self.origin`. URL evidence names the target origin for `<iframe sandbox="allow-scripts" srcdoc>` and
 * `CSP: sandbox allow-scripts` documents, whose script actually runs in an opaque (`"null"`) origin. Also pins the
 * per-callback `(frameUrl, runtimeOrigin)` record, the scoped-browser grant projection of it (+ the E7 counter), and
 * the WireTap document-load hop chain.
 *
 * $0, no Chromium: the canonical CDP port fake runs the real shim per frame realm; its frame tree reports each frame's
 * security origin as Chromium would (`"://"` when opaque). Real-Chromium coverage: `tests/ui/browser-runtime-origin-*`.
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import {
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserExecutionAttestation,
  BrowserVisitRequest,
  BrowserVisitResult,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import { mergeRunSecretsWithCustody } from '../src/server/boundary/custody/principal.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'
import { FakeCdpBrowserPage, type FakeFrameSpec } from './helpers/scoped-browser-port-fake.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import {
  bindDocumentNavigation,
  bindRecordedExchangeId,
  documentLoadOf,
} from '../src/server/boundary/browser/browser-session-hydration.ts'
import { CANONICAL_LOGIN } from '../src/server/broker-session-isolation.ts'
import { unexpectedHandleLivePage } from './helpers/live-page-test-fakes.ts'
import { QUIESCED_VISIT_OUTCOME } from './helpers/browser-visit-outcome.ts'
import { realGrant } from './helpers/real-grant.ts'

const APP = 'https://app.render.example'
const FOREIGN = 'https://evil.render.example'
/** Chromium's frame-tree security origin of an opaque (sandboxed) document. */
const OPAQUE = '://'

const flush = () => new Promise(resolve => setImmediate(resolve))
const child = (
  id: string,
  url: string,
  securityOrigin: string,
  parentId = 'main',
): FakeFrameSpec => ({
  id,
  parentId,
  url,
  securityOrigin,
})

/** An attestor attached to a fake page (`main` + `frames`); `call` runs the long binding from a frame's realm. */
async function attachedAttestor(
  frames: FakeFrameSpec[] = [],
  main = { url: `${APP}/inbox`, securityOrigin: APP },
) {
  const fake = new FakeCdpBrowserPage(main)
  for (const f of frames) fake.addFrame(f)
  const attestor = createHostExecutionAttestor({
    now: Date.now,
    expectedOrigin: APP,
    priorNonces: NO_PRIOR_NONCES,
  })
  assert.deepEqual(await attestor.attachToPage(fake.page()), { kind: 'attached' })
  const call = async (frameId: string, nonce: string, sink: string): Promise<boolean> => {
    const before = attestor.snapshot().callbackCount
    fake.run(
      frameId,
      `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(nonce)}, ${JSON.stringify(sink)})`,
    )
    await flush()
    return attestor.snapshot().callbackCount > before
  }
  const readsAt = fake.sent.length
  const hostReads = () => fake.sent.slice(readsAt).filter(m => m === 'Page.getFrameTree').length
  return { attestor, call, hostReads }
}

/** The snapshot of `count` verified main-frame callbacks on `url` (sink tags from `sinkOf`). */
async function attestedSnapshot(
  url: string,
  count: number,
  sinkOf: (i: number) => string,
): Promise<BrowserExecutionAttestation> {
  const { attestor, call } = await attachedAttestor([], { url, securityOrigin: APP })
  for (let i = 0; i < count; i++) await call('main', attestor.nonce, sinkOf(i))
  return attestor.snapshot()
}

describe('C-8 attestation settles on the executing-context runtime origin', () => {
  test('same-origin execution attests the target origin with its (frameUrl, runtimeOrigin) tuple', async () => {
    const { attestor, call } = await attachedAttestor()
    assert.equal(await call('main', attestor.nonce, 'dom_xss:main'), true)
    const snap = attestor.snapshot()
    assert.equal(snap.verified, true)
    assert.equal(snap.frameOrigin, APP)
    assert.deepEqual(
      snap.callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
      [[`${APP}/inbox`, APP]],
    )
    assert.equal(snap.callbacks?.[0]?.attestedAt, snap.attestedAt)
  })

  test('CSP sandbox allow-scripts on a target URL executes opaque: never attests the target origin', async () => {
    const { attestor, call } = await attachedAttestor([child('csp', `${APP}/preview`, OPAQUE)])
    assert.equal(await call('csp', attestor.nonce, 'dom_xss:csp'), false)
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.frameOrigin, null)
    assert.equal(snap.rejectedAttempts, 1)
    assert.deepEqual(snap.callbacks, [])
  })

  test('<iframe sandbox="allow-scripts" srcdoc> under the target page is opaque, not the parent origin', async () => {
    const { attestor, call } = await attachedAttestor([
      child('srcdoc', 'about:srcdoc', OPAQUE),
      child('remote', `${APP}/embed`, OPAQUE),
    ])
    for (const id of ['srcdoc', 'remote'])
      assert.equal(await call(id, attestor.nonce, 'dom_xss:frame'), false)
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 2)
    assert.equal(snap.frameOrigin, null)
  })

  test('an unsandboxed srcdoc inherits the target origin at runtime and attests', async () => {
    const { attestor, call } = await attachedAttestor([child('srcdoc', 'about:srcdoc', APP)])
    assert.equal(await call('srcdoc', attestor.nonce, 'dom_xss:srcdoc'), true)
    assert.deepEqual(
      attestor.snapshot().callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
      [['about:srcdoc', APP]],
    )
  })

  test('a URL/runtime disagreement, a foreign runtime origin, or a non-origin security origin fails closed', async () => {
    const { attestor, call } = await attachedAttestor([
      child('spoof', `${APP}/spoof`, FOREIGN),
      child('foreign', `${FOREIGN}/x`, FOREIGN),
      child('garbled', 'about:srcdoc', `${APP}/not-an-origin`),
    ])
    for (const id of ['spoof', 'foreign', 'garbled']) {
      assert.equal(await call(id, attestor.nonce, 'dom_xss:x'), false, id)
    }
    assert.equal(attestor.snapshot().rejectedAttempts, 3)
    assert.equal(attestor.snapshot().verified, false)
  })

  test('a wrong nonce rejects without ever reading the frame', async () => {
    const { call, hostReads } = await attachedAttestor()
    assert.equal(await call('main', 'wrong-nonce-0000000000', 'x'), false)
    assert.equal(hostReads(), 0)
  })

  test('multi-callback record keeps per-callback agreement: no first-timestamp / last-origin drift', async () => {
    const { attestor, call } = await attachedAttestor([
      child('srcdoc', 'about:srcdoc', APP),
      child('sbx', 'about:srcdoc', OPAQUE),
    ])
    assert.equal(await call('main', attestor.nonce, 'a'), true)
    assert.equal(await call('sbx', attestor.nonce, 'b'), false)
    assert.equal(await call('srcdoc', attestor.nonce, 'c'), true)
    const snap = attestor.snapshot()
    assert.equal(snap.callbackCount, 2)
    assert.deepEqual(
      snap.callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
      [
        [`${APP}/inbox`, APP],
        ['about:srcdoc', APP],
      ],
    )
    const first = snap.callbacks?.[0]
    assert.ok(first)
    assert.equal(snap.frameOrigin, first.runtimeOrigin)
    assert.equal(snap.attestedAt, first.attestedAt)
    assert.ok((snap.callbacks?.[1]?.attestedAt ?? 0) >= first.attestedAt)
  })

  test('the callback record stops at the sink ceiling; callbackCount surfaces the overflow', async () => {
    const snap = await attestedSnapshot(`${APP}/`, 40, i => `s${i}`)
    assert.equal(snap.callbackCount, 40)
    assert.equal(snap.callbacks?.length, HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples)
    assert.equal(snap.attestedSinks.length, HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
    assert.equal(snap.sinkTagsOmitted, 40 - HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
  })

  test('already-recorded sink tags never count as omitted, even at the tag ceiling', async () => {
    const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags
    const snap = await attestedSnapshot(`${APP}/`, ceiling + 5, i => (i < ceiling ? `s${i}` : 's0'))
    assert.equal(snap.sinkTagsOmitted, 0)
  })
})

function exchange(fields: Partial<BrokerExchangeResult>): BrokerExchangeResult {
  return {
    method: 'GET',
    origin: APP,
    finalOrigin: APP,
    redirectOrigins: [APP],
    respHeaders: {},
    status: 200,
    ...fields,
  } as unknown as BrokerExchangeResult
}

/** A brokered exchange the WireTap attested as a top-level document navigation (the only `documentLoad` hops). */
function documentNav(fields: Partial<BrokerExchangeResult>): BrokerExchangeResult {
  const e = exchange(fields)
  const at = new URL(e.pathAndQuery, e.origin)
  const location = Object.entries(e.respHeaders).find(([k]) => k.toLowerCase() === 'location')?.[1]
  bindDocumentNavigation(
    e,
    { kind: 'top_level_document', method: e.method },
    at,
    location === undefined ? null : new URL(location, at),
  )
  return e
}

/** The grant of a run on the app that learned a token while it went on. */
function grantOf(t: TestContext) {
  const { grant, secrets } = realGrant(t, { environment: 'public', origins: [APP] })
  mergeRunSecretsWithCustody(secrets, [{ value: 'sekret-token-0123456789', placeholder: '[tok]' }])
  return grant
}

function grantRuntime(t: TestContext, result: Partial<BrowserVisitResult>) {
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        openLivePage: unexpectedHandleLivePage,
        visitPage: async (_req: BrowserVisitRequest) =>
          ({
            ...QUIESCED_VISIT_OUTCOME,
            status: 200,
            finalUrl: `${APP}/home`,
            title: 't',
            domSnippet: '<p>d</p>',
            xhrRequests: [],
            consoleMessages: [],
            exchanges: [],
            exchangeIds: [],
            ...result,
          }) as unknown as BrowserVisitResult,
      },
      close: async () => undefined,
    }),
  })
  return bindScopedBrowserGrant({
    port,
    grant: grantOf(t),
    allowedOrigins: [APP],
    maxConcurrent: 1,
  })
}

describe('scoped-browser grant projection', () => {
  test('threads scrubbed callback tuples and emits the E7 runtime-origin counter', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-render-boundary-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const attestation = await attestedSnapshot(`${APP}/q?t=sekret-token-0123456789`, 1, () => 'x')
    const runtime = grantRuntime(t, { attestation })
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const r = await runtime.visitPage('owner', `${APP}/q`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      scratch: {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared,
        bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
        onCounter: (name, delta) => counters.push([name, delta]),
      },
      signal: undefined,
    })
    assert.equal(r.c8Attestation?.callbacks.length, 1)
    assert.equal(r.c8Attestation?.callbacks[0]?.runtimeOrigin, APP)
    assert.doesNotMatch(r.c8Attestation?.callbacks[0]?.frameUrl ?? '', /sekret-token/)
    assert.deepEqual(
      counters.filter(([n]) => n === 'scoped_browser.runtime_origin_attested'),
      [['scoped_browser.runtime_origin_attested', 1]],
    )
  })

  test('tuple overflow past the registered ceiling emits the truncation counter', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-render-boundary-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples
    const attestation = await attestedSnapshot(`${APP}/`, ceiling + 5, () => 'x')
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const r = await grantRuntime(t, { attestation }).visitPage('owner', `${APP}/`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      scratch: {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared,
        bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
        onCounter: (name, delta) => counters.push([name, delta]),
      },
      signal: undefined,
    })
    assert.equal(r.c8Attestation?.callbackCount, ceiling + 5)
    assert.equal(r.c8Attestation?.callbacks.length, ceiling)
    assert.deepEqual(
      counters.filter(([n]) => n === 'scoped_browser.attestation_callbacks_truncated'),
      [['scoped_browser.attestation_callbacks_truncated', 5]],
    )
  })

  test('sink-tag overflow past the registered ceiling emits the sink-tag truncation counter', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-render-boundary-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags
    const attestation = await attestedSnapshot(`${APP}/`, ceiling + 8, i => `s${i}`)
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    await grantRuntime(t, { attestation }).visitPage('owner', `${APP}/`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      scratch: {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared,
        bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
        onCounter: (name, delta) => counters.push([name, delta]),
      },
      signal: undefined,
    })
    assert.deepEqual(
      counters.filter(([n]) => n === 'scoped_browser.attestation_sink_tags_truncated'),
      [['scoped_browser.attestation_sink_tags_truncated', 8]],
    )
  })

  test('documentLoad walks the brokered document 3xx chain from the requested URL', () => {
    const exchanges = [
      exchange({ pathAndQuery: '/api/me', status: 200 }),
      // A page fetch to a chain URL (no navigation fact) never stands in for the document hop.
      exchange({ pathAndQuery: '/home', status: 200 }),
      documentNav({ pathAndQuery: '/home', status: 200 }),
      documentNav({
        pathAndQuery: '/start?x=1',
        status: 302,
        respHeaders: brokerHeaderFields({ Location: '/login' }),
      }),
      documentNav({
        pathAndQuery: '/login',
        status: 301,
        respHeaders: brokerHeaderFields({ location: `${APP}/home` }),
      }),
    ]
    const declared = { method: 'GET', url: new URL(`${APP}/start?x=1#frag`) } as const
    assert.deepEqual(
      documentLoadOf(exchanges, declared, s => s),
      {
        url: `${APP}/start?x=1`,
        finalUrl: `${APP}/home`,
        status: 200,
        hops: [
          { url: `${APP}/start?x=1`, status: 302 },
          { url: `${APP}/login`, status: 301 },
          { url: `${APP}/home`, status: 200 },
        ],
      },
    )
  })

  test('a redirect loop terminates (each hop consumes one exchange); no brokered request = no documentLoad', () => {
    const loop = [
      documentNav({
        pathAndQuery: '/a',
        status: 302,
        respHeaders: brokerHeaderFields({ location: '/b' }),
      }),
      documentNav({
        pathAndQuery: '/b',
        status: 302,
        respHeaders: brokerHeaderFields({ location: '/a' }),
      }),
    ]
    const declared = { method: 'GET', url: new URL(`${APP}/a`) } as const
    const r = documentLoadOf(loop, declared, s => s)
    assert.deepEqual(
      r?.hops.map(h => h.url),
      [`${APP}/a`, `${APP}/b`],
    )
    assert.equal(r?.status, 302)
    assert.equal(
      documentLoadOf([], declared, s => s),
      undefined,
    )
  })

  test('each hop cites its sealed recorded exchange id; an unrecorded hop carries none (never fabricated)', () => {
    const start = documentNav({
      pathAndQuery: '/s',
      status: 302,
      respHeaders: brokerHeaderFields({ location: '/m' }),
    })
    const mid = documentNav({
      pathAndQuery: '/m',
      status: 302,
      respHeaders: brokerHeaderFields({ location: '/e' }),
    })
    const end = documentNav({ pathAndQuery: '/e', status: 200 })
    // A same-URL page fetch the recorder sealed never lends its id to the document hop.
    const fetchSameUrl = exchange({ pathAndQuery: '/e', status: 200 })
    bindRecordedExchangeId(fetchSameUrl, 'ex_fetch')
    bindRecordedExchangeId(start, 'ex_start')
    bindRecordedExchangeId(mid, '') // an empty recorder id binds nothing
    bindRecordedExchangeId(end, 'ex_end')
    const declared = { method: 'GET', url: new URL(`${APP}/s`) } as const
    const r = documentLoadOf([fetchSameUrl, start, mid, end], declared, s => s)
    assert.deepEqual(r?.hops, [
      { url: `${APP}/s`, status: 302, exchangeId: 'ex_start' },
      { url: `${APP}/m`, status: 302 },
      { url: `${APP}/e`, status: 200, exchangeId: 'ex_end' },
    ])
    assert.ok(
      !('exchangeId' in (r?.hops[1] ?? {})),
      'unrecorded hop: the key is absent, not undefined-filled',
    )
  })

  test('the grant scrub keeps each hop sealed exchange id verbatim', async t => {
    const secretUrl = `${APP}/doc/sekret-token-0123456789`
    const r = await grantRuntime(t, {
      documentLoad: {
        url: secretUrl,
        finalUrl: secretUrl,
        status: 200,
        hops: [{ url: secretUrl, status: 200, exchangeId: 'ex_42' }],
      },
    }).visitPage('owner', `${APP}/doc/x`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      signal: undefined,
    })
    assert.deepEqual(r.documentLoad?.hops, [
      { url: `${APP}/doc/[tok]`, status: 200, exchangeId: 'ex_42' },
    ])
  })

  test('the grant relays the visit documentLoad grant-scrubbed; a null load projects to no documentLoad', async t => {
    const secretUrl = `${APP}/doc/sekret-token-0123456789`
    const runtime = grantRuntime(t, {
      documentLoad: {
        url: secretUrl,
        finalUrl: secretUrl,
        status: 200,
        hops: [{ url: secretUrl, status: 200 }],
      },
    })
    const r = await runtime.visitPage('owner', `${APP}/doc/x`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      signal: undefined,
    })
    const scrubbed = `${APP}/doc/[tok]`
    assert.deepEqual(r.documentLoad, {
      url: scrubbed,
      finalUrl: scrubbed,
      status: 200,
      hops: [{ url: scrubbed, status: 200 }],
    })
    const none = await grantRuntime(t, { documentLoad: null }).visitPage('owner', `${APP}/a`, {
      universe: CANONICAL_LOGIN,
      requestGuard: UNGUARDED_REQUESTS,
      signal: undefined,
    })
    assert.equal(none.documentLoad, undefined)
  })
})
