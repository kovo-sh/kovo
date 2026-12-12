/**
 * C-8 render boundary: the host attestor settles a binding callback on the invoking frame's REAL security origin
 * (read host-side from Chromium's CDP frame tree), never on its URL alone nor on page-writable `self.origin`. URL evidence names the
 * target origin for `<iframe sandbox="allow-scripts" srcdoc>` and `CSP: sandbox allow-scripts` documents, whose script
 * actually runs in an opaque (`"null"`) origin. Also pins the per-callback `(frameUrl, runtimeOrigin)` record, the
 * scoped-browser grant projection of it (+ the E7 counter), and the WireTap document-load hop chain.
 *
 * Mock-frame unit test ($0, no Chromium): frames are structural Playwright doubles; the page double's CDP
 * `Page.getFrameTree` reports each frame's security origin as Chromium would (`"://"` when opaque). Real-Chromium
 * spoofing coverage lives in `browser-runtime-origin-attestation.test.ts`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import { createBrowserPort } from '../src/server/boundary/browser/port.ts'
import { HOST_EXECUTION_ATTESTATION_BUDGETS } from '../src/server/core/budgets/run-safety-budgets-witness.ts'
import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser.ts'
import { bindScopedBrowserGrant } from '../src/server/boundary/browser/scoped-browser-grant.ts'
import type {
  BrowserVisitRequest,
  BrowserVisitResult,
  PlaywrightBindingSource,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { openPageBundleArchive } from '../src/server/verify/coding-prove/prove-shared-plane.ts'

const APP = 'https://app.render.example'
const FOREIGN = 'https://evil.render.example'

interface FrameDouble {
  url(): string
  parentFrame(): FrameDouble | null
  evaluate(expression: string): Promise<unknown>
}

/** Security origin each double's CDP frame-tree node reports (an Error = the host read fails). */
const securityOriginOf = new WeakMap<FrameDouble, string | Error>()

/** A Playwright frame double: `url()` is what the frame navigated to, `runtime` is its host-reported origin. */
function frame(
  url: string,
  runtime: string | Error,
  parent: FrameDouble | null = null,
): FrameDouble {
  const double: FrameDouble = {
    url: () => url,
    parentFrame: () => parent,
    // Main-world `self.origin` is page-writable: the attestor must never read through `evaluate`.
    evaluate: async () => assert.fail('C-8 read the page-writable main world'),
  }
  securityOriginOf.set(double, runtime === 'null' ? '://' : runtime)
  return double
}

/** CDP `Page.getFrameTree` for the double's ancestor chain, as Chromium reports it. */
function frameTreeOf(leaf: FrameDouble): unknown {
  let node: unknown = null
  for (let f: FrameDouble | null = leaf; f !== null; f = f.parentFrame()) {
    const origin = securityOriginOf.get(f)
    if (origin instanceof Error) throw origin
    node = {
      frame: { url: f.url(), securityOrigin: origin },
      childFrames: node === null ? [] : [node],
    }
  }
  return { frameTree: node }
}

type BindingCallback = (source: PlaywrightBindingSource, ...args: unknown[]) => unknown

/** An attestor attached to a fake page; `call` drives the registered `exposeBinding` callback like Playwright does. */
async function attachedAttestor() {
  const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
  let callback: BindingCallback | null = null
  let invoking: FrameDouble | null = null
  const hostReads = { count: 0 }
  const page = {
    exposeBinding: async (_name: string, cb: BindingCallback) => {
      callback = cb
    },
    context: () => ({
      newCDPSession: async () => ({
        send: async (method: string) => {
          assert.equal(method, 'Page.getFrameTree')
          assert.ok(invoking)
          hostReads.count += 1
          return frameTreeOf(invoking)
        },
      }),
    }),
  } as unknown as PlaywrightPage
  assert.equal(await attestor.attachToPage(page), true)
  const call = async (source: PlaywrightBindingSource, nonce: unknown, sink: string) => {
    assert.ok(callback)
    invoking = source.frame as FrameDouble
    return (await callback(source, nonce, sink)) as { attested: boolean }
  }
  return { attestor, call, hostReads }
}

describe('C-8 attestation settles on the executing-context runtime origin', () => {
  test('same-origin execution attests the target origin with its (frameUrl, runtimeOrigin) tuple', async () => {
    const { attestor, call } = await attachedAttestor()
    const main = frame(`${APP}/inbox`, APP)
    assert.deepEqual(await call({ frame: main }, attestor.nonce, 'dom_xss:main'), {
      attested: true,
    })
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
    const { attestor, call } = await attachedAttestor()
    const cspSandboxed = frame(`${APP}/preview`, 'null')
    assert.deepEqual(await call({ frame: cspSandboxed }, attestor.nonce, 'dom_xss:csp'), {
      attested: false,
    })
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.frameOrigin, null)
    assert.equal(snap.rejectedAttempts, 1)
    assert.deepEqual(snap.callbacks, [])
  })

  test('<iframe sandbox="allow-scripts" srcdoc> under the target page is opaque, not the parent origin', async () => {
    const { attestor, call } = await attachedAttestor()
    const main = frame(`${APP}/inbox`, APP)
    const sandboxedSrcdoc = frame('about:srcdoc', 'null', main)
    const sandboxedRemote = frame(`${APP}/embed`, 'null', main)
    for (const f of [sandboxedSrcdoc, sandboxedRemote]) {
      assert.deepEqual(await call({ frame: f }, attestor.nonce, 'dom_xss:frame'), {
        attested: false,
      })
    }
    // A direct host call that skips the runtime read for a real (evaluate-bearing) frame fails closed too.
    assert.equal(
      attestor.handleBindingCall({ frame: sandboxedSrcdoc }, attestor.nonce).attested,
      false,
    )
    const snap = attestor.snapshot()
    assert.equal(snap.verified, false)
    assert.equal(snap.rejectedAttempts, 3)
    assert.equal(snap.frameOrigin, null)
  })

  test('an unsandboxed srcdoc inherits the target origin at runtime and attests', async () => {
    const { attestor, call } = await attachedAttestor()
    const srcdoc = frame('about:srcdoc', APP, frame(`${APP}/inbox`, APP))
    assert.deepEqual(await call({ frame: srcdoc }, attestor.nonce, 'dom_xss:srcdoc'), {
      attested: true,
    })
    assert.deepEqual(
      attestor.snapshot().callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
      [['about:srcdoc', APP]],
    )
  })

  test('an unreadable frame, a URL/runtime disagreement, or a foreign runtime origin fails closed', async () => {
    const { attestor, call } = await attachedAttestor()
    const cases: FrameDouble[] = [
      frame(`${APP}/gone`, new Error('Frame was detached')),
      frame(`${APP}/spoof`, FOREIGN),
      frame(`${FOREIGN}/x`, FOREIGN),
      frame('about:srcdoc', `${APP}/not-an-origin`, frame(`${APP}/`, APP)),
    ]
    for (const f of cases) {
      assert.equal((await call({ frame: f }, attestor.nonce, 'dom_xss:x')).attested, false, f.url())
    }
    assert.equal(attestor.snapshot().rejectedAttempts, cases.length)
    assert.equal(attestor.snapshot().verified, false)
  })

  test('a wrong nonce rejects without ever reading the frame', async () => {
    const { call, hostReads } = await attachedAttestor()
    assert.equal(
      (await call({ frame: frame(`${APP}/`, APP) }, 'wrong-nonce-0000000000', 'x')).attested,
      false,
    )
    assert.equal(hostReads.count, 0)
  })

  test('multi-callback record keeps per-callback agreement: no first-timestamp / last-origin drift', async () => {
    const { attestor, call } = await attachedAttestor()
    const main = frame(`${APP}/inbox`, APP)
    const srcdoc = frame('about:srcdoc', APP, main)
    assert.equal((await call({ frame: main }, attestor.nonce, 'a')).attested, true)
    assert.equal(
      (await call({ frame: frame('about:srcdoc', 'null', main) }, attestor.nonce, 'b')).attested,
      false,
    )
    assert.equal((await call({ frame: srcdoc }, attestor.nonce, 'c')).attested, true)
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
    const { attestor, call } = await attachedAttestor()
    const main = frame(`${APP}/`, APP)
    for (let i = 0; i < 40; i++) await call({ frame: main }, attestor.nonce, `s${i}`)
    const snap = attestor.snapshot()
    assert.equal(snap.callbackCount, 40)
    assert.equal(snap.callbacks?.length, HOST_EXECUTION_ATTESTATION_BUDGETS.maxCallbackTuples)
    assert.equal(snap.attestedSinks.length, HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
    assert.equal(snap.sinkTagsOmitted, 40 - HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags)
  })

  test('already-recorded sink tags never count as omitted, even at the tag ceiling', async () => {
    const { attestor, call } = await attachedAttestor()
    const main = frame(`${APP}/`, APP)
    const ceiling = HOST_EXECUTION_ATTESTATION_BUDGETS.maxSinkTags
    for (let i = 0; i < ceiling; i++) await call({ frame: main }, attestor.nonce, `s${i}`)
    for (let i = 0; i < 5; i++) await call({ frame: main }, attestor.nonce, 's0')
    assert.equal(attestor.snapshot().sinkTagsOmitted, 0)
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

const grant = {
  canRead: (origin: string) => origin === APP,
  audit: () => undefined,
  scopePolicy: undefined,
  secrets: [{ value: 'sekret-token-0123456789', placeholder: '[tok]' }],
} as unknown as Grant

function grantRuntime(result: Partial<BrowserVisitResult>) {
  const port = createBrowserPort({
    openBrowser: async () => ({
      browser: {
        visitPage: async (_req: BrowserVisitRequest) =>
          ({
            status: 200,
            finalUrl: `${APP}/home`,
            title: 't',
            domSnippet: '<p>d</p>',
            xhrRequests: [],
            consoleMessages: [],
            exchanges: [],
            ...result,
          }) as unknown as BrowserVisitResult,
      },
      close: async () => undefined,
    }),
  })
  return bindScopedBrowserGrant({ port, grant, allowedOrigins: [APP], maxConcurrent: 1 })
}

describe('scoped-browser grant projection', () => {
  test('threads scrubbed callback tuples and emits the E7 runtime-origin counter', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-render-boundary-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
    attestor.handleBindingCall(
      { frame: frame(`${APP}/q?t=sekret-token-0123456789`, APP) },
      attestor.nonce,
      'x',
      { kind: 'attested', origin: APP },
    )
    const runtime = grantRuntime({ attestation: attestor.snapshot() })
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const r = await runtime.visitPage('owner', `${APP}/q`, {
      scratch: {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared,
        bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
        onCounter: (name, delta) => counters.push([name, delta]),
      },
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
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
    for (let i = 0; i < ceiling + 5; i++) {
      attestor.handleBindingCall({ frame: frame(`${APP}/`, APP) }, attestor.nonce, 'x', {
        kind: 'attested',
        origin: APP,
      })
    }
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    const r = await grantRuntime({ attestation: attestor.snapshot() }).visitPage(
      'owner',
      `${APP}/`,
      {
        scratch: {
          dir: join(root, 'browser'),
          containerDir: '/kovo-scratch/browser',
          shared,
          bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
          onCounter: (name, delta) => counters.push([name, delta]),
        },
      },
    )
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
    const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
    for (let i = 0; i < ceiling + 8; i++) {
      attestor.handleBindingCall({ frame: frame(`${APP}/`, APP) }, attestor.nonce, `s${i}`, {
        kind: 'attested',
        origin: APP,
      })
    }
    const counters: Array<[string, number | undefined]> = []
    const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
    await grantRuntime({ attestation: attestor.snapshot() }).visitPage('owner', `${APP}/`, {
      scratch: {
        dir: join(root, 'browser'),
        containerDir: '/kovo-scratch/browser',
        shared,
        bundles: openPageBundleArchive({ shared, scrub: s => s, onCounter: undefined }),
        onCounter: (name, delta) => counters.push([name, delta]),
      },
    })
    assert.deepEqual(
      counters.filter(([n]) => n === 'scoped_browser.attestation_sink_tags_truncated'),
      [['scoped_browser.attestation_sink_tags_truncated', 8]],
    )
  })

  test('documentLoad walks the brokered document 3xx chain from the requested URL', async () => {
    const runtime = grantRuntime({
      exchanges: [
        exchange({ pathAndQuery: '/api/me', status: 200 }),
        exchange({ pathAndQuery: '/home', status: 200 }),
        exchange({ pathAndQuery: '/start?x=1', status: 302, respHeaders: { Location: '/login' } }),
        exchange({ pathAndQuery: '/login', status: 301, respHeaders: { location: `${APP}/home` } }),
      ],
    })
    const r = await runtime.visitPage('owner', `${APP}/start?x=1#frag`)
    assert.deepEqual(r.documentLoad, {
      url: `${APP}/start?x=1`,
      finalUrl: `${APP}/home`,
      status: 200,
      hops: [
        { url: `${APP}/start?x=1`, status: 302 },
        { url: `${APP}/login`, status: 301 },
        { url: `${APP}/home`, status: 200 },
      ],
    })
  })

  test('a redirect loop terminates (each hop consumes one exchange); no brokered request = no documentLoad', async () => {
    const loop = grantRuntime({
      exchanges: [
        exchange({ pathAndQuery: '/a', status: 302, respHeaders: { location: '/b' } }),
        exchange({ pathAndQuery: '/b', status: 302, respHeaders: { location: '/a' } }),
      ],
    })
    const r = await loop.visitPage('owner', `${APP}/a`)
    assert.deepEqual(
      r.documentLoad?.hops.map(h => h.url),
      [`${APP}/a`, `${APP}/b`],
    )
    assert.equal(r.documentLoad?.status, 302)
    const none = await grantRuntime({}).visitPage('owner', `${APP}/a`)
    assert.equal(none.documentLoad, undefined)
  })
})
