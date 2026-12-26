/**
 * C-8 runtime-origin attestation reads the invoking frame's security origin from the browser host: each binding call's
 * `executionContextId` is bound at callback time to its `auxData.frameId`, and that frame's ancestry + Chromium security
 * origin are read by frameId from the attached page's CDP `Page.getFrameTree` (never page-writable main-world
 * `self.origin`). A payload in an opaque-origin document (`<iframe sandbox="allow-scripts" srcdoc>` / `CSP: sandbox
 * allow-scripts`) must never verify (0 FP); genuine same-origin execution keeps verifying (0 FN).
 *
 * Backend tier ($0, no Chromium): the canonical CDP port fake runs the attestor's real shim in one `node:vm` realm per
 * frame; its frame tree reports what Chromium reports (`"://"` when opaque; captured against real Chromium in
 * `tests/ui/browser-runtime-origin-attestation`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { installBrowserContextEgressGuards } from '../src/server/boundary/browser/launch.ts'
import { UNRECORDED_WS_TAP } from '../src/server/boundary/browser/scoped-browser-ws-tap.ts'
import {
  createHostExecutionAttestor,
  KOVO_EXECUTION_ATTESTATION_BINDING,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { NO_PRIOR_NONCES } from '../src/server/boundary/browser/scoped-browser-nonce-ledger.ts'
import type { BrowserExecutionAttestation } from '../src/server/boundary/browser/scoped-browser-types.ts'
import {
  FakeCdpBrowserPage,
  type FakeCdpMode,
  type FakeFrameSpec,
} from './helpers/scoped-browser-port-fake.ts'

const APP = 'https://app.runtime-origin.example'
/** What Chromium's frame tree reports as the security origin of an opaque (sandboxed) document. */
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

/** Attach a fresh attestor to a fake page (`main` + `frames`); `call` runs the binding from a frame's realm. */
async function attach(opts: {
  main?: { url: string; securityOrigin: string }
  frames?: FakeFrameSpec[]
  mode?: FakeCdpMode
  expectedOrigin?: string
}) {
  const fake = new FakeCdpBrowserPage(
    opts.main ?? { url: `${APP}/inbox`, securityOrigin: APP },
    opts.mode,
  )
  for (const frame of opts.frames ?? []) fake.addFrame(frame)
  const attestor = createHostExecutionAttestor({
    now: Date.now,
    expectedOrigin: opts.expectedOrigin ?? APP,
    priorNonces: NO_PRIOR_NONCES,
  })
  const installed = (await attestor.attachToPage(fake.page())).kind === 'attached'
  const call = async (frameId: string, nonce: string = attestor.nonce): Promise<boolean> => {
    const before = attestor.snapshot().callbackCount
    fake.run(
      frameId,
      `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(nonce)}, 'dom_xss:probe')`,
    )
    await flush()
    return attestor.snapshot().callbackCount > before
  }
  const readsAt = fake.sent.length
  const treeReads = () => fake.sent.slice(readsAt).filter(m => m === 'Page.getFrameTree').length
  return { attestor, call, fake, installed, treeReads }
}

function assertNeverVerified(
  snap: BrowserExecutionAttestation,
  rejected: number,
  label: string,
): void {
  assert.equal(snap.verified, false, label)
  assert.equal(snap.callbackCount, 0, label)
  assert.equal(snap.rejectedAttempts, rejected, label)
  assert.equal(snap.frameOrigin, null, label)
  assert.deepEqual(snap.callbacks, [], label)
}

describe('C-8 opaque-origin execution never verifies (0 FP)', () => {
  test('<iframe sandbox="allow-scripts" srcdoc> under the target page', async () => {
    const { attestor, call } = await attach({ frames: [child('sbx', 'about:srcdoc', OPAQUE)] })
    assert.equal(await call('sbx'), false)
    assertNeverVerified(attestor.snapshot(), 1, 'sandboxed srcdoc')
  })

  test('CSP: sandbox allow-scripts document, top-level and framed', async () => {
    const topLevel = await attach({ main: { url: `${APP}/preview`, securityOrigin: OPAQUE } })
    assert.equal(await topLevel.call('main'), false)
    assertNeverVerified(topLevel.attestor.snapshot(), 1, 'top-level CSP sandbox')

    const nested = await attach({ frames: [child('pv', `${APP}/preview`, OPAQUE)] })
    assert.equal(await nested.call('pv'), false)
    assertNeverVerified(nested.attestor.snapshot(), 1, 'framed CSP sandbox')
  })

  test('same-URL sibling srcdoc frames are told apart by their callback-time frameId', async () => {
    const { attestor, call } = await attach({
      frames: [child('open', 'about:srcdoc', APP), child('sbx', 'about:srcdoc', OPAQUE)],
    })
    assert.equal(await call('sbx'), false)
    assert.equal(attestor.snapshot().rejectedAttempts, 1)
    assert.equal(await call('open'), true)
    assert.deepEqual(
      attestor.snapshot().callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
      [['about:srcdoc', APP]],
    )
  })

  test('no CDP channel / session failure never installs the binding (fail closed)', async () => {
    for (const mode of ['absent', 'throws'] as const) {
      const { installed, fake } = await attach({ mode })
      assert.equal(installed, false, mode)
      assert.equal(
        fake.run('main', `typeof ${KOVO_EXECUTION_ATTESTATION_BINDING}`),
        'undefined',
        mode,
      )
    }
  })

  test('a frame-tree read failure or malformed tree fails closed', async () => {
    for (const fault of ['throws', 'malformed'] as const) {
      const { attestor, call, fake } = await attach({})
      fake.treeFault = fault
      assert.equal(await call('main'), false, fault)
      assertNeverVerified(attestor.snapshot(), 1, fault)
    }
  })

  test('a frame detached or navigated between callback and ancestry read fails closed (TOCTOU)', async () => {
    const detached = await attach({ frames: [child('f', `${APP}/inbox`, APP)] })
    const releaseDetached = detached.fake.holdFrameTree()
    detached.fake.run(
      'f',
      `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(detached.attestor.nonce)})`,
    )
    detached.fake.detach('f')
    releaseDetached()
    await flush()
    assertNeverVerified(detached.attestor.snapshot(), 1, 'detached')

    const navigated = await attach({ frames: [child('f', `${APP}/inbox`, APP)] })
    const releaseNavigated = navigated.fake.holdFrameTree()
    navigated.fake.run(
      'f',
      `${KOVO_EXECUTION_ATTESTATION_BINDING}(${JSON.stringify(navigated.attestor.nonce)})`,
    )
    navigated.fake.navigate('f', `${APP}/inbox`, APP)
    releaseNavigated()
    await flush()
    assertNeverVerified(
      navigated.attestor.snapshot(),
      1,
      'navigated (same URL + origin, new document)',
    )
  })
})

describe('C-8 genuine same-origin execution keeps verifying on the host reading (0 FN)', () => {
  test('main frame, fragment URL, and unsandboxed srcdoc attest the target origin', async () => {
    const main = await attach({})
    assert.equal(await main.call('main'), true)
    const fragment = await attach({ main: { url: `${APP}/inbox#frag`, securityOrigin: APP } })
    assert.equal(await fragment.call('main'), true)
    const srcdoc = await attach({ frames: [child('doc', 'about:srcdoc', APP)] })
    assert.equal(await srcdoc.call('doc'), true)
    for (const [{ attestor }, url] of [
      [main, `${APP}/inbox`],
      [fragment, `${APP}/inbox#frag`],
      [srcdoc, 'about:srcdoc'],
    ] as const) {
      const snap = attestor.snapshot()
      assert.equal(snap.verified, true, url)
      assert.equal(snap.frameOrigin, APP, url)
      assert.deepEqual(
        snap.callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
        [[url, APP]],
      )
    }
  })

  test('a wrong nonce rejects before any host read', async () => {
    const { call, treeReads } = await attach({})
    assert.equal(await call('main', 'kovo_att_forged_forged_forged_00'), false)
    assert.equal(treeReads(), 0)
  })
})

describe('C-8 frame origin is the WHATWG origin of the frame URL, bounded by the attested security origin', () => {
  test('blob:null stays opaque; a blob: URL with an http(s) creator attests that creator', async () => {
    const opaque = await attach({ frames: [child('b', 'blob:null/0b6f1c2e', APP)] })
    assert.equal(await opaque.call('b'), false)
    assertNeverVerified(opaque.attestor.snapshot(), 1, 'blob:null')
    const created = await attach({ frames: [child('b', `blob:${APP}/0b6f1c2e`, APP)] })
    assert.equal(await created.call('b'), true)
    assert.equal(created.attestor.snapshot().frameOrigin, APP)
  })

  test('default ports normalize away; a non-default port is a different origin', async () => {
    const dflt = await attach({ main: { url: `${APP}:443/inbox`, securityOrigin: APP } })
    assert.equal(await dflt.call('main'), true)
    const httpDefault = await attach({
      main: { url: 'HTTP://App.Example:80/x', securityOrigin: 'http://app.example' },
      expectedOrigin: 'http://app.example',
    })
    assert.equal(await httpDefault.call('main'), true)
    assert.equal(httpDefault.attestor.snapshot().frameOrigin, 'http://app.example')
    const other = await attach({
      main: { url: `${APP}:8443/inbox`, securityOrigin: `${APP}:8443` },
    })
    assert.equal(await other.call('main'), false)
    assertNeverVerified(other.attestor.snapshot(), 1, 'non-default port')
  })

  test('about: frames inherit the parent origin; data:/javascript:/unparseable frames are opaque', async () => {
    const inherited = await attach({ frames: [child('blank', 'about:blank', APP)] })
    assert.equal(await inherited.call('blank'), true)
    for (const url of [
      'data:text/html,<p>x',
      'javascript:void 0',
      'https://[bad',
      'ws://app.runtime-origin.example/',
    ]) {
      const { attestor, call } = await attach({ frames: [child('x', url, APP)] })
      assert.equal(await call('x'), false, url)
      assertNeverVerified(attestor.snapshot(), 1, url)
    }
  })
})

describe('WebSocket egress scope runs on the WHATWG http(s)-equivalent URL', () => {
  async function routeSocket(url: string, allowPlaintext: boolean) {
    const seen: string[] = []
    const events: string[] = []
    type Handler = (ws: {
      url(): string
      close(): void
      connectToServer(): void
    }) => Promise<void> | void
    const routed: { handler: Handler | null } = { handler: null }
    await installBrowserContextEgressGuards(
      {
        routeWebSocket: async (_pattern, cb) => {
          routed.handler = cb
        },
      },
      {
        blockedReason: 'blocked',
        allowPlaintextWebSocket: () => allowPlaintext,
        wsRelay: {
          tap: UNRECORDED_WS_TAP,
          admitClientMessage: async () => undefined,
          dial: { kind: 'open', reason: 'test: socket admission only' },
        },
        allowWebSocket: httpEquivalent => {
          seen.push(httpEquivalent.href)
          return true
        },
      },
    )
    assert.ok(routed.handler)
    const side = {
      protocols: () => [],
      send: () => undefined,
      onMessage: () => undefined,
      onClose: () => undefined,
    }
    await routed.handler({
      url: () => url,
      close: () => {
        events.push('close')
      },
      connectToServer: () => {
        events.push('connect')
        return { ...side, close: () => undefined }
      },
      ...side,
    })
    return { seen, events }
  }

  test('wss: -> https: and ws: -> http:, preserving path/query and normalizing default ports', async () => {
    assert.deepEqual((await routeSocket('wss://app.example:443/live?x=1', false)).seen, [
      'https://app.example/live?x=1',
    ])
    assert.deepEqual((await routeSocket('wss://app.example:8443/live', false)).seen, [
      'https://app.example:8443/live',
    ])
    assert.deepEqual((await routeSocket('ws://app.example:80/live', true)).seen, [
      'http://app.example/live',
    ])
    assert.deepEqual((await routeSocket('ws://app.example:443/live', true)).seen, [
      'http://app.example:443/live',
    ])
  })

  test('plaintext ws: without the opt-in closes before any scope read', async () => {
    assert.deepEqual(await routeSocket('ws://app.example/live', false), {
      seen: [],
      events: ['close'],
    })
  })
})
