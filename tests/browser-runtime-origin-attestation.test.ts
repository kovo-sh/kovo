/**
 * C-8 runtime-origin attestation reads the invoking frame's security origin from the browser host (the attached page's
 * CDP `Page.getFrameTree`), never from page-writable main-world `self.origin` (a `[Replaceable]` attribute). A payload
 * in an opaque-origin document (`<iframe sandbox="allow-scripts" srcdoc>` / `CSP: sandbox allow-scripts`) that runs
 * `self.origin = '<target>'` must never verify (0 FP); genuine same-origin execution keeps verifying (0 FN).
 *
 * Backend tier ($0, no Chromium): Playwright page / frame doubles driven through the real `attachToPage` binding.
 * Every frame double's main world reports the SPOOFED target origin, while the CDP frame tree reports what Chromium
 * reports for it (`"://"` when opaque; captured against real Chromium in `tests/ui/browser-runtime-origin-attestation`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { createHostExecutionAttestor } from '../src/server/boundary/browser/scoped-browser.ts'
import type {
  BrowserExecutionAttestation,
  PlaywrightBindingSource,
  PlaywrightPage,
} from '../src/server/boundary/browser/scoped-browser-types.ts'

const APP = 'https://app.runtime-origin.example'
/** What Chromium's frame tree reports as the security origin of an opaque (sandboxed) document. */
const OPAQUE = '://'

interface FrameDouble {
  url(): string
  parentFrame(): FrameDouble | null
  evaluate(expression: string): Promise<unknown>
}

/** A Playwright frame double whose main-world `self.origin` was overwritten with the target origin by page script. */
function spoofedFrame(url: string, parent: FrameDouble | null = null): FrameDouble {
  return { url: () => url, parentFrame: () => parent, evaluate: async () => APP }
}

interface TreeNode {
  frame: { url: string; securityOrigin: string; urlFragment?: string }
  childFrames?: TreeNode[]
}

const node = (url: string, securityOrigin: string, childFrames: TreeNode[] = []): TreeNode => ({
  frame: { url, securityOrigin },
  childFrames,
})

type HostChannel =
  | { kind: 'tree'; tree: () => unknown }
  | { kind: 'no_cdp' }
  | { kind: 'session_throws' }

type BindingCallback = (source: PlaywrightBindingSource, ...args: unknown[]) => unknown

/** Attach a fresh attestor to a page double whose host channel is `host`; `call` drives the exposed binding. */
async function attach(host: HostChannel) {
  const attestor = createHostExecutionAttestor({ expectedOrigin: APP })
  let binding: BindingCallback | null = null
  const hostReads = { count: 0 }
  const session = {
    send: async (method: string) => {
      assert.equal(method, 'Page.getFrameTree')
      assert.equal(host.kind, 'tree')
      hostReads.count += 1
      return host.kind === 'tree' ? { frameTree: host.tree() } : null
    },
  }
  const page = {
    exposeBinding: async (_name: string, cb: BindingCallback) => {
      binding ??= cb
    },
    ...(host.kind === 'no_cdp'
      ? {}
      : {
          context: () => ({
            newCDPSession: async () => {
              if (host.kind === 'session_throws')
                throw new Error('Target page, context or browser has been closed')
              return session
            },
          }),
        }),
  } as unknown as PlaywrightPage
  assert.equal(await attestor.attachToPage(page), true)
  const call = async (frame: FrameDouble, nonce: string = attestor.nonce): Promise<boolean> => {
    assert.ok(binding)
    const out = (await binding({ frame }, nonce, 'dom_xss:probe')) as { attested: boolean }
    return out.attested
  }
  return { attestor, call, hostReads }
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

describe('C-8 opaque-origin execution never verifies, whatever main-world self.origin says (0 FP)', () => {
  test('<iframe sandbox="allow-scripts" srcdoc> under the target page', async () => {
    const main = spoofedFrame(`${APP}/inbox`)
    const sandboxed = spoofedFrame('about:srcdoc', main)
    const { attestor, call } = await attach({
      kind: 'tree',
      tree: () => node(`${APP}/inbox`, APP, [node('about:srcdoc', OPAQUE)]),
    })
    assert.equal(await sandboxed.evaluate('self.origin'), APP, 'the spoof names the target origin')
    assert.equal(await call(sandboxed), false)
    assertNeverVerified(attestor.snapshot(), 1, 'sandboxed srcdoc')
  })

  test('CSP: sandbox allow-scripts document, top-level and framed', async () => {
    const top = spoofedFrame(`${APP}/preview`)
    const topLevel = await attach({ kind: 'tree', tree: () => node(`${APP}/preview`, OPAQUE) })
    assert.equal(await topLevel.call(top), false)
    assertNeverVerified(topLevel.attestor.snapshot(), 1, 'top-level CSP sandbox')

    const framed = spoofedFrame(`${APP}/preview`, spoofedFrame(`${APP}/inbox`))
    const nested = await attach({
      kind: 'tree',
      tree: () => node(`${APP}/inbox`, APP, [node(`${APP}/preview`, OPAQUE)]),
    })
    assert.equal(await nested.call(framed), false)
    assertNeverVerified(nested.attestor.snapshot(), 1, 'framed CSP sandbox')
  })

  test('same-URL siblings with differing security origins are ambiguous and fail closed', async () => {
    const main = spoofedFrame(`${APP}/inbox`)
    const { attestor, call } = await attach({
      kind: 'tree',
      tree: () =>
        node(`${APP}/inbox`, APP, [node('about:srcdoc', APP), node('about:srcdoc', OPAQUE)]),
    })
    assert.equal(await call(spoofedFrame('about:srcdoc', main)), false)
    assertNeverVerified(attestor.snapshot(), 1, 'ambiguous srcdoc siblings')
  })

  test('no host reading (no CDP channel, session/read failure, frame absent, malformed tree) fails closed', async () => {
    const main = spoofedFrame(`${APP}/inbox`)
    const cases: Array<{ label: string; host: HostChannel }> = [
      { label: 'page without a CDP channel', host: { kind: 'no_cdp' } },
      { label: 'CDP session cannot open', host: { kind: 'session_throws' } },
      {
        label: 'frame tree read throws (detached)',
        host: {
          kind: 'tree',
          tree: () => {
            throw new Error('Session closed')
          },
        },
      },
      {
        label: 'frame navigated away',
        host: { kind: 'tree', tree: () => node(`${APP}/elsewhere`, APP) },
      },
      {
        label: 'malformed tree',
        host: { kind: 'tree', tree: () => ({ frame: { url: `${APP}/inbox` } }) },
      },
    ]
    for (const { label, host } of cases) {
      const { attestor, call } = await attach(host)
      assert.equal(await call(main), false, label)
      assertNeverVerified(attestor.snapshot(), 1, label)
    }
  })
})

describe('C-8 genuine same-origin execution keeps verifying on the host reading (0 FN)', () => {
  test('main frame, fragment URL, and unsandboxed srcdoc attest the target origin', async () => {
    const withFragment: TreeNode = {
      frame: { url: `${APP}/inbox`, urlFragment: '#frag', securityOrigin: APP },
    }
    const cases: Array<{ frame: FrameDouble; tree: unknown }> = [
      { frame: spoofedFrame(`${APP}/inbox`), tree: node(`${APP}/inbox`, APP) },
      { frame: spoofedFrame(`${APP}/inbox#frag`), tree: withFragment },
      {
        frame: spoofedFrame('about:srcdoc', spoofedFrame(`${APP}/inbox`)),
        tree: node(`${APP}/inbox`, APP, [node('about:srcdoc', APP)]),
      },
    ]
    for (const { frame, tree } of cases) {
      const { attestor, call } = await attach({ kind: 'tree', tree: () => tree })
      assert.equal(await call(frame), true, frame.url())
      const snap = attestor.snapshot()
      assert.equal(snap.verified, true, frame.url())
      assert.equal(snap.frameOrigin, APP, frame.url())
      assert.deepEqual(
        snap.callbacks?.map(c => [c.frameUrl, c.runtimeOrigin]),
        [[frame.url(), APP]],
      )
    }
  })

  test('a wrong nonce rejects before any host read', async () => {
    const { call, hostReads } = await attach({
      kind: 'tree',
      tree: () => node(`${APP}/inbox`, APP),
    })
    assert.equal(
      await call(spoofedFrame(`${APP}/inbox`), 'kovo_att_forged_forged_forged_00'),
      false,
    )
    assert.equal(hostReads.count, 0)
  })
})
