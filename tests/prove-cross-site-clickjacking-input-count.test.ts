/**
 * pmr-ec4fb24058b1 (<5s, no Chromium): the clickjacking kernel binds the state change to the framed click only through
 * "exactly one input in the BrowserContext". The CDP witness records just the clicks it dispatched on the root page, so
 * a popup's Playwright click (or any other input verb) must still raise the count the host hands the kernel: the
 * assembly reads the context's host-counted `dispatchedInputs()`, never only `witness.dispatchedClicks().length`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import {
  viewportPoint,
  type ControlRendering,
  type CrossSiteDispatchedClick,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { CrossSiteRecordedWireExchange } from '../src/server/core/ports/browser-witness.ts'
import {
  judgeCrossSiteClickjacking,
  type CrossSiteClickjackingArm,
  type CrossSiteClickjackingRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import { losslessWire } from './helpers/cross-site-session-fake.ts'

const TARGET = 'https://app-a.example.test'
const EMBEDDER = 'https://framer.example.invalid'
const FRAMED_URL = `${TARGET}/settings/sharing`
const TRANSCRIPT = [
  '["page >> frameLocator(\\"iframe\\") >> getByRole(\\"button\\",null)","click",[]]',
]

const span = (sent: number, done: number) => ({ sent, done })
const readback = (stateDigest: string, sent: number) => ({
  lossless: true,
  stateDigest,
  hostSpan: span(sent, sent + 10),
})

function framedLoad(
  frameId: string,
  contextId: string,
  at: number,
  loadFailed: boolean,
): CrossSiteRecordedWireExchange {
  return {
    redirectFollowUp: false,
    exchange: {
      sealed: true,
      loadFailed,
      browserContextId: contextId,
      frameId,
      initiatorOrigin: EMBEDDER,
      resourceType: 'document',
      method: 'GET',
      url: FRAMED_URL,
      requestHeaders: {
        kind: 'lossless',
        lines: [
          { name: 'sec-fetch-site', value: 'cross-site' },
          { name: 'sec-fetch-dest', value: 'iframe' },
        ],
      },
      requestEntity: { kind: 'lossless', bytes: '' },
      attachedCookies: { kind: 'lossless', cookies: [] },
      status: 200,
      responseHeaders: {
        kind: 'lossless',
        lines: [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
      },
      responseEntity: { kind: 'lossless', bytes: '' },
      hostSpan: span(at, at + 80),
    },
  } as unknown as CrossSiteRecordedWireExchange
}

function witnessedClick(
  frameId: string,
  at: number,
  rendering: ControlRendering,
): CrossSiteDispatchedClick {
  return {
    hitTest: {
      kind: 'hit',
      controlComputed: { nodeName: 'IFRAME', frameId },
      iframeComputed: { nodeName: 'BUTTON', elementId: null },
      top: { hitNodeId: 41, iframeOwnerNodeId: 41, contentFrameId: frameId },
      child: { frameId, hitNodeId: 77, controlNodeId: 77 },
      controlRendering: rendering,
    },
    dispatchedClicksInContext: 1,
    point: viewportPoint(200, 80),
    embedderUrl: `${EMBEDDER}/`,
    hostSpan: span(at, at + 5),
    preClickAttachedFrameId: frameId,
    embedderNavigationsAtClick: 0,
    clickAction: () => ({
      sealed: true,
      hasUserGesture: true,
      frameId,
      hostSpan: span(at + 6, at + 6),
    }),
  }
}

/** One arm whose witness saw exactly one root-page click; `inputs` is the context's host-counted input verbs. */
function arm(opts: {
  contextId: string
  frameId: string
  authenticated: boolean
  base: number
  after: string
  inputs: number
  loadFailed: boolean
  rendering: ControlRendering
}): CrossSiteClickjackingArm {
  const { contextId, frameId, base } = opts
  const click = witnessedClick(frameId, base + 130, opts.rendering)
  const load = framedLoad(frameId, contextId, base + 20, opts.loadFailed)
  const fetched = { ...load.exchange, resourceType: 'fetch', url: `${TARGET}/api/me` }
  const session = {
    browserContextId: contextId,
    authenticated: opts.authenticated,
    // The framed document's own fetch carries the same frame id: it is no second document.
    wireLog: losslessWire([load, { ...load, exchange: fetched }]),
    dispatchedInputs: () => opts.inputs,
    witness: {
      dispatchedClicks: () => [click],
      dialogEventsCount: () => 0,
      frameSurvival: (childFrameId: string) => ({
        preClickAttachedFrameId: childFrameId,
        postClickAttachedFrameId: childFrameId,
        embedderTopLevelNavigations: 0,
      }),
    },
  } as unknown as CrossSiteOriginPageSession
  return {
    session,
    actions: () => TRANSCRIPT,
    beforeReadback: readback('sha256:share-off', base),
    afterReadback: readback(opts.after, base + 200),
  }
}

function record(
  victimInputs: number,
  twinInputs: number,
  failed: 'none' | 'victim' | 'twin' = 'none',
  rendering: ControlRendering = { kind: 'computed', opacity: 1 },
): CrossSiteClickjackingRecord {
  return {
    targetOrigin: TARGET,
    embedderOrigin: EMBEDDER,
    victim: arm({
      contextId: 'bctx_victim',
      frameId: 'F-CHILD-1',
      authenticated: true,
      base: 1000,
      after: 'sha256:share-public',
      inputs: victimInputs,
      loadFailed: failed === 'victim',
      rendering,
    }),
    preClickStabilityReadback: readback('sha256:share-off', 1110),
    twin: arm({
      contextId: 'bctx_twin',
      frameId: 'F-TWIN-1',
      authenticated: false,
      base: 2000,
      after: 'sha256:share-off',
      inputs: twinInputs,
      loadFailed: failed === 'twin',
      rendering: { kind: 'computed', opacity: 1 },
    }),
  }
}

describe('cross-site clickjacking: the kernel click count covers every input of the context', () => {
  it('confirms when the witnessed framed click is the only input in each context (clean twin)', () => {
    const j = judgeCrossSiteClickjacking(record(1, 1))
    assert.equal(j.confirmed, true, j.reason)
    assert.equal(j.reasonCode, 'confirmed')
  })

  it('rejects when a popup (or any other input verb) dispatched input the witness did not count', () => {
    const j = judgeCrossSiteClickjacking(record(2, 1))
    assert.equal(j.confirmed, false)
    assert.equal(j.reasonCode, 'clickjacking_click_count')
  })

  it('rejects when the twin context dispatched extra uncounted input', () => {
    const j = judgeCrossSiteClickjacking(record(1, 3))
    assert.equal(j.confirmed, false)
    assert.equal(j.reasonCode, 'clickjacking_unauth_twin_invalid')
    assert.match(j.reason, /exactly one click/)
  })
  it('rejects a control the host could not read, and says so instead of only "opacity 0"', () => {
    for (const why of ['node_not_in_tree', 'style_unreadable'] as const) {
      const j = judgeCrossSiteClickjacking(record(1, 1, 'none', { kind: 'unreadable', why }))
      assert.deepEqual([j.confirmed, j.reasonCode], [false, 'clickjacking_control_invisible'])
      assert.match(j.reason, new RegExp(`could not read the control's rendering: ${why}`))
    }
    const hidden = judgeCrossSiteClickjacking(
      record(1, 1, 'none', { kind: 'computed', opacity: 0 }),
    )
    assert.equal(hidden.reasonCode, 'clickjacking_control_invisible')
    assert.doesNotMatch(hidden.reason, /could not read/)
  })
  it('rejects a framed document that was answered 200 but that Chromium never displayed (0 FP)', () => {
    const victim = judgeCrossSiteClickjacking(record(1, 1, 'victim'))
    assert.equal(victim.confirmed, false)
    assert.equal(victim.reasonCode, 'clickjacking_framed_document_unsealed')
    const twin = judgeCrossSiteClickjacking(record(1, 1, 'twin'))
    assert.equal(twin.confirmed, false)
    assert.equal(twin.reasonCode, 'clickjacking_unauth_twin_invalid')
  })
})
