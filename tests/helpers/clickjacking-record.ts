/** One recorded clickjacking round (victim arm and credential-free twin) that confirms unless a test breaks one fact. */
import {
  viewportPoint,
  type ControlRendering,
  type CrossSiteDispatchedClick,
} from '../../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { CrossSiteRecordedWireExchange } from '../../src/server/core/ports/browser-witness.ts'
import type {
  CrossSiteClickjackingArm,
  CrossSiteClickjackingRecord,
} from '../../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import { losslessWire } from './cross-site-session-fake.ts'
import { pageSessionStandIn, witnessStandIn } from './real-browser-ports.ts'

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
  status: number,
): CrossSiteRecordedWireExchange {
  return {
    requestId: `load-${frameId}-${at}`,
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
      status,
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
  status: number
  rendering: ControlRendering
}): CrossSiteClickjackingArm {
  const { contextId, frameId, base } = opts
  const click = witnessedClick(frameId, base + 130, opts.rendering)
  const load = framedLoad(frameId, contextId, base + 20, opts.loadFailed, opts.status)
  const fetched = { ...load.exchange, resourceType: 'fetch', url: `${TARGET}/api/me` }
  const session = pageSessionStandIn({
    browserContextId: contextId,
    authenticated: opts.authenticated,
    // The framed document's own fetch carries the same frame id: it is no second document.
    wireLog: losslessWire([load, { ...load, exchange: fetched }]),
    dispatchedInputs: () => opts.inputs,
    witness: witnessStandIn({
      dispatchedClicks: () => [click],
      dialogEventsCount: () => 0,
      frameSurvival: childFrameId => ({
        preClickAttachedFrameId: childFrameId,
        postClickAttachedFrameId: childFrameId,
        embedderTopLevelNavigations: 0,
      }),
    }),
  })
  return {
    session,
    actions: () => TRANSCRIPT,
    beforeReadback: readback('sha256:share-off', base),
    afterReadback: readback(opts.after, base + 200),
  }
}

export function record(
  victimInputs: number,
  twinInputs: number,
  failed: 'none' | 'victim' | 'twin' = 'none',
  rendering: ControlRendering = { kind: 'computed', opacity: 1 },
  victimStatus = 200,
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
      status: victimStatus,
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
      status: 200,
      rendering: { kind: 'computed', opacity: 1 },
    }),
  }
}
