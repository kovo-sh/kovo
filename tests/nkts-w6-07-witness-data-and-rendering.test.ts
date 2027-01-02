/**
 * W6-07 (hermetic, no Chromium): the frame witness says why a message has no text and why a control has no opacity. The
 * listener's own in-page reader runs here, its answer crosses the real binding decoder, and the real hit test reads a
 * scripted CDP target; only the CDP transport is faked.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { runInNewContext } from 'node:vm'
import {
  crossSiteFrameWitness,
  viewportPoint,
} from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import {
  decodePostMessageData,
  POST_MESSAGE_DATA_READER,
  postMessageCarries,
} from '../src/server/boundary/browser/cross-site-post-message.ts'
import { cdpTargetStandIn, witnessBusStandIn } from './helpers/real-browser-ports.ts'

/** What the host holds after `expression` was posted: read in the page, sent over the binding, decoded. */
const received = (expression: string) =>
  decodePostMessageData(
    JSON.parse(runInNewContext(`JSON.stringify(${POST_MESSAGE_DATA_READER}(${expression}))`)),
  )

describe('postMessage data', () => {
  test('text, empty, over-ceiling and unserializable payloads stay apart', () => {
    assert.deepEqual(received(`'code=1'`), { kind: 'text', text: 'code=1' })
    assert.deepEqual(received(`''`), { kind: 'text', text: '' })
    assert.deepEqual(received(`({ a: 1 })`), { kind: 'text', text: '{"a":1}' })
    for (const nothing of ['null', 'undefined'])
      assert.deepEqual(received(nothing), { kind: 'empty' })
    assert.deepEqual(received(`'x'.repeat(65536)`)?.kind, 'text')
    assert.deepEqual(received(`'x'.repeat(65537)`), { kind: 'over_ceiling', chars: 65537 })
    assert.deepEqual(received('1n'), { kind: 'unserializable', dataType: 'bigint' })
    assert.deepEqual(received('(() => { const a = {}; a.a = a; return a })()'), {
      kind: 'unserializable',
      dataType: 'object',
    })
  })

  test('anything but one whole arm is malformed, and only read text carries a needle', () => {
    for (const raw of [null, 'text', {}, { kind: 'text' }, { kind: 'over_ceiling' }])
      assert.equal(decodePostMessageData(raw), null)
    assert.equal(postMessageCarries({ kind: 'text', text: 'a-nonce-b' }, 'nonce'), true)
    assert.equal(postMessageCarries({ kind: 'over_ceiling', chars: 70_000 }, 'nonce'), false)
  })
})

const CONTROL = 77
const node = (backendNodeId: number, over: object = {}) => ({ backendNodeId, nodeType: 1, ...over })
/** `<html><div #shadow-root><button></div></html>`, as Chromium answers a pierced read. */
const SHADOW_TREE = {
  ...{ backendNodeId: 1, nodeType: 9 },
  children: [
    node(2, {
      children: [
        node(3, {
          shadowRoots: [{ backendNodeId: 4, nodeType: 11, children: [node(CONTROL)] }],
        }),
      ],
    }),
  ],
}

interface FrameScript {
  readonly root: object
  readonly opacity: Readonly<Record<number, string>>
  readonly boxContent: readonly unknown[]
}

/** The real hit test over a page whose iframe element (id 41) owns the OOPIF `F`. */
async function hitOver(script: Partial<FrameScript>) {
  const { root, opacity, boxContent }: FrameScript = {
    ...{ root: SHADOW_TREE, opacity: {}, boxContent: [10, 20, 110, 20, 110, 70, 10, 70] },
    ...script,
  }
  const answer =
    (hit: object, backendNodeId: number) =>
    async (
      method: string,
      params: Record<string, unknown> = {},
    ): Promise<Record<string, unknown>> => {
      switch (method) {
        case 'Page.getLayoutMetrics':
          return { cssLayoutViewport: { pageX: 0, pageY: 0 } }
        case 'DOM.getNodeForLocation':
          return { backendNodeId }
        case 'DOM.describeNode':
          return { node: hit }
        case 'DOM.getBoxModel':
          return { model: { content: boxContent } }
        case 'DOM.getDocument':
          // Chromium lists shadow roots only on a pierced read.
          return { root: params.depth === -1 && params.pierce !== true ? {} : root }
        case 'DOM.pushNodesByBackendIdsToFrontend':
          return { nodeIds: params.backendNodeIds }
        case 'CSS.getComputedStyleForNode': {
          const value = opacity[params.nodeId as number] ?? '1'
          return { computedStyle: [{ name: 'opacity', value }] }
        }
        default:
          return {}
      }
    }
  const button = answer({ nodeName: 'BUTTON' }, CONTROL)
  const bus = witnessBusStandIn({
    page: cdpTargetStandIn({ send: answer({ nodeName: 'IFRAME', frameId: 'F' }, 41) }),
    children: () => [cdpTargetStandIn({ target: 'oopif', frameId: 'F', send: button })],
  })
  return crossSiteFrameWitness({ kind: 'unarmed' }).over(bus).hitTest(viewportPoint(50, 40))
}

describe('control rendering', () => {
  const renderingOf = async (script: Partial<FrameScript>) => {
    const hit = await hitOver(script)
    assert.ok(hit.kind === 'hit', JSON.stringify(hit))
    return hit.controlRendering
  }

  test('a shadow-DOM control has the opacity of its host chain', async () => {
    assert.deepEqual(await renderingOf({}), { kind: 'computed', opacity: 1 })
    const dimmed = { 2: '0.5', 3: '0.5' }
    assert.deepEqual(await renderingOf({ opacity: dimmed }), { kind: 'computed', opacity: 0.25 })
    assert.deepEqual(await renderingOf({ opacity: { 3: '0' } }), { kind: 'computed', opacity: 0 })
  })

  test('a control outside the tree or without a style is unreadable, never a number', async () => {
    assert.deepEqual(await renderingOf({ root: node(2) }), {
      kind: 'unreadable',
      why: 'node_not_in_tree',
    })
    assert.deepEqual(await renderingOf({ opacity: { [CONTROL]: '' } }), {
      kind: 'unreadable',
      why: 'style_unreadable',
    })
  })

  test('an iframe without a content box is a miss, never a hit measured from 0,0', async () => {
    for (const boxContent of [[], [10], [null, 20]])
      assert.deepEqual(await hitOver({ boxContent }), {
        ...{ kind: 'miss', stage: 'control', detail: 'control_box_unreadable' },
      })
  })
})
