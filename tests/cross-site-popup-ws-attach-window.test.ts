/**
 * The attach window of a cross-site popup (<5s): Playwright reports a popup that is already running, so it may open a
 * WebSocket while the witness bus is still attaching. That socket is recorded whole, under the origin of the document
 * that opened it, and never under a later document's. The fake session stands at the Chromium process edge: it runs a
 * script while one attach command is in flight, before that command is answered.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { attachCrossSiteWireRecorder } from '../src/server/boundary/browser/cross-site-ws-recorder.ts'
import type {
  PlaywrightBrowserContext,
  PlaywrightLivePage,
} from '../src/server/boundary/browser/launch.ts'

const CANARY = 'https://kovo-xs-0123456789abcdef.invalid'
const OTHER = 'https://kovo-xs-fedcba9876543210.invalid'

type Emit = (method: string, params: Record<string, unknown>) => void

/** The recorder of a page whose browser runs `script` while `during` is in flight; Chromium gates events on `enable`. */
async function recorded(during: string, script: (emit: Emit) => void, treeOrigin = CANARY) {
  const listeners = new Map<string, (p: unknown) => void>()
  const enabled = new Set<string>()
  const emit: Emit = (method, params) => {
    const [domain = ''] = method.split('.')
    if (enabled.has(domain)) listeners.get(method)?.(params)
  }
  const cdp = {
    send: async (method: string) => {
      const [domain = '', command] = method.split('.')
      if (command === 'enable') enabled.add(domain)
      await new Promise(resolve => setImmediate(resolve))
      if (method === during) script(emit)
      return method === 'Page.getFrameTree'
        ? { frameTree: { frame: { id: 'F', url: `${treeOrigin}/`, securityOrigin: treeOrigin } } }
        : {}
    },
    on: (event: string, listener: (p: unknown) => void) => void listeners.set(event, listener),
  }
  const recorder = await attachCrossSiteWireRecorder(
    { newCDPSession: async () => cdp } as unknown as PlaywrightBrowserContext,
    {} as unknown as PlaywrightLivePage,
    'ctx-1',
    Buffer.alloc(32, 1),
    () => null,
  )
  return recorder.webSockets().map(r => {
    assert.ok(r.kind === 'settled')
    const { initiatorOrigin, handshake, frames, omitted } = r.capture
    return { initiatorOrigin, handshake: handshake.kind, frames: frames.length, omitted }
  })
}

const openSocket = (emit: Emit): void => {
  const id = { requestId: 'w' }
  emit('Network.webSocketCreated', { ...id, url: 'ws://app-a.example/live' })
  emit('Network.webSocketWillSendHandshakeRequest', { ...id, request: { headers: {} } })
  emit('Network.webSocketHandshakeResponseReceived', {
    ...id,
    response: { status: 101, headers: {} },
  })
  emit('Network.webSocketFrameReceived', { ...id, response: { opcode: 1, payloadData: 'hi' } })
}

const navigate = (emit: Emit, origin: string, parentId?: string): void =>
  emit('Page.frameNavigated', {
    frame: {
      id: parentId === undefined ? 'F' : 'CHILD',
      parentId,
      loaderId: 'L2',
      url: `${origin}/`,
      securityOrigin: origin,
    },
  })

const whole = (initiatorOrigin: string) => [
  { initiatorOrigin, handshake: 'upgraded', frames: 1, omitted: 0 },
]

describe('a socket a popup opens while its witness attaches', () => {
  for (const during of [
    'Network.enable',
    'Page.enable',
    'Page.getFrameTree',
    'Target.setAutoAttach',
  ])
    test(`is recorded whole under its document's origin during ${during}`, async () => {
      assert.deepEqual(await recorded(during, openSocket), whole(CANARY))
    })

  test('belongs to the document a navigation committed before it', async () => {
    const script = (emit: Emit): void => {
      navigate(emit, CANARY)
      openSocket(emit)
    }
    assert.deepEqual(await recorded('Page.getFrameTree', script), whole(CANARY))
  })

  test('never takes the origin of the document that replaced its own', async () => {
    const script = (emit: Emit): void => {
      openSocket(emit)
      navigate(emit, OTHER)
    }
    assert.deepEqual(await recorded('Page.getFrameTree', script, OTHER), whole(''))
    assert.deepEqual(await recorded('Target.setAutoAttach', script), whole(CANARY))
  })

  test("a child frame's navigation replaces no main document", async () => {
    const script = (emit: Emit): void => {
      openSocket(emit)
      navigate(emit, OTHER, 'F')
    }
    assert.deepEqual(await recorded('Page.getFrameTree', script), whole(CANARY))
  })
})
