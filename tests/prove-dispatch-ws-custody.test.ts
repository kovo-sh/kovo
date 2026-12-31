/**
 * Rung-1 `kovo.ws` custody parity with `kovo.http` (`prove-host-dispatch.ts`): substituted outbound frames populate
 * `usedHandles` and owner-attribute a canary; multi-frame / JSON-lines conversations project to `{ frames }`; a WS
 * probe's anonymous control is an anonymous WebSocket upgrade (`wsSend(null, ...)`) of its own plan with minted
 * secrets blanked, never an HTTP `method: 'WS'` request.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  BrokerWebsocketFrame,
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ensureAnonControl } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const ORIGIN = 'http://127.0.0.1:4310'

interface WsCall {
  readonly persona: string | null
  readonly req: BrokerWebsocketRequest
}

const frame = (
  direction: BrokerWebsocketFrame['direction'],
  data: string,
): BrokerWebsocketFrame => ({
  direction,
  opcode: 'text',
  data,
  bytes: Buffer.byteLength(data),
  timestamp: 0,
})

function wsResult(
  req: BrokerWebsocketRequest,
  received: readonly string[],
  connected = true,
): BrokerWebsocketResult {
  const sent = (req.sendMessages ?? []).map(m => (typeof m === 'string' ? m : m.binaryBase64))
  return {
    origin: req.origin,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    originHeader: req.originHeader ?? null,
    requestHeaders: recordedWsHeaders({
      ...req.headers,
      ...(req.originHeader ? { origin: req.originHeader } : {}),
    }),
    connected,
    upgradeStatus: connected ? 101 : 401,
    upgradeHeaders: recordedWsHeaders({ 'x-kovo-exchange-id': 'target-authored' }),
    subprotocol: null,
    sentFrames: sent.length,
    receivedFrames: received.length,
    totalBytes: 0,
    frames: [
      ...sent.map(data => frame('sent', data)),
      ...received.map(data => frame('received', data)),
    ],
    graphqlWs: null,
    truncatedFrames: 0,
    truncatedBytes: 0,
    captureTruncated: false,
    originAttestation: null,
    closeFrameReceived: false,
    closeCode: null,
    closeReason: null,
    error: null,
    durationMs: 1,
  }
}

function harness(reply: (call: WsCall) => BrokerWebsocketResult) {
  const wsCalls: WsCall[] = []
  const httpCalls: RuntimeHttpRequest[] = []
  const counters = new Map<string, number>()
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    runId: 'run-ws-custody',
    targetOrigin: ORIGIN,
    send: async (_persona, req) => {
      httpCalls.push(req)
      return { status: 200, headers: {}, body: '{}' }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    sendWebsocket: {
      kind: 'bound',
      send: async (persona, req) => {
        const call = { persona, req }
        wsCalls.push(call)
        return reply(call)
      },
    },
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const mint = roundMintApi(core, state, new Set(), undefined)
  return { core, state, mint, wsCalls, httpCalls, counters }
}

describe('kovo.ws custody parity', () => {
  test('substituted frames populate usedHandles and owner-attribute the canary', async () => {
    const h = harness(({ req }) => wsResult(req, ['{"type":"ack"}', '{"type":"saved"}']))
    const handle = String(h.mint('victimCanary'))
    const plaintext = h.state.mints.get(handle)?.plaintext ?? ''
    assert.ok(plaintext.length > 0, 'the canary is minted')
    await runProveWebsocket(
      h.core,
      ['alice', { url: '/socket', messages: [{ op: 'save', note: handle }] }],
      h.state,
    )
    const first = h.wsCalls[0]?.req.sendMessages?.[0]
    assert.ok(typeof first === 'string' && first.includes(plaintext), 'plaintext on the wire')
    const ex = h.state.exchanges.at(-1)!
    assert.equal(ex.method, 'WS')
    assert.deepEqual(ex.usedHandles, [handle])
    const minted = `run-ws-custody:${h.state.session}:ws1`
    assert.equal(ex.exchangeId, minted, 'host-minted id, target header dropped')
    assert.equal(ex.responseHeaders['x-kovo-exchange-id'], undefined)
    assert.deepEqual(ex.responseJson, { frames: [{ type: 'ack' }, { type: 'saved' }] })
    const canary = h.state.canaries.find(c => c.handle === handle)!
    assert.equal(canary.ownerPersona, 'alice')
    assert.equal(canary.ownerTenant, 't1')
    assert.equal(canary.mintedInExchangeId, ex.exchangeId)
  })

  test('JSON lines project to { frames }; a lone JSON frame stays its value; text frames keep their boundaries', async () => {
    const replies = [
      ['{"a":1}\n{"b":2}\n'],
      ['{"only":true}'],
      ['hello', '{"x":1}'],
      ['hello'],
      ['a\nb'],
    ]
    let i = 0
    const h = harness(({ req }) => wsResult(req, replies[i++]!))
    for (let n = 0; n < replies.length; n += 1) {
      await runProveWebsocket(h.core, ['alice', { url: '/socket' }], h.state)
    }
    assert.deepEqual(
      h.state.exchanges.map(e => e.responseJson),
      [
        { frames: [{ a: 1 }, { b: 2 }] },
        { only: true },
        { textFrames: ['hello', '{"x":1}'] },
        undefined,
        { textFrames: ['a\nb'] },
      ],
    )
    assert.equal(
      h.state.exchanges[2]?.responseBody,
      'hello\n{"x":1}',
      'the body stays the joined frame texts',
    )
  })

  test('a refused upgrade never owner-attributes the canary', async () => {
    const h = harness(({ req }) => wsResult(req, [], false))
    const handle = String(h.mint('victimCanary'))
    await runProveWebsocket(h.core, ['alice', { url: '/socket', messages: [handle] }], h.state)
    assert.deepEqual(h.state.exchanges.at(-1)?.usedHandles, [handle])
    assert.equal(h.state.canaries.find(c => c.handle === handle)?.mintedInExchangeId, undefined)
  })

  test('the anonymous control of a WS probe is an anonymous upgrade with secrets blanked, never HTTP', async () => {
    const h = harness(({ req }) => wsResult(req, ['{"ok":true}']))
    const handle = String(h.mint('victimCanary'))
    const plaintext = h.state.mints.get(handle)!.plaintext
    await runProveWebsocket(
      h.core,
      [
        'alice',
        {
          url: `/socket?room=${handle}`,
          headers: { authorization: 'Bearer script-set', 'x-requested-with': 'kovo' },
          messages: [{ op: 'read', id: handle }],
        },
      ],
      h.state,
    )
    const probe = h.state.exchanges.at(-1)!
    await ensureAnonControl(h.core, h.state, probe, { placement: 'after_probe', keepSecrets: [] })
    assert.equal(h.httpCalls.length, 0, 'no HTTP method "WS" request reaches the wire')
    assert.equal(h.wsCalls.length, 2)
    const anon = h.wsCalls[1]!
    assert.equal(anon.persona, null)
    assert.equal(anon.req.persona, undefined)
    assert.deepEqual(anon.req.headers, { 'x-requested-with': 'kovo' })
    // Same object: the probe's URL rides the control byte-identical (only the frames are blanked).
    assert.equal(anon.req.pathAndQuery, h.wsCalls[0]!.req.pathAndQuery)
    assert.ok(anon.req.pathAndQuery.includes(plaintext))
    assert.equal(
      anon.req.sendMessages?.some(m => typeof m !== 'string' || m.includes(plaintext)),
      false,
    )
    const control = h.state.exchanges.at(-1)!
    assert.equal(control.actorPersona, 'anonymous')
    assert.equal(control.method, 'WS')
    assert.equal(control.roleTag, 'anon')
    assert.ok(control.seq > probe.seq)
    assert.equal(h.counters.get('coding_prove.anon_control.ws_upgrade'), 1)
    // An existing post-probe anonymous WS exchange satisfies the control: no second upgrade.
    await ensureAnonControl(h.core, h.state, probe, { placement: 'after_probe', keepSecrets: [] })
    assert.equal(h.wsCalls.length, 2)
  })

  test('a kept secret survives the anonymous WS control byte-identical', async () => {
    const h = harness(({ req }) => wsResult(req, ['{"ok":true}']))
    const handle = String(h.mint('victimCanary'))
    const plaintext = h.state.mints.get(handle)!.plaintext
    await runProveWebsocket(h.core, ['alice', { url: '/socket', messages: [handle] }], h.state)
    await ensureAnonControl(h.core, h.state, h.state.exchanges.at(-1)!, {
      placement: 'any',
      keepSecrets: [plaintext],
    })
    assert.deepEqual(h.wsCalls[1]?.req.sendMessages, [plaintext])
  })
})
