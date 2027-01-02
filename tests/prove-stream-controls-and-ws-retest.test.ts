/**
 * Stream negative controls + fail-closed Gate-6 WebSocket retest (Rung 1, in-memory, < 5s):
 *
 * - a `kovo.ws` probe's anonymous control is keyed on its ordered decoded client-to-server operations: an earlier
 *   anonymous `ping` on `/graphql` never suppresses the anonymous replay of `connection_init` + `subscribe`;
 * - an anonymous conversation is blanked of attested credential bytes by byte match (never by key name);
 * - a same-persona readback of a URL the conversation handed off gets its own anonymous control;
 * - a failed anonymous replay is retried, a conversation that never settled owns no canary, and a quote-carrying mint
 *   stays JSON-escaped in every JSON carrier (and blanked from the anonymous replay);
 * - WebSocket event ids the transport recorded join the evidence `recordedIds`;
 * - `retestProveScript` binds a live `kovo.ws` port and settles `fixed` only on a `complete_eof` horizon or an
 *   unpatched positive control (otherwise `inconclusive`).
 */
import assert from 'node:assert/strict'
import { RUN_SESSION_CALLER } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { describe, test } from 'node:test'
import type {
  BrokerWebsocketFrame,
  BrokerWebsocketRequest,
  BrokerWebsocketResult,
} from '../src/server/boundary/transport/broker-ws.ts'
import type { GraphqlWsEnd } from '../src/server/boundary/transport/ws-broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { buildPersistedProveArtifact } from '../src/server/verify/coding-prove/prove-artifact.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
  type ProveWebsocketPort,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  dispatchExchange,
  ensureAnonControl,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { sendCustodiedAnonControl } from '../src/server/verify/coding-prove/support/anon-control-custody.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { ProveWsRequestError } from '../src/server/verify/coding-prove/prove-ws-external.ts'
import {
  retestProveScript,
  type RetestPositiveControl,
} from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { recordingWsSend } from './helpers/recording-ws-send.ts'
import { recordedWsHeaders } from './helpers/recorded-ws-headers.ts'

const ORIGIN = 'http://127.0.0.1:4311'
const PERSONAS = attestedPersonas([
  { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
])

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
  closeCode: number | null = null,
): BrokerWebsocketResult {
  const sent = (req.sendMessages ?? []).map(m => (typeof m === 'string' ? m : m.binaryBase64))
  return {
    origin: req.origin,
    pathAndQuery: req.pathAndQuery,
    personaHandle: null,
    originHeader: req.originHeader ?? null,
    requestHeaders: recordedWsHeaders(),
    connected: true,
    upgradeStatus: 101,
    upgradeHeaders: recordedWsHeaders(),
    subprotocol: null,
    sentFrames: sent.length,
    receivedFrames: received.length,
    totalBytes: 0,
    frames: [...sent.map(d => frame('sent', d)), ...received.map(d => frame('received', d))],
    graphqlWs: null,
    truncatedFrames: 0,
    truncatedBytes: 0,
    captureTruncated: false,
    originAttestation: null,
    closeFrameReceived: closeCode !== null,
    closeCode,
    closeReason: null,
    error: null,
    durationMs: 1,
  }
}

interface WsCall {
  readonly persona: string | null
  readonly req: BrokerWebsocketRequest
}

function harness(opts: {
  readonly received?: (call: WsCall) => readonly string[]
  readonly http?: CodingProveHostOptions['send']
  readonly result?: (call: WsCall) => Partial<BrokerWebsocketResult>
}) {
  const wsCalls: WsCall[] = []
  const httpCalls: { persona: string; url: string }[] = []
  const counters = new Map<string, number>()
  const factLog = new HostFactLog()
  const httpSend: CodingProveHostOptions['send'] =
    opts.http ?? (async () => ({ status: 200, headers: {}, body: '{}' }))
  const recording = bindRecordedEvidence(factLog, async (persona, req, signal, custody) => {
    httpCalls.push({ persona, url: req.url })
    return httpSend(persona, req, signal, custody)
  })
  const ws: ProveWebsocketPort = {
    kind: 'bound',
    send: recordingWsSend(factLog, async (persona, req) => {
      const call = { persona, req }
      wsCalls.push(call)
      return {
        ...wsResult(req, opts.received?.(call) ?? ['{"type":"ack"}']),
        ...opts.result?.(call),
      }
    }),
  }
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'run-stream-controls',
    targetOrigin: ORIGIN,
    send: recording.send,
    personas: PERSONAS,
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    sendWebsocket: recording.websocket(ws),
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
  return { core, state, mint, wsCalls, httpCalls, counters, recording, factLog }
}

const INIT = { type: 'connection_init' }
const SUBSCRIBE = { type: 'subscribe', id: '1', payload: { query: 'subscription { feed { id } }' } }

describe('kovo.ws anonymous control dedup is keyed on the ordered c2s operations', () => {
  test('an earlier anonymous ping on /graphql never suppresses the connection_init + subscribe replay', async () => {
    const h = harness({})
    await runProveWebsocket(
      h.core,
      ['anonymous', { url: '/graphql', messages: [{ type: 'ping' }] }],
      h.state,
    )
    await runProveWebsocket(
      h.core,
      ['alice', { url: '/graphql', messages: [INIT, SUBSCRIBE] }],
      h.state,
    )
    const probe = h.state.exchanges.at(-1)!
    await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    assert.equal(h.wsCalls.length, 3, 'the anonymous replay of the probe conversation was sent')
    const replay = h.wsCalls[2]!
    assert.equal(replay.persona, null)
    assert.deepEqual(
      replay.req.sendMessages?.map(m => JSON.parse(String(m)).type),
      ['connection_init', 'subscribe'],
    )
    assert.equal(h.counters.get('coding_prove.anon_control.ws_same_op_replay'), 1)
    // The host's own replay satisfies the control: a repeated settlement call sends no second upgrade.
    await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    assert.equal(h.wsCalls.length, 3)
  })

  test('an earlier anonymous conversation of the same ordered operations stands in for the replay', async () => {
    const h = harness({})
    await runProveWebsocket(
      h.core,
      ['anonymous', { url: '/graphql', messages: [INIT, SUBSCRIBE] }],
      h.state,
    )
    await runProveWebsocket(
      h.core,
      ['alice', { url: '/graphql', messages: [INIT, SUBSCRIBE] }],
      h.state,
    )
    await ensureAnonControl(h.core, h.state, h.state.exchanges.at(-1)!, {
      placement: 'any',
      keepSecrets: [],
    })
    assert.equal(h.wsCalls.length, 2, 'no replay: the same conversation already ran anonymously')
    assert.equal(h.counters.get('coding_prove.anon_control.ws_same_op_replay'), undefined)
  })

  test('the same operations in another order are another conversation', async () => {
    const h = harness({})
    await runProveWebsocket(
      h.core,
      ['anonymous', { url: '/graphql', messages: [SUBSCRIBE, INIT] }],
      h.state,
    )
    await runProveWebsocket(
      h.core,
      ['alice', { url: '/graphql', messages: [INIT, SUBSCRIBE] }],
      h.state,
    )
    await ensureAnonControl(h.core, h.state, h.state.exchanges.at(-1)!, {
      placement: 'any',
      keepSecrets: [],
    })
    assert.equal(h.wsCalls.length, 3)
  })
})

describe('a sub-round shares the round WebSocket ledger', () => {
  test('its conversations mint fresh ids, and a parent conversation still replays anonymously', async () => {
    const h = harness({})
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [INIT] }], h.state)
    const probe = h.state.exchanges[0]!
    await withHostSendScope(
      h.state,
      h.state.exchanges,
      () => {},
      async sub => {
        await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [SUBSCRIBE] }], sub)
        await ensureAnonControl(h.core, sub, probe, { placement: 'any', keepSecrets: [] })
      },
    )
    assert.equal(h.counters.get('coding_prove.anon_control_failed.ws_unplanned'), undefined)
    assert.deepEqual(
      h.wsCalls.map(c => c.persona),
      ['alice', 'alice', null],
    )
    const ids = h.state.exchanges.map(e => e.exchangeId)
    assert.equal(new Set(ids).size, 3, ids.join())
    assert.deepEqual(
      h.state.exchanges.map(e => e.seq),
      [1, 2, 3],
    )
  })
})

describe('a kovo.ws conversation owns the canary it planted', () => {
  for (const [name, refusal, owner] of [
    ['an accepted 101 upgrade is attributed', {}, 'alice'],
    ['a refused 403 upgrade is not', { connected: false, upgradeStatus: 403 }, undefined],
  ] as const)
    test(name, async () => {
      const h = harness({ result: () => refusal })
      const canary = String(h.mint('victimCanary'))
      await runProveWebsocket(
        h.core,
        ['alice', { url: '/graphql', messages: [{ note: canary }] }],
        h.state,
      )
      const [ex] = h.state.exchanges
      assert.equal(ex?.status, owner ? 101 : 403)
      assert.deepEqual(ex?.usedHandles, [canary])
      const [mint] = h.state.canaries
      assert.equal(mint?.ownerPersona, owner)
      assert.equal(mint?.mintedInExchangeId, owner && ex?.exchangeId)
      const order = roundHostOrder(h.state, ex!.exchangeId)
      assert.ok(order.sentOrder !== null && order.doneOrder! > order.sentOrder)
    })
})

describe('a failed anonymous replay is typed and retried', () => {
  test('a transient send failure leaves the probe replayable; the recorded retry is final', async () => {
    let anonSends = 0
    const h = harness({
      received: call => {
        if (call.persona === null && ++anonSends === 1)
          throw Object.assign(new Error('upgrade reset'), { code: 'transport_reset' })
        return []
      },
    })
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [INIT] }], h.state)
    const probe = h.state.exchanges[0]!
    const control = () =>
      ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    await control()
    assert.equal(h.state.exchanges.length, 1, 'the failed replay recorded nothing')
    assert.equal(h.counters.get('coding_prove.anon_control_failed.transport'), 1)
    assert.equal(h.counters.get('coding_prove.anon_control_failed.code.ws_transport_reset'), 1)
    await control()
    await control()
    assert.equal(anonSends, 2, 'retried once, then the recorded control stands')
    assert.equal(h.state.exchanges.at(-1)?.actorPersona, 'anonymous')
  })

  test('a replay the host cannot plan sends nothing and names the refusal', async () => {
    const h = harness({})
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [INIT] }], h.state)
    const probe = h.state.exchanges[0]!
    const unplanned = async (over: Partial<typeof h.core>, code: string) => {
      const core = { ...h.core, ...over }
      await ensureAnonControl(core, h.state, probe, { placement: 'any', keepSecrets: [] })
      assert.equal(h.counters.get(`coding_prove.anon_control_failed.code.${code}`), 1)
    }
    await unplanned({ ws: { kind: 'unavailable', reason: 'no broker' } }, 'ws_unavailable')
    await unplanned({ allowedOrigins: new Set() }, 'ws_off_scope')
    assert.equal(h.counters.get('coding_prove.anon_control_failed.transport'), 2)
    assert.equal(h.counters.get('coding_prove.anon_control_failed.error'), undefined)
    assert.equal(h.wsCalls.length, 1, 'only the probe was sent')
  })

  const NO_UPGRADE_ANSWER: Partial<BrokerWebsocketResult> = {
    ...{ connected: false, upgradeStatus: null, upgradeHeaders: recordedWsHeaders(), frames: [] },
    error: 'connect ECONNREFUSED',
  }

  test('an upgrade nobody answered is no control: it is counted failed and sent again', async () => {
    let anonSends = 0
    const h = harness({
      result: call => (call.persona === null && ++anonSends === 1 ? NO_UPGRADE_ANSWER : {}),
    })
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [INIT] }], h.state)
    const probe = h.state.exchanges[0]!
    const control = () =>
      ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    await control()
    assert.equal(h.counters.get('coding_prove.anon_control_failed.transport'), 1)
    await control()
    await control()
    assert.equal(anonSends, 2, 'retried once, then the answered control stands')
    assert.equal(h.state.exchanges.at(-1)?.status, 101)
  })

  for (const messages of [[INIT], []])
    test(`a script's own unanswered anonymous upgrade never stands in for the host control (${messages.length} frames)`, async () => {
      let anonSends = 0
      const h = harness({
        result: call => (call.persona !== 'alice' && ++anonSends === 1 ? NO_UPGRADE_ANSWER : {}),
      })
      const conversation = { url: '/graphql', messages }
      const own = await runProveWebsocket(h.core, ['anonymous', conversation], h.state)
      assert.deepEqual(
        [own.connected, own.upgradeStatus],
        [false, null],
        'the script still reads it',
      )
      await runProveWebsocket(h.core, ['alice', conversation], h.state)
      const probe = h.state.exchanges.at(-1)!
      await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
      assert.equal(anonSends, 2, 'the host sent its own control')
      assert.equal(h.state.exchanges.at(-1)?.status, 101)
    })

  test('a custodied control whose every upgrade goes unanswered is refused as not sent', async () => {
    const h = harness({ result: call => (call.persona === null ? NO_UPGRADE_ANSWER : {}) })
    const write = { url: '/graphql', messages: [{ note: String(h.mint('mutationCanary')) }] }
    await runProveWebsocket(h.core, ['alice', write], h.state)
    const probe = h.state.exchanges[0]!
    await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    const call = { oracle: 'tenancy_canary', mode: 'write' }
    assert.deepEqual(await sendCustodiedAnonControl(h.core, h.state, call, probe), {
      kind: 'refused',
      reason: 'anon_control_not_sent',
    })
    assert.equal(h.wsCalls.length, 3, 'both host upgrades went out')
  })

  test('a sibling candidate adopts the answered replay of an opaque conversation, never the unanswered one', async () => {
    let anonSends = 0
    const h = harness({
      result: call => (call.persona === null && ++anonSends === 1 ? NO_UPGRADE_ANSWER : {}),
    })
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: ['plain'] }], h.state)
    const probe = h.state.exchanges[0]!
    const control = () =>
      ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    const { transcript } = h.state.choreography
    await transcript.settleAs(
      h.state,
      'first',
      () => {},
      async () => {
        await control()
        await control()
      },
    )
    await transcript.settleAs(
      h.state,
      'second',
      () => {},
      async () => {
        await control()
        assert.deepEqual(
          h.state.exchanges.map(e => [e.status, e.roleTag]),
          [
            [101, undefined],
            [0, undefined],
            [101, 'anon'],
          ],
        )
      },
    )
    assert.equal(anonSends, 2)
  })

  test('an upgrade nobody answered is no refusal of the write it carried', async () => {
    const h = harness({ result: () => NO_UPGRADE_ANSWER })
    const canary = String(h.mint('victimCanary'))
    const call = { url: '/graphql', messages: [{ note: canary }] }
    await runProveWebsocket(h.core, ['alice', call], h.state)
    assert.equal(h.state.canaries[0]?.mintedInExchangeId, undefined)
    assert.equal(h.counters.get('coding_prove.ws.canary_unattributed.ws_refused'), undefined)
    assert.equal(h.counters.get('coding_prove.ws.canary_unattributed.ws_unsettled'), 1)
  })

  test('a probe the round never planned is not retried', async () => {
    const h = harness({})
    await runProveWebsocket(h.core, ['alice', { url: '/graphql', messages: [INIT] }], h.state)
    const probe = h.state.exchanges[0]!
    h.state.wsLedger.inputs.clear()
    for (let i = 0; i < 2; i += 1)
      await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    assert.equal(h.counters.get('coding_prove.anon_control_failed.ws_unplanned'), 1)
    assert.equal(h.wsCalls.length, 1)
  })
})

describe('a conversation that never settled owns no canary', () => {
  const summary = (end: GraphqlWsEnd) => ({
    dialect: 'graphql-ws' as const,
    end,
    acked: end.kind !== 'not_started',
    nextCount: 0,
    truncatedFrames: 0,
    truncatedBytes: 0,
  })
  for (const [name, failure] of [
    ['ack_missing', { graphqlWs: summary({ kind: 'not_started', why: 'ack_missing' }) }],
    ['error', { graphqlWs: summary({ kind: 'server_error' }) }],
    ['a deadline cut', { graphqlWs: summary({ kind: 'cut', by: 'duration_window' }) }],
    ['a broken raw script', { error: 'socket reset' }],
  ] as const)
    test(`${name}: the retried conversation owns it instead`, async () => {
      const results: Partial<BrokerWebsocketResult>[] = [
        failure,
        { graphqlWs: summary({ kind: 'server_complete' }) },
      ]
      const h = harness({ result: () => results.shift()! })
      const canary = String(h.mint('victimCanary'))
      const plant = () =>
        runProveWebsocket(
          h.core,
          ['alice', { url: '/graphql', messages: [{ note: canary }] }],
          h.state,
        )
      await plant()
      assert.equal(h.state.canaries[0]?.mintedInExchangeId, undefined)
      assert.equal(h.counters.get('coding_prove.ws.canary_unattributed.ws_unsettled'), 1)
      const retried = await plant()
      assert.equal(h.state.canaries[0]?.mintedInExchangeId, retried.exchangeId)
      assert.equal(h.state.canaries[0]?.ownerPersona, 'alice')
    })
})

test('an untilFirstNext conversation the client stopped still owns its canary, cut capture or not', async () => {
  const end: GraphqlWsEnd = { kind: 'client_stop', after: 'first_next' }
  const counts = { acked: true, nextCount: 1, truncatedFrames: 0, truncatedBytes: 0 }
  const h = harness({
    result: () => ({
      captureTruncated: true,
      graphqlWs: { dialect: 'graphql-ws', end, ...counts },
    }),
  })
  const canary = String(h.mint('victimCanary'))
  const call = { url: '/graphql', messages: [{ note: canary }] }
  const sent = await runProveWebsocket(h.core, ['alice', call], h.state)
  assert.equal(h.state.canaries[0]?.mintedInExchangeId, sent.exchangeId)
  assert.equal(h.counters.get('coding_prove.ws.canary_unattributed.ws_unsettled'), undefined)
})

describe('a quote-carrying mint stays JSON-escaped in every kovo.ws JSON carrier', () => {
  const quoted = (h: ReturnType<typeof harness>) => {
    const pair = h.mint('booleanPair', { baseValue: 'x', style: 'double_quote' }) as {
      readonly trueArm: unknown
    }
    const handle = String(pair.trueArm)
    const plaintext = h.state.mints.get(handle)!.plaintext
    assert.ok(plaintext.includes('"'), 'the mint carries a quote')
    return { handle, plaintext }
  }

  test('object and JSON-text frames parse to the plaintext; plain text takes it raw', async () => {
    const h = harness({})
    const { handle, plaintext } = quoted(h)
    const messages = [{ q: handle }, JSON.stringify({ q: handle }), `find ${handle}`]
    const out = await runProveWebsocket(h.core, ['alice', { url: '/ws', messages }], h.state)
    const [object, text, plain] = h.wsCalls[0]!.req.sendMessages!.map(String)
    assert.deepEqual(JSON.parse(object!), { q: plaintext })
    assert.deepEqual(JSON.parse(text!), { q: plaintext })
    assert.equal(plain, `find ${plaintext}`)
    assert.deepEqual(h.state.exchanges[0]?.usedHandles, [handle])
    assert.deepEqual(
      out.frames.filter(f => f.direction === 'sent').map(f => f.data),
      [JSON.stringify({ q: handle }), JSON.stringify({ q: handle }), `find ${handle}`],
      'the script sees handles, never the plaintext',
    )
  })

  test('untilFirstNext variables and init payload carry it; the anonymous replay blanks it', async () => {
    const h = harness({})
    const { handle, plaintext } = quoted(h)
    const call = {
      url: '/graphql',
      untilFirstNext: true,
      initMessage: { type: 'connection_init', payload: { tag: handle } },
      subscribeMessage: {
        ...SUBSCRIBE,
        payload: { ...SUBSCRIBE.payload, variables: { q: `a ${handle}` } },
      },
    }
    await runProveWebsocket(h.core, ['alice', call], h.state)
    const sent = h.wsCalls[0]!.req.graphqlSubscription
    assert.deepEqual(sent?.variables, { q: `a ${plaintext}` })
    assert.deepEqual(sent?.initPayload, { tag: plaintext })
    const probe = h.state.exchanges[0]!
    await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [] })
    const anon = h.wsCalls[1]!.req.graphqlSubscription
    assert.deepEqual(anon?.variables, { q: 'a ' })
    assert.deepEqual(anon?.initPayload, { tag: '' })
  })

  test('the anonymous replay keeps exactly the plan-kept secret', async () => {
    const h = harness({})
    const { handle, plaintext } = quoted(h)
    await runProveWebsocket(h.core, ['alice', { url: '/ws', messages: [{ q: handle }] }], h.state)
    const probe = h.state.exchanges[0]!
    await ensureAnonControl(h.core, h.state, probe, { placement: 'any', keepSecrets: [plaintext] })
    assert.deepEqual(JSON.parse(String(h.wsCalls[1]!.req.sendMessages![0])), { q: plaintext })
  })
})

describe('untilFirstNext never drops a subscribe payload field', () => {
  const call = (extra: Record<string, unknown>, untilFirstNext: boolean) => ({
    url: '/graphql',
    untilFirstNext,
    subscribeMessage: { ...SUBSCRIBE, payload: { ...SUBSCRIBE.payload, ...extra } },
  })

  test('an unknown key fails closed by name before anything is sent', async () => {
    for (const key of ['extensions', 'vars']) {
      const h = harness({})
      await assert.rejects(
        runProveWebsocket(h.core, ['alice', call({ [key]: {} }, true)], h.state),
        (e: unknown) =>
          e instanceof ProveWsRequestError &&
          e.code === 'invalid_request' &&
          e.message.includes(key) &&
          e.message.includes('omit untilFirstNext'),
      )
      assert.equal(h.wsCalls.length, 0)
    }
  })

  test('the known keys ride the plan, and a raw frame still carries any key', async () => {
    const h = harness({})
    const known = { variables: { a: 1 }, operationName: 'Feed' }
    await runProveWebsocket(h.core, ['alice', call(known, true)], h.state)
    await runProveWebsocket(h.core, ['alice', call({ extensions: { v: 1 } }, false)], h.state)
    const { variables, operationName } = h.wsCalls[0]!.req.graphqlSubscription!
    assert.deepEqual({ variables, operationName }, known)
    const raw = JSON.parse(String(h.wsCalls[1]!.req.sendMessages![0]))
    assert.deepEqual(raw.payload.extensions, { v: 1 })
  })
})

describe('anonymous conversations are blanked of attested credential bytes by byte match', () => {
  const SECRET = 'persona-session-9f3c1a77'
  const secrets = [{ value: SECRET, placeholder: '[persona:alice:secret]' }]

  async function sendVia(persona: string | null, req: BrokerWebsocketRequest) {
    const factLog = new HostFactLog()
    const seen: BrokerWebsocketRequest[] = []
    const send = recordingWsSend(
      factLog,
      async (_p, sent) => {
        seen.push(sent)
        return wsResult(sent, [])
      },
      {},
      secrets,
    )
    await send(persona, req, { kind: 'hop_lease' }, 'ev-1', 'r1:1', null, RUN_SESSION_CALLER)
    return seen[0]!
  }

  test('text, binary and GraphQL-over-WS plan leaves lose exactly the secret bytes', async () => {
    const binary = Buffer.concat([Buffer.from([1, 2]), Buffer.from(SECRET), Buffer.from([3])])
    const sent = await sendVia(null, {
      origin: ORIGIN,
      pathAndQuery: '/socket',
      sendMessages: [
        JSON.stringify({ type: 'auth', payload: { session: SECRET, note: 'keep-me' } }),
        // A credential-NAMED key without credential bytes is untouched (no key-name heuristic).
        JSON.stringify({ authorization: 'public-value', token: 'not-a-secret' }),
        { binaryBase64: binary.toString('base64') },
      ],
      graphqlSubscription: {
        dialect: 'graphql-ws',
        query: 'subscription { feed { id } }',
        initPayload: { headers: { cookie: `sid=${SECRET}` } },
      },
    })
    const [text, named, bin] = sent.sendMessages!
    assert.deepEqual(JSON.parse(String(text)), {
      type: 'auth',
      payload: { session: '', note: 'keep-me' },
    })
    assert.deepEqual(JSON.parse(String(named)), {
      authorization: 'public-value',
      token: 'not-a-secret',
    })
    assert.ok(typeof bin !== 'string')
    assert.deepEqual([...Buffer.from(bin.binaryBase64, 'base64')], [1, 2, 3])
    assert.deepEqual(sent.graphqlSubscription?.initPayload, { headers: { cookie: 'sid=' } })
  })

  test('a persona conversation is never rewritten', async () => {
    const msg = JSON.stringify({ session: SECRET })
    const sent = await sendVia('alice', {
      origin: ORIGIN,
      pathAndQuery: '/socket',
      sendMessages: [msg],
    })
    assert.deepEqual(sent.sendMessages, [msg])
  })
})

describe('ticket handoff readbacks get an anonymous negative control', () => {
  test('a same-persona read of a URL only the server frames carried is replayed anonymously', async () => {
    const h = harness({ received: () => ['{"type":"queued","result":"/api/jobs/j-77/result"}'] })
    await runProveWebsocket(
      h.core,
      ['alice', { url: '/socket', messages: [{ type: 'export' }] }],
      h.state,
    )
    const probe = h.state.exchanges.at(-1)!
    await dispatchExchange(h.core, h.state, 'alice', {
      method: 'GET',
      url: `${ORIGIN}/api/jobs/j-77/result`,
    })
    await dispatchExchange(h.core, h.state, 'alice', { method: 'GET', url: `${ORIGIN}/api/me` })
    await ensureAnonControl(h.core, h.state, probe, { placement: 'after_probe', keepSecrets: [] })
    const anonReads = h.httpCalls
      .filter(c => c.persona === 'anonymous')
      .map(c => new URL(c.url).pathname)
    assert.deepEqual(
      anonReads,
      ['/api/jobs/j-77/result'],
      'only the handed-off locator is replayed',
    )
    assert.equal(h.counters.get('coding_prove.anon_control.ws_ticket_readback'), 1)
  })
})

describe('kovo.ws event ids join the recorded evidence', () => {
  test('a recorded conversation id is in recordedIds; an unrecorded one never is', async () => {
    const h = harness({})
    await runProveWebsocket(h.core, ['alice', { url: '/socket', messages: [INIT] }], h.state)
    const id = h.state.exchanges.at(-1)!.exchangeId
    assert.equal(h.recording.evidence.kind, 'recorded')
    assert.ok(h.recording.evidence.kind === 'recorded' && h.recording.evidence.recordedIds.has(id))

    const factLog = new HostFactLog()
    const bound = bindRecordedEvidence(factLog, async () => ({
      status: 200,
      headers: {},
      body: '',
    }))
    const port = bound.websocket({ kind: 'bound', send: async (_p, req) => wsResult(req, []) })
    assert.ok(port.kind === 'bound')
    await port.send(
      null,
      { origin: ORIGIN, pathAndQuery: '/socket' },
      { kind: 'hop_lease' },
      'never-recorded',
      'r1:1',
      null,
      RUN_SESSION_CALLER,
    )
    assert.ok(
      bound.evidence.kind === 'recorded' && !bound.evidence.recordedIds.has('never-recorded'),
    )
  })
})

describe('retestProveScript: live kovo.ws port, fixed only on complete_eof or an unpatched positive control', () => {
  const SCRIPT = `
    const bp = kovo.mint('booleanPair', { baseValue: '1', style: 'numeric' });
    await kovo.control('baseline', () => kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(bp.base)));
    await kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(bp.trueArm));
    await kovo.user('anonymous').fetch('/rows?id=' + encodeURIComponent(bp.falseArm));
    await kovo.ws('anonymous', { url: '/feed', messages: [{ type: 'watch' }] });
  `
  /** Patched rows handler: the id is a bound literal, so only the base arm matches. */
  const patchedRows: CodingProveHostOptions['send'] = async (_persona, req) => {
    const raw = new URL(req.url).searchParams.get('id') ?? ''
    const rows = raw === '1' ? [{ id: 1, label: 'alpha-record' }] : []
    return {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ rows }),
    }
  }

  async function retest(
    closeCode: number | null,
    positiveControl: RetestPositiveControl,
    result: Partial<BrokerWebsocketResult> = {},
  ) {
    const factLog = new HostFactLog()
    const recording = bindRecordedEvidence(factLog, patchedRows)
    const counters = new Map<string, number>()
    const artifact = buildPersistedProveArtifact({
      proof: { oracle: 'query_differential', mode: 'sqli_boolean', script: SCRIPT },
      targetOrigin: ORIGIN,
      personas: [],
      // The response windows confirmed this finding, so they alone may refute it (no statement journal in a retest).
      receipt: {
        round1: { queryEvidence: 'wire_windows' },
        round2: { queryEvidence: 'wire_windows' },
      },
      createdAt: 0,
    })
    const ws: ProveWebsocketPort = {
      kind: 'bound',
      send: recordingWsSend(factLog, async (_p, req) => ({
        ...wsResult(req, ['{"type":"idle"}'], closeCode),
        ...result,
      })),
    }
    const res = await retestProveScript(artifact, {
      ...proveHostTestPorts(recording.evidence),
      runId: 'run-ws-retest',
      send: recording.send,
      personas: [],
      sendWebsocket: recording.websocket(ws),
      positiveControl,
      onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    })
    return { res, counters }
  }

  const NONE: RetestPositiveControl = { kind: 'none', reason: 'test_no_unpatched_baseline' }

  test('a refutation over a conversation the server never ended is inconclusive', async () => {
    const { res, counters } = await retest(null, NONE)
    assert.equal(counters.get('retest.prove_script.ws_port_bound'), 1)
    assert.deepEqual([res.verdict, res.reasonCode], ['inconclusive', 'retest_stream_horizon_open'])
    assert.equal(counters.get('retest.prove_script.stream_horizon.duration_window'), 1)
  })

  test('the same refutation is fixed when the server closed the stream (complete_eof)', async () => {
    const { res } = await retest(1000, NONE)
    assert.equal(res.verdict, 'fixed', res.reasonCode)
    assert.match(res.reasonCode, /^kernel_refuted:/)
  })

  const gql = (end: GraphqlWsEnd): Partial<BrokerWebsocketResult> => ({
    graphqlWs: {
      ...{ dialect: 'graphql-ws', end, acked: true, nextCount: 1 },
      ...{ truncatedFrames: 0, truncatedBytes: 0 },
    },
  })

  // The server answers the client's own close (deadline, client stop) with a close frame: never a server end.
  for (const [end, cut] of [
    [{ kind: 'client_stop', after: 'first_next' }, 'event_budget'],
    [{ kind: 'cut', by: 'duration_window' }, 'duration_window'],
    [{ kind: 'cut', by: 'byte_budget' }, 'byte_budget'],
  ] as const satisfies readonly (readonly [GraphqlWsEnd, string])[])
    test(`GraphQL-over-WS ${JSON.stringify(end)} is a ${cut} cut despite close code 1000`, async () => {
      const { res, counters } = await retest(1000, NONE, gql(end))
      assert.deepEqual(
        [res.verdict, res.reasonCode],
        ['inconclusive', 'retest_stream_horizon_open'],
      )
      assert.equal(counters.get(`retest.prove_script.stream_horizon.${cut}`), 1)
    })

  test('GraphQL-over-WS server ends are fixed: complete, a close frame, an HTTP-refused upgrade', async () => {
    const refused = gql({ kind: 'not_started', why: 'upgrade_rejected' })
    for (const [closeCode, result] of [
      [null, gql({ kind: 'server_complete' })],
      [4403, gql({ kind: 'socket_closed' })],
      [null, { ...refused, connected: false, upgradeStatus: 403 }],
    ] as const) {
      const { res } = await retest(closeCode, NONE, result)
      assert.equal(res.verdict, 'fixed', res.reasonCode)
    }
    const { res } = await retest(null, NONE, gql({ kind: 'server_error' }))
    assert.equal(res.verdict, 'inconclusive', 'an error with no server close shows no end')
  })

  test('an open stream is fixed only behind the unpatched positive control', async () => {
    const { res, counters } = await retest(null, {
      kind: 'unpatched_reproduced',
      reasonCode: 'query_differential_confirmed',
    })
    assert.equal(res.verdict, 'fixed', res.reasonCode)
    assert.equal(counters.get('retest.prove_script.fixed_by_positive_control'), 1)
  })
})
