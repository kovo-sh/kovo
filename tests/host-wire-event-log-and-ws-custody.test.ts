/**
 * C91 M1 / M3: the single-axis HMAC-sealed `HostWireEventLog` and pre-redaction WebSocket Plane-1 custody.
 *
 * - Interleaved HTTP / WS / SSE / OOB / browser / async-poll records take strictly increasing host ticks under one
 *   epoch, every event's seal verifies, and a tampered event fails closed.
 * - A missing / empty signing key is rejected at construction (no unsigned fallback).
 * - Two personas over WS keep distinct `credentialFingerprint` / `wireBindingHmac` although both redact identically.
 * - A header-less anonymous upgrade that sends a custody credential inside a `c2s` frame downgrades to `unattested`;
 *   the clean twin (credential-free frames, or an attested persona repeating its own credential) stays put.
 *
 * Defensive QA verification only: host-minted fixture values, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { ContractViolationError } from '../src/server/core/contracts/index.ts'
import type { HostTick } from '../src/server/core/http/stream-horizon.ts'
import {
  attestWsUpgradeCredentials,
  joinWsMidstreamCredentialCustody,
  WS_CREDENTIAL_ATTESTED_EVENT,
  WS_MID_STREAM_CREDENTIAL_CHANGE_EVENT,
  type WsCustodyEventSink,
  type WsCustodyFrame,
  type WsUpgradeCustodyInput,
} from '../src/server/boundary/transport/broker-ws-plane1-custody.ts'
import { BrokerWireAuthCustody } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { mintWireEventSigningKey, type WireEventSigningKey } from '../src/server/host-fact-hmac.ts'
import { HostWireEventLog, wireDigest, type WireEvent } from '../src/server/host-wire-event-log.ts'

const RUN = 'run-wire-1'

function recordingSink(): WsCustodyEventSink & { kinds: string[] } {
  const kinds: string[] = []
  return {
    kinds,
    insertSecondOrderCanary: () => {
      throw new Error('ws custody never mints second-order canaries')
    },
    event: (_runId, kind) => {
      kinds.push(kind)
      return undefined
    },
  }
}

function upgrade(overrides: Partial<WsUpgradeCustodyInput>): WsUpgradeCustodyInput {
  return {
    runKey: RUN,
    url: new URL('ws://127.0.0.1:9/socket'),
    outboundHeaders: { host: '127.0.0.1:9', upgrade: 'websocket' },
    hostAddedHeaderNames: [],
    vaultCookieNames: [],
    jarCookieNames: [],
    personaHandle: null,
    session: null,
    authMutated: false,
    secrets: [],
    rawResponseHeaders: {},
    nowMs: 1_700_000_000_000,
    ...overrides,
  }
}

const frame = (seq: number, direction: 'sent' | 'received', text: string): WsCustodyFrame => ({
  seq,
  direction,
  rawBytes: Buffer.from(text, 'utf8'),
})

describe('HostWireEventLog', () => {
  test('interleaved transports share one strictly increasing tick axis under one epoch', () => {
    const log = new HostWireEventLog({
      runId: RUN,
      epochId: 'epoch-a',
      signingKey: mintWireEventSigningKey(),
    })
    log.recordHttpExchangeEvent({
      exchangeId: 'ex-1',
      method: 'GET',
      url: 'http://127.0.0.1:9/a',
      status: 200,
      personaHandle: 'alice',
      credentialFingerprint: null,
    })
    log.recordWsOpenEvent({
      connectionId: 'ws-1',
      url: 'ws://127.0.0.1:9/s',
      status: 101,
      attestation: { kind: 'anonymous' },
    })
    log.recordSseEvent({
      kind: 'sse_open',
      streamId: 'sse-1',
      url: 'http://127.0.0.1:9/e',
      status: 200,
    })
    log.recordWsFrameEvent({
      connectionId: 'ws-1',
      frameSeq: 1,
      direction: 'c2s',
      opcode: 'text',
      byteLength: 2,
      sha256: wireDigest('hi'),
    })
    log.recordOobCallbackEvent({ callbackId: 'cb-1', channel: 'http', sourceAddress: '127.0.0.1' })
    log.recordSseEvent({
      kind: 'sse_event',
      streamId: 'sse-1',
      streamTick: 7 as HostTick,
      eventType: 'message',
      eventId: null,
      dataSha256: wireDigest('x'),
    })
    log.recordBrowserSinkEvent({
      traceId: 'tr-1',
      sink: 'innerHTML',
      pageUrl: 'http://127.0.0.1:9/p',
    })
    log.recordAsyncPollEvent({
      pollId: 'p-1',
      url: 'http://127.0.0.1:9/job',
      status: 202,
      attempt: 1,
    })
    log.recordSseEvent({
      kind: 'sse_close',
      streamId: 'sse-1',
      horizon: 'complete_eof',
      trailingFragment: false,
    })

    const events = log.snapshotEvents()
    assert.deepEqual(
      events.map(e => e.kind),
      [
        'http_exchange',
        'ws_open',
        'sse_open',
        'ws_frame',
        'oob_callback',
        'sse_event',
        'browser_sink',
        'async_poll',
        'sse_close',
      ],
    )
    for (let i = 1; i < events.length; i++) assert.ok(events[i]!.tick > events[i - 1]!.tick)
    assert.ok(events.every(e => e.epoch.id === 'epoch-a' && e.runId === RUN && Object.isFrozen(e)))
    assert.ok(events.every(e => log.verifyEventSeal(e)))
    assert.deepEqual(log.counters(), {
      'wire_event_log.recorded.http_exchange': 1,
      'wire_event_log.recorded.oob_callback': 1,
      'wire_event_log.recorded.browser_sink': 1,
      'egress.ws.wire_frames_recorded': 1,
    })

    const tampered = { ...events[0]!, status: 403 } as WireEvent
    assert.equal(log.verifyEventSeal(tampered), false)
    const foreign = new HostWireEventLog({
      runId: RUN,
      epochId: 'epoch-a',
      signingKey: mintWireEventSigningKey(),
    })
    assert.equal(foreign.verifyEventSeal(events[0]!), false)

    log.dispose()
    assert.equal(log.snapshotEvents().length, 0)
    assert.throws(() =>
      log.recordOobCallbackEvent({ callbackId: 'cb-2', channel: 'dns', sourceAddress: '::1' }),
    )
  })

  test('a missing or empty signing key is rejected (no unsigned fallback)', () => {
    assert.throws(
      () =>
        new HostWireEventLog({
          runId: RUN,
          epochId: 'e',
          signingKey: new Uint8Array(0) as WireEventSigningKey,
        }),
      ContractViolationError,
    )
    assert.throws(
      () =>
        new HostWireEventLog({
          runId: RUN,
          epochId: 'e',
          signingKey: undefined as unknown as WireEventSigningKey,
        }),
      ContractViolationError,
    )
  })
})

describe('broker WS Plane-1 custody', () => {
  test('distinct personas over WS keep distinct fingerprints and binding HMACs pre-redaction', () => {
    const custody = new BrokerWireAuthCustody()
    const sink = recordingSink()
    const persona = (handle: string, token: string) =>
      attestWsUpgradeCredentials(
        custody,
        sink,
        upgrade({
          outboundHeaders: { host: '127.0.0.1:9', authorization: `Bearer ${token}` },
          hostAddedHeaderNames: ['authorization'],
          personaHandle: handle,
          secrets: [{ value: token, placeholder: `[persona:${handle}]` }],
        }),
      )
    const a = persona('alice', 'tok-alice-0123456789')
    const b = persona('bob', 'tok-bob-9876543210')
    const a2 = persona('alice', 'tok-alice-0123456789')
    assert.equal(a.attestation.kind, 'attested')
    assert.equal(b.attestation.kind, 'attested')
    assert.notEqual(a.credentialFingerprint, b.credentialFingerprint)
    assert.notEqual(a.wireBindingHmac, b.wireBindingHmac)
    assert.equal(a.credentialFingerprint, a2.credentialFingerprint)
    assert.equal(a.wireBindingHmac, a2.wireBindingHmac)
    assert.deepEqual(a.wireRequest.hostAddedHeaders, ['authorization'])
    assert.equal(a.wireCredentialProvenance.source, 'persona_vault')
    assert.equal(a.wireCredentialProvenance.personaHandle, 'alice')
    assert.deepEqual(a.wireCredentialProvenance.vaultHeaderNames, ['authorization'])
    assert.equal(sink.kinds.filter(k => k === WS_CREDENTIAL_ATTESTED_EVENT).length, 3)

    // A persona repeating its own upgrade credential inside a frame is no credential change.
    const joined = joinWsMidstreamCredentialCustody(
      custody,
      sink,
      a,
      [frame(1, 'sent', '{"auth":"tok-alice-0123456789"}')],
      [{ value: 'tok-alice-0123456789', placeholder: '[persona:alice]' }],
    )
    assert.equal(joined.attestation.kind, 'attested')
  })

  test('anonymous upgrade authenticating inside a c2s frame downgrades to unattested', () => {
    const custody = new BrokerWireAuthCustody()
    const sink = recordingSink()
    const secrets = [{ value: 'tok-alice-0123456789', placeholder: '[persona:alice]' }]
    const anon = attestWsUpgradeCredentials(custody, sink, upgrade({ secrets }))
    assert.equal(anon.attestation.kind, 'anonymous')
    assert.equal(anon.credentialFingerprint, null)
    assert.equal(anon.wireBindingHmac, null)
    assert.equal(anon.wireCredentialProvenance.authenticated, false)

    // Clean twin: the server echoing the secret (s2c) and credential-free c2s frames keep the upgrade anonymous.
    const clean = joinWsMidstreamCredentialCustody(
      custody,
      sink,
      anon,
      [frame(1, 'sent', '{"type":"ping"}'), frame(2, 'received', 'tok-alice-0123456789')],
      secrets,
    )
    assert.equal(clean.attestation.kind, 'anonymous')

    const changed = joinWsMidstreamCredentialCustody(
      custody,
      sink,
      anon,
      [
        frame(1, 'sent', '{"type":"ping"}'),
        frame(3, 'sent', '{"type":"auth","token":"tok-alice-0123456789"}'),
      ],
      secrets,
    )
    assert.deepEqual(changed.attestation, {
      kind: 'unattested',
      reason: 'mid_stream_credential_change',
      frameSeq: 3,
    })
    assert.ok(sink.kinds.includes(WS_MID_STREAM_CREDENTIAL_CHANGE_EVENT))
    assert.equal(sink.kinds.includes(WS_CREDENTIAL_ATTESTED_EVENT), false)

    // Terminal: a later join never re-attests.
    assert.equal(joinWsMidstreamCredentialCustody(custody, sink, changed, [], secrets), changed)
  })
})
