/**
 * @kernel
 * R3-05 AB-3: a stored `browser_sink` write sent over a WebSocket commits only as a conversation the host sealed as
 * `settled` (`WsCommitCustody`). A `101` comes before any frame, so a bare one, and a cut, broken, partly sent or refused
 * conversation, all reject `stored_write_unserved`. A settled one still passes every other stored-view seal: a distinct
 * attested viewer, the viewer's silent visit before the write, and the nonce's sole delivery. Each case replays through
 * `kernel.evaluateCausalProof`; the corpus pin persists the same requests. The real host is driven end to end in
 * `cc1802-b4-cl09-ws-planting-write.test.ts`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  attestWsUpgradeCredentials,
  type WsCredentialAttestation,
} from '../src/server/boundary/transport/broker-ws-plane1-custody.ts'
import type { BrokerWebsocketResult } from '../src/server/boundary/transport/broker-ws.ts'
import { BrokerWireAuthCustody } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  sealWsCommitCustody,
  type RawFactExchangeInput,
  type WsCommitCustody,
} from '../src/server/kernel/fact-graph/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import type { WriteAcceptance } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import {
  sendRecordedWsConversation,
  wsCommitCustodyOf,
} from '../src/server/verify/coding-prove/prove-ws-fact.ts'
import { browserSinkCustody, SINK_NONCE, withSidPersona } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const PAGE = '/board'
const CASE = 'ab3-ws-cut-socket-101-fp'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'origin'>
type Row = readonly [string, Raw]

const view = (sid: string): Raw =>
  withSidPersona({
    method: 'GET',
    pathAndQuery: PAGE,
    requestHeaders: { cookie: `sid=${sid}`, accept: 'text/html' },
    status: 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    responseBody: '<!doctype html><html><body><main>board</main></body></html>',
  })

/** `sid`'s post over a socket whose upgrade answered `status` and whose conversation ended as `end` says. */
const socketPost = (sid: string, end: WsCommitCustody | undefined, status = 101): Raw => ({
  ...withSidPersona({
    method: 'WS',
    pathAndQuery: '/live',
    requestHeaders: { cookie: `sid=${sid}`, origin: ORIGIN },
    requestBody: JSON.stringify({ text: SINK_NONCE }),
    status,
    responseHeaders: { upgrade: 'websocket' },
    responseBody: status === 101 ? '{"ok":1}' : '',
  }),
  ...(end === undefined ? {} : { wsCommitCustody: end }),
})

const SETTLED: WsCommitCustody = { kind: 'settled' }
const CUT: WsCommitCustody = { kind: 'unsettled', reason: 'cut' }
const twinRow: Row = ['twin-load', view('viewer')]
const viewRow: Row = ['view-load', view('viewer')]
const post = (raw: Raw): Row => ['write-load', raw]

/** The stored request over `rows`; the custody always cites `write-load` as its sealed write. */
function stored(...rows: readonly Row[]): CausalProofRequest {
  const loads = { frameLoad: 'view-load', twinLoad: 'twin-load' }
  return {
    family: 'browser_exec',
    delivery: 'authorized_stored_write',
    ledger: rows.map(([exchangeId, raw], i) => ({
      origin: ORIGIN,
      ...raw,
      exchangeId,
      seq: i + 1,
    })),
    write: 'write-load',
    probe: 'view-load',
    controlTwin: 'twin-load',
    sinkCustody: browserSinkCustody(ORIGIN, PAGE, loads),
    premises: [],
  }
}
/** The viewer's clean visit, the socket post, the executing view. */
const round = (write: Raw) => stored(twinRow, post(write), viewRow)

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly request: CausalProofRequest
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const tp = (id: string, request: CausalProofRequest): Pin => ({
  ...{ id, side: 'tp', request },
  expected: { confirmed: true },
})
const fp = (id: string, request: CausalProofRequest, reason = 'stored_write_unserved'): Pin => ({
  ...{ id, side: 'fp', request },
  expected: { confirmed: false, reason },
})

/** The pins (the corpus file persists exactly these requests). */
const PINS: readonly Pin[] = [
  fp('ab3-ws-cut-socket-fp', round(socketPost('writer', CUT))),
  fp(
    'ab3-ws-transport-error-fp',
    round(socketPost('writer', { kind: 'unsettled', reason: 'transport_error' })),
  ),
  fp(
    'ab3-ws-frames-unsent-fp',
    round(socketPost('writer', { kind: 'unsettled', reason: 'frames_unsent' })),
  ),
  fp('ab3-ws-refused-403-fp', round(socketPost('writer', { kind: 'refused', status: 403 }, 403))),
  fp('ab3-ws-refused-101-fp', round(socketPost('writer', { kind: 'refused', status: 101 }))),
  fp('ab3-ws-bare-101-fp', round(socketPost('writer', undefined))),
  // The seal of a WebSocket says nothing of an HTTP write, which is still judged by its own status.
  fp(
    'ab3-http-403-wearing-settled-fp',
    round({ ...socketPost('writer', SETTLED, 403), method: 'POST' }),
  ),
  fp(
    'ab3-ws-settled-writer-is-viewer-fp',
    round(socketPost('viewer', SETTLED)),
    'frame_is_writer_self_render',
  ),
  fp(
    'ab3-ws-settled-after-view-fp',
    stored(twinRow, viewRow, post(socketPost('writer', SETTLED))),
    'frame_precedes_sink_write',
  ),
  fp(
    'ab3-ws-settled-other-author-planted-too-fp',
    stored(
      twinRow,
      ['other-plant', socketPost('admin', SETTLED)],
      post(socketPost('writer', SETTLED)),
      viewRow,
    ),
    'sink_nonce_delivered_off_probe',
  ),
  tp('ab3-ws-settled-tp', round(socketPost('writer', SETTLED))),
  // Noisy twin of the cut socket: the writer's first socket was cut, and the same post sent again settled.
  tp(
    'ab3-ws-settled-retry-after-cut-tp',
    stored(
      twinRow,
      ['cut-try', socketPost('writer', CUT)],
      post(socketPost('writer', SETTLED)),
      viewRow,
    ),
  ),
]

function check({ request, expected }: Pin): void {
  const r = kernel.evaluateCausalProof(request)
  assert.equal(r.ok, expected.confirmed, JSON.stringify(r))
  if (r.ok) return
  const u = r.unsat as { readonly reason?: string; readonly code?: string }
  assert.equal(u.reason ?? u.code, expected.reason, JSON.stringify(u))
}

describe('browser_sink stored: a WebSocket write commits only as a settled conversation', () => {
  for (const pin of PINS)
    if (pin.side === 'tp') test(`TP twin: ${pin.id}`, () => check(pin))
    else test(`FP ${pin.id}`, () => check(pin))
})

test('the seal keeps only a well-formed record of a WS exchange', () => {
  for (const end of [SETTLED, CUT, { kind: 'refused', status: 403 }] as const)
    assert.deepEqual(sealWsCommitCustody('WS', end), end)
  assert.equal(sealWsCommitCustody('POST', SETTLED), null)
  for (const raw of [
    ...[undefined, null, true, 'settled', {}, { kind: 'SETTLED' }, [SETTLED]],
    ...[{ kind: 'unsettled' }, { kind: 'unsettled', reason: 'other' }],
    ...[{ kind: 'refused' }, { kind: 'refused', status: '403' }, { kind: 'refused', status: 0.5 }],
  ])
    assert.equal(sealWsCommitCustody('WS', raw), null, JSON.stringify(raw))
})

describe('what the host records of a conversation', () => {
  /** One conversation through the real recorder; `over` is what the broker reported of it. */
  async function recorded(over: Partial<BrokerWebsocketResult>) {
    const factLog = new HostFactLog()
    const custody = {
      ...{ factLog, exchangeId: 'ws-1', actor: 'writer', actorTenant: null, actorPrivilege: null },
      ...{
        clean: (t: string) => t,
        credentialSecrets: [],
        universe: { kind: 'canonical' } as const,
      },
      ...{ onAnonCredentialBlanked: () => undefined, onRecordedUnadmitted: () => undefined },
    }
    const req = { origin: ORIGIN, pathAndQuery: '/live', originHeader: ORIGIN }
    await sendRecordedWsConversation(custody, req, async sent => {
      sent.onQuiesceAdmitted?.()
      return {
        ...{ origin: ORIGIN, pathAndQuery: '/live', personaHandle: 'writer', connected: true },
        ...{ upgradeStatus: 101, upgradeHeaders: {}, requestHeaders: {}, frames: [], error: null },
        ...{ graphqlWs: null, captureTruncated: false, closeFrameReceived: true, durationMs: 1 },
        ...over,
      } as unknown as BrokerWebsocketResult
    })
    return factLog.getExchange('ws-1')
  }
  /** What the broker projects of `writer`'s upgrade: the vault's `sid`, and `rotated`, a cookie the server set since. */
  function credentialCustodyOf(attestation?: WsCredentialAttestation) {
    const p = attestWsUpgradeCredentials(new BrokerWireAuthCustody(), undefined, {
      ...{ runKey: 'run-1', url: new URL(`${ORIGIN}/live`), personaHandle: 'writer' },
      outboundHeaders: { cookie: 'sid=vault-session-value; rotated=jar-session-value' },
      ...{
        hostAddedHeaderNames: ['cookie'],
        vaultCookieNames: ['sid'],
        jarCookieNames: ['rotated'],
      },
      ...{ session: null, authMutated: false, secrets: [], rawResponseHeaders: {}, nowMs: 1 },
    })
    return {
      ...{ attestation: attestation ?? p.attestation, wireAuth: p.wireAuth },
      wireCredentialProvenance: p.wireCredentialProvenance,
      principalCredentialFingerprint: p.credentialFingerprint,
      wireCredentialFingerprint: p.wireCredentialFingerprint,
    }
  }

  test('the upgrade binds its persona to the vault cookie alone, never to one the server rotated', async () => {
    const custody = (await recorded({ credentialCustody: credentialCustodyOf() }))?.wireAuthCustody
    const sid = custody?.wireCredentialAtoms.find(a => a.name === 'sid')?.valueHmac
    assert.equal(custody?.wireCredentialAtoms.length, 2)
    assert.ok(sid)
    assert.deepEqual(custody?.hostPersonaBinding, {
      ...{ kind: 'persona', personaHandle: 'writer', atomHmacs: [sid] },
    })
  })

  test('a conversation whose credential changed in a frame records no credential custody', async () => {
    const changed = {
      kind: 'unattested',
      reason: 'mid_stream_credential_change',
      frameSeq: 1,
    } as const
    const fact = await recorded({ credentialCustody: credentialCustodyOf(changed) })
    assert.ok(fact)
    assert.equal(fact.wireAuthCustody, undefined)
  })

  const CONVERSATION: WriteAcceptance = { kind: 'ws_conversation' }

  test('settled only when the app ended it itself and none of it was cut', async () => {
    assert.deepEqual(wsCommitCustodyOf(await recorded({}), CONVERSATION), SETTLED)
    for (const over of [{ closeFrameReceived: false }, { captureTruncated: true }])
      assert.deepEqual(wsCommitCustodyOf(await recorded(over), CONVERSATION), CUT)
    assert.deepEqual(wsCommitCustodyOf(undefined, CONVERSATION), CUT, 'an unrecorded conversation')
  })

  test('a whole fact never settles a conversation the round commit did not accept', async () => {
    const fact = await recorded({})
    const endOf = (kind: 'transport_error' | 'frames_unsent' | 'socket_closed') =>
      wsCommitCustodyOf(fact, { kind: 'ws_unsettled', end: { kind } })
    assert.deepEqual(endOf('transport_error'), { kind: 'unsettled', reason: 'transport_error' })
    assert.deepEqual(endOf('frames_unsent'), { kind: 'unsettled', reason: 'frames_unsent' })
    assert.deepEqual(endOf('socket_closed'), CUT)
    const refused = { kind: 'refused', status: 403 } as const
    assert.deepEqual(wsCommitCustodyOf(fact, { kind: 'ws_refused', status: 403 }), refused)
    assert.equal(wsCommitCustodyOf(fact, { kind: 'http', status: 200 }), null)
    assert.equal(wsCommitCustodyOf(fact, null), null)
  })
})

test(`R3-05: ${CASE} is a rejecting FP corpus case persisting exactly these requests`, () => {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly causalSealerPins: readonly Pin[]
  }
  assert.equal(corpus.id, CASE)
  assert.equal(corpus.side, 'fp')
  assert.equal(corpus.expected.confirmed, false)
  assert.deepEqual(corpus.causalSealerPins, JSON.parse(JSON.stringify(PINS)))
})
