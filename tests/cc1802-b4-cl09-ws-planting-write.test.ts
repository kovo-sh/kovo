/**
 * Rung-1 (<5s, $0) CL-09: a WebSocket write is a stored `browser_exec` planting write exactly when the round ledger's one
 * `WriteAcceptance` says its conversation settled, never by its `101` and never by an HTTP status.
 *
 * Real prove host, sandbox, broker, RFC 6455 client, fact log and kernel against a 127.0.0.1 board whose members post over
 * a socket; only Chromium is a double (it runs the markup the board really served). The kernel's stored-write gate reads the
 * sealed end of the conversation (`wsCommitCustody`): the vulnerable round confirms, and the same round over a socket the
 * board cut without a close frame is answered `stored_write_unserved`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { Socket } from 'node:net'
import { describe, test, type TestContext } from 'node:test'
import type { BrokerWebsocketResult } from '../src/server/boundary/transport/broker-ws.ts'
import type { GraphqlWsEnd } from '../src/server/boundary/transport/ws-broker.ts'
import type { RuntimeBrowserAttestedCallback } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  planStoredSinkArm,
  type StoredSinkPersona,
} from '../src/server/verify/coding-prove/choreography/stored-sink.ts'
import {
  bindPlantingWriteViewer,
  findHandlePlantingWrites,
  plantingWriteCommitOf,
} from '../src/server/verify/coding-prove/prove-browser-planting-write.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import {
  plantingWriteOf,
  storedNonceEgressOf,
} from '../src/server/verify/coding-prove/prove-browser-exec-judged-class.ts'
import { mintBrowserExecNonce } from '../src/server/verify/coding-prove/prove-browser-exec-settlement.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { BrowserAttestationRecord } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import {
  HostHop,
  withHostHop,
  type WriteAcceptance,
} from '../src/server/verify/coding-prove/prove-host-hop.ts'
import type { CodingProveHostOptions } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { attestedLivePages } from './helpers/attested-live-page.ts'
import { sealedLoad } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { testCredentialFingerprint, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import {
  loopbackPersonaInfos,
  loopbackProveHost,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const APP = 'http://app-a.test'
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'
/** No pre-write twin is paired with a page whose round has no planting write, so the host settles it before the kernel. */
const UNPLANTED = 'browser_exec_clean_twin_missing'
const BOUND = 'coding_prove.browser_exec.ws_planting_write_bound'

const PERSONAS: readonly LoopbackPersona[] = ['writer', 'viewer', 'other'].map(handle => ({
  ...{ handle, tenant: 't-a', role: 'member', token: `${handle}-session-token` },
  ...{ privilege: 'member' as const, signIn: 'cookie' as const },
}))

/**
 * What the board does with a socket: `settles` stores the post and answers; `refuses` the upgrade (the post rides its
 * query, which the board logs raw); `breaks` stores the post, then resets the connection; `cuts` stores the post, answers,
 * then ends the connection without a close frame.
 */
type SocketMode = 'settles' | 'refuses' | 'breaks' | 'cuts'

interface Board {
  readonly render: 'raw' | 'escaped'
  readonly socket: SocketMode
}

const escapeHtml = (t: string): string => t.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)

/** An unmasked server text frame of a short text. */
const textFrame = (text: string): Buffer =>
  Buffer.concat([Buffer.from([0x81, Buffer.byteLength(text)]), Buffer.from(text)])

/** The server's close frame, code 1000. */
const CLOSE_FRAME = Buffer.from([0x88, 0x02, 0x03, 0xe8])

/** Takes the complete masked client text frames off `state.buf`. */
function takeTexts(state: { buf: Buffer }): string[] {
  const texts: string[] = []
  while (state.buf.length >= 6) {
    const { buf } = state
    const short = buf[1]! & 0x7f
    const at = short === 126 ? 4 : 2
    const length = short === 126 ? buf.readUInt16BE(2) : short
    if (buf.length < at + 4 + length) break
    const mask = buf.subarray(at, at + 4)
    const data = buf.subarray(at + 4, at + 4 + length).map((b, i) => b ^ mask[i % 4]!)
    if ((buf[0]! & 0x0f) === 1) texts.push(Buffer.from(data).toString('utf8'))
    state.buf = buf.subarray(at + 4 + length)
  }
  return texts
}

/** The board: `GET /board` shows the last post, `/live` takes one over a socket. */
async function startBoard(t: TestContext, board: Board): Promise<string> {
  let post = 'plain post'
  const { server, origin } = await listenDisposable(t, (_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(`<html><body>${board.render === 'raw' ? post : escapeHtml(post)}</body></html>`)
  })
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    if (board.socket === 'refuses') {
      post = new URL(req.url ?? '/', 'http://board').searchParams.get('text') ?? post
      socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
      return
    }
    const key = `${req.headers['sec-websocket-key']}${WS_GUID}`
    const accept = createHash('sha1').update(key).digest('base64')
    const head = ['HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade']
    socket.write([...head, `Sec-WebSocket-Accept: ${accept}`, '', ''].join('\r\n'))
    const state = { buf: Buffer.alloc(0) }
    socket.on('data', (chunk: Buffer) => {
      state.buf = Buffer.concat([state.buf, chunk])
      for (const text of takeTexts(state)) {
        const message = JSON.parse(text) as { readonly text?: string }
        if (message.text === undefined) continue
        post = message.text
        if (board.socket === 'breaks') socket.resetAndDestroy()
        else if (board.socket === 'cuts') socket.end(textFrame('{"ok":1}'))
        else socket.write(Buffer.concat([textFrame('{"ok":1}'), CLOSE_FRAME]))
      }
    })
  })
  return origin
}

/** A browser double: it loads the page over the run's brokered transport and runs the one script the board served raw. */
function boardBrowser(
  origin: string,
  send: CodingProveHostOptions['send'],
): CodingProveHostOptions['browserPort'] {
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    const round = { kind: 'no_round', reason: 'test' } as const
    const get = { method: 'GET', url, headers: { accept: 'text/html' } }
    const res = await send(
      persona,
      { ...get, round, hopCustody: 'isolated_prove' },
      AbortSignal.timeout(5_000),
    )
    const html = String(res.body)
    const nonce = o?.attestationNonce
    const ran = nonce !== undefined && html.includes(`<script>__kovoAttestExecution("${nonce}")`)
    const at = Date.now()
    const callbacks: RuntimeBrowserAttestedCallback[] = ran
      ? [{ frameUrl: url, runtimeOrigin: origin, attestedAtMs: at, channel: 'isolated_binding' }]
      : []
    return {
      ...{ status: res.status, finalUrl: url, title: '', domText: '', domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: ran,
      hydration: QUIESCED_HYDRATION,
      c8Attestation:
        nonce === undefined
          ? null
          : {
              ...{ verified: ran, callbackCount: callbacks.length, rejectedAttempts: 0, callbacks },
              ...{ frameOrigin: ran ? origin : null, attestedAtMs: ran ? at : null },
              shortAlias: { status: 'unattached' },
              binding: { kind: 'attached' },
              priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
            },
      documentLoad: sealedLoad(url, String(res.headers['x-kovo-exchange-id'])),
    }
  }
  const browser: ProveBrowserPort = {
    openLivePage: attestedLivePages((persona, url, attestationNonce) =>
      visitPage(persona, url, { attestationNonce } as Parameters<typeof visitPage>[2]),
    ),
    visitPage,
  }
  return {
    kind: 'bound',
    forRound: () => browser,
    crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
    crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
  }
}

const POST_OVER_SOCKET = "await kovo.ws('writer', { url: '/live', messages: [{ text }] })"

/** One stored round: the viewer's clean visit, the script's `plant` lines, then `reader` opens the board. */
async function socketRound(
  t: TestContext,
  board: Board,
  plant = POST_OVER_SOCKET,
  reader = 'viewer',
) {
  const origin = await startBoard(t, board)
  const { host, counters } = loopbackProveHost(t, origin, PERSONAS, {
    sendWebsocket: 'loopback_broker',
    // Real Chromium never ends a visit and sends the next write within one millisecond.
    hopSpacing: 'distinct_ms',
    browserPort: send => boardBrowser(origin, send),
  })
  const outcome = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
      const n = kovo.mint('browserExecNonce')
      const text = '<script>__kovoAttestExecution("' + n + '")</script>'
      await kovo.setup(() => kovo.user('${reader}').fetch('/board'))
      await kovo.probe(async () => {
        ${plant}
      }, { observe: async () => {
        await (await kovo.user('${reader}').newPage()).goto('/board')
      } })`,
  })
  const count = (name: string) => counters.get(`coding_prove.browser_exec.${name}`) ?? 0
  return { outcome, count, why: JSON.stringify(outcome) }
}

describe('a post stored over a WebSocket on the real host', () => {
  test('TP twin: a settled socket write another user executes confirms', async t => {
    const { outcome, count, why } = await socketRound(t, { render: 'raw', socket: 'settles' })
    assert.ok(
      count('egress_sealed') > 0,
      `the socket write was bound and its release settled: ${why}`,
    )
    assert.equal(outcome.reasonCode, 'causal_proof_confirmed', why)
    assert.equal(outcome.confirmed, true)
  })

  test('a socket the board cut without a close frame commits nothing, although it answered and the page executes', async t => {
    const { outcome, count, why } = await socketRound(t, { render: 'raw', socket: 'cuts' })
    assert.ok(
      count('egress_sealed') > 0,
      `the host cited the write, so the kernel judged it: ${why}`,
    )
    assert.equal(outcome.reasonCode, 'stored_write_unserved', why)
    assert.equal(outcome.confirmed, false)
  })

  test('clean twin: the same settled write on a board that escapes it never executes', async t => {
    const { outcome, why } = await socketRound(t, { render: 'escaped', socket: 'settles' })
    assert.equal(outcome.confirmed, false, why)
    assert.equal(outcome.reasonCode, 'binding_not_invoked', why)
  })

  test('a refused upgrade plants nothing, although the page executes', async t => {
    const plant =
      "await kovo.ws('writer', { url: '/live?text=' + encodeURIComponent(text) }).catch(() => {})"
    const { outcome, count, why } = await socketRound(
      t,
      { render: 'raw', socket: 'refuses' },
      plant,
    )
    assert.equal(outcome.reasonCode, UNPLANTED, why)
    assert.equal(count('egress_sealed'), 0)
  })

  test('a conversation that failed after its 101 plants nothing, although the page executes', async t => {
    const { outcome, count, why } = await socketRound(t, { render: 'raw', socket: 'breaks' })
    assert.equal(outcome.reasonCode, UNPLANTED, why)
    assert.equal(count('egress_sealed'), 0)
  })

  test("the writer's own view of its socket post is no witness of a commit", async t => {
    const board = { render: 'raw', socket: 'settles' } as const
    const { outcome, count, why } = await socketRound(t, board, POST_OVER_SOCKET, 'writer')
    assert.equal(outcome.reasonCode, UNPLANTED, why)
    assert.equal(count('egress_sealed'), 2)
  })
})

/**
 * How a sender's conversation went: `settles`; `fails`, its socket lost after the send; or `withholds`, where the client
 * never sent the planned frame (the acknowledgement it waited for never came) and the conversation ended without error.
 */
type Conversation = 'settles' | 'fails' | 'withholds'

/** A round whose nonce each of `senders` was handed for one socket frame, in order. */
async function plantedBy(...senders: readonly (readonly [string, Conversation])[]) {
  const ends = senders.map(([, end]) => end)
  const core = testProveHostCore({
    ...{ runId: 'run-ws-planting', targetOrigin: APP, personas: loopbackPersonaInfos(PERSONAS) },
    send: async () => assert.fail('no HTTP hop'),
    sendWebsocket: {
      kind: 'bound',
      send: async (_persona, req) => {
        const end = ends.shift()
        if (end === 'fails') throw new Error('socket closed after the frame was sent')
        const data = String(req.sendMessages?.[0])
        return {
          ...{ origin: req.origin, pathAndQuery: req.pathAndQuery, connected: true },
          ...{ upgradeStatus: 101, upgradeHeaders: {}, requestHeaders: {}, error: null },
          ...{ graphqlWs: null, captureTruncated: false, closeCode: null, subprotocol: null },
          frames: end === 'withholds' ? [] : [{ direction: 'sent', opcode: 'text', data }],
        } as unknown as BrokerWebsocketResult
      },
    },
  })
  const { state } = openRoundSandbox(
    ...([core, 1, 1, { args: {}, oracle: 'xss_stored' }, new Set<string>(), new Map()] as const),
    [],
    PROOF_ROUND_IO,
    null,
  )
  const mint = mintBrowserExecNonce(state, 'run-ws-planting', Date.now())
  for (const [persona] of senders) {
    const call = [persona, { url: '/live', messages: [{ text: mint.handle }] }]
    await runProveWebsocket(core, call, state).catch(() => undefined)
  }
  const probe = {
    ...{ persona: 'viewer', priorExchangeCount: state.exchanges.length },
    callback: { attestedAtMs: Date.now() },
  } as unknown as BrowserAttestationRecord
  const planting = plantingWriteOf(state, probe, mint)
  const write = planting.kind === 'resolved' ? planting.write : undefined
  const egress = write && storedNonceEgressOf(state, probe, mint, write, testCredentialFingerprint)
  return { planting, write, egress }
}

describe('nonce custody of a socket write', () => {
  test('one settled conversation names its writer, its release sealed', async () => {
    const { write, egress } = await plantedBy(['writer', 'settles'])
    assert.equal(write?.actorPersona, 'writer')
    assert.equal(egress?.kind, 'sealed')
  })

  test('a planned frame that was never sent plants nothing, and its release stays open', async () => {
    const { planting } = await plantedBy(['writer', 'withholds'])
    assert.deepEqual(planting, { kind: 'resolved', write: undefined })
    const { egress } = await plantedBy(['writer', 'withholds'], ['writer', 'settles'])
    assert.deepEqual(egress, { kind: 'unsealed', reason: 'unrecorded_nonce_release' })
  })

  test('two users whose conversations both settled leave the writer ambiguous', async () => {
    const { planting } = await plantedBy(['writer', 'settles'], ['other', 'settles'])
    assert.equal(planting.kind, 'ambiguous')
  })

  test("another user's lost socket, or the writer's own, still unseals the settled write", async () => {
    for (const [persona, reason] of [
      ['other', 'released_to_other_principal'],
      ['writer', 'unrecorded_nonce_release'],
    ] as const) {
      const { egress } = await plantedBy([persona, 'fails'], ['writer', 'settles'])
      assert.deepEqual(egress, { kind: 'unsealed', reason })
    }
  })
})

const HANDLE = '__KOVO_MINT_ws__'

/** A recorded write of `writer`; `acceptance`: what the round commit stamped (`null`: no persona sent it). */
function write(
  method: string,
  status: number,
  acceptance: WriteAcceptance | null,
): RecordedProveExchange {
  const hop = new HostHop({ kind: 'stamped', sentOrder: 1, doneOrder: 2 }, 'can_be_sent')
  if (acceptance !== null) hop.stampAcceptance(acceptance)
  const fields = {
    ...{ exchangeId: 'w1', seq: 1, origin: APP, method, status },
    ...{ path: '/live', pathAndQuery: '/live', query: {}, rawRequestUrl: '/live' },
    ...{ rawRequestHeaders: {}, requestHeaders: {}, responseHeaders: {}, responseBody: '' },
    ...{ rawRequestBody: '{"text":"x"}', requestBody: '{"text":"x"}', requestJson: { text: 'x' } },
    ...{ responseJson: undefined, actorPersona: 'writer', actorTenant: 't-a', actorRole: 'member' },
    ...{ credentialFingerprint: 'fp-writer', usedHandles: [HANDLE] },
  }
  return withHostHop(fields, hop) as unknown as RecordedProveExchange
}

describe('the commit of a write is its one WriteAcceptance', () => {
  const unsettled = (kind: Exclude<GraphqlWsEnd['kind'], 'server_complete' | 'client_stop'>) =>
    ({ kind: 'ws_unsettled', end: { kind } }) as WriteAcceptance

  test('a 101 commits only as a settled conversation', () => {
    const commitOf = (a: WriteAcceptance | null) => plantingWriteCommitOf(write('WS', 101, a))
    assert.equal(commitOf({ kind: 'ws_conversation' }), 'ws_conversation')
    assert.equal(commitOf({ kind: 'ws_refused', status: 101 }), null)
    for (const end of ['cut', 'server_error', 'connection_error', 'socket_closed'] as const)
      assert.equal(commitOf(unsettled(end)), null, end)
    assert.equal(commitOf({ kind: 'ws_unsettled', end: { kind: 'transport_error' } }), null)
    assert.equal(commitOf({ kind: 'ws_unsettled', end: { kind: 'frames_unsent' } }), null)
    assert.equal(commitOf(null), null, 'a bare 101 no commit judged')
  })

  test('an HTTP write is still judged by its status, stamped or not', () => {
    for (const [status, commit] of [
      [201, 'accepted_2xx'],
      [101, null],
      [403, null],
      [500, null],
    ] as const) {
      assert.equal(plantingWriteCommitOf(write('POST', status, { kind: 'http', status })), commit)
      assert.equal(plantingWriteCommitOf(write('POST', status, null)), commit)
    }
  })

  test('a settled socket write binds a distinct viewer alone, and counts it', () => {
    const counters: string[] = []
    const settled = write('WS', 101, { kind: 'ws_conversation' })
    const [planted] = findHandlePlantingWrites([settled], 1, HANDLE)
    assert.ok(planted)
    const bind = (viewer: string) => bindPlantingWriteViewer(planted, viewer, n => counters.push(n))
    assert.equal(bind('writer').kind, 'self_render_unwitnessed')
    assert.deepEqual(counters, [])
    assert.equal(bind('viewer').kind, 'bound')
    assert.deepEqual(counters, [BOUND])
  })

  test('the host never replays a socket write as an HTTP request', () => {
    const settled = write('WS', 101, { kind: 'ws_conversation' })
    const low: StoredSinkPersona = {
      ...{ id: 'viewer', tenant: 't-a', privilege: 'low', rank: 1, distinctFromActor: true },
      ...{ roundVisible: true, seedMarkers: [] },
    }
    const view = { kind: 'credentialed_or_unattested' } as const
    const browser = { kind: 'browser', probeSource: 'script_page', view } as const
    const plans = [
      ['xss_stored_privileged_writer', browser],
      ['trigger_is_actor', { kind: 'oob', triggers: [] }],
    ] as const
    for (const [rejectCode, surface] of plans) {
      const plan = (w: RecordedProveExchange) =>
        planStoredSinkArm({ rejectCode, write: w, personas: [low], surface })
      assert.deepEqual(plan(settled), { kind: 'declined', reason: 'write_not_http_replayable' })
      assert.equal(plan(write('POST', 201, { kind: 'http', status: 201 })).kind, 'steps')
    }
  })
})
