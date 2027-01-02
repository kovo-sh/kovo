/**
 * C100 M2: mandatory-key live wire custody.
 *
 * - `requireWireEventSigningKey` refuses a missing, empty, short, or all-zero key, so an unsigned `HostWireEventLog`
 *   throws at construction;
 * - `RunWireEventLogs` keeps ONE sealed log per run (HTTP exchanges and WS conversations share its tick axis) and
 *   reports its counters on `disposeRun`;
 * - the broker records every projected HTTP exchange on that log (E1) without changing the exchange result;
 * - an event stream and a WebSocket sent through the real broker are in the totals the run stores when it settles;
 * - a live-custody sealed view never orders straddling arms (`hostOrder.done >= b.hostOrder.sent`) or unstamped arms;
 * - `scripts/check-live-custody.mts` (real process) passes this tree and fails foreign / unminted constructions.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { Grant, PublicAddress } from '../src/server/boundary/transport/broker.ts'
import {
  mintWireEventSigningKey,
  requireWireEventSigningKey,
  type WireEventSigningKey,
} from '../src/server/host-fact-hmac.ts'
import { HostWireEventLog, RunWireEventLogs } from '../src/server/host-wire-event-log.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type {
  EvidenceView,
  ProtocolStateSealExchange,
  SealCustody,
} from '../src/server/kernel/evidence-view/types.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { ContractViolationError } from '../src/server/core/contracts/index.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GUARD = join(ROOT, 'scripts/check-live-custody.mts')

type Ev = { runId: string | null; kind: string; detail: Record<string, unknown> | undefined }

function eventStore(events: Ev[]) {
  return {
    insertSecondOrderCanary: () => {
      throw new Error('unused')
    },
    event: (runId: string | null, kind: string, _m: string, detail?: Record<string, unknown>) =>
      void events.push({ runId, kind, detail }),
  }
}

describe('mandatory wire-event signing key', () => {
  test('a missing, empty, short, or all-zero key throws; a minted key is a private 32-byte copy', () => {
    for (const bad of [undefined, null, 'k'.repeat(32), new Uint8Array(0), new Uint8Array(16)])
      assert.throws(() => requireWireEventSigningKey(bad), ContractViolationError)
    assert.throws(() => requireWireEventSigningKey(new Uint8Array(32)), {
      message:
        'soundness contract violated: core.host_fact.wire_signing_key_usable (is_bytes=true, byte_length=32, zeroed=true)',
    })
    const src = new Uint8Array(32).fill(7)
    const key = requireWireEventSigningKey(src)
    src.fill(0)
    assert.equal(key.byteLength, 32)
    assert.ok(
      key.every(b => b === 7),
      'zeroing the caller buffer never zeroes the validated key',
    )
    const a = mintWireEventSigningKey()
    const b = mintWireEventSigningKey()
    assert.equal(a.byteLength, 32)
    assert.notDeepEqual(a, b)
  })

  test('an unsigned HostWireEventLog throws at construction', () => {
    const init = (signingKey: unknown) => ({
      runId: 'run-1',
      epochId: 'epoch-1',
      signingKey: signingKey as WireEventSigningKey,
    })
    for (const bad of [undefined, new Uint8Array(0), new Uint8Array(31), new Uint8Array(32)])
      assert.throws(() => new HostWireEventLog(init(bad)), ContractViolationError)
    const log = new HostWireEventLog(init(mintWireEventSigningKey()))
    const ev = log.recordHttpExchangeEvent({
      exchangeId: 'ex-1',
      method: 'GET',
      url: 'http://127.0.0.1:9/a',
      status: 200,
      personaHandle: null,
      credentialFingerprint: null,
    })
    assert.equal(log.verifyEventSeal(ev), true)
  })
})

describe('RunWireEventLogs', () => {
  test('one sealed log per run, distinct epochs across runs, counters reported and key zeroed on dispose', () => {
    const logs = new RunWireEventLogs()
    const a = logs.logFor('run-a')
    assert.equal(logs.logFor('run-a'), a)
    const b = logs.logFor('run-b')
    assert.notEqual(a.epoch.id, b.epoch.id)
    const ev = a.recordHttpExchangeEvent({
      exchangeId: 'ex-1',
      method: 'POST',
      url: 'http://127.0.0.1:9/a',
      status: 201,
      personaHandle: 'alice',
      credentialFingerprint: 'fp-1',
    })
    assert.equal(b.verifyEventSeal(ev), false, 'another run never verifies this run’s seal')
    const events: Ev[] = []
    logs.disposeRun('run-a', eventStore(events))
    assert.deepEqual(
      events.map(e => [e.runId, e.kind]),
      [['run-a', 'wire_event_log.run_settled']],
    )
    const counters = events[0]?.detail?.counters as Record<string, number>
    assert.equal(counters['wire_event_log.recorded.http_exchange'], 1)
    assert.throws(() => a.verifyEventSeal(ev), /disposed/, 'a disposed log verifies nothing')
    assert.notEqual(logs.logFor('run-a'), a, 'a disposed run mints a fresh log')
    logs.disposeRun('never-opened', eventStore(events))
    assert.equal(events.length, 1)
  })
})

describe('broker E1: HTTP exchanges land on the run wire-event log', () => {
  const ORIGIN = 'https://app.wirelog.example'
  const PUBLIC_ADDR: PublicAddress = { address: '93.184.216.34', family: 4 }
  const SECRET = 'Bearer persona-token-0123456789'

  test('each projected exchange is recorded once; the run settles with the HTTP counter', async t => {
    const events: Ev[] = []
    const broker = new SealedRunBroker({
      storage: eventStore(events),
      resolve: async () => [PUBLIC_ADDR],
      transport: async () => ({
        status: 200,
        headers: { 'content-type': 'application/json' },
        body: '{"ok":true}',
      }),
    })
    t.after(() => broker.closeTransport())
    const persona = {
      id: 'persona-1',
      handle: 'alice',
      roleLabel: 'member',
      originAllowlist: [ORIGIN],
      authKind: 'header',
      headerName: 'Authorization',
      secret: SECRET,
      canaryMarkers: [],
    } as unknown as ResolvedPersona
    const grant: Grant = {
      origin: ORIGIN,
      tier: 2,
      allowLocalLab: false,
      maxRpsPerOrigin: 100,
      canRead: o => o === ORIGIN,
      audit: () => {},
      personas: new Map([[persona.handle, persona]]),
      storage: eventStore(events),
    }
    for (const path of ['/me', '/me?page=2'])
      await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin: ORIGIN,
          method: 'GET',
          pathAndQuery: path,
          runId: 'run-e1',
          persona: 'alice',
        },
        grant,
        AbortSignal.timeout(5_000),
      )
    broker.disposeRun('run-e1')
    const settled = events.filter(e => e.kind === 'wire_event_log.run_settled')
    assert.equal(settled.length, 1)
    const counters = settled[0]?.detail?.counters as Record<string, number>
    assert.equal(counters['wire_event_log.recorded.http_exchange'], 2)
    assert.ok(
      !JSON.stringify(events).includes('persona-token-0123456789'),
      'wire events are secret-free',
    )
  })
})

describe('stored totals count every recorded event kind', () => {
  const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

  test('an event stream and a WebSocket over loopback are in the settled totals', async t => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      res.end('data: one\n\ndata: two\n\n')
    })
    server.on('upgrade', (req, socket: Socket) => {
      socket.on('error', () => {})
      const accept = createHash('sha1')
        .update(String(req.headers['sec-websocket-key']) + WS_GUID)
        .digest('base64')
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
      )
      socket.once('data', () =>
        socket.write(Buffer.concat([Buffer.from([0x81, 3]), Buffer.from('ack')])),
      )
    })
    const { origin } = await listenDisposable(t, server)
    t.after(() => server.closeAllConnections())
    const events: Ev[] = []
    const broker = new SealedRunBroker({
      storage: eventStore(events),
      transportConfig: { http2: false },
    })
    t.after(() => broker.closeTransport())
    const grant: Grant = {
      origin,
      tier: 3,
      allowLocalLab: true,
      maxRpsPerOrigin: 100,
      isStateChangeApproved: () => ({ kind: 'approved' }),
      canRead: o => o === origin,
      audit: () => {},
      personas: new Map(),
      storage: eventStore(events),
    }
    const runId = 'run-streams'
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
      const streamed = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          egress: { plane: 'script_http', roundId: null },
          origin,
          method: 'GET',
          pathAndQuery: '/stream',
          runId,
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.equal(streamed.sseCapture?.events.length, 2)
      const talked = await broker.probeWebsocket(
        {
          custody: {
            kind: 'run',
            runId,
            assignmentId: null,
            roundId: null,
            lane: null,
            allowSessionDestructive: false,
            forkDial: null,
          },
          origin,
          pathAndQuery: '/socket',
          sendMessages: ['hello'],
          maxFrames: 2,
          timeoutMs: 1_500,
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.equal(talked.connected, true)
    })
    broker.disposeRun(runId)
    const settled = events.filter(e => e.kind === 'wire_event_log.run_settled')
    assert.deepEqual(
      settled.map(e => e.detail?.counters),
      [
        {
          'wire_event_log.recorded.http_exchange': 1,
          'wire_event_log.recorded.ws_open': 1,
          'egress.ws.wire_frames_recorded': 2,
          'wire_event_log.recorded.sse_open': 1,
          'wire_event_log.recorded.sse_event': 2,
          'wire_event_log.recorded.sse_close': 1,
        },
      ],
    )
  })
})

describe('live custody never orders straddling or unstamped arms', () => {
  const EPOCH = Object.freeze({ id: 'live-custody-wirelog' })
  const arm = (
    id: string,
    seq: number,
    order: readonly [number, number] | null,
  ): ProtocolStateSealExchange => ({
    exchangeId: id,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: `/api/items/${id}`,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    ...(order === null ? {} : { sentOrder: order[0], doneOrder: order[1] }),
  })
  const seal = (arms: readonly ProtocolStateSealExchange[], custody: SealCustody): EvidenceView =>
    sealLiveEvidenceView({ kind: 'protocol_state_arms', epoch: EPOCH, custody, exchanges: arms })
  const ref = (view: EvidenceView, id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} must seal`)
    return r
  }

  test('ordered only when a.seq < b.seq and a.hostOrder.done < b.hostOrder.sent', () => {
    const ordered = seal([arm('a', 1, [1, 2]), arm('b', 2, [3, 4])], 'live_custody')
    assert.equal(ordered.order(ref(ordered, 'a'), ref(ordered, 'b')), 'before')
    // a completes (done = 4) after b was sent (sent = 3): seq order alone would call it `before`.
    const straddle = seal([arm('a', 1, [1, 4]), arm('b', 2, [3, 5])], 'live_custody')
    assert.equal(straddle.order(ref(straddle, 'a'), ref(straddle, 'b')), 'concurrent')
    const touching = seal([arm('a', 1, [1, 3]), arm('b', 2, [3, 5])], 'live_custody')
    assert.equal(touching.order(ref(touching, 'a'), ref(touching, 'b')), 'concurrent')
  })

  test('an unstamped arm is unordered under live custody (no completion-seq fallback)', () => {
    const oneSided = seal([arm('a', 1, null), arm('b', 2, [3, 4])], 'live_custody')
    assert.equal(oneSided.order(ref(oneSided, 'a'), ref(oneSided, 'b')), 'unordered')
    const unstamped = seal([arm('a', 1, null), arm('b', 2, null)], 'live_custody')
    assert.equal(unstamped.order(ref(unstamped, 'a'), ref(unstamped, 'b')), 'unordered')
  })
})

describe('scripts/check-live-custody.mts (real process)', () => {
  const run = (args: readonly string[]) =>
    spawnSync(process.execPath, [GUARD, ...args], { cwd: ROOT, encoding: 'utf8' })

  test('passes on this tree', () => {
    const r = run([])
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /check-live-custody: OK \(1 live log constructions/)
  })

  test('fails a foreign construction and an owner construction with an unminted key', t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-live-custody-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    mkdirSync(join(root, 'src/server/engine'), { recursive: true })
    writeFileSync(
      join(root, 'src/server/host-wire-event-log.ts'),
      "export const a = new HostWireEventLog({ runId: 'r', epochId: 'e', signingKey: mintWireEventSigningKey() })\n" +
        "export const b = new HostWireEventLog({ runId: 'r', epochId: 'e', signingKey: FIXED_KEY })\n",
    )
    writeFileSync(
      join(root, 'src/server/engine/rogue.ts'),
      "export const c = new HostWireEventLog({ runId: 'r', epochId: 'e', signingKey: mintWireEventSigningKey() })\n",
    )
    const r = run(['--root', root, '--json'])
    assert.equal(r.status, 1)
    const report = JSON.parse(r.stdout) as { hits: { file: string; line: number; rule: string }[] }
    assert.deepEqual(
      report.hits.map(h => `${h.file}:${h.line}:${h.rule}`),
      [
        'src/server/engine/rogue.ts:1:foreign-construction',
        'src/server/host-wire-event-log.ts:2:unminted-key',
      ],
    )
  })
})
