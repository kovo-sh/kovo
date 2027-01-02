/**
 * A confirmed receipt whose decisive probe is a `kovo.ws` conversation persists as a finding: `HostFactLog` ->
 * `bindHostReceiptPersistence` -> real `FindingSink` -> real `Store` -> SARIF rows. The finding and its replay spec name
 * the HTTP request that opens the socket (`GET`, RFC 6455 section 4.1); the custody receipt keeps the recorded `WS`
 * verb, and a recorded verb with no HTTP request behind it is refused. The live rounds (a 127.0.0.1 HTTP + RFC 6455 room
 * server <- real `RequestBroker` <- in-process seam -> kernel) show what reaches that sink: a foreign tenant's rename
 * nobody refused is an open policy, a refused one is nothing, and neither persists a finding.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import type { IncomingMessage } from 'node:http'
import type { Socket } from 'node:net'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, describe, test, type TestContext } from 'node:test'
import {
  bindHostReceiptPersistence,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { priorConfirmedOperationsOf } from '../src/server/orchestration/run-session-leads.ts'
import { confirmationCovers } from '../src/server/verify/leads/confirmed-operation.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { recordFrontierConvergence } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { hydrateFindingsForSarif } from '../src/server/app/export/sarif-export-store.ts'
import type { ConfirmedOutcome } from '../src/server/verify/finding-sink.ts'
import { formatExchangeAsCurl } from '../src/shared/curl-parser.ts'
import { httpChainReplaySpecSchema } from '../src/replay-spec.ts'
import { proofReceiptSchema } from '../src/server/core/receipts/receipt-schemas.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { listenDisposable } from './helpers/disposable.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { realRoundLedger } from './helpers/real-scan-seam.ts'
import { rootCaller } from './helpers/route-hops.ts'
import { sealedClaim } from './helpers/sealed-claim.ts'

/** `public`: the app serves every room to anybody, signed in or not, and a socket only reads. */
type Twin = 'vulnerable' | 'clean' | 'public'

const PERSONAS = {
  alice: { token: 'sess-alice-7d20c4e9b1', tenant: 'tenant-a' },
  bob: { token: 'sess-bob-15fa83d6c0', tenant: 'tenant-b' },
} as const
const tenantOf = (req: IncomingMessage): string | null =>
  Object.values(PERSONAS).find(p => p.token === req.headers['x-fixture-session'])?.tenant ?? null

/** One unmasked server frame (payloads here stay under 64 KiB). */
function serverFrame(opcode: number, payload: Buffer): Buffer {
  const head =
    payload.length < 126
      ? [0x80 | opcode, payload.length]
      : [0x80 | opcode, 126, payload.length >> 8, payload.length & 0xff]
  return Buffer.concat([Buffer.from(head), payload])
}

/** Tenant-owned rooms: HTTP create / read are tenant-scoped; `WS /ws/rooms/:id` renames (vulnerable: any tenant's). */
async function startRooms(t: TestContext, twin: Twin): Promise<string> {
  const rooms = new Map<string, { id: string; tenant: string; title: string }>()
  let lastId = 4100
  const { server, origin } = await listenDisposable(t, (req, res) => {
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      const send = (status: number, body: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(body))
      }
      const tenant = tenantOf(req)
      if (tenant === null && twin !== 'public') return send(401, { error: 'unauthorized' })
      if (req.method === 'POST' && req.url === '/api/rooms') {
        const room = {
          id: String(++lastId),
          tenant: tenant ?? '',
          title: String(JSON.parse(raw).title),
        }
        rooms.set(room.id, room)
        return send(201, room)
      }
      const room = rooms.get(req.url?.split('/')[3] ?? '')
      if (room === undefined || (twin !== 'public' && room.tenant !== tenant))
        return send(404, { error: 'not_found' })
      return send(200, room)
    })
  })
  server.on('upgrade', (req: IncomingMessage, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    const tenant = tenantOf(req)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const room = rooms.get(url.pathname.split('/')[3] ?? '')
    if (tenant === null && twin !== 'public')
      return void socket.end('HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n')
    const accept = createHash('sha1')
      .update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const reply =
      !room || (twin === 'clean' && room.tenant !== tenant)
        ? { error: { code: 403, message: 'Forbidden' } }
        : twin === 'public'
          ? room
          : Object.assign(room, { title: url.searchParams.get('title') })
    socket.write(serverFrame(1, Buffer.from(JSON.stringify(reply))))
    socket.end(serverFrame(8, Buffer.from([0x03, 0xe8])))
  })
  return origin
}

/** The claim's own arm is a `kovo.ws` conversation, attributed to the `kovo.probe` block that dials it. */
const SCRIPT = `
  const created = await kovo.setup(() =>
    kovo.user('alice').fetch('/api/rooms', { method: 'POST', json: { title: kovo.mint('victimCanary') } }))
  const id = (await created.json()).id
  const url = '/api/rooms/' + id
  await kovo.user('bob').fetch(url)
  await kovo.control('beforeRead', () => kovo.user('alice').fetch(url))
  const title = kovo.mint('mutationCanary')
  await kovo.probe(() => kovo.ws('bob', { url: '/ws/rooms/' + id + '?title=' + title }))
  await kovo.control('afterRead', () => kovo.user('alice').fetch(url))
`

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(() => host.dispose())

async function openRooms(t: TestContext, twin: Twin) {
  const target = await startRooms(t, twin)
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      // The fixture is a plain host process: no lab forks it, so its live socket write is admitted.
      targetHosting: 'host_process',
      target,
      personas: Object.fromEntries(
        Object.entries(PERSONAS).map(([id, p]) => [
          id,
          { headers: { 'X-Fixture-Session': p.token }, tenant: p.tenant, role: 'member' },
        ]),
      ),
    },
  )
  t.after(() => rt.dispose())
  return { rt, target }
}

async function proveRename(t: TestContext, twin: Twin) {
  const { rt } = await openRooms(t, twin)
  const out = await rt.kernel.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: SCRIPT,
  })
  return { storage: host.storage, run: rt.cell.run, out }
}

const ORIGIN = 'http://127.0.0.1:1'

/** Record bob's probe under `method`, and return the confirmed receipt that names it as decisive. */
function recordedProbe(
  factLog: HostFactLog,
  method: string,
  pathAndQuery: string,
): HostConfirmedProofReceipt {
  const exchangeId = `probe-${method}`
  factLog.recordExchange({
    ...{ exchangeId, origin: ORIGIN, method, pathAndQuery },
    ...{ status: 101, actor: 'bob' },
  })
  return {
    ...{ oracle: 'cross_tenant_write', vulnClass: 'bola' },
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds: [exchangeId],
    oobEventIds: [],
    target: { kind: 'probe_exchange', exchangeId },
    settlement: 'two_round',
  }
}

describe('a confirmed proof whose decisive probe is a kovo.ws conversation', () => {
  test('persists one finding on the socket endpoint, readable by the replay spec and SARIF', async () => {
    const { storage } = host
    const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'ws', 'test')
    const { sink } = createRecordingFindingSink({ storage, run, assignment })
    const factLog = new HostFactLog()
    const persist = bindHostReceiptPersistence({ sink, factLog, secrets: [] })
    const ref = persist(recordedProbe(factLog, 'WS', '/ws/rooms/4101?title=renamed'))

    const [finding, ...others] = storage.queryFindings(run.id, { status: 'confirmed' })
    assert.ok(finding)
    assert.equal(others.length, 0)
    assert.equal(finding.id, ref?.findingId)

    const specs = storage.listReplaySpecs(run.id)
    assert.equal(specs.length, 1)
    const spec = httpChainReplaySpecSchema.parse(specs[0]!.spec)
    assert.ok(spec.steps.length > 0)
    for (const { request } of spec.steps) {
      assert.equal(request.method, 'GET')
      assert.match(request.pathAndQuery, /^\/ws\/rooms\/\d+\?title=/)
    }
    // The custody receipt keeps the recorded verb: the write grades integrity, never a safe read (no owner is bound here).
    const target = proofReceiptSchema.parse(specs[0]!.proofReceipt?.receipt).target
    assert.equal(target.method, 'WS')
    assert.match(finding.cvssVector ?? '', /\/C:N\/I:L\//)

    const [row] = hydrateFindingsForSarif(storage, run.id, [finding], specs)
    assert.equal(row?.method, 'WS')
    // A resumed run reads the operation back from the committed receipt, and it answers for the handshake too.
    const [proved, ...more] = priorConfirmedOperationsOf(storage, run.id)
    assert.ok(proved)
    assert.equal(proved.operationKey, 'WS /ws/rooms/:id')
    assert.equal(more.length, 0)
    const handshake = { origin: proved.origin, operationKey: 'GET /ws/rooms/:id' }
    assert.ok(confirmationCovers(proved, handshake, sealedClaim('bola')))
    const curl = formatExchangeAsCurl({
      ...{ method: target.method ?? '', origin: target.origin },
      pathAndQuery: target.pathAndQuery ?? '/',
    })
    assert.match(curl, /^curl -i -X 'GET' /)
  })

  test('a rename the room refuses nobody is an open policy, and persists no finding', async t => {
    const { storage, run, out } = await proveRename(t, 'vulnerable')
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assert.deepEqual(storage.queryFindings(run.id, {}), [])
  })

  test('clean twin: a room refusing the foreign tenant persists nothing', async t => {
    const { storage, run, out } = await proveRename(t, 'clean')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.notEqual(out.reasonCode, 'effect_policy_open')
    assert.deepEqual(storage.queryFindings(run.id, {}), [])
  })

  test('a socket nobody declared is open work once it answered 101, and one real verdict closes it', async t => {
    const { rt, target } = await openRooms(t, 'public')
    const adapter = new RunSurfaceAdapter({
      ...{ target, ledger: rt.surfaceLedger, counter: () => {}, onAnomaly: () => {} },
      personas: rt.personas ?? [],
    })
    t.after(rt.hopTap.subscribe(hop => adapter.recordHop(hop)))
    const monitor = new OriginLivenessMonitor({
      ...{ target, onLost: () => {}, counter: () => {} },
      awaitRecovery: () => new Promise(() => {}),
    })
    t.after(() => monitor.dispose())
    const { kernel } = realRoundLedger(rt, target, () => {}, adapter, monitor).rounds.runtimeFor(
      'w1',
    )
    /** What each open row of the socket still owes. */
    const socketFamilies = () =>
      adapter
        .tally()
        .open.filter(o => o.method === 'WS' && o.pathTemplate === '/ws/rooms/:id')
        .map(o => o.outstandingProofFamilies)
    const plane = mkdtempSync(join(tmpdir(), 'kovo-ws-open-'))
    t.after(() => rmSync(plane, { recursive: true, force: true }))
    assert.deepEqual(socketFamilies(), [])
    const { exchanges } = await kernel.runExploreScript({
      script: `return (await kovo.ws('bob', { url: '/ws/rooms/1' })).upgradeStatus`,
      ...{ roundId: 'w1:e1', caller: rootCaller() },
    })
    adapter.foldExplore({
      ...{ workerId: 'w1', roundId: 'w1:e1', exchanges, personaCount: 2, plane },
    })
    const opened = socketFamilies()
    assert.equal(opened.length, 1)
    assert.ok(opened[0]!.includes('authz'))
    const out = await kernel.runProofScript({
      oracle: 'cross_tenant_read',
      script: `
        const made = await kovo.setup(() => kovo.user('alice').fetch('/api/rooms',
          { method: 'POST', json: { title: kovo.mint('victimCanary') } }))
        const { id } = await made.json()
        await kovo.control(() => kovo.user('alice').fetch('/api/rooms/' + id))
        await kovo.probe(() => kovo.ws('bob', { url: '/ws/rooms/' + id }))`,
      ...{ roundId: 'w1:p1', caller: rootCaller() },
    })
    assert.equal(out.reasonCode, 'public_route_or_anon_canary_leak', JSON.stringify(out))
    assert.ok(!socketFamilies().flat().includes('authz'), 'the refutation closed access control')
    const recorded: Record<string, number> = {}
    recordFrontierConvergence(rt, (name, n) => void (recorded[name] = n))
    assert.deepEqual(recorded, { 'frontier.sealed_still_open': 0 })
  })

  test('a recorded verb with no HTTP request behind it is still refused', () => {
    const factLog = new HostFactLog()
    const confirms: ConfirmedOutcome[] = []
    const persist = bindHostReceiptPersistence({
      sink: {
        confirm: outcome => {
          confirms.push(outcome)
          return { findingId: `finding-${confirms.length}`, created: true }
        },
        confirmedPersisted: 0,
      },
      factLog,
      secrets: [],
    })
    const persistVerb = (method: string) => persist(recordedProbe(factLog, method, '/ws/rooms/1'))
    for (const verb of ['DNS', 'TLS', 'WSS', 'CONNECT']) assert.equal(persistVerb(verb), null, verb)
    assert.equal(confirms.length, 0)
    assert.ok(persistVerb('WS'))
    assert.ok(persistVerb('PATCH'))
    assert.deepEqual(
      confirms.map(c => [c.method, c.receipt.receipt.target.method]),
      [
        ['GET', 'WS'],
        ['PATCH', 'PATCH'],
      ],
    )
  })
})
