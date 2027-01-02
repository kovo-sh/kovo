/**
 * DJ-CBR-1a G4: a kernel-confirmed `browser_cswsh` disclosure persists as a finding. Unmocked chain: the real seam
 * kernel port -> `CodingProveHost` -> `kovo.crossSite` on the run's real `ScopedBrowser` (real Chromium, real loopback
 * RFC 6455 upgrade) -> `settleCswshRound` -> the untouched `evaluateBrowserCswsh` kernel -> `hostReceiptTargetOf` /
 * `bindHostReceiptPersistence` -> the real `FindingSink` -> a real `Store`. A disclosure round has no `observe`
 * readback, so its receipt cites no HTTP exchange and the finding rests on the host-sealed socket's endpoint alone.
 * Negative controls: an `Origin`-enforcing server persists nothing, and an unrecorded socket, an endpoint that is not
 * its own `wsUrl`'s, or another oracle's receipt is refused. The live cases skip on a node without Playwright Chromium.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import type { PersonaCookieRecord } from '../src/server/boundary/custody/vault-bundle.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  bindHostReceiptPersistence,
  hostReceiptTargetOf,
  type HostConfirmedProofReceipt,
} from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import {
  bindLiveSeamBrowser,
  bindLiveSeamCrossSiteOrigin,
} from '../src/server/engine/live-seam-browser.ts'
import { noLabForkPort } from '../src/server/runtime/lab/lab-no-lab-fork-port.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { createRecordingFindingSink } from './helpers/finding-sink-fake.ts'
import { loopbackBrokerSend, loopbackPersonaInfos } from './helpers/universal-prove-loopback.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'

const RUN_ID = 'cswsh-receipt-persist'
const SESSION = 'principal-a-session-0123456789abcdef'
const PRINCIPAL_A = 'principal_a'
/** The script's own `owner.fetch` hops authenticate by header, the cross-site page by the session cookie. */
const PERSONAS = [{ handle: PRINCIPAL_A, tenant: 't-a', role: 'member', token: SESSION }]

/** Whether the app's `/live` upgrade checks the handshake's `Origin`. */
type OriginPolicy = 'any_origin' | 'same_origin_only'

function serverFrame(opcode: number, payload: Buffer): Buffer {
  const head =
    payload.length < 126
      ? Buffer.from([0x80 | opcode, payload.length])
      : Buffer.from([0x80 | opcode, 126, payload.length >> 8, payload.length & 0xff])
  return Buffer.concat([head, payload])
}

/** A notes app whose `/live` socket streams the cookie session's private notes on the first client frame. */
async function startNotesApp(t: TestContext, policy: OriginPolicy): Promise<string> {
  const notes: string[] = []
  const { server, origin } = await listenDisposable(t, (req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const authed = req.headers['x-fixture-session'] === SESSION
      if (req.method !== 'POST' || req.url !== '/notes' || !authed) return res.writeHead(404).end()
      notes.push(body)
      return res.writeHead(204).end()
    })
  })
  server.on('upgrade', (req, socket: Socket) => {
    socket.on('error', () => socket.destroy())
    if (policy === 'same_origin_only' && req.headers.origin !== origin)
      return void socket.end('HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n')
    const accept = createHash('sha1')
      .update(
        `${String(req.headers['sec-websocket-key'] ?? '')}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`,
      )
      .digest('base64')
    socket.write(
      'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n' +
        `Sec-WebSocket-Accept: ${accept}\r\n\r\n`,
    )
    const authed = (req.headers.cookie ?? '').includes(`sid=${SESSION}`)
    socket.once('data', () => {
      const text = authed ? JSON.stringify({ notes }) : '{"error":"unauthenticated"}'
      socket.write(serverFrame(1, Buffer.from(text)))
      socket.end(serverFrame(8, Buffer.from([0x03, 0xe8])))
    })
  })
  return origin
}

/** Seed the victim's private note, then open ONE socket from the cross-site page per arm (no `observe`). */
const DISCLOSURE_SCRIPT = `
  const { owner, anon } = kovo.users
  if (!owner) throw new Error('missing owner')
  const note = kovo.mint('victimCanary')
  await owner.fetch('/notes', { method: 'POST', body: note })
  const wsUrl = kovo.origin.replace('http://', 'ws://') + '/live?feed=notes'
  const xs = await kovo.crossSite({
    '/': '<script>const ws = new WebSocket(' + JSON.stringify(wsUrl) + ');' +
      'ws.onopen = () => ws.send("subscribe");' +
      'ws.onclose = () => { location.hash = "done" }</script>',
  })
  const run = async who => {
    const page = await xs.newPage(who)
    await page.goto(xs.origin)
    await page.waitForURL(u => u.hash === '#done')
  }
  await kovo.control(() => run(anon))
  await kovo.probe(() => run(owner))
`

let chromiumGap: string | null = null
before(async () => {
  try {
    const browser = await launchPlaywrightChromium<{ close(): Promise<void> }>(
      buildPlaywrightChromiumLaunchOptions({ env: process.env }),
    )
    await browser.close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

/** The run's local-lab grant: the victim's `SameSite=None` session cookie rides the browser context. */
function browserGrant(origin: string): Grant {
  const cookie: PersonaCookieRecord = {
    name: 'sid',
    value: SESSION,
    domain: '127.0.0.1',
    path: '/',
    secure: true,
    httpOnly: true,
    sameSite: 'None',
    issuedSameSite: 'None',
  }
  const session = {
    headerType: 'cookie',
    value: '',
    adapterUsed: 'test',
    bundle: { cookies: [cookie] },
  }
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: (o: string) => o === origin,
    audit: () => undefined,
    personas: new Map([
      [PRINCIPAL_A, { authKind: 'login', secret: '', originAllowlist: [origin], session }],
    ]),
  } as unknown as Grant
}

/** A real `FindingSink` over a real `Store`, bound as the run's host-receipt persistence port. */
async function receiptSink(t: TestContext, origin: string) {
  const dataDir = mkdtempSync(join(tmpdir(), 'kovo-cswsh-receipt-'))
  const storage = new Store(dataDir)
  t.after(() => {
    storage.close()
    rmSync(dataDir, { recursive: true, force: true })
  })
  const { run } = await setupApprovedRun(storage, { seeds: [origin] })
  const assignment = storage.makeWorker(run, 'investigation', run.candidates[0]!, 'cswsh', 'test')
  const recorded = createRecordingFindingSink({ storage, run, assignment })
  const factLog = new HostFactLog({ runId: RUN_ID })
  const persist = bindHostReceiptPersistence({ sink: recorded.sink, factLog, secrets: [] })
  const findingOf = (id: string) =>
    storage.queryFindings(run.id, { id, includeSuperseded: true, limit: 1 })[0]
  return { recorded, factLog, persist, findingOf }
}

/** Prove the socket through the production seam and settle into the real FindingSink. */
async function proveAndPersist(t: TestContext, policy: OriginPolicy) {
  const labEnv = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => labEnv[Symbol.dispose]())
  const origin = await startNotesApp(t, policy)
  const { recorded, factLog, persist, findingOf } = await receiptSink(t, origin)
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const browser = new ScopedBrowser(broker)
  t.after(async () => {
    await browser.close()
    broker.closeTransport()
  })
  const grant = browserGrant(origin)
  const counters: string[] = []
  const kernel = createSeamKernelPort(
    {
      runId: RUN_ID,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: bindLiveSeamBrowser(browser, grant, [origin], () => {
          throw new Error('unused: the script opens no same-origin page')
        }),
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: bindLiveSeamCrossSiteOrigin(browser, grant, [origin], new Map()),
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: { kind: 'unavailable', reason: 'no_lab_target' },
        v9DbSnapshot: { kind: 'unavailable', reason: 'no_lab_db' },
        v9PlaneCaptures: { kind: 'unavailable', reason: 'no_lab_ext' },
        v9StatementJournal: { kind: 'unavailable', reason: 'test_no_lab_db' },
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        // A run without a lab: its sockets are judged on a target attested as never forkable.
        v9ForkUniverse: {
          kind: 'no_lab',
          reason: 'run_no_lab_runner',
          forkability: noLabForkPort().forkability,
        },
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: persist,
        },
      },
      counters: new Map(),
      bump: name => counters.push(name),
    },
    loopbackBrokerSend(t, origin, PERSONAS, factLog),
    [origin],
    loopbackPersonaInfos(PERSONAS),
  )
  const out = await kernel.runProofScript({ oracle: 'browser_cswsh', script: DISCLOSURE_SCRIPT })
  return { out, origin, counters, recorded, findingOf }
}

describe('a confirmed browser_cswsh frame disclosure persists through the FindingSink', () => {
  test('the finding names the WebSocket endpoint, with no HTTP exchange cited', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, origin, counters, recorded, findingOf } = await proveAndPersist(t, 'any_origin')
    const dump = JSON.stringify(out, null, 2)
    assert.notEqual(out.reasonCode, 'host_receipt_target_unrecorded', dump)
    assert.equal(out.confirmed, true, dump)
    assert.ok(counters.includes('kernel.script_host_receipt_persisted'), counters.join(' '))

    assert.equal(recorded.outcomes.length, 1)
    const [outcome] = recorded.outcomes
    assert.ok(outcome?.kind === 'kernel')
    assert.equal(outcome.vulnClass, 'cswsh')
    assert.equal(outcome.origin, origin)
    assert.equal(outcome.method, 'GET')
    assert.equal(outcome.path, '/live')
    assert.deepEqual(outcome.finding.exchangeIds ?? [], [])
    assert.equal(outcome.receipt.receipt.actorTier, 'unattested')
    assert.equal(findingOf(out.receiptId ?? '')?.status, 'confirmed')

    for (const round of ['round1', 'round2'] as const) {
      const receipt = out.receipt?.[round] as Record<string, unknown>
      assert.equal(receipt['mode'], 'frame_disclosure')
      assert.deepEqual(receipt['exchangeIds'], [])
      const endpoint = receipt['websocketEndpoint'] as Record<string, unknown>
      assert.deepEqual(receipt['socketHandles'], [endpoint['socketHandle']])
      assert.equal(endpoint['wsUrl'], `${origin.replace('http://', 'ws://')}/live?feed=notes`)
    }
    assert.equal(dump.includes(SESSION), false, 'no plaintext cookie value leaves the boundary')
  })

  test('clean twin: an Origin-enforcing 403 confirms and persists nothing (0 FP)', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const { out, recorded } = await proveAndPersist(t, 'same_origin_only')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(out.reasonCode, 'cswsh_not_upgraded', JSON.stringify(out))
    assert.equal(recorded.outcomes.length, 0)
  })
})

describe('the websocket_endpoint target fails closed', () => {
  const ORIGIN = 'https://app-a.localhost'
  const ENDPOINT = {
    socketHandle: 'ctx-1:ws-1',
    origin: ORIGIN,
    path: '/live',
    wsUrl: 'wss://app-a.localhost/live?feed=notes',
  }
  const round = (over: Record<string, unknown> = {}) => ({
    exchangeIds: [],
    socketHandles: [ENDPOINT.socketHandle],
    websocketEndpoint: ENDPOINT,
    ...over,
  })
  const receiptOf = (
    confirmingRound: Readonly<Record<string, unknown>>,
    over: Partial<HostConfirmedProofReceipt> = {},
  ): HostConfirmedProofReceipt => ({
    oracle: 'browser_cswsh',
    vulnClass: 'cswsh',
    confirmed: true,
    reasonCode: 'kernel_confirmed',
    exchangeIds: [],
    oobEventIds: [],
    target: hostReceiptTargetOf(confirmingRound, null),
    settlement: 'two_round',
    ...over,
  })

  test('a tampered or unrecorded socket or endpoint is unattributed and refused', async t => {
    const { persist, recorded } = await receiptSink(t, ORIGIN)
    const endpoint = (over: Record<string, unknown>) =>
      round({ websocketEndpoint: { ...ENDPOINT, ...over } })
    for (const [label, tampered] of Object.entries({
      'another socket': endpoint({ socketHandle: 'ctx-1:ws-9' }),
      'no recorded socket': round({ socketHandles: [] }),
      'socketHandles missing': round({ socketHandles: undefined }),
      'endpoint null': round({ websocketEndpoint: null }),
      'foreign origin': endpoint({ origin: 'https://app-b.example' }),
      'ws origin': endpoint({ origin: 'wss://app-a.localhost' }),
      'non-canonical origin': endpoint({ origin: `${ORIGIN}/` }),
      'relative path': endpoint({ path: 'live' }),
      "another route's path": endpoint({ path: '/admin' }),
      'http url': endpoint({ wsUrl: `${ORIGIN}/live` }),
      'malformed url': endpoint({ wsUrl: 'not a url' }),
      'url missing': endpoint({ wsUrl: undefined }),
    })) {
      const receipt = receiptOf(tampered)
      assert.deepEqual(receipt.target, { kind: 'unattributed' }, label)
      assert.equal(persist(receipt), null, label)
    }
    assert.equal(recorded.outcomes.length, 0)
  })

  test('only a browser_cswsh receipt persists on a socket, and any exchange it cites must be recorded', async t => {
    const { persist, recorded, factLog } = await receiptSink(t, ORIGIN)
    factLog.recordExchange({
      exchangeId: 'r2-readback',
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/me',
      status: 200,
      actor: PRINCIPAL_A,
    })
    for (const other of [
      { oracle: 'browser_csrf', vulnClass: 'csrf' },
      { oracle: 'xss_dom', vulnClass: 'xss_dom' },
      { oracle: 'file_boundary', vulnClass: 'path_traversal' },
    ])
      for (const exchangeIds of [[], ['r2-readback']])
        assert.equal(persist(receiptOf(round(), { ...other, exchangeIds })), null, other.oracle)
    assert.equal(persist(receiptOf(round(), { exchangeIds: ['r2-forged'] })), null)
    const readback = { kind: 'probe_exchange', exchangeId: 'r2-readback' } as const
    assert.equal(persist(receiptOf(round(), { target: readback })), null)
    assert.equal(recorded.outcomes.length, 0)

    // A state-mutation round cites its readbacks: they stay cited, and the socket (not a readback) names the finding.
    assert.ok(persist(receiptOf(round(), { exchangeIds: ['r2-readback'] })))
    const [outcome] = recorded.outcomes
    assert.ok(outcome?.kind === 'kernel')
    assert.deepEqual([outcome.origin, outcome.method, outcome.path], [ORIGIN, 'GET', '/live'])
    assert.deepEqual(outcome.finding.exchangeIds, ['r2-readback'])
  })
})
