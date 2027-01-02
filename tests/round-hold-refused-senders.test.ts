/**
 * Every sender that is refused the hold on an address gets an answer: nothing leaves, and the script or the final check is
 * told that the address was busy, never that Kovo or the script is at fault. Real barrier, real prove host, real kernel,
 * over a real broker, a 127.0.0.1 app and its SQLite file; the lab's `docker exec` is the faked edge.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { asRawCallerHeaders } from '../src/server/core/http/header-planes.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import type { KovoDiffDeps } from '../src/server/verify/coding-prove/prove-diff.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { FactorStepSpentError } from '../src/server/verify/coding-prove/prove-hop-vault-secrets.ts'
import {
  dispatchExchange,
  prepareExchange,
  sendPreparedExchange,
} from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { nextHostTick } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  buildProveHostCore,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  armQuietWindowAtRoundOpen,
  UNPLANTED_HOP,
} from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { openPlaywrightRoundRecorder } from '../src/server/verify/coding-prove/prove-playwright-round-recorder.ts'
import { releaseRoundQuiesce } from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { roundHopQuiesceOf } from '../src/server/verify/coding-prove/prove-round-quiesce.ts'
import { runProveWebsocket } from '../src/server/verify/coding-prove/prove-ws-dispatch.ts'
import { runTestArms } from './helpers/diff-arms.ts'
import { runFakeSqlite3Cli, printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  enterBarrierLikeTransport,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { failureOf } from './helpers/result-arms.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const LATER = '/api/later'
const USERS = { alice: 'u-alice-1f36', bob: 'u-bob-3b58', carol: 'u-carol-5d7a' } as const
type User = keyof typeof USERS
const HANDLES = Object.keys(USERS) as User[]

const plantOf = (who: User, pk: string): PersonaPlantedRow => ({
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'records', pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' },
  fkParents: [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USERS[who] }],
})
const BOBS = plantOf('bob', '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f')
const CAROLS = plantOf('carol', '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13')
const RECORD = `/api/records/${BOBS.pk}`
const PERSONAS: readonly LoopbackPersona[] = HANDLES.map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  seedRows: handle === 'bob' ? [BOBS] : handle === 'carol' ? [CAROLS] : [],
}))

const dir = mkdtempSync(join(tmpdir(), 'round-hold-refused-senders-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let files = 0
/** Any signed-in user reads and writes any record, and the upload asks for no session: the faults to find. */
function seedDb(): string {
  const file = join(dir, `lab-${++files}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE records (
      id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0
    );
    CREATE TABLE media (id INTEGER PRIMARY KEY, uploader_id TEXT REFERENCES users(id), name TEXT NOT NULL);`)
  for (const who of HANDLES) db.prepare('INSERT INTO users VALUES (?, ?)').run(USERS[who], who)
  const add = db.prepare('INSERT INTO records (id, owner_id, title) VALUES (?, ?, ?)')
  add.run(BOBS.pk, USERS.bob, BOBS.plaintext)
  add.run(CAROLS.pk, USERS.carol, CAROLS.plaintext)
  db.close()
  return file
}

function serve(db: DatabaseSync, { actor, method, url, json }: FixtureRequest): FixtureReply {
  const me = actor === null ? null : USERS[actor as User]
  if (url.pathname === LATER) return [200, { ok: true }]
  if (url.pathname === '/login') return [200, { access_token: 'token-of-a-new-session-91c2' }]
  if (url.pathname === '/api/media/upload' && method === 'POST') {
    db.prepare('INSERT INTO media (uploader_id, name) VALUES (?, ?)').run(me, String(json['name']))
    return [201, { ok: true }]
  }
  if (me === null) return [401, { error: 'unauthorized' }]
  if (url.pathname === '/api/media')
    return [200, db.prepare('SELECT id, name FROM media WHERE uploader_id = ?').all(me)]
  const id = url.pathname.split('/').at(-1) ?? ''
  const row = db.prepare('SELECT id, title, exported FROM records WHERE id = ?').get(id)
  if (row === undefined) return [404, { error: 'not_found' }]
  if (method === 'GET') return [200, row]
  db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(Number(json['exported']), id)
  return [200, { ok: true }]
}

const resolvedPersona = (p: LoopbackPersona, origin: string): ResolvedPersona =>
  ({
    ...{ id: `persona-${p.handle}`, handle: p.handle, roleLabel: `${p.role}:${p.tenant}` },
    ...{ tenantRef: p.tenant, originAllowlist: [origin], canaryMarkers: [] },
    ...{ authKind: 'header', headerName: 'X-Fixture-Session', secret: p.token },
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  }) as ResolvedPersona

/** When another agent has the address: never, from the start, or from the moment the round gives its hold back. */
type Busy = 'never' | 'from_the_start' | 'once_given_back'

/** One prove host on a barrier whose wait ends after 80 ms, beside another agent who wants the same address. */
async function openRun(t: TestContext, busy: Busy) {
  const file = seedDb()
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(db, req)
    } finally {
      db.close()
    }
  })
  const broker = new SealedRunBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 80 }).forRun('r')
  t.after(() => (barrier.dispose(), broker.closeTransport()))
  const takeForAnother = () =>
    barrier.acquireExclusiveLease({ origin, workerId: 'other', signal: null })
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1000, audit: () => undefined },
    canRead: o => new URL(o).origin === origin,
    personas: new Map(PERSONAS.map(p => [p.handle, resolvedPersona(p, origin)])),
    secrets: PERSONAS.map(p => ({ value: p.token, placeholder: `[redacted:${p.handle}]` })),
  }
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const sent: string[] = []
  let hasWaited = false
  const options: CodingProveHostOptions = {
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...{ runId: 'run-round-hold-refused-senders', targetOrigin: origin },
    originQuiesce: barrierQuiescePort(barrier, 'prover'),
    dbSnapshots: bindLabDbSnapshotPort({
      exec: {
        run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
        listSqliteFiles: noSqliteSearch,
        readSession: HERMETIC_READS,
      },
      connections: async () => ({
        conns: [{ engine: 'sqlite', container: 'lab-db', file }],
        gaps: [],
      }),
    }),
    sendWebsocket: {
      kind: 'bound',
      send: async () => {
        sent.push('a conversation')
        throw new Error('this app opens no WebSocket')
      },
    },
    onCounter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      if (url.pathname === LATER && !hasWaited) {
        hasWaited = true
        // It is told to wait, and the round gives its hold back: the other agent is next in line.
        if (busy === 'once_given_back') void takeForAnother()
        throw new BrokerThrottled(origin, 20, 'test cooldown')
      }
      const leave = await enterBarrierLikeTransport(barrier, req, signal, 'prover')
      try {
        const brokerReq: BrokerHttpRequest = {
          ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
          ...{ origin: url.origin, method: req.method.toUpperCase() as HttpMethod },
          ...{ pathAndQuery: `${url.pathname}${url.search}`, headers: { ...(req.headers ?? {}) } },
          ...(req.body !== undefined ? { body: req.body } : {}),
          ...(actor === 'anonymous' ? {} : { persona: actor }),
        }
        const ex = await broker.executeHttp(brokerReq, grant, signal)
        const exchangeId = `x${sent.push(`${actor} ${req.method} ${url.pathname}`)}`
        factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex))
        recordedIds.add(exchangeId)
        const headers = { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId }
        return { status: ex.status, headers, body: ex.body }
      } finally {
        leave()
      }
    },
    personas: attestedPersonas(
      PERSONAS.map(({ handle, tenant, role, seedRows = [] }) => ({
        ...{ id: handle, tenant, role, authenticated: true, routingHeaders: {}, seedRows },
        seedMarkers: seedRows.map(r => r.plaintext),
      })),
    ),
  }
  if (busy === 'from_the_start') await takeForAnother()
  const count = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  /** One open round outside any script; no quiet window is armed, so its first request asks for a plain hold. */
  const openRound = (mode: 'read' | 'write') => {
    const core = buildProveHostCore(options)
    const input = { args: {}, oracle: 'tenancy_canary', mode }
    const empty = [new Set<string>(), new Map(), new Array<never>()] as const
    const { state } = openRoundSandbox(core, 1, 1, input, ...empty, PROOF_ROUND_IO, null)
    t.after(() => releaseRoundQuiesce(core, state.session))
    return { core, state }
  }
  const host = createCodingProveHost(options)
  const dump = () => JSON.stringify([[...counters], sent])
  return { origin, host, openRound, sent, count, dump, takeForAnother }
}

/** What a script reads off a request that was refused the hold. */
const BUSY = { name: 'ProveHttpTransportError', reasonCode: 'wait_timeout' } as const
const BUSY_TEXT = /^origin quiesce barrier: wait_timeout: /

describe('the insert window of the final check', () => {
  const upload = `
  const upload = who => kovo.user(who).fetch('/api/media/upload', { method: 'POST', json: { name: 'scan' } });
  await kovo.control(() => upload('bob'))
  await kovo.users.anon.fetch('/api/media/folders', { method: 'POST', json: { name: 'inbox' } });
  await kovo.user('bob').fetch('/api/media');
  await kovo.probe(() => upload('anonymous'));
  try { await kovo.user('bob').fetch('${LATER}') } catch {}`
  const prove = (run: Awaited<ReturnType<typeof openRun>>) =>
    run.host.runProofScript({ oracle: 'missing_authentication', script: upload })

  it('is refused its hold: the round ends without a finding, and the call does not fail', async t => {
    const run = await openRun(t, 'once_given_back')
    const out = await prove(run)
    assert.equal(run.count('quiesce.lease_yielded.throttle'), 1, run.dump())
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(run.count('db_row_insert.unarmed.db_insert_hold_refused'), 1, run.dump())
    assert.equal(run.count('db_row_insert.read.complete'), 0, run.dump())
  })

  it('twin: gets its hold, and reads the database', async t => {
    const run = await openRun(t, 'never')
    await prove(run)
    assert.equal(run.count('db_row_insert.unarmed.db_insert_hold_refused'), 0, run.dump())
    assert.ok(run.count('db_row_insert.read.complete') >= 7, run.dump())
  })
})

describe('a database window before a request', () => {
  const windows = [
    ['write', 'db_row_bracket.opened', { method: 'PATCH', json: { exported: 1 } }],
    ['read', 'db_row_read.opened', { method: 'GET' }],
  ] as const
  for (const [mode, opened, request] of windows) {
    const probe = (run: Awaited<ReturnType<typeof openRun>>) => {
      const { core, state } = run.openRound(mode)
      const req = { ...request, url: `${run.origin}${RECORD}`, role: 'probe' }
      return dispatchExchange(core, state, 'alice', req)
    }

    it(`${mode}: is refused its hold: the request ends unsent, with the code of the refusal`, async t => {
      const run = await openRun(t, 'from_the_start')
      await assert.rejects(probe(run), { ...BUSY, message: BUSY_TEXT })
      // A guest's visit to the front page may come first: it needs no hold.
      const byAlice = run.sent.filter(line => line.startsWith('alice'))
      assert.deepEqual(byAlice, [])
      assert.equal(run.count(opened), 0, 'a refused window was never opened')
    })

    it(`${mode}: twin: gets its hold, opens the window and sends the request`, async t => {
      const run = await openRun(t, 'never')
      assert.equal((await probe(run)).status, 200)
      assert.equal(run.count(opened), 1, run.dump())
    })
  }
})

describe('a database window before a write of a page', () => {
  const PHASE_ALONE: KovoDiffDeps = {
    gate: op => op(),
    callScript: async (fn, args) => (fn as (...a: unknown[]) => unknown)(...args),
    onCounter: undefined,
    bind: () => undefined,
    view: recorded => recorded.exchangeId,
    isOwnerCanary: () => false,
    isSinkHandle: () => false,
    isBlindExecHandle: () => false,
    readsFsSentinel: () => false,
    onStagedSentinelRead: () => undefined,
    afterControl: async () => undefined,
    observesBeforeProbe: () => true,
    afterProbe: async () => undefined,
    crossSite: { kind: 'none' },
  }

  it('is refused its hold: the page is stopped before it sends', async t => {
    const run = await openRun(t, 'from_the_start')
    const { core, state } = run.openRound('write')
    const tap = openPlaywrightRoundRecorder(core, state, CANONICAL_DIAL)
    const hop = {
      ...{ url: new URL(`${run.origin}${RECORD}`), persona: 'alice', method: 'PATCH' },
      headers: asRawCallerHeaders({ 'content-type': 'application/json' }),
      body: { kind: 'text', text: '{"exported":1}' } as const,
    }
    await assert.rejects(runTestArms(PHASE_ALONE, { probe: () => tap.beforeSend(hop) }), {
      ...{ name: 'OriginQuiesceError', code: 'wait_timeout' },
    })
    assert.equal(run.count('db_row_bracket.opened'), 0)
  })
})

describe('a burst', () => {
  const script = `
  const upload = name => () => kovo.user('bob').fetch('/api/media/upload', { method: 'POST', json: { name } });
  await kovo.sync([upload('a'), upload('b')]);`

  it('of a proof round is refused its hold: no arm leaves, and the round names the refusal', async t => {
    const run = await openRun(t, 'from_the_start')
    const out = await run.host.runProofScript({ oracle: 'serial_twin_race', script })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'wait_timeout', JSON.stringify(out))
    assert.equal(out.failedStage, 'http_error', JSON.stringify(out))
    assert.deepEqual(run.sent, [])
  })

  it('of an explore round is refused its own hold: the same', async t => {
    const run = await openRun(t, 'from_the_start')
    const out = await run.host.runExploreScript({ script })
    assert.equal(out.error?.reasonCode, 'wait_timeout', JSON.stringify(out))
    assert.equal(out.error?.errorClass, 'http_error', JSON.stringify(out))
    assert.deepEqual(run.sent, [])
  })

  it('twin: gets its hold, and both arms leave', async t => {
    const run = await openRun(t, 'never')
    const out = await run.host.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out))
    assert.equal(run.sent.length, 2)
  })
})

describe('user.loginAs', () => {
  // The first request asks for the hold; the sign-in meets the answer it got.
  const script = `
  try { await kovo.user('bob').fetch('/api/media') } catch {}
  await kovo.users.anon.loginAs({ label: 'own', steps: [
    { request: { method: 'GET', url: '/login' },
      capture: { kind: 'json_leaf', path: ['access_token'], carrier: { kind: 'bearer' } } },
  ] });`
  const prove = (run: Awaited<ReturnType<typeof openRun>>) =>
    run.host.runProofScript({ oracle: 'auth_state_machine', script })

  it('is refused its hold: it rejects as a request without an answer, and nothing leaves', async t => {
    const run = await openRun(t, 'from_the_start')
    const out = await prove(run)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'wait_timeout', JSON.stringify(out))
    assert.equal(out.failedStage, 'http_error', JSON.stringify(out))
    assert.deepEqual(run.sent, [])
  })

  it('twin: gets its hold, and signs in', async t => {
    const run = await openRun(t, 'never')
    await prove(run)
    assert.ok(run.sent.includes('anonymous GET /login'), run.dump())
    assert.ok(run.count('auth_handshake.signed_in') >= 1, run.dump())
  })
})

describe('a WebSocket', () => {
  it('is refused its hold: it rejects with the WebSocket form of the same answer', async t => {
    const run = await openRun(t, 'from_the_start')
    const { core, state } = run.openRound('read')
    await assert.rejects(runProveWebsocket(core, ['bob', { url: '/socket' }], state), {
      ...{ name: BUSY.name, reasonCode: 'ws_wait_timeout' },
      message: /^kovo\.ws: origin quiesce barrier: wait_timeout: /,
    })
    assert.deepEqual(run.sent, [])
  })
})

describe('a request that gave its hold back to wait for its next one-time code', () => {
  /** A prepared request whose first code is spent already; `draws` counts the codes it asked for. */
  async function spentOnce(t: TestContext, isContested: boolean) {
    const run = await openRun(t, 'never')
    const { core, state } = run.openRound('read')
    // Armed as a live proof round is: only such a round gives its hold back while it waits.
    armQuietWindowAtRoundOpen(core, state, 'step_up_bypass')
    const url = `${run.origin}/api/media`
    const plain = await prepareExchange(core, state, 'bob', { method: 'GET', url }, false)
    let draws = 0
    const secrets = {
      ...({ kind: 'carried', carriesFactor: true, factorPersonas: ['bob'] } as const),
      draw: () => {
        draws += 1
        if (draws === 1) throw new FactorStepSpentError('user.fetch', 20)
        return { headers: {}, body: undefined, secrets: { kind: 'none' } } as const
      },
    }
    const { signal } = state
    const ask = [core, state, run.origin, signal, UNPLANTED_HOP, CANONICAL_DIAL] as const
    const admission = await roundHopQuiesceOf(...ask)
    if (isContested) void run.takeForAnother()
    const before = nextHostTick(state)
    const answer = await sendPreparedExchange(core, state, { ...plain, secrets }, admission)
    return { run, state, answer, before, draws: () => draws }
  }

  it('is refused it then: no further code is drawn, no order number is taken, nothing leaves', async t => {
    const { run, state, answer, before, draws } = await spentOnce(t, true)
    const why = failureOf(answer)
    assert.equal(why.reasonCode, BUSY.reasonCode)
    assert.match(why.message, BUSY_TEXT)
    assert.equal(draws(), 1)
    assert.equal(nextHostTick(state), before + 1)
    assert.deepEqual(run.sent, [])
  })

  it('twin: gets it again, draws the next code and is sent', async t => {
    const { run, answer, draws } = await spentOnce(t, false)
    assert.equal(answer.ok, true)
    assert.equal(draws(), 2)
    assert.deepEqual(run.sent, ['bob GET /api/media'])
  })
})
