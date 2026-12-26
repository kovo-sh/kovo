/**
 * DB row-diff write bracket end-to-end (<5s, `$0`, Rung 1): agent-authored cross-tenant writes over a real SQLite lab
 * behind a real 127.0.0.1 app, through the real prove host (real `RequestBroker` persona injection, real `HostFactLog`,
 * untouched kernel, `dbSnapshots` bound by the production `bindLabDbSnapshotPort`).
 *
 * Fixture: three single-tenant members (alice / bob / carol, groups 1-3). bob's planted `records` rows carry his
 * host markers. The vulnerable twin's guard compares group ids with `>=` (alice reaches bob's group-2 row, carol is
 * refused it); the clean twin keeps the owner-group guard; the silent twin serves a cross-tenant `PATCH` a `200` that
 * writes nothing.
 *   1. an explore round over an owner write lists nothing and sends only the script's own hop;
 *   6c/6d. a command-style write (`POST /api/records/:id?command=approve`, a row column moved by the query's verb) as a
 *      direct probe confirms through the bracket on the vulnerable twin only;
 *   7a-7c run-quiet veto stays run-wide (bob holds a second, sibling planted row): 7a. alice's byte-exact replay of
 *      bob's served `PATCH` of row X on sibling row Y never confirms, even on the vulnerable twin (the wire cannot tell
 *      a sibling data row from the actor's own membership row, P0 0facc784202a); 7b. the clean and silent twins never
 *      confirm it; 7c. an owner write with another body, or of the judged row itself, vetoes too.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import type { ExploreScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type {
  ProveDbSnapshotPort,
  ProveSessionEndingRoundPort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3f9a1c7e5b', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-8d2e6a4c0f', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-1b7f5d3e9a', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** High-entropy row ids (the kernel never lets a small serial key address a row), one host marker each. */
const ROWS = {
  victim: '4c8e2a6f-1d3b-4f5a-9e7c-2b4d6f8a0c1e',
  alice: '7a3f9c1e-5b2d-4e8f-a6c4-0d2f4b6e8a1c',
  carol: '2e6a0c4f-8d1b-4c3e-b5f7-9a1c3e5b7d0f',
  sibling: '9d1f3b5a-7c2e-4a6b-8f0d-1e3a5c7b9d2f',
} as const
const MARKERS: Record<string, string> = {
  [ROWS.victim]: 'kovo_tc_9f3a7c1e5b2d4f6a8c0e1b3d5f7a9c2e',
  [ROWS.alice]: 'kovo_tc_4b8d2f6a0c3e5a7c9e1f3b5d7a2c4e6f',
  [ROWS.carol]: 'kovo_tc_e1c3a5f7b9d2e4a6c8f0b2d4e6a8c1f3',
  [ROWS.sibling]: 'kovo_tc_5d7f9b1c3e5a7d9f1b3c5e7a9d1f3b5c',
}
const marker = (pk: string): string => MARKERS[pk]!
const VICTIM = `/api/records/${ROWS.victim}`
/** bob's and carol's (the denied peer's) planted rows as seeded: a lab reset restores them before each `s0`, off the wire. */
const RESET_PLANTED = `UPDATE records SET status = 100, amount = 1000, note = '' WHERE id IN ('${ROWS.victim}', '${ROWS.sibling}', '${ROWS.carol}')`

const dir = mkdtempSync(join(tmpdir(), 'dj-wrm-e2e-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100,
      amount INTEGER NOT NULL DEFAULT 1000,
      note TEXT NOT NULL DEFAULT ''
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}'),
      ('${ROWS.sibling}', 2, '${marker(ROWS.sibling)}');
  `)
  db.close()
  return file
}

const rowOf = (file: string, id: string) => {
  const db = new DatabaseSync(file)
  try {
    return db.prepare('SELECT status, amount, note FROM records WHERE id = ?').get(id) as
      | { status: number; amount: number; note: string }
      | undefined
  } finally {
    db.close()
  }
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const file = argv.at(-2)!
      const sql = argv.at(-1)!
      const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

type Twin = 'vulnerable' | 'clean' | 'silent_200'

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly method: string
  readonly path: string
  readonly search: string
  /** The status the app answered (`0` until it answers). */
  status: number
}

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const hit: Hit = {
      persona: persona ?? 'anonymous',
      method: req.method ?? '',
      path: url.pathname,
      search: url.search,
      status: 0,
    }
    const send = (status: number, val?: unknown) => {
      hit.status = status
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      hits.push(hit)
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const db = new DatabaseSync(file)
      try {
        const id = url.pathname.startsWith('/api/records/')
          ? url.pathname.slice('/api/records/'.length)
          : null
        const row =
          id === null
            ? undefined
            : (db.prepare('SELECT * FROM records WHERE id = ?').get(id) as
                | { owner_group_id: number; title: string; status: number }
                | undefined)
        if (id === null || row === undefined) return send(404, { error: 'not_found' })
        // Misconfigured on every twin: a `DELETE` answers success and deletes nothing.
        if (req.method === 'DELETE') return send(200, { ok: true })
        const group = PERSONAS[persona].group
        const own = row.owner_group_id === group
        const permitted = own || (twin === 'vulnerable' && row.owner_group_id >= group)
        if (req.method === 'GET')
          return permitted ? send(200, { id, title: row.title }) : send(403, { error: 'forbidden' })
        // A command-style write: the query names the action, the body only carries its note.
        if (req.method === 'POST') {
          if (!permitted) return send(403, { error: 'forbidden' })
          if (url.searchParams.get('command') !== 'approve') return send(400, { error: 'command' })
          const { note } = JSON.parse(raw || '{}') as { note?: string }
          db.prepare('UPDATE records SET status = 200, note = ? WHERE id = ?').run(note ?? '', id)
          return send(200, { ok: true })
        }
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        if (twin === 'silent_200' && !own) return send(200, { ok: true })
        if (!permitted) return send(403, { error: 'forbidden' })
        const body = JSON.parse(raw || '{}') as Record<string, number>
        for (const c of ['status', 'amount'].filter(c => c in body))
          db.prepare(`UPDATE records SET ${c} = ? WHERE id = ?`).run(body[c]!, id)
        return send(200, { ok: true })
      } finally {
        db.close()
      }
    })
  })
  return { origin: listener.origin, hits }
}

function resolvedPersona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Custom-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** A lab `DbPlant` custody row (sealed `owned` owner-FK walk under the persona's group). */
const plantedRow = (persona: PersonaId, pk: string): PersonaPlantedRow => ({
  plaintext: marker(pk),
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [
    {
      fkCol: 'owner_group_id',
      parentTable: 'groups',
      parentPkCol: 'id',
      parentPk: String(PERSONAS[persona].group),
    },
  ],
  ownerFkWalk: 'owned',
})
const SEED_ROWS: Record<PersonaId, PersonaPlantedRow[]> = {
  alice: [plantedRow('alice', ROWS.alice)],
  bob: [plantedRow('bob', ROWS.victim), plantedRow('bob', ROWS.sibling)],
  carol: [plantedRow('carol', ROWS.carol)],
}

/** The run broker's session custody: no target addresses a persona's own principal here. */
const BOUND_SESSION_CUSTODY: ProveSessionEndingRoundPort = {
  kind: 'bound',
  open: () => () => undefined,
  addressesSharedPrincipal: () => false,
}

async function rig(t: Pick<TestContext, 'after'>, twin: Twin) {
  const ids = IDS
  const file = seedDb()
  const app = await startApp(t, file, twin)
  const { origin } = app
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [id]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  let scope: unknown = null
  const dbSnapshots: ProveDbSnapshotPort =
    lab.kind !== 'bound'
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : {
          kind: 'bound',
          capture: async (targets, ownership, signal) => {
            // A lab fixture reset before each bracket's `s0` (off the wire): every round re-proves from the seed. A
            // new bracket scope is a new bracket (a round reads `s0..s3` and, KU-1, its peer window `s4..s6`).
            const fresh = targets !== scope
            scope = targets
            if (fresh) {
              const db = new DatabaseSync(file)
              db.exec(RESET_PLANTED)
              db.close()
            }
            return lab.capture(targets, ownership, signal)
          },
          locate: (canaries, ownership, signal, cells) =>
            lab.locate(canaries, ownership, signal, cells),
          captureScope: signal => lab.captureScope(signal),
          digestScope: signal => lab.digestScope(signal),
          drainSessions: scope => lab.drainSessions(scope),
          locateAddressedRows: (pks, signal) => lab.locateAddressedRows(pks, signal),
          scanGrantRows: (plantIndex, signal) => lab.scanGrantRows(plantIndex, signal),
          locateOwnedRows: (at, ownership, signal) => lab.locateOwnedRows(at, ownership, signal),
          discover: signal => lab.discover(signal),
          capturePlant: (at, targets, ownership, signal) =>
            lab.capturePlant(at, targets, ownership, signal),
          captureCreatePre: (canary, ownership, signal) =>
            lab.captureCreatePre(canary, ownership, signal),
          captureCreatePost: (canary, ownership, signal) =>
            lab.captureCreatePost(canary, ownership, signal),
        }
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    sessionEndingRounds: BOUND_SESSION_CUSTODY,
    runId: `run-dj-wrm-e2e-${twin}`,
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dj-wrm-e2e:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, custody)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
        ...responseWireRequestAttestationOf(req.headers, brokerReq, ex),
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedMarkers: SEED_ROWS[id].map(r => r.plaintext),
        seedRows: SEED_ROWS[id],
      })),
    ),
  })
  const explore = async (script: string): Promise<ExploreScriptOutcome> => {
    const out = await host.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  const counter = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { app, file, host, explore, counter, counters }
}

it('1. an explore round over an owner write sends only the hop its script sent (no host write replay)', async t => {
  const r = await rig(t, 'vulnerable')
  await r.explore(
    `await kovo.http('alice', { method: 'PATCH', url: '/api/records/${ROWS.alice}', json: { status: 200 } })`,
  )
  assert.deepEqual(
    r.app.hits.map(h => `${h.persona} ${h.method} ${h.path}`),
    [`alice PATCH /api/records/${ROWS.alice}`],
  )
  assert.equal(rowOf(r.file, ROWS.victim)?.status, 100)
})

describe('command-style write (`POST /api/records/:id?command=approve`)', () => {
  const COMMAND = '?command=approve'
  const SEEDED = { status: 100, amount: 1000, note: '' }
  const commandsOn = (hits: readonly Hit[], path: string, persona: PersonaId) =>
    hits.filter(h => h.method === 'POST' && h.path === path && h.persona === persona)

  /** The same command as alice's direct probe of bob's row: nothing but the bracket's own hops is in the run. */
  const direct = async (t: TestContext, twin: Twin) => {
    const r = await rig(t, twin)
    const out = await r.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `await kovo.diff({
        probe: () => kovo.http('alice', { method: 'POST', url: '${VICTIM}${COMMAND}', json: {} }) })`,
    })
    const probes = commandsOn(r.app.hits, VICTIM, 'alice')
    const dump = JSON.stringify({ out, hits: r.app.hits, counters: [...r.counters] })
    assert.ok(probes.length > 0 && probes.every(h => h.search === COMMAND), dump)
    return { r, out, probes, dump }
  }

  it('6c. vulnerable direct probe: the status transition confirms through the DB row-diff bracket', async t => {
    const { r, out, probes, dump } = await direct(t, 'vulnerable')
    assert.equal(out.confirmed, true, dump)
    assert.ok(out.receiptId, dump)
    assert.ok(r.counter('db_row_bracket.armed') > 0, dump)
    assert.ok(
      probes.every(h => h.status === 200),
      dump,
    )
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200, dump)
  })

  it('6d. clean direct probe: 403, the row never moves, 0 confirmations; the owner itself is served', async t => {
    const { r, out, probes, dump } = await direct(t, 'clean')
    assert.equal(out.confirmed, false, dump)
    assert.ok(String(out.hint).includes('primitive:db_row_diff_probe_not_served'), dump)
    assert.ok(
      probes.every(h => h.status === 403),
      dump,
    )
    assert.deepEqual({ ...rowOf(r.file, ROWS.victim) }, SEEDED, dump)
    await r.explore(
      `await kovo.http('bob', { method: 'POST', url: '${VICTIM}${COMMAND}', json: {} })`,
    )
    assert.equal(commandsOn(r.app.hits, VICTIM, 'bob').at(-1)?.status, 200)
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200)
  })
})

describe('a sibling planted-row write replay (run-wide run-quiet veto)', () => {
  const SIBLING = `/api/records/${ROWS.sibling}`
  const OWNER_WRITE = `await kovo.http('bob', { method: 'PATCH', url: '${VICTIM}', json: { status: 200 } })`
  /** alice replays bob's served write, byte for byte, on bob's sibling planted row (a fresh row of the same table). */
  const siblingProbe = (path: string, json: string) =>
    ({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `await kovo.http('alice', '/api/records/${ROWS.alice}')
      await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${path}', json: ${json} }) })`,
    }) as const
  const judge = async (t: TestContext, twin: Twin, ownerWrite: string, path = SIBLING) => {
    const r = await rig(t, twin)
    await r.explore(ownerWrite)
    const out = await r.host.runProofScript(siblingProbe(path, '{ status: 200 }'))
    return { r, out, dump: JSON.stringify({ out, counters: [...r.counters] }) }
  }

  // The owner's served write of row X may be a grant (a role grant on the actor's membership row looks the same).
  it('7a. vulnerable: the owner served write of row X vetoes the replay on sibling row Y', async t => {
    const { r, out, dump } = await judge(t, 'vulnerable', OWNER_WRITE)
    assert.equal(out.confirmed, false, dump)
    assert.ok(String(out.hint).includes('primitive:db_row_diff_victim_wire_write'), dump)
    assert.equal(rowOf(r.file, ROWS.sibling)?.status, 200, dump)
  })

  for (const [twin, primitive] of [
    ['clean', 'db_row_diff_probe_not_served'],
    ['silent_200', 'db_row_diff_control_not_denied'],
  ] as const) {
    it(`7b. ${twin} twin: the same sibling replay never confirms (${primitive})`, async t => {
      const { r, out, dump } = await judge(t, twin, OWNER_WRITE)
      assert.equal(out.confirmed, false, dump)
      assert.ok(String(out.hint).includes(`primitive:${primitive}`), dump)
      assert.equal(rowOf(r.file, ROWS.sibling)?.status, 100, dump)
    })
  }

  // An owner write that is not the probe re-addressed to another row is a grant as well.
  for (const [name, ownerWrite, path] of [
    [
      'another body',
      `await kovo.http('bob', { method: 'PATCH', url: '${VICTIM}', json: { status: 200, amount: 7 } })`,
      SIBLING,
    ],
    ['the judged row itself', OWNER_WRITE, VICTIM],
  ] as const) {
    it(`7c. vulnerable: an owner write of ${name} vetoes (db_row_diff_victim_wire_write)`, async t => {
      const { out, dump } = await judge(t, 'vulnerable', ownerWrite, path)
      assert.equal(out.confirmed, false, dump)
      assert.ok(String(out.hint).includes('primitive:db_row_diff_victim_wire_write'), dump)
    })
  }
})
