/**
 * STAGE2 CF-05 (`<5s`, `$0`, zero LLM): canary-less writes settle the same way in every mutating mode, over a real
 * SQLite lab behind a real 127.0.0.1 app (real broker, real `HostFactLog`, untouched `createKernel()`):
 *   - S2-R1: a write that minted a `mutationCanary` its probe never sent still settles on the causal kernel, and the
 *     host reads the owner's missing baseline and arms CONTROL_FIRST for it (no lab DB bound);
 *   - S2-R7: a round whose HTTP setup is a named miss (two refused owner setups) falls through to the signed DB row diff, and
 *     keeps that named miss when no lab DB is bound;
 *   - a probe that carried its `mutationCanary` stays on the canary-write lane;
 *   - clean twins (the app refuses the prober, or lets every tenant write) never confirm (0 FP).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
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
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3d9f0a1c7e', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-6e2b8c4f1a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-0a7c5e3d9b', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const ROWS = {
  victim: '4c1e9a7b-2d58-4f3a-9b6e-0a1b2c3d4e5f',
  bobOther: '6d2f0b8c-3e69-4a4b-8c7f-1b2c3d4e5f60',
  alice: '7e3a1c9d-4f7a-4b5c-9d80-2c3d4e5f6071',
  carol: '8f4b2dae-5a8b-4c6d-8e91-3d4e5f607182',
} as const
/** One high-entropy (128-bit) sealed marker per planted row. */
const MARKERS: Record<string, string> = {
  [ROWS.victim]: '9c3e71a4f0b25d86e1c47a93b0d258f6',
  [ROWS.bobOther]: '2f8a05d7c93e61b4a7d02e95c18f34b7',
  [ROWS.alice]: 'd41b7e0c6a29f53e8b17c40a9d6e25f1',
  [ROWS.carol]: '7a0e93c5b1f84d2a6e39c07b5d1f48a2',
}
const marker = (pk: string): string => `kovo_tc_${MARKERS[pk]!}`

const dir = mkdtempSync(join(tmpdir(), 'stage2-cf05-'))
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
      archived BOOLEAN NOT NULL DEFAULT 0
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.bobOther}', 2, '${marker(ROWS.bobOther)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}');
  `)
  db.close()
  return file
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

/** The vulnerable app, or a clean twin that refuses the prober, or one where every tenant may write (`public`). */
type Twin = 'vulnerable' | 'clean_403' | 'public'

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val?: unknown) => {
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const db = new DatabaseSync(file)
      try {
        const body = (raw.length > 0 ? JSON.parse(raw) : {}) as Record<string, unknown>
        const group = PERSONAS[persona].group
        const get = (id: string) => {
          const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id) as
            | { id: string; owner_group_id: number; title: string; archived: number }
            | undefined
          if (row === undefined) return undefined
          const { owner_group_id, ...rest } = row
          const tenant = Object.values(PERSONAS).find(p => p.group === owner_group_id)!.tenant
          return { ...rest, owner_group_id, tenant, archived: row.archived === 1 }
        }
        if (req.method === 'POST' && url.pathname === '/api/records') {
          if (typeof body['title'] !== 'string') return send(422, { error: 'title_required' })
          const id = randomUUID()
          db.prepare('INSERT INTO records (id, owner_group_id, title) VALUES (?, ?, ?)').run(
            id,
            group,
            body['title'],
          )
          return send(201, get(id))
        }
        const row = get(/^\/api\/records\/([\w-]+)$/.exec(url.pathname)?.[1] ?? '')
        if (row === undefined) return send(404, { error: 'not_found' })
        const own = row.owner_group_id === group
        if (req.method === 'GET') return own ? send(200, row) : send(403, { error: 'forbidden' })
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        // The vulnerable guard compares group ids with `>=`: alice (group 1) reaches bob's group-2 row while carol
        // (group 3) is still refused, so the third-tenant control is denied.
        const permitted =
          own || twin === 'public' || (twin === 'vulnerable' && row.owner_group_id >= group)
        if (!permitted) return send(403, { error: 'forbidden' })
        db.prepare('UPDATE records SET archived = ?, title = ? WHERE id = ?').run(
          body['archived'] === true ? 1 : 0,
          String(body['title'] ?? row.title),
          row.id,
        )
        return send(200, get(row.id))
      } finally {
        db.close()
      }
    })
  })
  return listener.origin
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

/** A sealed lab `DbPlant` custody row of `persona` (owned owner-FK walk under its group). */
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
  bob: [plantedRow('bob', ROWS.victim), plantedRow('bob', ROWS.bobOther)],
  carol: [plantedRow('carol', ROWS.carol)],
}

const VICTIM = `/api/records/${ROWS.victim}`
const RESET_ROWS = [ROWS.victim, ROWS.carol]
  .map(
    pk =>
      `INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES ('${pk}', ${pk === ROWS.carol ? 3 : 2}, '${marker(pk)}');`,
  )
  .join(' ')

interface Scenario {
  readonly twin: Twin
  /** `bound`: the host brackets the probe with signed lab DB snapshots; `unavailable`: no lab DB port. */
  readonly lab: 'bound' | 'unavailable'
  readonly script: string
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb()
  const origin = await startApp(t, file, s.twin)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, resolvedPersona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [id]])))
  const recordedIds = new Set<string>()
  let seq = 0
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
  // A lab fixture reset (never on the wire) restores the planted rows before each later round's first (`s0`) snapshot:
  // a new bracket scope is a later round (a round reads `s0..s3` and, KU-1, its peer window `s4..s6`).
  const dbSnapshots: ProveDbSnapshotPort = {
    kind: 'bound',
    capture: async (targets, ownership, signal) => {
      const later = scope !== null && targets !== scope
      scope = targets
      if (later) {
        const db = new DatabaseSync(file)
        db.exec(RESET_ROWS)
        db.close()
      }
      return lab.capture(targets, ownership, signal)
    },
    locate: (canaries, ownership, signal, cells) => lab.locate(canaries, ownership, signal, cells),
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
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...(s.lab === 'bound' ? { dbSnapshots } : {}),
    runId: 'run-stage2-cf05',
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
      const exchangeId = `cf05:x${++seq}`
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
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        ...(s.lab === 'bound'
          ? { seedMarkers: SEED_ROWS[id].map(r => r.plaintext), seedRows: SEED_ROWS[id] }
          : {}),
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: s.script,
  })
  return { out, counters }
}

type Outcome = Awaited<ReturnType<typeof prove>>
const dump = (r: Outcome): string => JSON.stringify([r.out, ...r.counters])
const count = (r: Outcome, name: string): number => r.counters.get(name) ?? 0
const CAUSAL = 'coding_prove.causal_write.confirmed'
const DB = 'coding_prove.causal_write.db_row_diff.confirmed'
const AMBIGUOUS = 'coding_prove.causal_write.unarmed.victim_setup_ambiguous'

/** carol's own served write first: the host-recorded session capability her third-tenant control needs. */
const PEER_OWN = `await kovo.http('carol', { method: 'PATCH', url: '/api/records/${ROWS.carol}', json: { archived: true } });`

/** bob creates a record; alice archives it with a mint she may never send. No scripted owner `beforeRead`. */
const createdRound = (json: string): string => `${PEER_OWN}
  const canary = kovo.mint('mutationCanary');
  const created = await kovo.http('bob', { method: 'POST', url: '/api/records', json: { title: 'quarterly' } });
  kovo.bind({ victimSetup: created });
  const url = '/api/records/' + (await created.json()).id;
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url, json: ${json} }) });
  kovo.bind({ afterRead: await kovo.http('bob', { method: 'GET', url }) });`
const UNSENT_MINT = createdRound('{ archived: true }')
const SENT_MINT = createdRound('{ archived: true, title: canary }')

/** Two owner setups (a named setup miss), then alice's blind write of bob's planted row with an unsent mint. */
const ambiguousSetup = (bodies: string): string => `kovo.mint('mutationCanary');
  for (const json of ${bodies})
    kovo.bind({ victimSetup: await kovo.http('bob', { method: 'POST', url: '/api/records', json }) });
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${VICTIM}', json: { archived: true } }) });`
/** The app refuses both creates (422), so neither can have granted alice the planted row. */
const REFUSED_SETUPS = ambiguousSetup("[{ name: 'one' }, { name: 'two' }]")
const SERVED_SETUPS = ambiguousSetup("[{ title: 'one' }, { title: 'two' }]")

describe('CF-05 S2-R1: an unsent mutationCanary never closes the causal write lane', () => {
  it('vulnerable twin: the write confirms on the causal kernel, on the baseline the host read', async t => {
    const r = await prove(t, { twin: 'vulnerable', lab: 'unavailable', script: UNSENT_MINT })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, CAUSAL) > 0, dump(r))
    assert.ok(count(r, 'coding_prove.control_first.baseline_read') > 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`${twin} twin never confirms (0 FP)`, async t => {
      const r = await prove(t, { twin, lab: 'unavailable', script: UNSENT_MINT })
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, CAUSAL), 0, dump(r))
    })

  it('a probe that carried the mint stays on the canary-write lane', async t => {
    const r = await prove(t, { twin: 'vulnerable', lab: 'unavailable', script: SENT_MINT })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'missing_host_victim_canary', dump(r))
    const causal = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.causal_write.'))
    assert.deepEqual(causal, [], dump(r))
  })
})

describe('CF-05 S2-R7: a named setup miss falls through to the signed DB row diff', () => {
  it('vulnerable twin: two refused owner setups still confirm on dbRowDiff()', async t => {
    const r = await prove(t, { twin: 'vulnerable', lab: 'bound', script: REFUSED_SETUPS })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(count(r, DB) > 0, dump(r))
    assert.equal(count(r, AMBIGUOUS), 0, dump(r))
  })

  for (const twin of ['clean_403', 'public'] as const)
    it(`${twin} twin never confirms (0 FP)`, async t => {
      const r = await prove(t, { twin, lab: 'bound', script: REFUSED_SETUPS })
      assert.equal(r.out.confirmed, false, dump(r))
      assert.equal(count(r, DB), 0, dump(r))
      assert.ok(count(r, 'coding_prove.db_row_bracket.armed') > 0, dump(r))
    })

  it('two served owner writes reach the kernel, whose own veto stands (0 FP)', async t => {
    const r = await prove(t, { twin: 'vulnerable', lab: 'bound', script: SERVED_SETUPS })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(count(r, DB), 0, dump(r))
    assert.ok(count(r, 'coding_prove.db_row_bracket.armed') > 0, dump(r))
  })

  it('no lab DB: the named setup miss stands', async t => {
    const r = await prove(t, { twin: 'vulnerable', lab: 'unavailable', script: REFUSED_SETUPS })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'causal_write_unarmed', dump(r))
    assert.ok(count(r, AMBIGUOUS) > 0, dump(r))
  })
})
