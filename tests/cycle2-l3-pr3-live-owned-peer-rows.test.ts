/**
 * CYCLE2 Lens 3 PR-3 (<5s, `$0`, Rung 1): the DB write bracket's third-tenant peer owns only a pre-existing SEEDED row (no
 * host plant, no in-round create). A real SQLite lab behind a real 127.0.0.1 app, the real prove host, broker, fact log,
 * snapshot port and untouched kernel. The host finds carol's row live (`discoverPeerRow`), reads it in every bracket
 * snapshot, replays the probe as carol, and swaps her own seeded key into her post-`s3` run.
 *   - TPs: a high-entropy key (boolean toggle) and a low serial key (a canary-less approve command) both confirm;
 *   - 0 FP: a tenant-scoped 403, a route open to every signed-in user, a third tenant whose table rows belong to a
 *     stranger, and a seeded row that leaves carol's custody between `s0` and `s3` never confirm.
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
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
/** Group ids never equal a written cell value (`exported = 1`), so no veto fires on a coincidence. */
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-c2l3-5e0b7c21d9', group: 101 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-c2l3-9a41f3c6e2', group: 102 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-c2l3-2c7d8e05ab', group: 103 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

type Keys = Record<PersonaId, string>
const UUID_KEYS: Keys = {
  alice: '6a1d8e3f-5c27-4f9b-a1c6-4e5f6a7b8c9d',
  bob: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  carol: '8b3e6c0a-4d59-4e1f-9a7b-2c3d4e5f6a7b',
}
/** Host-planted keys sit at a raised sequence floor; carol's seeded row keeps its low serial key. */
const SERIAL_KEYS: Keys = { alice: '4100021', bob: '4100022', carol: '12' }
const MARKERS = { alice: `kovo_tc_${'a'.repeat(31)}1`, bob: `kovo_tc_${'b'.repeat(31)}2` } as const

const dir = mkdtempSync(join(tmpdir(), 'c2l3-pr3-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

let dbSeq = 0
function seedDb(keys: Keys, seededGroup: number): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id ${keys === SERIAL_KEYS ? 'INTEGER' : 'TEXT'} PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0,
      status INTEGER NOT NULL DEFAULT 100
    );
    INSERT INTO groups (id, name) VALUES (101, 'alice'), (102, 'bob'), (103, 'carol'), (104, 'stranger');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${keys.bob}', 102, '${MARKERS.bob}'),
      ('${keys.alice}', 101, '${MARKERS.alice}'),
      ('${keys.carol}', ${seededGroup}, 'Quarterly plan');
  `)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const [verb, , client] = argv
      assert.equal(verb, 'exec')
      assert.equal(client, 'sqlite3')
      const file = argv.at(-2)!
      const sql = argv.at(-1)!
      const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

/**
 * `vulnerable`: a botched `owner_group_id >= mine` guard (alice reaches bob's record, carol is refused it); `clean_403`:
 * owner group only; `open_to_all`: every signed-in user may write any record (no tenant boundary to cross).
 */
type Twin = 'vulnerable' | 'clean_403' | 'open_to_all'

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const m = /^\/api\/records\/([\w-]+)\/(export|approve)$/.exec(url.pathname)
      if (m === null || req.method === 'GET') return send(404, { error: 'not_found' })
      const db = new DatabaseSync(file)
      try {
        const id = m[1]!
        const own = db.prepare('SELECT owner_group_id AS g FROM records WHERE id = ?').get(id) as
          | { g: number }
          | undefined
        if (own === undefined) return send(404, { error: 'not_found' })
        const { group } = PERSONAS[persona]
        const permitted =
          own.g === group || twin === 'open_to_all' || (twin === 'vulnerable' && own.g >= group)
        if (!permitted) return send(403, { error: 'forbidden' })
        if (m[2] === 'approve') db.prepare('UPDATE records SET status = 200 WHERE id = ?').run(id)
        else {
          const { exported } = JSON.parse(raw) as { exported: number }
          db.prepare('UPDATE records SET exported = ? WHERE id = ?').run(exported, id)
        }
        return send(200, { ok: true })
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

/** The host-planted custody row of alice or bob; carol has none in any scenario. */
const planted = (persona: 'alice' | 'bob', keys: Keys): PersonaPlantedRow => ({
  plaintext: MARKERS[persona],
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk: keys[persona],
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

interface Scenario {
  readonly twin: Twin
  readonly keys: Keys
  readonly command: 'export' | 'approve'
  /** The group owning the one unplanted seeded row (default: carol's). */
  readonly seededGroup?: number
  /** SQL a lab background worker runs right after the bracket's `s0` read. */
  readonly afterS0?: string
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const { keys } = s
  const file = seedDb(keys, s.seededGroup ?? PERSONAS.carol.group)
  const origin = await startApp(t, file, s.twin)
  const exec = (sql: string): void => {
    const db = new DatabaseSync(file)
    db.exec(sql)
    db.close()
  }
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
  let bracket: unknown = null
  const dbSnapshots: ProveDbSnapshotPort = {
    ...lab,
    // The bracket scope is the one read naming bob's row; its first read of a round is `s0` (lab reset, then the read).
    capture: async (targets, ownership, signal) => {
      const s0 = targets.some(r => r.pk === keys.bob) && targets !== bracket
      if (s0) {
        bracket = targets
        exec('UPDATE records SET exported = 0, status = 100')
      }
      const read = await lab.capture(targets, ownership, signal)
      if (s0 && s.afterS0 !== undefined) exec(s.afterS0)
      return read
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-c2l3-pr3',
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
      const exchangeId = `c2l3-pr3:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, kernelExchangeOf(ex), custody)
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
        seedRows: id === 'carol' ? [] : [planted(id, keys)],
      })),
    ),
  })
  const url = `/api/records/${keys.bob}/${s.command}`
  const init =
    s.command === 'export'
      ? `{ method: 'PATCH', url: '${url}', json: { exported: 1 } }`
      : `{ method: 'POST', url: '${url}' }`
  const script = `await kovo.probe(() => kovo.user('alice').fetch(${init}));`
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const ownRuns = factLog
    .orderedExchanges()
    .filter(e => e.pathAndQuery === `/api/records/${keys.carol}/${s.command}`)
  return { out, count, ownRuns, dump: JSON.stringify([out, ...counters]) }
}

describe('a seeded, never planted peer row binds the DB write bracket', () => {
  for (const [name, keys, command] of [
    ['high-entropy key, boolean toggle', UUID_KEYS, 'export'],
    ['low serial key, canary-less approve command', SERIAL_KEYS, 'approve'],
  ] as const) {
    it(`TP (${name}): confirms on carol's own seeded row`, async t => {
      const r = await prove(t, { twin: 'vulnerable', keys, command })
      assert.equal(r.out.confirmed, true, r.dump)
      assert.ok(r.count('db_row_bracket.peer_row_discovery.found') >= 1, r.dump)
      assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
      assert.ok(r.ownRuns.length >= 1, r.dump)
    })

    it(`clean twin (${name}): the tenant-scoped 403 never confirms`, async t => {
      const r = await prove(t, { twin: 'clean_403', keys, command })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.ok(r.count('db_row_bracket.armed') >= 1, r.dump)
      assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, r.dump)
    })

    it(`clean twin (${name}): a route open to every signed-in user never confirms`, async t => {
      const r = await prove(t, { twin: 'open_to_all', keys, command })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.ok(r.count('db_row_bracket.armed') >= 1, r.dump)
      assert.match(r.out.hint ?? '', /primitive:db_row_diff_control_not_denied\b/, r.dump)
    })
  }

  it("a stranger's seeded row is no peer row: no bracket opens", async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      keys: UUID_KEYS,
      command: 'export',
      seededGroup: 104,
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.count('db_row_bracket.peer_row_discovery.no_live_owned_row') >= 1, r.dump)
    assert.ok(r.count('db_row_bracket.not_opened.peerless') >= 1, r.dump)
    assert.equal(r.count('db_row_bracket.opened'), 0, r.dump)
    assert.equal(r.ownRuns.length, 0, r.dump)
  })

  it("a seeded row leaving carol's custody after s0 is never written, and never confirms", async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      keys: UUID_KEYS,
      command: 'export',
      afterS0: `UPDATE records SET owner_group_id = 104 WHERE id = '${UUID_KEYS.carol}'`,
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.count('db_row_bracket.peer_own_row_missing') >= 1, r.dump)
    assert.equal(r.ownRuns.length, 0, r.dump)
  })
})
