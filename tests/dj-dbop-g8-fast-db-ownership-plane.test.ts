/**
 * DJ-DB-OWNERSHIP-PLANE G8 (<5s, `$0`, Rung 1): the DB ownership plane without the container exec storm.
 *   1. `resolveIdentities` over 12 personas x 2 identities and 15 principal tables reads each exact stage as ONE key
 *      lookup per table over every distinct value (never one per persona x value x table), with unchanged outcomes
 *      (1:1 facet, all-ambiguous intersection, shared-value refusal); `inValues` is binary-exact on every engine.
 *   2. `locateDbCanaries` over single-hit canaries reuses the binding's catalogs (`knownGraphs`: 0 re-introspections)
 *      and never resolves the live owner plane (0 key lookups); a multi-hit canary still resolves it, narrowing an
 *      FK-dominant owned set and refusing a foreign copy `row_ambiguous` (CE-12).
 *   3. `bindLabDbSnapshotPort({ prewarmSignal })` discovers at bind time; an aborted caller signal refuses at once
 *      without cancelling the shared prewarm, and the next read reuses it (0 more discoveries).
 *   4. A read bracket on the identity table itself (bob's account row holds his canary) never confirms a clean twin
 *      that serves the third-tenant peer the victim row (0 FP), and a peer whose own account is only its live identity
 *      row (no seed row) is discovered live and read as a bracket row, so its own-row run is sent; the kernel still
 *      refuses the identity row its custody premise (0 FP).
 * Synthetic names only.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createDbPlant,
  type DbConnection,
  type DbKeyLookup,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { type DbEngineSql, DRIVERS } from '../src/server/runtime/lab/db-engine/driver.ts'
import { locateDbCanaries } from '../src/server/runtime/lab/db-row-canary-locate.ts'
import type { CanaryLocation } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import type { KovoLabDbDiscovery } from '../src/server/runtime/lab/lab-db-scope-kovo.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-g8-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const signal = (): AbortSignal => new AbortController().signal
/** A production host DB-plant marker (a 16-byte draw as 32 hex). */
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`

/** The sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv answered by `node:sqlite`, every exec's SQL logged. */
function sqliteExecutor(log: string[] = []): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      log.push(argv.at(-1)!)
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, argv.at(-1)!)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

let seq = 0
function dbFile(sql: string): string {
  const file = join(dir, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(sql)
  db.close()
  return file
}

type Spied = {
  readonly plant: DbPlant
  readonly calls: Map<string, number>
  readonly lookups: (readonly DbKeyLookup[])[]
}

/** The production plant over `file`, every port method call counted by name and every key lookup batch kept. */
function spiedPlant(file: string): Spied {
  const inner = createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, sqliteExecutor())
  const calls = new Map<string, number>()
  const lookups: (readonly DbKeyLookup[])[] = []
  const spied = (port: DbPlant): DbPlant =>
    new Proxy(port, {
      get(target, prop, receiver) {
        const v: unknown = Reflect.get(target, prop, receiver)
        if (typeof v !== 'function') return v
        return (...args: unknown[]) => {
          calls.set(String(prop), (calls.get(String(prop)) ?? 0) + 1)
          if (prop === 'lookupKeys') lookups.push(args[0] as readonly DbKeyLookup[])
          if (prop === 'readSnapshot') {
            const [signal, body] = args as Parameters<DbPlant['readSnapshot']>
            return target.readSnapshot(signal, view => body(spied(view)))
          }
          return (v as (...a: unknown[]) => unknown).apply(target, args)
        }
      },
    })
  const plant = spied(inner)
  return { plant, calls, lookups }
}

// ---------------------------------------------------------------------------
// 1. Table-batched exact identity values
// ---------------------------------------------------------------------------

const ORGS = Array.from({ length: 14 }, (_, i) => `org_${String(i).padStart(2, '0')}`)

/** 14 member tables + a 1:1 `badges` companion, every one FK-referenced (15 principal tables). */
function identityDb(): string {
  const ddl = ORGS.map(
    t => `CREATE TABLE ${t} (id INTEGER PRIMARY KEY, username TEXT, email TEXT);`,
  )
  ddl.push(
    'CREATE TABLE badges (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL UNIQUE REFERENCES org_01(id), contact TEXT);',
    `CREATE TABLE memberships (id INTEGER PRIMARY KEY, ${ORGS.map(t => `${t}_id INTEGER REFERENCES ${t}(id)`).join(', ')}, badge_id INTEGER REFERENCES badges(id));`,
  )
  for (const [i, t] of ORGS.slice(0, 12).entries()) {
    if (i === 1)
      ddl.push(
        `INSERT INTO ${t} VALUES (1, 'p1', NULL);`,
        `INSERT INTO badges VALUES (1, 1, 'p1@t1.test');`,
      )
    else if (i === 2)
      ddl.push(
        `INSERT INTO ${t} VALUES (1, 'p2', 'p2@t2.test'), (2, 'p2', 'other@x.test'), (3, 'q', 'p2@t2.test');`,
      )
    else
      ddl.push(
        `INSERT INTO ${t} VALUES (1, 'p${i}', 'p${i}@t${i}.test'), (2, 'f${i}', 'f${i}@x.test');`,
      )
  }
  // A shared value two personas list, and a case-folded near-miss no binary match may take.
  ddl.push(
    `INSERT INTO org_13 VALUES (1, 'team', 'shared@team.test');`,
    `INSERT INTO org_12 VALUES (1, 'P5', 'P5@T5.TEST');`,
  )
  return dbFile(ddl.join('\n'))
}

const IDENTITY_PERSONAS = Array.from({ length: 12 }, (_, i) => ({
  handle: `p${i}`,
  tenant: `tenant_${i}`,
  identities: i === 3 || i === 4 ? [`p${i}`, 'shared@team.test'] : [`p${i}`, `p${i}@t${i}.test`],
}))

describe('G8: resolveExact reads one key lookup per table over every value', () => {
  it('12 personas x 2 identities over 15 principal tables: table-batched lookups', async () => {
    const s = spiedPlant(identityDb())
    const graph = await s.plant.introspect(signal())
    const out = await resolveIdentities(s.plant, graph, IDENTITY_PERSONAS, signal())
    const row = (table: string, facets: { table: string; pk: string }[] = []) => ({
      kind: 'row',
      row: { table, pk: '1' },
      facets,
      tenantRoots: [],
    })
    const ambiguous = { kind: 'refused', reason: 'identity_ambiguous' }
    assert.deepEqual(out, [
      row('org_00'),
      row('org_01', [{ table: 'badges', pk: '1' }]), // 1:1 facet
      ambiguous, // every value ambiguous: never settled by their intersection
      ambiguous, // a value another persona also lists
      ambiguous,
      ...ORGS.slice(5, 12).map(t => row(t)),
    ])
    // Each exact stage is ONE call with one request per table, every request carrying every distinct value.
    const exact = s.lookups.filter(batch => batch.some(r => r.values.length > 1))
    assert.equal(exact.length, 1, JSON.stringify(exact.map(b => b.length)))
    const principal = exact[0]!
    assert.equal(principal.length, 15)
    assert.equal(new Set(principal.map(r => r.table)).size, 15)
    for (const r of principal) assert.equal(r.values.length, 23) // 24 values, one shared
    const requests = s.lookups.reduce((n, b) => n + b.length, 0)
    assert.ok(requests < 12 * 2 * 15, `${requests} lookup requests`)
  })

  it('a one-column inTuples is one binary-exact IN (...) on every engine, matching equals', () => {
    const inEmails = (d: DbEngineSql): string =>
      d.inTuples([d.column('email', 'text')], [['a@x.test'], ["o'b"]])
    const pg = inEmails(DRIVERS.postgres.sql)
    assert.match(
      pg,
      /^CAST\("email" AS text\) COLLATE "C" IN \(convert_from\(decode\('[0-9a-f]+', 'hex'\), 'UTF8'\), /,
    )
    const my = inEmails(DRIVERS.mysql.sql)
    assert.match(
      my,
      /^CAST\(CAST\(`email` AS CHAR\) AS BINARY\) IN \(CAST\(X'[0-9a-f]+' AS BINARY\), /,
    )
    const lite = inEmails(DRIVERS.sqlite.sql)
    assert.match(
      lite,
      /^\(CASE .* ELSE CAST\("email" AS TEXT\) END\) COLLATE BINARY IN \(CAST\(X'[0-9a-f]+' AS TEXT\), /,
    )
    for (const sql of [pg, my, lite]) assert.ok(!sql.includes("o'b"), sql)
    // A NOCASE column still matches binary-exactly (the left operand's collation is overridden).
    const db = new DatabaseSync(':memory:')
    db.exec(
      "CREATE TABLE t (id INTEGER PRIMARY KEY, email TEXT COLLATE NOCASE); INSERT INTO t VALUES (1, 'A@X.TEST'), (2, 'a@x.test');",
    )
    const ids = db
      .prepare(`SELECT id FROM t WHERE ${lite}`)
      .all()
      .map(r => (r as { id: number }).id)
    db.close()
    assert.deepEqual(ids, [2])
  })
})

// ---------------------------------------------------------------------------
// 2. Single-hit locate skips the owner plane and reuses the binding's catalogs
// ---------------------------------------------------------------------------

const OWNERSHIP = {
  personas: [
    { handle: 'alice', tenant: 'tenant_a', identities: ['alice', 'alice@org-a.test'] },
    { handle: 'bob', tenant: 'tenant_b', identities: ['bob', 'bob@org-b.test'] },
  ],
}

function notesDb(canaries: readonly string[], extra = ''): string {
  const notes = canaries.map((c, i) => `(${i + 1}, 102, '${c}')`).join(', ')
  return dbFile(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    INSERT INTO users (id, email) VALUES (101, 'alice@org-a.test'), (102, 'bob@org-b.test');
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    CREATE TABLE note_meta (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id),
      owner_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    CREATE TABLE activity_feed (id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO notes (id, owner_id, title) VALUES ${notes};
    ${extra}`)
}

/** `bindLabDbSnapshotPort`, narrowed to its `bound` arm (the only arm it returns). */
function boundPort(args: Parameters<typeof bindLabDbSnapshotPort>[0]) {
  const port = bindLabDbSnapshotPort(args)
  if (port.kind !== 'bound') throw new Error(`lab db snapshot port is ${port.kind}`)
  return port
}

const bobCanaries = (canaries: readonly string[]) =>
  canaries.map(plaintext => ({ owner: 'bob', plaintext }))

describe('G8: locateDbCanaries resolves the owner plane only for a multi-hit token', () => {
  it('6 single-hit canaries: 0 re-introspections with knownGraphs and 0 key lookups', async () => {
    const canaries = Array.from({ length: 6 }, marker)
    const s = spiedPlant(notesDb(canaries))
    const graph = await s.plant.introspect(signal())
    s.calls.clear()
    const locs = await locateDbCanaries(
      [s.plant],
      bobCanaries(canaries),
      OWNERSHIP,
      signal(),
      'one',
      [graph],
    )
    assert.deepEqual(
      locs,
      canaries.map((_, i): CanaryLocation => ({
        kind: 'row',
        table: 'notes',
        pk: String(i + 1),
        plantIndex: 0,
      })),
    )
    assert.equal(s.calls.get('introspect') ?? 0, 0, JSON.stringify([...s.calls]))
    assert.equal(s.calls.get('lookupKeys') ?? 0, 0, JSON.stringify([...s.calls]))
    assert.equal(s.calls.get('lookupContainingKeys'), 1)
    assert.equal(s.calls.get('selectRows'), 1)
  })

  it('a multi-hit canary resolves the plane: an FK-dominant owned pair narrows, a foreign copy refuses (CE-12)', async () => {
    const [dominant, copied] = [marker(), marker()]
    const s = spiedPlant(
      notesDb(
        [dominant, copied],
        `INSERT INTO note_meta (id, note_id, owner_id, body) VALUES (1, 1, 102, 'rev ${dominant}');
         INSERT INTO activity_feed (id, actor_id, body) VALUES (1, 101, 'saw ${copied}');`,
      ),
    )
    const graph = await s.plant.introspect(signal())
    s.calls.clear()
    const locs = await locateDbCanaries(
      [s.plant],
      bobCanaries([dominant, copied]),
      OWNERSHIP,
      signal(),
      'one',
      [graph],
    )
    assert.deepEqual(locs, [
      { kind: 'row', table: 'notes', pk: '1', plantIndex: 0 },
      { kind: 'refused', reason: 'row_ambiguous', cause: 'unowned_copy' },
    ])
    assert.ok((s.calls.get('lookupKeys') ?? 0) >= 1, JSON.stringify([...s.calls]))
    assert.equal(s.calls.get('introspect') ?? 0, 0, JSON.stringify([...s.calls]))
  })

  it('the bound port reuses its resolved catalogs: a single-hit locate runs no catalog query', async () => {
    const canaries = Array.from({ length: 6 }, marker)
    const log: string[] = []
    const port = boundPort({
      exec: sqliteExecutor(log),
      connections: async () => ({
        conns: [{ engine: 'sqlite', container: 'lab-db', file: notesDb(canaries) }],
        gaps: [],
      }),
    })
    const first = await port.locate(bobCanaries(canaries.slice(0, 1)), OWNERSHIP, signal(), 'one')
    assert.deepEqual(first, [{ kind: 'row', table: 'notes', pk: '1', plantIndex: 0 }])
    log.length = 0
    const locs = await port.locate(bobCanaries(canaries), OWNERSHIP, signal(), 'one')
    assert.equal(locs.filter(l => l.kind === 'row').length, 6)
    assert.ok(!log.some(sql => sql.includes('pragma_table_info')), 'no re-introspection')
    // One containment read + one batched row read: no identity lookups at all.
    assert.equal(log.length, 2, JSON.stringify(log.map(q => q.slice(0, 60))))
  })
})

// ---------------------------------------------------------------------------
// 3. Prewarm + caller abort isolation
// ---------------------------------------------------------------------------

describe('G8: bindLabDbSnapshotPort prewarm', () => {
  it('discovers at bind time; an aborted caller refuses at once and the shared prewarm survives', async () => {
    const file = notesDb([marker()])
    const [canary] = [marker()]
    const ready = Promise.withResolvers<void>()
    let discoveries = 0
    const prewarm = new AbortController()
    const port = boundPort({
      exec: sqliteExecutor(),
      connections: async (): Promise<KovoLabDbDiscovery> => {
        discoveries += 1
        await ready.promise
        return { conns: [{ engine: 'sqlite', container: 'lab-db', file }], gaps: [] }
      },
      prewarmSignal: prewarm.signal,
    })
    assert.equal(discoveries, 1, 'prewarm started at bind time')
    const round = new AbortController()
    const pending = port.locate(bobCanaries([canary]), OWNERSHIP, round.signal, 'one')
    round.abort(new Error('settlement clock'))
    const [loc] = await pending
    assert.ok(loc?.kind === 'refused' && loc.reason === 'database_unverified', JSON.stringify(loc))
    assert.match(loc.detail, /^locate_aborted/)
    const cap = await port.capture(
      [{ table: 'notes', pk: '1', owner: null }],
      OWNERSHIP,
      round.signal,
    )
    assert.deepEqual(cap.capture, { kind: 'truncated', cause: 'read_aborted' })
    assert.equal(prewarm.signal.aborted, false)
    ready.resolve()
    assert.deepEqual(await port.locate(bobCanaries([canary]), OWNERSHIP, signal(), 'one'), [
      { kind: 'refused', reason: 'row_absent' },
    ])
    assert.equal(discoveries, 1, 'the next read reused the prewarm')
  })

  it('a failed prewarm is not cached: the first read retries discovery', async () => {
    const file = notesDb([marker()])
    let discoveries = 0
    const port = boundPort({
      exec: sqliteExecutor(),
      connections: async (): Promise<KovoLabDbDiscovery> => {
        discoveries += 1
        if (discoveries === 1) throw new Error('lab db not up yet')
        return { conns: [{ engine: 'sqlite', container: 'lab-db', file }], gaps: [] }
      },
      prewarmSignal: new AbortController().signal,
    })
    await new Promise(resolve => setImmediate(resolve))
    const c = marker()
    assert.deepEqual(await port.locate(bobCanaries([c]), OWNERSHIP, signal(), 'one'), [
      { kind: 'refused', reason: 'row_absent' },
    ])
    assert.equal(discoveries, 2)
  })
})

// ---------------------------------------------------------------------------
// 4. A read bracket on the identity table: the peer's own row is its live identity row
// ---------------------------------------------------------------------------

type PersonaId = 'principal_a' | 'principal_b' | 'principal_c'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; user: number; email: string }> =
  {
    principal_a: {
      tenant: 'tenant_a',
      token: 'tok-a-g8-5d2f8c1b9e',
      user: 101,
      email: 'alice@tenant-a.test',
    },
    principal_b: {
      tenant: 'tenant_b',
      token: 'tok-b-g8-7a4e0d3c6f',
      user: 102,
      email: 'bob@tenant-b.test',
    },
    principal_c: {
      tenant: 'tenant_c',
      token: 'tok-c-g8-2c9b6e4a1d',
      user: 103,
      email: 'carol@tenant-c.test',
    },
  }
const IDS = Object.keys(PERSONAS) as PersonaId[]
const M = { bob: marker(), alice: marker(), carol: marker(), carolBio: marker() }

/** `accounts` is the identity table (FK-referenced); bob's planted canary sits in his own account's `bio`. */
const accountsDb = (): string =>
  dbFile(`
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL, bio TEXT);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES accounts(id), title TEXT NOT NULL);
    INSERT INTO accounts (id, email, bio) VALUES
      (101, 'alice@tenant-a.test', 'hi'), (102, 'bob@tenant-b.test', '${M.bob}'), (103, 'carol@tenant-c.test', '${M.carolBio}');
    INSERT INTO notes (id, owner_id, title) VALUES (3, 103, '${M.carol}'), (5, 101, '${M.alice}');`)

/** `vulnerable`: a botched `>=` id guard (alice reaches bob's account, carol does not); `open`: every account public. */
type Twin = 'vulnerable' | 'open'

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin): Promise<string> {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(
      id => PERSONAS[id].token === String(req.headers['x-custom-session'] ?? ''),
    )
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    req.resume()
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const me = PERSONAS[persona].user
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const db = new DatabaseSync(file)
      try {
        const note = /^\/api\/notes\/(\d+)$/.exec(path)
        if (note !== null) {
          const n = db
            .prepare('SELECT id, owner_id, title FROM notes WHERE id = ?')
            .get(Number(note[1])) as { id: number; owner_id: number; title: string } | undefined
          if (n === undefined) return send(404, { error: 'not_found' })
          return n.owner_id === me
            ? send(200, { id: n.id, title: n.title })
            : send(403, { error: 'forbidden' })
        }
        const acct = /^\/api\/accounts\/(\d+)$/.exec(path)
        if (acct === null) return send(404, { error: 'not_found' })
        const a = db.prepare('SELECT id, bio FROM accounts WHERE id = ?').get(Number(acct[1])) as
          | { id: number; bio: string }
          | undefined
        if (a === undefined) return send(404, { error: 'not_found' })
        const permitted = a.id === me || twin === 'open' || a.id >= me
        return permitted ? send(200, { id: a.id, bio: a.bio }) : send(403, { error: 'forbidden' })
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

const noteRow = (owner: PersonaId, pk: string, plaintext: string): PersonaPlantedRow => ({
  plaintext,
  table: 'notes',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [
    {
      fkCol: 'owner_id',
      parentTable: 'accounts',
      parentPkCol: 'id',
      parentPk: String(PERSONAS[owner].user),
    },
  ],
  ownerFkWalk: 'owned',
})

const accountRow = (owner: PersonaId, plaintext: string): PersonaPlantedRow => ({
  plaintext,
  table: 'accounts',
  pkCol: 'id',
  markerCol: 'bio',
  pk: String(PERSONAS[owner].user),
  fkParents: [],
  ownerFkWalk: 'owned',
})

/** `peerAccount`: carol's own account row is in the live scope (a seed row), or only her live identity row. */
async function proveAccountRead(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  peerAccount: 'scoped' | 'frontier_only',
) {
  const file = accountsDb()
  const origin = await startApp(t, file, twin)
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
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [PERSONAS[id].email]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  // bob's seed row IS his account row (the identity table).
  const seedRows: Record<PersonaId, readonly PersonaPlantedRow[]> = {
    principal_a: [noteRow('principal_a', '5', M.alice)],
    principal_b: [accountRow('principal_b', M.bob)],
    principal_c: [
      noteRow('principal_c', '3', M.carol),
      ...(peerAccount === 'scoped' ? [accountRow('principal_c', M.carolBio)] : []),
    ],
  }
  let n = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-dj-dbop-g8',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, sig) => {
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
      const ex = await broker.executeHttp(brokerReq, grant, sig)
      const exchangeId = `dj-dbop-g8:x${++n}`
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
        seedRows: seedRows[id],
      })),
    ),
  })
  const get = (who: PersonaId, path: string) => `kovo.user('${who}').fetch('${path}')`
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `await ${get('principal_a', '/api/notes/5')};
      await kovo.probe(() => ${get('principal_a', '/api/accounts/102')});`,
  })
  return { out, counters }
}

describe('G8: identity-table read bracket peer own row (prove-db-read-bracket)', () => {
  const dump = (r: Awaited<ReturnType<typeof proveAccountRead>>): string =>
    JSON.stringify([r.out.confirmed, r.out.reasonCode, [...r.counters]])

  it('clean twin: the peer is served the victim account too, so the read never confirms (0 FP)', async t => {
    const r = await proveAccountRead(t, 'open', 'scoped')
    assert.ok((r.counters.get('coding_prove.db_row_read.sPre.complete') ?? 0) >= 1, dump(r))
    assert.equal(r.out.confirmed, false, dump(r))
    // The third-tenant peer served the victim's canary on the exact request: the read stage judges the advisory
    // universal-read lead first (DBOP-READ-CORE M1), never a confirm.
    assert.equal(r.out.reasonCode, 'missing_host_victim_canary', dump(r))
    assert.equal(
      r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_read_universal'),
      1,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), undefined, dump(r))
  })

  it('a peer whose account is only its live identity is discovered as a bracket row: never confirmed', async t => {
    const r = await proveAccountRead(t, 'vulnerable', 'frontier_only')
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), undefined, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_bracket.peer_row_discovery.found'), 1, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_read.peer_own_sent'), 1, dump(r))
    const premise = 'causal_prior_grant_unproven:fresh_tenant_unattested'
    assert.equal(r.counters.get(`coding_prove.db_row_read.vetoed.${premise}`), 1, dump(r))
  })
})
