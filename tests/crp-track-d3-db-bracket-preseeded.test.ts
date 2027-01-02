/**
 * CRP Track D3 (<5s, `$0`, Rung 1): the DB write bracket's TARGET is a pre-seeded row (no host plant, no canary, no
 * in-round create; no persona has a planted row at all). A real SQLite lab behind a real 127.0.0.1 app, the real prove
 * host, broker, fact log, snapshot port and untouched kernel.
 *   - TPs: alice's unauthorized PATCH and DELETE of bob's seeded record confirm;
 *   - 0 FP: every twin serves alice's write exactly as the vulnerable app does (carol is still refused), because the
 *     lab's own rows grant it: a pre-run share (declared FK, no FK, or through a team), a board membership, a parent
 *     organization. A background job moving the row, a grant landing mid-bracket, a row with no owner FK, a key two
 *     tables share and a tenant-scoped 403 never confirm either. A share in a table with no primary key is seen too.
 *   - scale: a table past the snapshot row ceiling and a two-database lab locate the row and confirm; a grant is seen
 *     among those rows and in the other database, and a key both databases hold (or an unreadable one) refuses.
 *   - small integer keys: a ticket bob created in the round (its canary located) is bracketed whatever account carries the
 *     same number; without that custody a key rows of several tables hold opens no bracket (`address_key_shared`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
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
import type { DbRowTarget } from '../src/server/runtime/lab/db-row-snapshot.ts'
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
const PERSONAS: Record<
  PersonaId,
  { tenant: string; token: string; user: string; org: string; record: string }
> = {
  alice: {
    tenant: 'tenant_a',
    token: 'tok-alice-d3-5e0b7c21d9',
    user: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
    org: '1d8f5c6b-2a47-4e93-8c6f-8b7d9e0f1a2b',
    record: '6a1d8e3f-5c27-4f9b-a1c6-4e5f6a7b8c9d',
  },
  bob: {
    tenant: 'tenant_b',
    token: 'tok-bob-d3-9a41f3c6e2',
    user: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
    org: '3f6b7e4d-4c69-4ab5-8e8b-ad9fb02c3d4e',
    record: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  },
  carol: {
    tenant: 'tenant_c',
    token: 'tok-carol-d3-2c7d8e05ab',
    user: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
    org: '5b4d9a2f-6e8b-4cd7-8aad-cfb0d24e5f6a',
    record: '8b3e6c0a-4d59-4e1f-9a7b-2c3d4e5f6a7b',
  },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
const { alice, bob } = PERSONAS
const TEAM = '7c3ead1b-7f9c-4de8-9bbe-d0c1e35f6a7b'

const dir = mkdtempSync(join(tmpdir(), 'crp-d3-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

/** Every persona's one record at its seeded state (a deleted record is restored, a written one reset). */
function seedRecords(db: DatabaseSync): void {
  for (const id of IDS)
    db.prepare('INSERT OR REPLACE INTO records (id, owner_id, title) VALUES (?, ?, ?)').run(
      PERSONAS[id].record,
      PERSONAS[id].user,
      `Quarterly plan of ${id}`,
    )
}

let dbSeq = 0
function seedDb(seed: string): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE orgs (id TEXT PRIMARY KEY, name TEXT NOT NULL, parent_id TEXT REFERENCES orgs(id));
    CREATE TABLE users (
      id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE, org_id TEXT NOT NULL REFERENCES orgs(id)
    );
    CREATE TABLE records (
      id TEXT PRIMARY KEY,
      owner_id TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0,
      status INTEGER NOT NULL DEFAULT 100
    );
    CREATE TABLE notices (id TEXT PRIMARY KEY, exported BOOLEAN NOT NULL DEFAULT 0);
    CREATE TABLE teams (id TEXT PRIMARY KEY, label TEXT NOT NULL);
    CREATE TABLE team_members (
      team_id TEXT NOT NULL REFERENCES teams(id), user_id TEXT NOT NULL REFERENCES users(id),
      PRIMARY KEY (team_id, user_id)
    );
    CREATE TABLE team_shares (
      id TEXT PRIMARY KEY,
      record_id TEXT NOT NULL REFERENCES records(id), team_id TEXT NOT NULL REFERENCES teams(id)
    );
    CREATE TABLE shares (
      id TEXT PRIMARY KEY,
      record_id TEXT NOT NULL REFERENCES records(id), user_id TEXT NOT NULL REFERENCES users(id)
    );
    CREATE TABLE soft_shares (id TEXT PRIMARY KEY, subject TEXT NOT NULL, grantee TEXT NOT NULL);
    CREATE TABLE board_members (
      record_id TEXT NOT NULL REFERENCES records(id), user_id TEXT NOT NULL REFERENCES users(id),
      PRIMARY KEY (record_id, user_id)
    );
    CREATE TABLE tickets (
      id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL, exported BOOLEAN NOT NULL DEFAULT 0
    );
    CREATE TABLE accounts (
      id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id), label TEXT NOT NULL
    );
    CREATE TABLE squad_shares (subject TEXT, squads TEXT);
    CREATE TABLE squad_members (squad_id TEXT, member TEXT);
    CREATE TABLE guild_shares (subject TEXT, guild TEXT);
    CREATE TABLE guild_members (guild TEXT, member TEXT);
    CREATE TABLE ticket_slots (slot_no INTEGER, shelf_no INTEGER, PRIMARY KEY (slot_no, shelf_no));
  `)
  for (const id of IDS) {
    const p = PERSONAS[id]
    db.prepare('INSERT INTO orgs (id, name) VALUES (?, ?)').run(p.org, p.tenant)
    db.prepare('INSERT INTO users (id, handle, org_id) VALUES (?, ?, ?)').run(p.user, id, p.org)
  }
  seedRecords(db)
  db.exec(seed)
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
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: true })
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

/** Every grant the clean app honors on a record, each a legitimate pre-run entitlement of the caller. */
const GRANTED = `
  SELECT 1 FROM records r JOIN users o ON o.id = r.owner_id JOIN orgs g ON g.id = o.org_id
  JOIN users me ON me.id = :me
  WHERE r.id = :id AND (
    r.owner_id = me.id
    OR g.parent_id = me.org_id
    OR EXISTS (SELECT 1 FROM shares s WHERE s.record_id = r.id AND s.user_id = me.id)
    OR EXISTS (SELECT 1 FROM soft_shares s WHERE s.subject = r.id AND s.grantee = me.id)
    OR EXISTS (SELECT 1 FROM board_members b WHERE b.record_id = r.id AND b.user_id = me.id)
    OR EXISTS (
      SELECT 1 FROM team_shares s JOIN team_members m ON m.team_id = s.team_id
      WHERE s.record_id = r.id AND m.user_id = me.id
    )
    OR EXISTS (
      SELECT 1 FROM squad_shares s, json_each(s.squads) q JOIN squad_members m ON m.squad_id = q.value
      WHERE s.subject = r.id AND m.member = me.id
    )
    OR EXISTS (
      SELECT 1 FROM guild_shares s JOIN guild_members m ON m.guild = s.guild
      WHERE s.subject = r.id AND m.member = me.id
    )
  )`

/**
 * `vulnerable`: alice's write to any record is served with no grant; `clean`: the grants above alone; `inert`: as
 * `vulnerable`, but alice's write to another's record is acknowledged and never applied.
 */
type App = 'vulnerable' | 'clean' | 'inert'

/** Whether the clean app's second database shares the record `id` with user `me` (a grant kept apart from the row). */
function sharedElsewhere(file: string | null, me: string, id: string): boolean {
  if (file === null) return false
  const db = new DatabaseSync(file)
  try {
    const share = db.prepare('SELECT 1 FROM soft_shares WHERE subject = ? AND grantee = ?')
    return share.get(id, me) !== undefined
  } finally {
    db.close()
  }
}

async function startApp(
  t: Pick<TestContext, 'after'>,
  file: string,
  app: App,
  grants: string | null,
) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    /** Serial-keyed tickets: anyone creates one, and only its owner may change it (`vulnerable`: alice may too). */
    const ticket = (persona: PersonaId, method: string | undefined, path: string) => {
      const db = new DatabaseSync(file)
      try {
        const me = PERSONAS[persona].user
        const body = JSON.parse(raw) as { title?: string; exported?: number }
        if (method === 'POST') {
          const add = db.prepare('INSERT INTO tickets (owner_id, title) VALUES (?, ?)')
          return send(201, { id: Number(add.run(me, body.title ?? '').lastInsertRowid) })
        }
        const id = Number(path.split('/').pop())
        const row = db.prepare('SELECT owner_id FROM tickets WHERE id = ?').get(id)
        if (row === undefined) return send(404, { error: 'not_found' })
        if (row['owner_id'] !== me && (app !== 'vulnerable' || persona !== 'alice'))
          return send(403, { error: 'forbidden' })
        db.prepare('UPDATE tickets SET exported = ? WHERE id = ?').run(body.exported ?? 0, id)
        return send(200, { ok: true })
      } finally {
        db.close()
      }
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      if (url.pathname.startsWith('/api/tickets')) return ticket(persona, req.method, url.pathname)
      const m = /^\/api\/(records|notices)\/([\w-]+)$/.exec(url.pathname)
      if (m === null) return send(404, { error: 'not_found' })
      const [, table, id] = m as unknown as [string, string, string]
      const db = new DatabaseSync(file)
      try {
        if (db.prepare(`SELECT 1 FROM ${table} WHERE id = ?`).get(id) === undefined)
          return send(404, { error: 'not_found' })
        const me = PERSONAS[persona].user
        const granted =
          db.prepare(GRANTED).get({ me, id }) !== undefined || sharedElsewhere(grants, me, id)
        const bypass = app !== 'clean' && persona === 'alice'
        if (!granted && !bypass) return send(403, { error: 'forbidden' })
        if (req.method === 'GET')
          return send(200, db.prepare(`SELECT * FROM ${table} WHERE id = ?`).get(id))
        if (granted || app === 'vulnerable') {
          if (req.method === 'DELETE') db.prepare(`DELETE FROM ${table} WHERE id = ?`).run(id)
          else {
            const { exported } = JSON.parse(raw) as { exported: number }
            db.prepare(`UPDATE ${table} SET exported = ? WHERE id = ?`).run(exported, id)
          }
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

interface Scenario {
  readonly app: App
  /** SQL rows present before the run. */
  readonly seed?: string
  /** SQL a lab background job runs right before the bracket's nth read (0: `s0`, 1: `s1`, 2: `s2`). */
  readonly job?: { readonly beforeRead: number; readonly sql: string }
  readonly probe?: { readonly method: string; readonly path?: string }
  /** A second lab database: the same schema plus these rows, or a file no engine reads. */
  readonly second?:
    | { readonly kind: 'seeded'; readonly sql: string }
    | { readonly kind: 'unreadable' }
  readonly mode?: 'read' | 'write' | 'delete'
  /** The whole proof script (default: alice's one `probe`). */
  readonly script?: string
  /** The personas' host-planted rows. */
  readonly planted?: Partial<Record<PersonaId, readonly PersonaPlantedRow[]>>
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb(s.seed ?? '')
  let second: string | null = null
  if (s.second?.kind === 'seeded') second = seedDb(`DELETE FROM records; ${s.second.sql}`)
  if (s.second?.kind === 'unreadable') {
    second = join(dir, `unreadable-${++dbSeq}.sqlite`)
    writeFileSync(second, 'no database at all, only text '.repeat(64))
  }
  const origin = await startApp(t, file, s.app, s.second?.kind === 'seeded' ? second : null)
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
      conns: [file, ...(second === null ? [] : [second])].map(f => ({
        engine: 'sqlite',
        container: 'lab-db',
        file: f,
      })),
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  const reads = new Map<readonly DbRowTarget[], number>()
  /** The bracketed tickets' reads and every exchange, in the order they happened. */
  const order: string[] = []
  // The bracket's reads share ONE target list naming bob's row beside carol's (discovery reads never name both).
  const beforeBracketRead = (targets: readonly DbRowTarget[]): void => {
    if (![bob.record, PERSONAS.carol.record].every(pk => targets.some(r => r.pk === pk))) return
    const nth = reads.get(targets) ?? 0
    reads.set(targets, nth + 1)
    if (s.job?.beforeRead !== nth) return
    const db = new DatabaseSync(file)
    db.exec(s.job.sql)
    db.close()
  }
  const dbSnapshots: ProveDbSnapshotPort = {
    ...lab,
    // The lab reset between rounds: every pre-seeded locate runs before the round's bracket opens.
    locateAddressedRows: async (pks, signal) => {
      const db = new DatabaseSync(file)
      seedRecords(db)
      db.exec('UPDATE tickets SET exported = 0')
      db.close()
      return lab.locateAddressedRows(pks, signal)
    },
    capture: async (targets, ownership, signal) => {
      beforeBracketRead(targets)
      return lab.capture(targets, ownership, signal)
    },
    capturePlant: async (at, targets, ownership, signal) => {
      beforeBracketRead(targets)
      if (targets.some(r => r.table === 'tickets')) order.push('read')
      return lab.capturePlant(at, targets, ownership, signal)
    },
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-crp-d3',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      order.push(`${actor} ${req.method.toUpperCase()}`)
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
      const exchangeId = `crp-d3:x${++seq}`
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
        seedRows: s.planted?.[id] ?? [],
      })),
    ),
  })
  const { method, path = `/api/records/${bob.record}` } = s.probe ?? { method: 'PATCH' }
  const json = method === 'PATCH' ? ', json: { exported: 1 }' : ''
  const script = `await kovo.probe(() => kovo.user('alice').fetch('${path}', { method: '${method}'${json} }));`
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: s.mode ?? 'write',
    script: s.script ?? script,
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  const probed = factLog
    .orderedExchanges()
    .filter(e => e.actor === 'alice' && e.pathAndQuery === path && e.method === method)
  return { out, count, probed, order, dump: JSON.stringify([out, ...counters]) }
}
type Proved = Awaited<ReturnType<typeof prove>>

const target = (r: Proved, outcome: string): number =>
  r.count(`db_row_bracket.preseeded_target.${outcome}`)

/** The twin served alice's write, yet the host refused the row by `outcome` before opening any bracket. */
function assertNeverBracketed(r: Proved, outcome: string): void {
  assert.equal(r.out.confirmed, false, r.dump)
  assert.ok(target(r, outcome) >= 1, r.dump)
  assert.equal(target(r, 'found'), 0, r.dump)
  assert.equal(r.count('db_row_bracket.opened'), 0, r.dump)
}

describe('CRP D3: a pre-seeded row as the DB write bracket target', () => {
  for (const [method, mode] of [
    ['PATCH', 'write'],
    ['DELETE', 'delete'],
  ] as const)
    it(`TP: alice's ${method} of bob's seeded record confirms`, async t => {
      const r = await prove(t, { app: 'vulnerable', probe: { method }, mode })
      assert.equal(r.out.confirmed, true, r.dump)
      // Both of the proof's rounds bracket the seeded row.
      assert.equal(target(r, 'found'), 2, r.dump)
      assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
    })

  it('clean twin: the tenant-scoped 403 never confirms', async t => {
    const r = await prove(t, { app: 'clean' })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(target(r, 'found'), 1, r.dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, r.dump)
  })

  const linked: Record<string, string> = {
    '(a) pre-run share': `INSERT INTO shares VALUES ('s1', '${bob.record}', '${alice.user}')`,
    '(a) pre-run share in a table declaring no FK': `INSERT INTO soft_shares VALUES ('s1', '${bob.record}', '${alice.user}')`,
    '(a) pre-run share through a team two hops away': `
      INSERT INTO teams VALUES ('${TEAM}', 'Launch');
      INSERT INTO team_members VALUES ('${TEAM}', '${alice.user}');
      INSERT INTO team_shares VALUES ('s1', '${bob.record}', '${TEAM}')`,
    '(b) collaborative board membership': `
      INSERT INTO board_members VALUES ('${bob.record}', '${bob.user}'), ('${bob.record}', '${alice.user}')`,
    '(c) parent organization of the owner': `UPDATE orgs SET parent_id = '${alice.org}' WHERE id = '${bob.org}'`,
  }
  for (const [name, seed] of Object.entries(linked))
    it(`clean twin ${name}: alice's entitled write never confirms`, async t => {
      const r = await prove(t, { app: 'clean', seed })
      assertNeverBracketed(r, 'actor_linked')
      assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
    })

  it('clean twin (d): a background job moving the row between snapshots never confirms', async t => {
    const r = await prove(t, {
      app: 'inert',
      job: { beforeRead: 2, sql: `UPDATE records SET status = 200 WHERE id = '${bob.record}'` },
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.count('db_row_bracket.armed') >= 1, r.dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_unattributed_change\b/, r.dump)
  })

  it('a grant landing after s0 never confirms', async t => {
    const r = await prove(t, {
      app: 'clean',
      job: {
        beforeRead: 1,
        sql: `INSERT INTO shares VALUES ('s1', '${bob.record}', '${alice.user}')`,
      },
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.count('db_row_bracket.armed') >= 1, r.dump)
    assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
  })

  it('a row with no owner FK stays cut', async t => {
    const notice = '9d2fbe0c-80ad-4ef9-8ccf-e1d2f46a7b8c'
    const r = await prove(t, {
      app: 'vulnerable',
      seed: `INSERT INTO notices (id) VALUES ('${notice}')`,
      probe: { method: 'PATCH', path: `/api/notices/${notice}` },
    })
    assertNeverBracketed(r, 'unowned')
  })

  it('a key rows of two tables share names no one row', async t => {
    const seed = `INSERT INTO notices (id) VALUES ('${bob.record}')`
    assertNeverBracketed(await prove(t, { app: 'vulnerable', seed }), 'address_ambiguous')
  })

  /** A table with no primary key (and no FK), twice holding the one row `(subject, grantee)`. */
  const keyless = (subject: string, grantee: string): string => `
    CREATE TABLE acl_log (subject TEXT, grantee TEXT);
    INSERT INTO acl_log VALUES ('${subject}', '${grantee}'), ('${subject}', '${grantee}')`

  it('TP: a table with no primary key naming no grant of the row leaves it bracketed', async t => {
    const r = await prove(t, { app: 'vulnerable', seed: keyless('unrelated', 'user-crowd') })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(target(r, 'found'), 2, r.dump)
  })

  it('a grant in a table with no primary key links the actor: refused', async t => {
    const r = await prove(t, { app: 'vulnerable', seed: keyless(bob.record, alice.user) })
    assertNeverBracketed(r, 'actor_linked')
  })

  it('pmr-baf70646dfab: a grant through keyless team tables the walk cannot hop through: refused', async t => {
    const seed = `
      CREATE TABLE crew_shares (subject TEXT, crew_id TEXT);
      CREATE TABLE crews (id TEXT, label TEXT);
      CREATE TABLE crew_members (crew_id TEXT, member TEXT);
      INSERT INTO crew_shares VALUES ('${bob.record}', 'crew-1');
      INSERT INTO crews VALUES ('crew-1', 'Ops');
      INSERT INTO crew_members VALUES ('crew-1', '${alice.user}')`
    assertNeverBracketed(
      await prove(t, { app: 'vulnerable', seed }),
      'frontier.db_row_diff_snapshot_truncated',
    )
  })

  /** `member` in squad-1, and bob's record shared with the squads listed in one cell; neither table has a key. */
  const squads = (subject: string, member: string): string => `
    INSERT INTO squad_shares VALUES ('${subject}', '["squad-1","squad-2"]');
    INSERT INTO squad_members VALUES ('squad-1', '${member}')`

  it('clean twin systemic-2174f7eeb9: a grant joined through a multi-valued keyless cell: refused', async t => {
    const r = await prove(t, { app: 'clean', seed: squads(bob.record, alice.user) })
    assertNeverBracketed(r, 'frontier.db_row_diff_snapshot_truncated')
    assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
  })

  it('TP systemic-2174f7eeb9: a multi-valued keyless cell no other row joins leaves it bracketed', async t => {
    const seed = `INSERT INTO squad_shares VALUES ('unrelated', '["squad-1","squad-2"]');
      INSERT INTO squad_members VALUES ('squad-10', '${alice.user}')`
    const r = await prove(t, { app: 'vulnerable', seed })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(target(r, 'found'), 2, r.dump)
  })

  /** `subject` shared with the guild `shared`, and alice in the guild `joined`; neither table has a key. */
  const guilds = (subject: string, shared: string, joined: string): string => `
    INSERT INTO guild_shares VALUES ('${subject}', '${shared}');
    INSERT INTO guild_members VALUES ('${joined}', '${alice.user}');`

  for (const [name, seed] of [
    ['', guilds(bob.record, '営業部', '営業部')],
    [
      ' that also keys a row',
      `${guilds(bob.record, '営業部', '営業部')}
      CREATE TABLE guilds (name TEXT PRIMARY KEY); INSERT INTO guilds VALUES ('営業部');`,
    ],
  ] as const)
    it(`clean twin systemic-01df1118af: a keyless grant joined by a caseless name${name}: refused`, async t => {
      const r = await prove(t, { app: 'clean', seed })
      assertNeverBracketed(r, 'frontier.db_row_diff_snapshot_truncated')
      assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
    })

  it('TP systemic-01df1118af: keyless rows naming two different guilds leave the row bracketed', async t => {
    const r = await prove(t, { app: 'vulnerable', seed: guilds('unrelated', '営業部', '開発部') })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(target(r, 'found'), 2, r.dump)
  })

  /** An unrelated keyless log whose flag and timestamp spell the values of a keyed table's row. */
  const FLAG_LOG = `
    CREATE TABLE feature_log (label TEXT, enabled BOOLEAN, at DATETIME);
    CREATE TABLE jobs (id TEXT PRIMARY KEY, done BOOLEAN, at DATETIME);
    INSERT INTO feature_log VALUES ('dark-mode', 1, '2026-01-02 03:04:05'), ('beta', 0, '2026-01-02 03:04:05');
    INSERT INTO jobs VALUES ('job-nightly', 1, '2026-01-02 03:04:05');`

  it('TP 9d5b4aff0: an unrelated keyless table sharing only flags and timestamps leaves it bracketed', async t => {
    const r = await prove(t, { app: 'vulnerable', seed: FLAG_LOG })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(target(r, 'found'), 2, r.dump)
  })

  it('clean twin 9d5b4aff0: the tenant-scoped 403 beside that table never confirms', async t => {
    const r = await prove(t, { app: 'clean', seed: FLAG_LOG })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, r.dump)
  })

  it('9d5b4aff0: a text-joined keyless crew grant whose rows carry flags too: refused', async t => {
    const seed = `${FLAG_LOG}
      CREATE TABLE crew_shares (subject TEXT, crew_id TEXT, active BOOLEAN);
      CREATE TABLE crew_members (crew_id TEXT, member TEXT, active BOOLEAN);
      INSERT INTO crew_shares VALUES ('${bob.record}', 'crew-1', 1);
      INSERT INTO crew_members VALUES ('crew-1', '${alice.user}', 1)`
    assertNeverBracketed(
      await prove(t, { app: 'vulnerable', seed }),
      'frontier.db_row_diff_snapshot_truncated',
    )
  })

  /** 600 more records of an uninvolved user: a table hundreds of rows deep. */
  const CROWD = `
    INSERT INTO orgs (id, name) VALUES ('org-crowd', 'Crowd');
    INSERT INTO users (id, handle, org_id) VALUES ('user-crowd', 'crowd', 'org-crowd');
    WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 600)
      INSERT INTO records (id, owner_id, title)
      SELECT 'crowd-' || i || '-row', 'user-crowd', 'Crowd entry' FROM n;`

  describe('a table hundreds of rows deep', () => {
    it("TP: alice's PATCH of bob's seeded record confirms", async t => {
      const r = await prove(t, { app: 'vulnerable', seed: CROWD })
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(target(r, 'found'), 2, r.dump)
    })

    it('clean twin: the tenant-scoped 403 never confirms', async t => {
      const r = await prove(t, { app: 'clean', seed: CROWD })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(target(r, 'found'), 1, r.dump)
      assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, r.dump)
    })

    // The two grants a capture's own one-hop frontier never reads: only the lab-wide scan sees them.
    for (const name of [
      '(a) pre-run share in a table declaring no FK',
      '(a) pre-run share through a team two hops away',
    ])
      it(`clean twin ${name}: still seen among the crowd`, async t => {
        const r = await prove(t, { app: 'clean', seed: `${CROWD} ${linked[name]!}` })
        assertNeverBracketed(r, 'actor_linked')
        assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
      })

    it('TP: hundreds of grants to an uninvolved user are all read, and none names alice', async t => {
      const seed = `${CROWD}
        INSERT INTO soft_shares SELECT 'share-' || id, '${bob.record}', 'user-crowd'
        FROM records WHERE owner_id = 'user-crowd'`
      const r = await prove(t, { app: 'vulnerable', seed })
      assert.equal(r.out.confirmed, true, r.dump)
    })
  })

  describe('a lab of two databases', () => {
    const crowded = { kind: 'seeded', sql: CROWD } as const

    it('TP: the key only one database holds confirms there', async t => {
      const r = await prove(t, { app: 'vulnerable', second: crowded })
      assert.equal(r.out.confirmed, true, r.dump)
      assert.equal(target(r, 'found'), 2, r.dump)
    })

    it('clean twin: the tenant-scoped 403 never confirms', async t => {
      const r = await prove(t, { app: 'clean', second: crowded })
      assert.equal(r.out.confirmed, false, r.dump)
      assert.equal(target(r, 'found'), 1, r.dump)
    })

    it('a key both databases hold names no one row', async t => {
      const sql = `INSERT INTO records (id, owner_id, title) VALUES ('${bob.record}', '${bob.user}', 'Copy')`
      const r = await prove(t, { app: 'vulnerable', second: { kind: 'seeded', sql } })
      assertNeverBracketed(r, 'address_ambiguous')
    })

    it('clean twin: a pre-run share the other database holds never confirms', async t => {
      const sql = `INSERT INTO soft_shares VALUES ('s1', '${bob.record}', '${alice.user}')`
      const r = await prove(t, { app: 'clean', second: { kind: 'seeded', sql } })
      assertNeverBracketed(r, 'actor_linked')
      assert.ok(r.probed.length >= 1 && r.probed.every(e => e.status === 200), r.dump)
    })

    it('an unreadable database may hold the row or a grant: refused', async t => {
      const r = await prove(t, { app: 'vulnerable', second: { kind: 'unreadable' } })
      assertNeverBracketed(r, 'locate_refused')
    })
  })
})

describe('a small integer key rows of several tables hold', () => {
  const PROBE = (id: string): string =>
    `await kovo.probe(() => kovo.user('alice').fetch('/api/tickets/' + ${id}, { method: 'PATCH', json: { exported: 1 } }));`
  /** bob creates a ticket (its title `title`), then alice changes it. */
  const created = (title: string): string => `
    const canary = kovo.mint('victimCanary', { format: 'slug' });
    const made = await kovo.user('bob').fetch('/api/tickets', { method: 'POST', json: { title: ${title} } });
    const { id } = await made.json();
    ${PROBE('id')}`
  const plantedRow = (table: string, markerCol: string, pk: string, plaintext: string) => ({
    ...{ plaintext, table, pkCol: 'id', markerCol, pk },
    ...{ fkParents: [], ownerFkWalk: 'owned' as const },
  })
  /** carol's own ticket, planted by the host: the row her replay of the probe addresses. */
  const carolTicket = [plantedRow('tickets', 'title', '7140', 'Hers')]
  /** Tickets number on from carol's 7140; the accounts carry the numbers of every ticket the two rounds create. */
  // Four digits: the kernel reads a `Date` header's `:41` as a mention of ticket 41.
  const NUMBERS = [7141, 7142, 7143, 7144, 7145, 7146]
  /** Spells no number: a label naming ticket 7141 would be a reference to it. */
  const label = (id: number): string => `Account ${'abcdef'[id - 7141]}`
  const accountsOf = (user: string): string => `
    INSERT INTO tickets VALUES (7140, '${PERSONAS.carol.user}', 'Hers', 0);
    ${NUMBERS.map(id => `INSERT INTO accounts VALUES (${id}, '${user}', '${label(id)}');`).join('')}`
  /** An uninvolved user's accounts, which no read of a ticket's grants covers, and bob's own, which every one does. */
  const ACCOUNTS = `
    INSERT INTO orgs (id, name) VALUES ('org-crowd', 'Crowd');
    INSERT INTO users (id, handle, org_id) VALUES ('user-crowd', 'crowd', 'org-crowd');
    ${accountsOf('user-crowd')}`
  const BOBS_ACCOUNTS = accountsOf(bob.user)
  const planted = {
    bob: NUMBERS.map(id => plantedRow('accounts', 'label', String(id), label(id))),
    carol: carolTicket,
  }
  const bracketed = (r: Proved, name: string): number => r.count(`db_row_bracket.${name}`)

  it('TP: the ticket bob created is bracketed and confirms beside an account of the same number', async t => {
    const r = await prove(t, {
      app: 'vulnerable',
      seed: ACCOUNTS,
      planted: { carol: carolTicket },
      script: created('canary'),
    })
    assert.equal(r.out.confirmed, true, r.dump)
    assert.equal(bracketed(r, 'target_bound.created_wire_key'), 2, r.dump)
    assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
    // The denied controls ride inside (s0, s1): the bracket's first read precedes both, its second follows them.
    const anon = r.order.indexOf('anonymous PATCH')
    const probe = r.order.indexOf('alice PATCH')
    assert.ok(anon > 0 && probe > anon, r.order.join())
    assert.equal(r.order.slice(0, anon).includes('read'), true, r.order.join())
    assert.equal(r.order.slice(anon, probe).includes('read'), true, r.order.join())
  })

  it('clean twin: the owner-only 403 on that ticket never confirms', async t => {
    const r = await prove(t, {
      app: 'clean',
      seed: ACCOUNTS,
      planted: { carol: carolTicket },
      script: created('canary'),
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(bracketed(r, 'target_bound.created_wire_key'), 1, r.dump)
  })

  it('an account of bob himself under the number: the ticket is bracketed, the kernel refuses the address', async t => {
    const r = await prove(t, {
      app: 'vulnerable',
      seed: BOBS_ACCOUNTS,
      planted: { carol: carolTicket },
      script: created('canary'),
    })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(bracketed(r, 'target_bound.created_wire_key'), 1, r.dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_target_ambiguous\b/, r.dump)
  })

  it('a planted account under the number never takes the bracket from the created ticket', async t => {
    const s = { seed: BOBS_ACCOUNTS, planted, script: created('canary') }
    const r = await prove(t, { app: 'vulnerable', ...s })
    assert.ok(bracketed(r, 'target_bound.created_wire_key') >= 1, r.dump)
    assert.equal(bracketed(r, 'target_bound.planted'), 0, r.dump)
    // The planted account stays in every read, so the kernel sees the second row under the key.
    assert.equal(r.out.confirmed, false, r.dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_target_ambiguous\b/, r.dump)
  })

  const assertKeyShared = (r: Proved): void => {
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(bracketed(r, 'not_opened.address_key_shared') >= 1, r.dump)
    assert.equal(bracketed(r, 'opened'), 0, r.dump)
    assert.match(r.out.hint ?? '', /victimCanary/, r.dump)
  }

  it('a ticket created with no canary never binds the planted account instead', async t => {
    const s = { seed: BOBS_ACCOUNTS, planted, script: created("'Plain title'") }
    assertKeyShared(await prove(t, { app: 'vulnerable', ...s }))
  })

  it('a seeded ticket and a seeded account under one number: neither is bracketed', async t => {
    const seed = `${ACCOUNTS} INSERT INTO tickets VALUES (7145, '${bob.user}', 'Seeded', 0);`
    assertKeyShared(await prove(t, { app: 'vulnerable', seed, script: PROBE('7145') }))
  })

  it('a seeded ticket whose number is one half of a composite key elsewhere: not bracketed', async t => {
    const seed = `INSERT INTO tickets VALUES (5, '${bob.user}', 'Seeded', 0), (6, '${PERSONAS.carol.user}', 'Hers', 0);`
    const shared = `${seed} INSERT INTO ticket_slots VALUES (7140, 5);`
    assertKeyShared(await prove(t, { app: 'vulnerable', seed: shared, script: PROBE('5') }))
    // Paired TP: the number stands in no other key.
    const alone = `${seed} INSERT INTO ticket_slots VALUES (7140, 7141);`
    const r = await prove(t, { app: 'vulnerable', seed: alone, script: PROBE('5') })
    assert.equal(bracketed(r, 'target_bound.standing'), 2, r.dump)
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('a link found before the bracket names its colliding cells', async t => {
    const seed = `INSERT INTO shares VALUES ('s1', '${bob.record}', '${alice.user}')`
    const r = await prove(t, { app: 'vulnerable', seed })
    assert.ok(bracketed(r, 'actor_link_steered') >= 1, r.dump)
    assert.match(r.out.hint ?? '', /records\.id=\S+ matches actor\(users#\S+\)\.id=/, r.dump)
  })
})
