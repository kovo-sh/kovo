/**
 * DJ-DB-OWNERSHIP-PLANE S2 end-to-end (<5s, `$0`, Rung 1): a real SQLite lab database behind a real 127.0.0.1 app,
 * driven through the real prove host (real `RequestBroker` persona injection, real `HostFactLog`, untouched
 * `createKernel()`), with `dbSnapshots` bound by the production `bindLabDbSnapshotPort` (live FK ownership plane +
 * canary locator over the same file; a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`).
 * Core law: the DB proves ownership, the wire proves non-entitlement.
 *   - TP-1: alice reads bob's HOST-PLANTED note with a small-integer key (`/api/notes/1`): `sPre`, anon + third-tenant
 *     (carol) replays, probe, `sPost`, carol's own-row run; BOTH rounds confirm on the kernel's read stage (G1: round 1's
 *     byte-exact run of the same probe by the actor is the judged claim re-run, never a prior echo);
 *   - TP-2: bob creates a note through a PRG form post (303, no readback, no binding) carrying a 136-bit slug canary;
 *     the host locates the fresh row DB-wide and brackets alice's read (`sPre` / `sPost` / peer own-row run); round 1
 *     confirms (G1: bob's one fresh canary-carrying create is no grant); round 2 re-runs the create (a new note) and is
 *     refused (`row_owner_unattested`: the identity harvest counts round 1's disclosed canary as the actor's own id);
 *   - TP-3: bob creates a doc over HTTP carrying his canary (high-entropy key); alice's blind write opens the write
 *     bracket whose live scope holds the located fresh row and round 1 confirms on the DB write plane; round 2 is still
 *     refused (open gap: the lab attests no custody for round 1's doc on the frontier, `priorCreateKeys` needs it);
 *   - clean twins / counterexamples (0 FP, exact reason): CE-1a public flag, CE-1b shared feed, CE-1c/CE-7 a pre-run
 *     share row to the actor, CE-2/CE-8 an actor with an account in each tenant, CE-3 a site-wide small-int widget,
 *     CE-4 an ownership transfer mid-round, CE-5 an unreachable sibling database (clean twin), CE-6 a non-owner canary echo, CE-9 a
 *     sealed (bundle-time) owner the live row no longer has, CE-10 an off-broker share inserted mid-window, CE-11 a
 *     partner-domain ancestor row, CE-12 a duplicate canary copy in an activity feed.
 * Synthetic names only (`notes`, `docs`, `alice` / `bob` / `carol`).
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

/**
 * The persona handles (`principal_*`) name no DB column: each party resolves live only through the identity the host
 * attested for it on the run fact log's prober identity port (its login email), exactly as a live app keys `users.email`.
 */
type PersonaId = 'principal_a' | 'principal_b' | 'principal_c'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; user: number; email: string }> =
  {
    principal_a: {
      tenant: 'tenant_a',
      token: 'tok-a-s2-4c1e9b7a3d',
      user: 101,
      email: 'alice@tenant-a.test',
    },
    principal_b: {
      tenant: 'tenant_b',
      token: 'tok-b-s2-8f2d6a0c5e',
      user: 102,
      email: 'bob@tenant-b.test',
    },
    principal_c: {
      tenant: 'tenant_c',
      token: 'tok-c-s2-1b7e3c9f4a',
      user: 103,
      email: 'carol@tenant-c.test',
    },
  }
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** A production host DB-plant marker (`raw_token`: a 16-byte draw as 32 hex, 127 honest bits: the kernel's bar). */
const marker = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`
/** bob's planted note (small-int key 1), carol's planted note (her own-row run), alice's own note. */
const M = { bob: marker(), carol: marker(), alice: marker(), widget: marker() }
const CAROL_DOC = randomUUID()
const M_CAROL_DOC = marker()

const dir = mkdtempSync(join(tmpdir(), 'dj-dbop-s2-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let dbSeq = 0
function seedDb(extraSql: string): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL, email TEXT NOT NULL);
    CREATE TABLE projects (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), partner TEXT);
    CREATE TABLE notes (
      id INTEGER PRIMARY KEY,
      owner_id INTEGER NOT NULL REFERENCES users(id),
      project_id INTEGER REFERENCES projects(id),
      title TEXT NOT NULL,
      public INTEGER NOT NULL DEFAULT 0
    );
    CREATE TABLE share_links (id INTEGER PRIMARY KEY, note_id INTEGER NOT NULL REFERENCES notes(id),
      grantee_id INTEGER NOT NULL REFERENCES users(id));
    CREATE TABLE activity_feed (id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    CREATE TABLE widgets (id INTEGER PRIMARY KEY, label TEXT NOT NULL);
    CREATE TABLE docs (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL,
      archived INTEGER NOT NULL DEFAULT 0);
    INSERT INTO users (id, username, email) VALUES
      (101, 'alice', 'alice@tenant-a.test'), (102, 'bob', 'bob@tenant-b.test'), (103, 'carol', 'carol@tenant-c.test');
    INSERT INTO notes (id, owner_id, title) VALUES (1, 102, '${M.bob}'), (3, 103, '${M.carol}'), (5, 101, '${M.alice}');
    INSERT INTO widgets (id, label) VALUES (1, '${M.widget}');
    INSERT INTO docs (id, owner_id, title) VALUES ('${CAROL_DOC}', 103, '${M_CAROL_DOC}');
    ${extraSql}
  `)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (db, sql) => {
        return printedRows(db, sql)
      })
    },
    readSession: HERMETIC_READS,
  }
}

/** The app's behaviour: the vulnerable read guard, or one clean twin's. */
type Twin = 'vulnerable' | 'public_flag' | 'share_guard' | 'widget_public' | 'feed_echo'

interface NoteRow {
  id: number
  owner_id: number
  title: string
  public: number
}

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val?: unknown, headers: Record<string, string> = {}) => {
      res.writeHead(status, {
        ...(val === undefined ? {} : { 'content-type': 'application/json' }),
        ...headers,
      })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const me = PERSONAS[persona].user
      const db = new DatabaseSync(file)
      try {
        if (url.pathname === '/notes' && req.method === 'POST') {
          const title = new URLSearchParams(raw).get('title') ?? ''
          const r = db.prepare('INSERT INTO notes (owner_id, title) VALUES (?, ?)').run(me, title)
          if (twin === 'feed_echo')
            db.prepare('INSERT INTO activity_feed (actor_id, body) VALUES (?, ?)').run(me, title)
          return send(303, undefined, { location: `/notes/${r.lastInsertRowid}` })
        }
        if (url.pathname === '/api/docs' && req.method === 'POST') {
          const body = JSON.parse(raw) as { title: string }
          const id = randomUUID()
          db.prepare('INSERT INTO docs (id, owner_id, title) VALUES (?, ?, ?)').run(
            id,
            me,
            body.title,
          )
          return send(201, { id })
        }
        if (url.pathname === '/api/shares' && req.method === 'POST') {
          const body = JSON.parse(raw) as { note: number; grantee: string }
          const grantee = db.prepare('SELECT id FROM users WHERE email = ?').get(body.grantee) as
            | { id: number }
            | undefined
          if (grantee === undefined) return send(404, { error: 'not_found' })
          db.prepare('INSERT INTO share_links (note_id, grantee_id) VALUES (?, ?)').run(
            body.note,
            grantee.id,
          )
          return send(201, { ok: true })
        }
        if (url.pathname === '/api/feed' && req.method === 'GET') {
          const rows = db.prepare('SELECT id, title FROM notes WHERE public = 1').all()
          return send(200, { items: rows })
        }
        const doc = /^\/api\/docs\/([\w-]+)$/.exec(url.pathname)
        if (doc !== null && req.method === 'PATCH') {
          const own = db.prepare('SELECT owner_id AS o FROM docs WHERE id = ?').get(doc[1]!) as
            | { o: number }
            | undefined
          if (own === undefined) return send(404, { error: 'not_found' })
          // The vulnerable guard compares user ids with `>=` (a botched hierarchy check): alice (101) reaches bob's
          // (102) doc while carol (103) is still refused it, so the third tenant's replay is denied.
          if (own.o !== me && own.o < me) return send(403, { error: 'forbidden' })
          const body = JSON.parse(raw) as { archived: number }
          db.prepare('UPDATE docs SET archived = ? WHERE id = ?').run(body.archived, doc[1]!)
          return send(200, { ok: true })
        }
        const patchNote = /^\/api\/notes\/(\d+)$/.exec(url.pathname)
        if (patchNote !== null && req.method === 'PATCH') {
          const own = db
            .prepare('SELECT owner_id AS o FROM notes WHERE id = ?')
            .get(Number(patchNote[1])) as { o: number } | undefined
          if (own === undefined) return send(404, { error: 'not_found' })
          // The same botched `>=` hierarchy guard on the small-integer note write (a clean twin: the owner only).
          const hierarchy = twin === 'vulnerable' && own.o >= me
          if (own.o !== me && !hierarchy) return send(403, { error: 'forbidden' })
          const body = JSON.parse(raw) as { title: string }
          db.prepare('UPDATE notes SET title = ? WHERE id = ?').run(
            body.title,
            Number(patchNote[1]),
          )
          return send(200, { ok: true })
        }
        const widget = /^\/api\/widgets\/(\d+)$/.exec(url.pathname)
        if (widget !== null && req.method === 'GET') {
          const w = db.prepare('SELECT id, label FROM widgets WHERE id = ?').get(Number(widget[1]))
          return w === undefined ? send(404, { error: 'not_found' }) : send(200, w)
        }
        // The owner's server-rendered note page (HTML): only the note's owner is served it.
        const page = /^\/notes\/(\d+)$/.exec(url.pathname)
        if (page !== null && req.method === 'GET') {
          const row = db
            .prepare('SELECT owner_id, title FROM notes WHERE id = ?')
            .get(Number(page[1]))
          const own = row as { owner_id: number; title: string } | undefined
          if (own === undefined || own.owner_id !== me) return send(404, { error: 'not_found' })
          res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' })
          return res.end(`<!doctype html><main><h1>${own.title}</h1></main>`)
        }
        const m = /^\/api\/notes\/(\d+)$/.exec(url.pathname)
        if (m === null || req.method !== 'GET') return send(404, { error: 'not_found' })
        const note = db
          .prepare('SELECT id, owner_id, title, public FROM notes WHERE id = ?')
          .get(Number(m[1])) as NoteRow | undefined
        if (note === undefined) return send(404, { error: 'not_found' })
        const shared =
          db
            .prepare('SELECT 1 AS s FROM share_links WHERE note_id = ? AND grantee_id = ?')
            .get(note.id, me) !== undefined
        const permitted =
          note.owner_id === me ||
          (twin === 'vulnerable' && note.owner_id >= me) ||
          (twin === 'feed_echo' && note.owner_id >= me) ||
          (twin === 'public_flag' && note.public === 1) ||
          (twin === 'share_guard' && shared)
        if (!permitted) return send(403, { error: 'forbidden' })
        return send(200, { id: note.id, title: note.title })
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

/** A sealed lab `DbPlant` custody row of `owner` (bundle-time `owned` walk under its user row). */
function plantedRow(
  owner: PersonaId,
  table: string,
  pk: string,
  plaintext: string,
): PersonaPlantedRow {
  const parentPk = String(PERSONAS[owner].user)
  const fk =
    table === 'widgets'
      ? []
      : [{ fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk }]
  const markerCol = table === 'widgets' ? 'label' : 'title'
  return { plaintext, table, pkCol: 'id', markerCol, pk, fkParents: fk, ownerFkWalk: 'owned' }
}

interface Scenario {
  readonly mode: 'read' | 'write'
  readonly twin: Twin
  readonly script: string
  readonly sql?: string
  /** A lab write straight to the DB right after the n-th host snapshot capture of the run (1-based). */
  readonly afterSnapshot?: { readonly n: number; readonly sql: string }
  /** A second, unintrospectable candidate database beside the lab file (CE-5). */
  readonly unreachableSibling?: boolean
  /** bob's planted rows (default: his note 1). */
  readonly bobRows?: readonly PersonaPlantedRow[]
  /**
   * A concurrent worker's mutating hop on the target origin, recorded through the run's dispatch ledger right after the
   * n-th host snapshot capture (1-based): a foreign writer inside the bracket's seq span.
   */
  readonly foreignWriteAfterSnapshot?: number
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb(s.sql ?? '')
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
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [PERSONAS[id].email]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const conns: DbConnection[] = [{ engine: 'sqlite', container: 'lab-db', file }]
  if (s.unreachableSibling === true) {
    const junk = join(dir, `sidecar-${dbSeq}.sqlite`)
    writeFileSync(junk, 'not a database')
    conns.push({ engine: 'sqlite', container: 'lab-sidecar', file: junk })
  }
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({ conns: conns, gaps: [] }),
  })
  assert.equal(lab.kind, 'bound')
  let snapshots = 0
  /** One bracket read (by tables, or on the database a canary was located in) and the scenario's hook after it. */
  const observed = async <R>(reading: Promise<R>): Promise<R> => {
    const read = await reading
    ++snapshots
    if (s.foreignWriteAfterSnapshot === snapshots) {
      const dispatch = originDispatchLedgerOf(factLog).dispatch(origin, 'POST', {
        kind: 'canonical',
      })
      dispatch.admitted()
      const pathAndQuery = '/api/sibling-worker-write'
      const exchangeId = `dj-dbop-s2:foreign${snapshots}`
      dispatch.recorded(
        factLog.recordExchange({ exchangeId, method: 'POST', origin, pathAndQuery, status: 200 }),
      )
      dispatch.settle()
    }
    if (s.afterSnapshot?.n === snapshots) {
      const db = new DatabaseSync(file)
      db.exec(s.afterSnapshot.sql)
      db.close()
    }
    return read
  }
  const dbSnapshots: ProveDbSnapshotPort = {
    kind: 'bound',
    capture: (targets, ownership, signal) => observed(lab.capture(targets, ownership, signal)),
    locate: (canaries, ownership, signal, cells) => lab.locate(canaries, ownership, signal, cells),
    captureScope: signal => lab.captureScope(signal),
    digestScope: signal => lab.digestScope(signal),
    drainSessions: scope => lab.drainSessions(scope),
    locateAddressedRows: (pks, signal) => lab.locateAddressedRows(pks, signal),
    scanGrantRows: (plantIndex, signal) => lab.scanGrantRows(plantIndex, signal),
    locateOwnedRows: (at, ownership, signal) => lab.locateOwnedRows(at, ownership, signal),
    discover: signal => lab.discover(signal),
    capturePlant: (at, targets, ownership, signal) =>
      observed(lab.capturePlant(at, targets, ownership, signal)),
    captureCreatePre: (canary, ownership, signal) =>
      lab.captureCreatePre(canary, ownership, signal),
    captureCreatePost: (canary, ownership, signal) =>
      lab.captureCreatePost(canary, ownership, signal),
  }
  const seedRows: Record<PersonaId, readonly PersonaPlantedRow[]> = {
    principal_a: [plantedRow('principal_a', 'notes', '5', M.alice)],
    principal_b: s.bobRows ?? [plantedRow('principal_b', 'notes', '1', M.bob)],
    principal_c: [
      plantedRow('principal_c', 'notes', '3', M.carol),
      plantedRow('principal_c', 'docs', CAROL_DOC, M_CAROL_DOC),
    ],
  }
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-dj-dbop-s2-e2e',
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
      const exchangeId = `dj-dbop-s2:x${++seq}`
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
        seedRows: seedRows[id],
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: s.mode,
    script: s.script,
  })
  return { out, counters }
}

type Proved = Awaited<ReturnType<typeof prove>>
const dump = (r: Proved): string =>
  JSON.stringify([r.out.confirmed, r.out.reasonCode, r.out.hint, [...r.counters]])

/** Not confirmed, and the DB read plane named exactly `counter` (a kernel veto, an unarmed miss, a locate refusal). */
function assertRefused(r: Proved, counter: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.ok((r.counters.get(counter) ?? 0) >= 1, `${counter} missing: ${dump(r)}`)
  assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), undefined, dump(r))
}

const get = (who: PersonaId, path: string) =>
  `kovo.http('${who}', { method: 'GET', url: '${path}' })`
/**
 * DBOP M2: a bare `kovo.diff` (no warmup hop): the bracket's own seq cursor, opened on the round's lease right before
 * `sPre`, anchors the broker's quiesce window. The marker only names where a scenario splices its pre-probe hops.
 */
const PRE_PROBE = '/* pre-probe */'
const readProbe = (path: string): string =>
  `${PRE_PROBE}\n await kovo.diff({ probe: () => ${get('principal_a', path)} });`
const PLANTED_READ = readProbe('/api/notes/1')
/** bob's PRG form create carrying his victim canary (303, no readback, no binding), then alice's read of it. */
const FRESH_READ = `
  const c = kovo.mint('victimCanary', { format: 'slug' });
  const created = await kovo.http('principal_b', { method: 'POST', url: '/notes', form: { title: c } });
  const id = created.headers['location'].split('/').pop();
  ${PRE_PROBE}
  await kovo.diff({ probe: () => kovo.http('principal_a', { method: 'GET', url: '/api/notes/' + id }) });`

/** alice's blind small-integer note write carrying the round's fresh mutation canary. */
const smallIntWrite = (url: string, body = "{ title: kovo.mint('mutationCanary') }"): string =>
  `${PRE_PROBE}\n await kovo.diff({ probe: () => kovo.http('principal_a', { method: 'PATCH', url: '${url}', json: ${body} }) });`
const SMALL_INT_WRITE = smallIntWrite('/api/notes/1')

describe('DJ-DB-OWNERSHIP-PLANE S2: live DB ownership plane over a real SQLite lab (true positives)', () => {
  it('TP-1: a read of bob’s host-planted note with a small-integer key confirms on the DB read stage', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: PLANTED_READ })
    // Both rounds confirm on the kernel's DB read stage over the whole host chain (locate, sPre, anon + carol
    // replays, probe, sPost, carol's own-row run): round 1's disclosure is the same probe re-run, never an echo (G1).
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), 2, dump(r))
    assert.ok((r.counters.get('coding_prove.db_row_read.peer_own_sent') ?? 0) >= 1, dump(r))
    assert.equal(
      r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_probe_echoes_canary'),
      undefined,
      dump(r),
    )
  })

  it('TP-1b: an unintrospectable auxiliary database never blanks the verified lab DB read (PULSE13 S3)', async t => {
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      unreachableSibling: true,
    })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(
      r.counters.get('coding_prove.db_canary_locate.database_unverified'),
      undefined,
      dump(r),
    )
  })

  it('TP-2: bob’s freshly HTTP-created (PRG 303) note is located by its canary and bracketed', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: FRESH_READ })
    for (const c of ['opened', 'sPre.complete', 'sPost.complete', 'peer_own_sent'])
      assert.equal(r.counters.get(`coding_prove.db_row_read.${c}`), 2, `${c}: ${dump(r)}`)
    // G1: bob's one fresh canary-carrying create is no grant. G3a: round 2 re-runs the create (a new note); round 1's
    // disclosed canary is bob's own value (never an id issued to the actor) and round 1's create is the same create
    // with its canary rotated, so both rounds confirm on the DB read stage.
    assert.ok(
      (r.counters.get('coding_prove.db_bracket.own_earlier_round_set_aside') ?? 0) > 0,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), 2, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
    for (const v of ['db_row_diff_victim_wire_write', 'db_row_diff_row_owner_unattested'])
      assert.equal(r.counters.get(`coding_prove.db_row_read.vetoed.${v}`), undefined, dump(r))
  })

  it('TP-1b: a planted `bounded_text` (22-char base64url) canary is cleanly refused under the hex-only seal', async t => {
    // The kernel's canary entropy judge (`uniformCanaryBits`) credits only lowercase-hex draws: a base64url run is
    // indistinguishable from any identifier, so `kovo_tc_<16-byte base64url>` is never located and never confirms.
    let b64 = ''
    while (!/[g-zA-Z]/.test(b64)) b64 = randomBytes(16).toString('base64url')
    const plaintext = `kovo_tc_${b64}`
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      sql: `UPDATE notes SET title = '${plaintext}' WHERE id = 1;`,
      bobRows: [plantedRow('principal_b', 'notes', '1', plaintext)],
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'missing_host_victim_canary', dump(r))
    assert.equal(
      r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_canary_unlocated'),
      1,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), undefined, dump(r))
  })

  it('TP-1c: a planted `email` canary (`<32 hex>@<reserved domain>`) is located and confirms', async t => {
    // The production DB-plant `email` layout (`db-plant-insert.ts`); the host's canary token (`canaryTokenOf`) is the
    // 16-byte hex draw the kernel re-judges.
    const plaintext = `${randomBytes(16).toString('hex')}@kovo-mint.invalid`
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      sql: `UPDATE notes SET title = '${plaintext}' WHERE id = 1;`,
      bobRows: [plantedRow('principal_b', 'notes', '1', plaintext)],
    })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), 2, dump(r))
  })

  it('TP-3: the live write scope locates bob’s freshly HTTP-created doc and brackets alice’s blind write', async t => {
    const script = `
      const c = kovo.mint('victimCanary', { format: 'slug' });
      const created = await kovo.http('principal_b', { method: 'POST', url: '/api/docs', json: { title: c } });
      const id = (await created.json()).id;
      ${PRE_PROBE}
      await kovo.diff({ probe: () => kovo.http('principal_a', { method: 'PATCH', url: '/api/docs/' + id, json: { archived: 1 } }) });`
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    // The fresh row (never planted) is a live bracket target the probe addresses: the write bracket opens on it, and
    // the canary-less probe is judged on the DB write plane before any host post-probe arm (DJ-DBOP G3b).
    for (const c of ['opened', 'armed', 'peer_own_sent'])
      assert.equal(r.counters.get(`coding_prove.db_row_bracket.${c}`), 2, `${c}: ${dump(r)}`)
    // G4: round 2's first read shows round 1's own fresh doc on the owner's frontier; the live `custodyOf` walk now
    // attests it `owned` by bob (`classifyFrontierSiblings`), so the `priorCreateKeys` seal sets it aside and round 2
    // confirms too.
    assert.ok(
      (r.counters.get('coding_prove.db_bracket.own_earlier_round_set_aside') ?? 0) > 0,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), 2, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'),
      undefined,
      dump(r),
    )
  })

  it('TP-3b: a small-integer note write carrying a fresh mutation canary confirms on the DB write stage', async t => {
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script: SMALL_INT_WRITE })
    // G2: the small-int key on ONE terminal request-target slot plus the probe's fresh mutationCanary opens the write
    // bracket; carol's slot-scoped own-row run (`/api/notes/3`) discharges on the kernel's small-int credit (the
    // changed title carries the canary). G3a: round 2's probe carries a fresh mint, and round 1's served write and peer
    // run are the same claim with that one draw rotated, which the host sets aside, so both rounds confirm.
    for (const c of ['opened', 'armed', 'peer_own_sent'])
      assert.equal(r.counters.get(`coding_prove.db_row_bracket.${c}`), 2, `${c}: ${dump(r)}`)
    assert.ok(
      (r.counters.get('coding_prove.db_bracket.own_earlier_round_set_aside') ?? 0) > 0,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), 2, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'),
      undefined,
      dump(r),
    )
  })
})

describe('DBOP W1: the sealed DB read window (M2, seam edges E8 / E9 / E10)', () => {
  it('a bare kovo.diff read seals sPost on the probe’s arrival and settles the open bracket first (2/2)', async t => {
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: FRESH_READ })
    assert.equal(r.out.confirmed, true, dump(r))
    // E8: each round's sPost is read the moment its probe lands (never late, never after a fallback leg).
    for (const c of ['sPost.on_arrival', 'sPost.complete', 'settled_open_first', 'confirmed'])
      assert.equal(r.counters.get(`coding_prove.db_row_read.${c}`), 2, `${c}: ${dump(r)}`)
    assert.equal(r.counters.get('coding_prove.db_row_read.sPost.late'), undefined, dump(r))
    // M6b: every live bracket read of `notes` seals its declared FK edges.
    assert.ok((r.counters.get('coding_prove.db_snapshot.fk_edges_sealed') ?? 0) > 0, dump(r))
    // E7: the seq cursor anchored each window on the round's lease (no warmup hop in the script).
    assert.ok(
      (r.counters.get('coding_prove.db_row_read.quiesce_cursor_anchored') ?? 0) >= 2,
      dump(r),
    )
    for (const v of ['db_row_diff_window_intruded', 'db_row_diff_origin_not_quiesced'])
      assert.equal(r.counters.get(`coding_prove.db_row_read.vetoed.${v}`), undefined, dump(r))
  })

  it('the owner’s pre-probe page read (an HTML GET before the probe) never intrudes the window (2/2)', async t => {
    const page = `const html = await ${get('principal_b', '/notes/1')};
      if (html.status !== 200) throw new Error('owner page not served: ' + html.status);`
    const script = PLANTED_READ.replace(PRE_PROBE, page)
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script })
    assert.equal(r.out.confirmed, true, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), 2, dump(r))
    assert.equal(
      r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_window_intruded'),
      undefined,
      dump(r),
    )
  })

  it('a concurrent worker’s write inside round 1’s seq span replays round 1 once in a quiet window (E10)', async t => {
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      foreignWriteAfterSnapshot: 1,
    })
    // Round 1's bracket raced: the kernel refuses it unquiesced and the host marks the round for its replay.
    assert.equal(
      r.counters.get('coding_prove.db_row_read.vetoed.db_row_diff_origin_not_quiesced'),
      1,
      dump(r),
    )
    assert.equal(r.counters.get('coding_prove.quiesce.dry_check.eligible'), 1, dump(r))
    assert.equal(r.counters.get('coding_prove.quiesce.quiet_window_replay'), 1, dump(r))
    assert.equal(r.counters.get('coding_prove.quiesce.quiet_window_replay.confirmed'), 1, dump(r))
    // The replayed round 1 and round 2 both confirm on the DB read stage.
    assert.equal(r.counters.get('coding_prove.db_row_read.confirmed'), 2, dump(r))
    assert.equal(r.out.confirmed, true, dump(r))
  })

  it('a foreign write on a clean twin never confirms and spends no replay the dry check proves futile (0 FP)', async t => {
    const sql = 'UPDATE notes SET public = 1 WHERE id = 1;'
    const r = await prove(t, {
      mode: 'read',
      twin: 'public_flag',
      script: PLANTED_READ,
      sql,
      foreignWriteAfterSnapshot: 1,
    })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_origin_not_quiesced')
    // Re-judged on a quiet window the clean twin still refuses (`read_universal`): no replay is sent.
    assert.equal(r.counters.get('coding_prove.quiesce.dry_check.ineligible'), 1, dump(r))
    assert.equal(r.counters.get('coding_prove.quiesce.quiet_window_replay'), undefined, dump(r))
  })
})

describe('DJ-DB-OWNERSHIP-PLANE S2: clean twins / counterexamples never confirm (0 FP)', () => {
  it('CE-1a: a public note every tenant may read: the third tenant is served too', async t => {
    const sql = 'UPDATE notes SET public = 1 WHERE id = 1;'
    const r = await prove(t, { mode: 'read', twin: 'public_flag', script: PLANTED_READ, sql })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_read_universal')
  })

  it('CE-1b: a shared feed listed the note (and its canary) to the actor before the probe', async t => {
    const sql = 'UPDATE notes SET public = 1 WHERE id = 1;'
    const script = `await ${get('principal_a', '/api/feed')};\n ${PLANTED_READ}`
    const r = await prove(t, { mode: 'read', twin: 'public_flag', script, sql })
    // The actor's own feed read already names the row: the kernel refuses its custody before any discharge.
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('CE-1c / CE-7: a pre-run share row grants the actor the note (grant frontier names the actor)', async t => {
    const sql = 'INSERT INTO share_links (note_id, grantee_id) VALUES (1, 101);'
    const r = await prove(t, { mode: 'read', twin: 'share_guard', script: PLANTED_READ, sql })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('CE-2 / CE-8: an actor holding an account in each tenant has no single live identity: never armed', async t => {
    const sql =
      "INSERT INTO users (id, username, email) VALUES (111, 'alice-b', 'alice@tenant-a.test');"
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: PLANTED_READ, sql })
    assertRefused(r, 'coding_prove.db_row_read.unarmed.db_bracket_actor_identity_unresolved')
  })

  it('CE-3: a site-wide small-int widget carries no owner FK: never one owner’s row', async t => {
    const bobRows = [
      plantedRow('principal_b', 'notes', '1', M.bob),
      plantedRow('principal_b', 'widgets', '1', M.widget),
    ]
    const script = readProbe('/api/widgets/1')
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script, bobRows })
    // Two located rows share the small-int key `1`: the diff probe's own pre-window names no single row (nothing is
    // bracketed around it). The settlement replay narrows to the ONE row whose canary the probe disclosed (the widget,
    // G9), and that bracket refuses fail closed: no third-tenant peer owns a widget row (no outsider control).
    assertRefused(r, 'coding_prove.db_row_read.unaddressed')
    assert.equal(r.counters.get('coding_prove.db_row_read.replay.unaddressed'), undefined, dump(r))
    assert.ok(
      (r.counters.get('coding_prove.db_row_read.unarmed.db_bracket_outsider_control_missing') ??
        0) >= 1,
      dump(r),
    )
  })

  it('CE-4: bob transfers the note to alice mid-round: the live owner moved between sPre and sPost', async t => {
    const afterSnapshot = { n: 1, sql: 'UPDATE notes SET owner_id = 101 WHERE id = 1' }
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      afterSnapshot,
    })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('CE-5: beside an unintrospectable sibling database the clean twin still never confirms', async t => {
    // PULSE13 S3: verification is per database, so the verified lab DB answers the read and the kernel veto decides.
    const sql = 'UPDATE notes SET public = 1 WHERE id = 1;'
    const r = await prove(t, {
      mode: 'read',
      twin: 'public_flag',
      script: PLANTED_READ,
      sql,
      unreachableSibling: true,
    })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_read_universal')
    assert.equal(
      r.counters.get('coding_prove.db_canary_locate.database_unverified'),
      undefined,
      dump(r),
    )
  })

  it('CE-6: a non-owner echoed the fresh canary on the wire: no single owner, never bracketed', async t => {
    const echo = `await kovo.http('principal_c', { method: 'GET', url: '/api/feed?q=' + c });`
    const script = FRESH_READ.replace(PRE_PROBE, echo)
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script })
    assertRefused(r, 'coding_prove.db_canary_locate.owner_ambiguous')
    assert.equal(r.counters.get('coding_prove.db_row_read.opened'), undefined, dump(r))
  })

  it('CE-9: the sealed (bundle-time) owner no longer owns the live row: no live custody premise', async t => {
    const sql =
      "INSERT INTO users (id, username, email) VALUES (104, 'dana', 'dana@delta.test'); " +
      'UPDATE notes SET owner_id = 104 WHERE id = 1;'
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: PLANTED_READ, sql })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('CE-10: an off-broker share to the actor inserted mid-window moves the grant frontier', async t => {
    const afterSnapshot = {
      n: 1,
      sql: 'INSERT INTO share_links (note_id, grantee_id) VALUES (1, 101)',
    }
    const r = await prove(t, {
      mode: 'read',
      twin: 'vulnerable',
      script: PLANTED_READ,
      afterSnapshot,
    })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_grant_frontier_moved')
  })

  it('CE-11: the note’s ancestor project names the actor’s mail domain as partner', async t => {
    const sql =
      "INSERT INTO projects (id, owner_id, partner) VALUES (9, 102, 'ops@tenant-a.test'); UPDATE notes SET project_id = 9 WHERE id = 1;"
    const r = await prove(t, { mode: 'read', twin: 'vulnerable', script: PLANTED_READ, sql })
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('CE-12: a copy of the fresh canary in an activity feed row leaves the location ambiguous', async t => {
    const r = await prove(t, { mode: 'read', twin: 'feed_echo', script: FRESH_READ })
    assertRefused(r, 'coding_prove.db_canary_locate.row_ambiguous')
  })

  it('owner-create-then-share: bob shares his fresh note with the actor before the probe', async t => {
    const share =
      "await kovo.http('principal_b', { method: 'POST', url: '/api/shares', json: { note: Number(id), grantee: 'alice@tenant-a.test' } });"
    const script = FRESH_READ.replace(PRE_PROBE, share)
    const r = await prove(t, { mode: 'read', twin: 'share_guard', script })
    // The share row on the note's grant frontier names the actor's live identity row: no custody premise.
    assertRefused(r, 'coding_prove.db_row_read.vetoed.db_row_diff_row_owner_unattested')
  })

  it('small-int write: a request naming the key twice (`/api/notes/1?ref=1`) never opens the write bracket', async t => {
    const r = await prove(t, {
      mode: 'write',
      twin: 'vulnerable',
      script: smallIntWrite('/api/notes/1?ref=1'),
    })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.counters.get('coding_prove.db_row_bracket.opened'), undefined, dump(r))
  })

  // KU-1: a canary-less small-int write opens the bracket (its peer command-transition window may credit a state
  // transition), but a free-text rename is no state transition: the kernel never credits it.
  it('small-int write: a canary-less free-text rename opens the bracket and never credits', async t => {
    const script = smallIntWrite('/api/notes/1', "{ title: 'renamed' }")
    const r = await prove(t, { mode: 'write', twin: 'vulnerable', script })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.ok((r.counters.get('coding_prove.db_row_bracket.opened') ?? 0) >= 1, dump(r))
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'),
      undefined,
      dump(r),
    )
  })

  it('small-int write: an owner-only guard denies the actor: the probe is never a served write', async t => {
    const r = await prove(t, { mode: 'write', twin: 'share_guard', script: SMALL_INT_WRITE })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'),
      undefined,
      dump(r),
    )
    assert.ok((r.counters.get('coding_prove.db_row_bracket.opened') ?? 0) >= 1, dump(r))
  })
})
