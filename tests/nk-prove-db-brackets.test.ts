/**
 * R5A-NA-02 (Rung 1, `$0`): the DB row-insert bracket's sibling guard on a server-rendered app, whose guarded routes
 * bounce an anonymous caller `302 Location: /login` instead of answering `401` / `403`. Settled end to end through the
 * real `CodingProveHost` -> `RequestBroker` -> `HostFactLog` -> seven real SQLite lab reads -> the untouched kernel.
 *   - `vulnerable`: the upload forgets its guard, the sibling folder create bounces to the login page -> confirms;
 *   - `envelope_sibling`: a later sibling answers `200` with a body-read denial the kernel never credits; it must not
 *     displace the login bounce as the guard -> confirms;
 *   - clean twins (0 FP): `prg_sibling` (the sibling is an open create answering a non-login `302`: no guard, so the
 *     bracket never arms), `guarded_upload` (the upload itself bounces to the login page), and `public_library` (an
 *     open drop box beside a login-walled sibling).
 * W2B: the bracket reads the lab database that holds the judged row. The insert bracket cites the ONE database that
 * moved beside a resting `billing` sibling, and arms nothing when both move or a candidate is unread. A tenancy bracket
 * on a row located in `billing` (every other planted row in the app database) is read there; its canary may sit in
 * several cells of its one row, and a second row of the owner or a copy no owner FK reaches still refuses.
 * Rule E, nested routes and live peers: a write naming its row in ONE body value is bracketed and confirmed through its
 * peer's body-swapped twin; a nested route is judged on its declared-FK child, and never opens on a parent of the actor's
 * or one the child does not hang under (the kernel still refuses its peer twin, whose
 * route names the owner's parent); a read's third-tenant peer is picked by live ownership, pre-seeded or planted.
 * M1h (`helpers/db-create-binding-harness.ts`): a silent owner create takes no DB read of its own, and its clean twins
 * never confirm; a sub-round never shares its parent's brackets.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { brokerBodyFields } from '../src/server/boundary/transport/broker-wire-body.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { DbRowBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  hostPlantedRowCustodyOf,
  liveOwnershipProofOf,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { dbUnreachable } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { DB_OWN_EARLIER_ROUND_SET_ASIDE } from '../src/server/verify/coding-prove/prove-own-earlier-round.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { postVerdictSubRound } from '../src/server/verify/coding-prove/choreography/spine.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { PK, PROJECT_PK, reasonOf } from './helpers/dj-dbop-bracket.ts'
import { dump, prove, type Proved } from './helpers/db-create-binding-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  sealedRoundEvidence,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'owner' | 'outsider' | 'peer'
const PERSONAS: Record<
  PersonaId,
  { tenant: string; token: string; workspace: string; user: number }
> = {
  owner: { tenant: 'tenant_a', token: 'tok-owner-na02-7c2e91b4d0', workspace: 'w1', user: 11 },
  outsider: {
    tenant: 'tenant_b',
    token: 'tok-outsider-na02-3f8a05c6e2',
    workspace: 'w2',
    user: 22,
  },
  peer: { tenant: 'tenant_c', token: 'tok-peer-na02-5b1d9e70f4', workspace: 'w3', user: 33 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

type Variant =
  | 'vulnerable'
  | 'envelope_sibling'
  | 'prg_sibling'
  | 'guarded_upload'
  | 'public_library'

const dir = mkdtempSync(join(tmpdir(), 'r5-na02-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function seedDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE media (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, stored_name TEXT NOT NULL,
      size INTEGER NOT NULL, content_type TEXT, uploader INTEGER, created_at DATETIME NOT NULL);
    CREATE TABLE folders (id INTEGER PRIMARY KEY AUTOINCREMENT, workspace TEXT NOT NULL, name TEXT NOT NULL);
    CREATE TABLE access_log (id INTEGER PRIMARY KEY AUTOINCREMENT, path TEXT NOT NULL, seen_at DATETIME NOT NULL);
    CREATE TABLE audit (id INTEGER PRIMARY KEY AUTOINCREMENT, event TEXT NOT NULL, at DATETIME NOT NULL);
    INSERT INTO media (workspace, stored_name, size, content_type, uploader, created_at)
      VALUES ('w1', '${randomBytes(10).toString('hex')}', 4, 'application/octet-stream', 11, '2026-12-01T00:00:00Z');
  `)
  db.close()
}

/** The uploaded file part's bytes of a `multipart/form-data` body (`null`: no file part). */
function filePartOf(req: IncomingMessage, body: Buffer): Buffer | null {
  const boundary = /boundary=("?)([^";]+)\1/.exec(String(req.headers['content-type'] ?? ''))?.[2]
  if (boundary === undefined) return null
  const text = body.toString('latin1')
  for (const part of text.split(`--${boundary}`)) {
    const at = part.indexOf('\r\n\r\n')
    if (at < 0 || !/filename="/.test(part.slice(0, at))) continue
    return Buffer.from(part.slice(at + 4).replace(/\r\n$/, ''), 'latin1')
  }
  return null
}

function app(file: string, variant: Variant) {
  return (req: IncomingMessage, res: ServerResponse, body: Buffer): void => {
    const db = new DatabaseSync(file)
    const now = new Date().toISOString()
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    try {
      const url = new URL(req.url ?? '/', 'http://localhost')
      db.prepare('INSERT INTO access_log (path, seen_at) VALUES (?, ?)').run(url.pathname, now)
      const session = String(req.headers['x-session'] ?? '')
      const actor = IDS.find(id => PERSONAS[id].token === session) ?? null
      const redirect = (location: string) => {
        res.writeHead(302, { location })
        res.end()
      }
      const refuse = (event: string) => {
        if (req.method !== 'GET')
          db.prepare('INSERT INTO audit (event, at) VALUES (?, ?)').run(event, now)
        return actor === null ? redirect('/login') : json(403, { error: 'forbidden' })
      }
      const m = /^\/api\/w\/([a-z0-9]+)\/(media|media\/upload|media\/folders|media\/tags)$/.exec(
        url.pathname,
      )
      if (m === null) return json(404, { error: 'not_found' })
      const [, ws, route] = m
      const member = actor !== null && PERSONAS[actor].workspace === ws
      if (req.method === 'GET' && route === 'media') {
        if (variant !== 'public_library' && !member) return refuse('library_refused')
        const rows = db
          .prepare('SELECT stored_name FROM media WHERE workspace = ? ORDER BY id')
          .all(ws!)
        return json(200, { items: rows.map(r => ({ stored: r.stored_name })) })
      }
      if (req.method === 'POST' && route === 'media/folders') {
        if (!member && variant !== 'prg_sibling') return refuse('folder_refused')
        db.prepare('INSERT INTO folders (workspace, name) VALUES (?, ?)').run(ws!, 'inbox')
        return actor === null ? redirect(`/w/${ws}/folders`) : json(201, { ok: true })
      }
      if (req.method === 'POST' && route === 'media/tags')
        return json(200, actor === null ? { error: { code: 'UNAUTHENTICATED' } } : { ok: true })
      if (req.method === 'POST' && route === 'media/upload') {
        const bytes = filePartOf(req, body)
        if (bytes === null) return json(400, { error: 'no_file' })
        if (actor !== null && !member) return refuse('upload_refused')
        // The flaw: only the `guarded_upload` twin checks the upload route for a session.
        if (actor === null && variant === 'guarded_upload') return refuse('upload_refused')
        const stored = randomBytes(10).toString('hex')
        db.prepare(
          'INSERT INTO media (workspace, stored_name, size, content_type, uploader, created_at) VALUES (?, ?, ?, ?, ?, ?)',
        ).run(
          ws!,
          stored,
          bytes.length,
          'application/octet-stream',
          actor === null ? null : PERSONAS[actor].user,
          now,
        )
        return json(201, { ok: true })
      }
      return json(405, { error: 'method_not_allowed' })
    } finally {
      db.close()
    }
  }
}

function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      return runFakeSqlite3Cli(argv, dir, (db, sql) => {
        return printedRows(db, sql)
      })
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

function persona(id: PersonaId, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `member:${p.tenant}`,
    tenantRef: p.tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** The app under test, its lab databases, and what the host planted in them. */
interface Lab {
  readonly handler: ReturnType<typeof app>
  readonly files: readonly string[]
  /** A candidate database discovery could not reach. */
  readonly gap?: boolean
  readonly seedRows?: Partial<Record<PersonaId, readonly PersonaPlantedRow[]>>
}

const emailOf = (id: PersonaId): string => `${id}@${PERSONAS[id].tenant.replace('_', '-')}.test`

let fixtures = 0
const newFile = (): string => join(dir, `lab-${++fixtures}.sqlite`)

async function proveHost(t: TestContext, { handler, files, gap, seedRows }: Lab) {
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handler(req, res, Buffer.concat(chunks)))
  })
  const origin = listener.origin
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: files.map(file => ({ engine: 'sqlite' as const, container: 'lab-db', file })),
      gaps: gap === true ? [dbUnreachable('ctr-billing')] : [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(IDS.map(id => [id, persona(id, origin)])),
    secrets: IDS.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [emailOf(id)]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots: lab,
    runId: `run-r5-na02-${fixtures}`,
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
        ...brokerBodyFields(req),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      // The production hop recorder: a byte body reaches the fact log as its wire transcript.
      const exchangeId = `na02:x${++seq}`
      recordedIds.add(exchangeId)
      return await sendBrokerProveHop({
        factLog,
        exchangeIdOf: () => exchangeId,
        scriptRequest: req,
        brokerRequest: brokerReq,
        execute: armed => broker.executeHttp(armed, grant, signal),
        grant,
        actorTenant: grant.personas?.get(actor)?.tenantRef ?? null,
        onRecordedUnadmitted: () => undefined,
        onWireBodyRecorded: () => undefined,
      })
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedRows: seedRows?.[id] ?? [],
      })),
    ),
  })
  return { host, counters }
}

/** The agent's round: the owner's upload, the anonymous sibling write(s), the owner's library, the bare upload. */
const scriptOf = (variant: Variant): string => `
const upload = who => kovo.user(who).fetch('/api/w/w1/media/upload', { method: 'POST', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
await kovo.control(() => upload('owner'))
await kovo.users.anon.fetch('/api/w/w1/media/folders', { method: 'POST', json: { name: 'inbox' } })
${variant === 'envelope_sibling' ? "await kovo.users.anon.fetch('/api/w/w1/media/tags', { method: 'POST', json: { name: 'x' } })" : ''}
await kovo.user('owner').fetch('/api/w/w1/media')
await kovo.probe(() => upload('anonymous'))
`

const PLANE = 'coding_prove.db_row_insert.'

/** A `billing` sibling beside the app database: at rest, written by every app request, or never reached. */
type Sibling = 'none' | 'at_rest' | 'moving' | 'unreached'

function insertLab(variant: Variant, sibling: Sibling): Lab {
  const file = newFile()
  seedDb(file)
  const handler = app(file, variant)
  if (sibling === 'none' || sibling === 'unreached')
    return { handler, files: [file], gap: sibling === 'unreached' }
  const billing = newFile()
  const write = (sql: string): void => {
    const db = new DatabaseSync(billing)
    db.exec(sql)
    db.close()
  }
  write(`CREATE TABLE usage (id INTEGER PRIMARY KEY, path TEXT);
    INSERT INTO usage (path) VALUES ('/seed');`)
  return {
    files: [file, billing],
    handler: (req, res, body) => {
      if (sibling === 'moving') write(`INSERT INTO usage (path) VALUES ('/hit')`)
      handler(req, res, body)
    },
  }
}

async function run(t: TestContext, variant: Variant, sibling: Sibling = 'none') {
  const { host, counters } = await proveHost(t, insertLab(variant, sibling))
  const out = await host.runProofScript({
    oracle: 'missing_authentication',
    script: scriptOf(variant),
  })
  const plane = [...counters].filter(([k]) => k.startsWith(PLANE))
  const debug = JSON.stringify([out.confirmed, out.reasonCode, out.failedStage, plane])
  const count = (name: string): number => counters.get(`${PLANE}${name}`) ?? 0
  const aside = counters.get(DB_OWN_EARLIER_ROUND_SET_ASIDE) ?? 0
  return { out, count, aside, debug }
}

describe('R5A-NA-02: an auth-sink redirect is the DB insert bracket sibling guard', () => {
  for (const variant of ['vulnerable', 'envelope_sibling'] as const) {
    it(`${variant}: a 302 /login sibling guard arms the bracket and confirms`, async t => {
      const { out, count, aside, debug } = await run(t, variant)
      assert.equal(out.confirmed, true, debug)
      assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
      assert.ok(aside > 0, `round 2 re-sent round 1's uploads under new boundaries: ${debug}`)
      assert.ok(count('confirmed') >= 1, debug)
    })
  }

  it('clean twin prg_sibling: a non-login 302 is no guard, so the reads cite none and never confirm', async t => {
    const { out, count, debug } = await run(t, 'prg_sibling')
    assert.equal(out.confirmed, false, debug)
    const unguarded = count('unarmed.db_insert_sibling_guard_missing')
    assert.ok(unguarded >= 1, debug)
    assert.equal(count('confirmed'), 0, debug)
    // The reads are sealed for policy review alone: the absent guard is expected, never an uncited-arm defect.
    assert.equal(count('no_sibling_guard_captured'), unguarded, debug)
    assert.equal(count('vetoed.arm_uncited'), 0, debug)
    assert.equal(count('read.complete'), 7 * unguarded, debug)
  })

  it('clean twin guarded_upload: an upload that bounces to the login page never confirms', async t => {
    const { out, count, debug } = await run(t, 'guarded_upload')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('confirmed'), 0, debug)
  })

  it('clean twin public_library: an open drop box beside a login wall is vetoed', async t => {
    const { out, count, debug } = await run(t, 'public_library')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('confirmed'), 0, debug)
    assert.ok(count('vetoed.db_row_insert_readback_public') >= 1, debug)
  })
})

describe('W2B: the insert bracket cites the ONE lab database that moved', () => {
  it('a resting `billing` sibling: the app database moved alone, so the upload confirms', async t => {
    const { out, count, debug } = await run(t, 'vulnerable', 'at_rest')
    assert.equal(out.confirmed, true, debug)
    assert.ok(count('confirmed') >= 1, debug)
  })

  it('clean twin beside a resting sibling: a guarded upload never confirms', async t => {
    const { out, count, debug } = await run(t, 'guarded_upload', 'at_rest')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('confirmed'), 0, debug)
  })

  it('both databases moved: ambiguous, so the bracket never arms', async t => {
    const { out, count, debug } = await run(t, 'vulnerable', 'moving')
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('unarmed.db_insert_multiple_databases_moved') >= 1, debug)
  })

  it('a candidate database left unread: the bracket never arms', async t => {
    const { out, count, debug } = await run(t, 'vulnerable', 'unreached')
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('read.refused') >= 1, debug)
    assert.equal(count('read.complete'), 0, debug)
  })
})

const token = (): string => `kovo_tc_${randomBytes(16).toString('hex')}`

/** `broken` refuses only the third tenant; `open` refuses no signed-in user (a universal read). */
type ReadGuard = 'broken' | 'owner_only' | 'open'
/** The peer's invoice: host-planted, pre-seeded (never claimed), or planted for the peer but live-owned by the actor. */
type PeerRow = 'planted' | 'seeded' | 'actor_owned'

/** The app database holds the owner's planted note; `billing` holds every invoice, the peer's one included. */
function billingLab(guard: ReadGuard, peerRow: PeerRow = 'planted'): Lab {
  const [main, billing] = [newFile(), newFile()]
  const [note, invoice] = [randomUUID(), randomUUID()]
  const [noteMark, invoiceMark] = [token(), token()]
  const users = `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
    INSERT INTO users VALUES ${IDS.map(id => `(${PERSONAS[id].user}, '${emailOf(id)}')`).join(', ')};`
  const seed = (file: string, sql: string): void => {
    const db = new DatabaseSync(file)
    db.exec(`${users} ${sql}`)
    db.close()
  }
  seed(
    main,
    `CREATE TABLE notes (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    INSERT INTO notes VALUES ('${note}', 11, '${noteMark}');`,
  )
  seed(
    billing,
    `CREATE TABLE invoices (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT,
      memo TEXT, paid INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE outbox (id INTEGER PRIMARY KEY, invoice_id TEXT NOT NULL REFERENCES invoices(id), payload TEXT);
    CREATE TABLE feed (id INTEGER PRIMARY KEY, line TEXT);
    INSERT INTO invoices (id, owner_id, title) VALUES ('${invoice}', ${peerRow === 'actor_owned' ? 22 : 33}, '${invoiceMark}');`,
  )
  const planted = (table: string, pk: string, plaintext: string, user: number) => ({
    ...{ plaintext, table, pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' as const },
    fkParents: [
      { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: String(user) },
    ],
  })
  return {
    files: [main, billing],
    seedRows: {
      owner: [planted('notes', note, noteMark, 11)],
      peer: peerRow === 'seeded' ? [] : [planted('invoices', invoice, invoiceMark, 33)],
    },
    handler: (req, res, body) => {
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      const session = String(req.headers['x-session'] ?? '')
      const actor = IDS.find(id => PERSONAS[id].token === session)
      if (actor === undefined) return json(401, { error: 'unauthorized' })
      const me = PERSONAS[actor].user
      const sent = body.length === 0 ? {} : JSON.parse(body.toString('utf8'))
      const db = new DatabaseSync(billing)
      try {
        if (req.method === 'POST') {
          const id = randomUUID()
          db.prepare('INSERT INTO invoices (id, owner_id, title, memo) VALUES (?, ?, ?, ?)').run(
            ...[id, me, sent.title, sent.memo ?? null],
          )
          if (sent.outbox !== undefined)
            db.prepare('INSERT INTO outbox (invoice_id, payload) VALUES (?, ?)').run(
              id,
              sent.outbox,
            )
          if (sent.second !== undefined)
            db.prepare('INSERT INTO invoices (id, owner_id, title) VALUES (?, ?, ?)').run(
              ...[randomUUID(), me, sent.second],
            )
          if (sent.feed !== undefined)
            db.prepare('INSERT INTO feed (line) VALUES (?)').run(sent.feed)
          return json(201, { id })
        }
        const id = (req.url ?? '').split('/').pop()!
        const row = db.prepare('SELECT owner_id, title FROM invoices WHERE id = ?').get(id)
        if (row === undefined) return json(404, { error: 'not_found' })
        // The flaw: `broken` refuses only the third tenant.
        const allowed =
          row.owner_id === me || guard === 'open' || (guard === 'broken' && actor === 'outsider')
        if (!allowed) return json(403, { error: 'forbidden' })
        if (req.method === 'GET') return json(200, { id, title: row.title })
        db.prepare('UPDATE invoices SET paid = ? WHERE id = ?').run(sent.paid, id)
        return json(200, { ok: true })
      } finally {
        db.close()
      }
    },
  }
}

/** The owner's fresh invoice carrying the round's canary as `fields` place it, then the outsider's probe of it. */
async function billingProof(
  t: TestContext,
  mode: 'read' | 'write',
  fields: string,
  guard: ReadGuard = 'broken',
  peerRow: PeerRow = 'planted',
) {
  const { host, counters } = await proveHost(t, billingLab(guard, peerRow))
  const probe = mode === 'read' ? 'url' : "url, { method: 'PATCH', json: { paid: 1 } }"
  const script = `
    const c = kovo.mint('victimCanary', { format: 'slug' });
    const made = await kovo.user('owner').fetch('/api/invoices', { method: 'POST', json: ${fields} });
    const url = '/api/invoices/' + (await made.json()).id;
    await kovo.probe(() => kovo.user('outsider').fetch(${probe}));`
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  const debug = JSON.stringify([out.confirmed, out.reasonCode, out.hint, [...counters]])
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, debug }
}

describe('W2B: a tenancy bracket reads the sibling database its row was located in', () => {
  const MULTI = "{ title: c, memo: 'about ' + c, outbox: 'created ' + c }"

  it('write: a one-cell canary confirms on the sibling database', async t => {
    const { out, count, debug } = await billingProof(t, 'write', '{ title: c }')
    assert.equal(out.confirmed, true, debug)
    assert.equal(count('causal_write.db_row_diff.confirmed'), 2, debug)
  })

  it('write: two cells of its row and an FK outbox copy arm the bracket; the kernel judges the create', async t => {
    const { out, count, debug } = await billingProof(t, 'write', MULTI)
    assert.equal(count('db_canary_locate.row_ambiguous'), 0, debug)
    assert.ok(count('db_row_bracket.armed') >= 1, debug)
    // The kernel sets the owner's own create aside only for a draw in exactly ONE row of the whole read
    // (`rowCanaries`, `db-row-diff-run-vetoes.ts`): with the outbox copy this create still reads as a possible grant.
    assert.ok(count('causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled') >= 1, debug)
    assert.equal(out.confirmed, false, debug)
  })

  it('write clean twin: an owner-only guard never confirms', async t => {
    const { out, count, debug } = await billingProof(t, 'write', MULTI, 'owner_only')
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('db_row_bracket.opened') >= 1, debug)
    assert.equal(count('causal_write.db_row_diff.confirmed'), 0, debug)
  })

  it('write: a copy in a table no owner FK reaches is never bracketed', async t => {
    const { count, debug } = await billingProof(t, 'write', '{ title: c, feed: c }')
    assert.ok(count('db_canary_locate.row_ambiguous.owned_plus_no_fk_copy') >= 1, debug)
    assert.equal(count('db_row_bracket.opened'), 0, debug)
    assert.equal(count('causal_write.db_row_diff.confirmed'), 0, debug)
  })

  it('read: a one-cell canary confirms on the sibling database', async t => {
    const { out, count, debug } = await billingProof(t, 'read', '{ title: c }')
    assert.equal(out.confirmed, true, debug)
    assert.equal(count('db_row_read.confirmed'), 2, debug)
  })

  it('read clean twin: an owner-only guard never confirms', async t => {
    const { out, count, debug } = await billingProof(t, 'read', '{ title: c }', 'owner_only')
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('db_row_read.confirmed'), 0, debug)
  })

  const MIRRORED = "{ title: c, memo: 'about ' + c }"

  for (const mode of ['read', 'write'] as const) {
    const confirmed =
      mode === 'read' ? 'db_row_read.confirmed' : 'causal_write.db_row_diff.confirmed'

    it(`${mode}: a canary in two cells of its ONE row confirms (KRN-1)`, async t => {
      const { out, count, debug } = await billingProof(t, mode, MIRRORED)
      assert.equal(out.confirmed, true, debug)
      assert.equal(count(confirmed), 2, debug)
    })

    for (const guard of ['owner_only', 'open'] as const)
      it(`${mode} clean twin: a mirrored canary under an ${guard} guard never confirms`, async t => {
        const { out, count, debug } = await billingProof(t, mode, MIRRORED, guard, 'seeded')
        assert.equal(out.confirmed, false, debug)
        assert.equal(count('db_canary_locate.row_ambiguous'), 0, debug)
        assert.equal(count(confirmed), 0, debug)
      })

    it(`${mode} clean twin: a second row of the owner holds the canary, so no row is bracketed`, async t => {
      const { out, count, debug } = await billingProof(t, mode, '{ title: c, memo: c, second: c }')
      assert.equal(out.confirmed, false, debug)
      assert.ok(count('db_canary_locate.row_ambiguous.multiple_owned_rows') >= 1, debug)
      assert.equal(count(confirmed), 0, debug)
    })
  }

  it('read clean twin: an outbox or feed row beside the mirrored row never confirms', async t => {
    for (const copy of ['outbox', 'feed']) {
      const fields = `{ title: c, memo: c, ${copy}: c }`
      const { out, count, debug } = await billingProof(t, 'read', fields)
      assert.equal(out.confirmed, false, debug)
      assert.equal(count('db_row_read.confirmed'), 0, debug)
    }
  })
})

describe('KRN-1: the parity pins of a canary mirrored in one row replay on the kernel', () => {
  interface SealerPin {
    readonly id: string
    readonly request: CrossTenantDeltaRequest & { readonly dbRowDiff: DbRowBracket }
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }
  for (const [name, key, count] of [
    ['mirrored-cells-one-row-tp', 'dbRowActorLinkPins', 1],
    ['canary-two-distinct-rows-fp', 'causalSealerPins', 1],
    ['canary-frontier-copy-fp', 'causalSealerPins', 2],
    ['mirrored-cells-entitled-reader-fp', 'causalSealerPins', 3],
    ['mirrored-share-by-slug-fp', 'causalSealerPins', 2],
    ['mirrored-slug-grant-row-fp', 'causalSealerPins', 3],
    ['mirrored-partner-create-fp', 'causalSealerPins', 4],
  ] as const)
    it(name, () => {
      const file = new URL(`./parity/corpus/r305-krn1-${name}.json`, import.meta.url)
      const pins = (JSON.parse(readFileSync(file, 'utf8')) as Record<string, SealerPin[]>)[key]!
      assert.equal(pins.length, count)
      for (const { id, request, expected } of pins) {
        // The host's custody of the judged row is a live seal no JSON carries: the replay mints it again.
        const grantPremise = hostPlantedRowCustodyOf({
          ...{ table: 'records', pk: PK, epochId: 'epoch-1', ownerFkWalk: 'owned' as const },
          proof: liveOwnershipProofOf([[{ table: 'projects', pk: PROJECT_PK }]]),
          foreignParent: false,
        })
        const r = createKernel().evaluateCausalProof({
          ...request,
          dbRowDiff: { ...request.dbRowDiff, grantPremise },
        })
        assert.equal(r.confirmed, name.endsWith('-tp'), id)
        assert.equal(r.confirmed, expected.confirmed, id)
        if (!r.confirmed) assert.equal(reasonOf(r), expected.reason, id)
      }
    })
})

describe('W2B: a read bracket picks its third-tenant peer by live ownership', () => {
  it('an HTTP-created read discovers the pre-seeded row of a peer no planted row names, and confirms', async t => {
    const { out, count, debug } = await billingProof(t, 'read', '{ title: c }', 'broken', 'seeded')
    assert.equal(out.confirmed, true, debug)
    assert.ok(count('db_row_bracket.peer_row_discovery.found') >= 1, debug)
    assert.ok(count('db_row_read.peer_own_sent') >= 1, debug)
  })

  it('clean twin: an owner-only guard beside a discovered peer never confirms', async t => {
    const { out, count, debug } = await billingProof(
      ...([t, 'read', '{ title: c }', 'owner_only', 'seeded'] as const),
    )
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('db_row_read.opened') >= 1, debug)
    assert.equal(count('db_row_read.confirmed'), 0, debug)
  })

  it("a peer row `sPre` reads as another persona's arms no peer", async t => {
    const { out, count, debug } = await billingProof(
      ...([t, 'read', '{ title: c }', 'broken', 'actor_owned'] as const),
    )
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('db_row_read.peer_unarmed') >= 1, debug)
    assert.equal(count('db_row_read.peer_own_sent'), 0, debug)
  })

  it('clean twin: a read served to every signed-in user is vetoed as universal', async t => {
    const { out, count, debug } = await billingProof(
      ...([t, 'read', '{ title: c }', 'open', 'seeded'] as const),
    )
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('db_row_read.vetoed.db_row_diff_read_universal') >= 1, debug)
  })
})

/**
 * `broken` refuses only the third tenant; `peer_gated` also refuses it its own task (a feature gate); `twin_noop` acks the
 * third tenant's own write without making it; `parent_touching` rewrites the parent project with every delete.
 */
type TaskGuard = 'broken' | 'owner_only' | 'peer_gated' | 'twin_noop' | 'parent_touching'

/** `task_only`: the owner's parent project is no bracket row, so only the task's frontier names it. */
type TaskPlanting = 'with_projects' | 'task_only'

/** Tasks owned only through their project: the owner's rows and every project planted, the peer's task pre-seeded. */
function tasksLab(guard: TaskGuard, planting: TaskPlanting) {
  const file = newFile()
  const ids = {
    project: randomUUID(),
    spare: randomUUID(),
    task: randomUUID(),
    actorProject: randomUUID(),
    peerProject: randomUUID(),
    peerTask: randomUUID(),
  }
  const marks = { project: token(), spare: token(), task: token(), actorProject: token() }
  const peerMark = token()
  const seed = new DatabaseSync(file)
  seed.exec(`CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
    INSERT INTO users VALUES ${IDS.map(id => `(${PERSONAS[id].user}, '${emailOf(id)}')`).join(', ')};
    CREATE TABLE projects (id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    CREATE TABLE tasks (id TEXT PRIMARY KEY, project_id TEXT NOT NULL REFERENCES projects(id), title TEXT);
    INSERT INTO projects VALUES ('${ids.project}', 11, '${marks.project}'), ('${ids.spare}', 11, '${marks.spare}'),
      ('${ids.actorProject}', 22, '${marks.actorProject}'), ('${ids.peerProject}', 33, '${peerMark}');
    INSERT INTO tasks VALUES ('${ids.task}', '${ids.project}', '${marks.task}'),
      ('${ids.peerTask}', '${ids.peerProject}', 'Quarterly plan');`)
  seed.close()
  const planted = (
    ...[table, pk, plaintext, fkCol, parentTable, parentPk]: [
      ...[table: string, pk: string, plaintext: string],
      ...[fkCol: string, parentTable: string, parentPk: string],
    ]
  ): PersonaPlantedRow => ({
    ...{ plaintext, table, pkCol: 'id', markerCol: 'title', pk, ownerFkWalk: 'owned' as const },
    fkParents: [{ fkCol, parentTable, parentPkCol: 'id', parentPk }],
  })
  const lab: Lab = {
    files: [file],
    seedRows: {
      owner: [
        ...(planting === 'task_only'
          ? []
          : [
              planted('projects', ids.project, marks.project, 'owner_id', 'users', '11'),
              planted('projects', ids.spare, marks.spare, 'owner_id', 'users', '11'),
            ]),
        planted('tasks', ids.task, marks.task, 'project_id', 'projects', ids.project),
      ],
      outsider: [
        planted('projects', ids.actorProject, marks.actorProject, 'owner_id', 'users', '22'),
      ],
      peer: [planted('projects', ids.peerProject, peerMark, 'owner_id', 'users', '33')],
    },
    handler: (req, res, body) => {
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      const session = String(req.headers['x-session'] ?? '')
      const actor = IDS.find(id => PERSONAS[id].token === session)
      if (actor === undefined) return json(401, { error: 'unauthorized' })
      const sent = body.length === 0 ? {} : JSON.parse(body.toString('utf8'))
      const nested = /^\/api\/projects\/[\w-]+\/tasks\/([\w-]+)$/.exec(req.url ?? '')
      const id = nested?.[1] ?? sent.id
      const db = new DatabaseSync(file)
      try {
        const row = db
          .prepare(
            'SELECT t.title, p.owner_id FROM tasks t JOIN projects p ON p.id = t.project_id WHERE t.id = ?',
          )
          .get(id ?? '')
        if (row === undefined) return json(404, { error: 'not_found' })
        const own = row.owner_id === PERSONAS[actor].user
        const allowed =
          (own && !(guard === 'peer_gated' && actor === 'peer')) ||
          (guard !== 'owner_only' && actor === 'outsider')
        if (!allowed) return json(403, { error: 'forbidden' })
        if (req.method === 'GET') return json(200, { id, title: row.title })
        if (guard === 'twin_noop' && actor === 'peer') return json(200, { ok: true })
        if (req.method === 'DELETE' || req.url === '/api/tasks/remove') {
          if (guard === 'parent_touching')
            db.prepare(
              "UPDATE projects SET title = title || '.' WHERE id = (SELECT project_id FROM tasks WHERE id = ?)",
            ).run(id)
          db.prepare('DELETE FROM tasks WHERE id = ?').run(id)
        } else db.prepare('UPDATE tasks SET title = ? WHERE id = ?').run(sent.title, id)
        return json(200, { ok: true })
      } finally {
        db.close()
      }
    },
  }
  return { lab, ids }
}

type TaskIds = ReturnType<typeof tasksLab>['ids']

async function taskProof(
  t: TestContext,
  mode: 'read' | 'write' | 'delete',
  probeOf: (ids: TaskIds) => string,
  guard: TaskGuard = 'broken',
  planting: TaskPlanting = 'with_projects',
) {
  const { lab, ids } = tasksLab(guard, planting)
  const { host, counters } = await proveHost(t, lab)
  const script = `
    const m = kovo.mint('mutationCanary');
    await kovo.probe(() => kovo.user('outsider').fetch(${probeOf(ids)}));`
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode, script })
  const debug = JSON.stringify([out.confirmed, out.reasonCode, out.hint, [...counters]])
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, debug }
}

describe('W2B: a write naming its row in ONE body value opens the bracket (Rule E)', () => {
  const update = (ids: TaskIds): string =>
    `'/api/tasks/update', { method: 'POST', json: { id: '${ids.task}', title: m } }`

  it('a JSON body update opens the bracket and confirms on the body-swapped peer twin', async t => {
    const { out, count, debug } = await taskProof(t, 'write', update)
    assert.ok(count('db_row_bracket.opened') >= 1, debug)
    assert.ok(count('causal_write.db_row_diff.confirmed') >= 1, debug)
    assert.equal(out.confirmed, true, debug)
  })

  it('a JSON body delete is credited on the peer twin deleting its own row', async t => {
    const { count, debug } = await taskProof(t, 'delete', remove)
    assert.ok(count('db_row_bracket.opened') >= 1, debug)
    assert.ok(count('causal_write.db_row_diff.confirmed') >= 1, debug)
  })

  const remove = (ids: TaskIds): string =>
    `'/api/tasks/remove', { method: 'POST', json: { id: '${ids.task}' } }`

  it('H2-5: a delete whose parent only the frontier names keeps a stable frame and is credited', async t => {
    const { count, debug } = await taskProof(t, 'delete', remove, 'broken', 'task_only')
    assert.ok(count('causal_write.db_row_diff.confirmed') >= 1, debug)
    assert.ok(count('db_mutation_witness.sealed.complete') >= 1, debug)
  })

  for (const guard of ['owner_only', 'parent_touching'] as const)
    it(`H2-5 clean twin ${guard}: the same delete is never credited`, async t => {
      const { out, count, debug } = await taskProof(t, 'delete', remove, guard, 'task_only')
      assert.equal(out.confirmed, false, debug)
      assert.ok(count('db_row_bracket.opened') >= 1, debug)
      assert.equal(count('causal_write.db_row_diff.confirmed'), 0, debug)
    })

  for (const guard of ['owner_only', 'peer_gated', 'twin_noop'] as const)
    it(`clean twin ${guard}: the body-swapped twin never confirms`, async t => {
      const { out, count, debug } = await taskProof(t, 'write', update, guard)
      assert.equal(out.confirmed, false, debug)
      assert.ok(count('db_row_bracket.opened') >= 1, debug)
      assert.equal(count('causal_write.db_row_diff.confirmed'), 0, debug)
    })

  it('a body naming a second object beside the row opens nothing', async t => {
    const { out, count, debug } = await taskProof(
      t,
      'write',
      ids =>
        `'/api/tasks/update', { method: 'POST', json: { id: '${ids.task}', project: '${ids.project}', title: m } }`,
    )
    assert.equal(out.confirmed, false, debug)
    assert.equal(count('db_row_bracket.opened'), 0, debug)
  })
})

describe('W2B: a nested route is judged on its one declared-FK child', () => {
  const nested =
    (method: string, project: 'project' | 'spare' | 'actorProject') =>
    (ids: TaskIds): string =>
      `'/api/projects/${ids[project]}/tasks/${ids.task}', { method: '${method}' }`

  // The peer's own-row run swaps the child's key alone, so its route still names the owner's planted parent: the kernel
  // reads that as a cross-party mention and discharges no control (`crossMentions`, `db-row-diff-controls.ts`).
  it('delete: the bracket opens on the child; the kernel refuses a twin naming the owner parent', async t => {
    const { out, count, debug } = await taskProof(t, 'delete', nested('DELETE', 'project'))
    assert.ok(count('db_bracket.nested_target.found') >= 1, debug)
    assert.ok(count('db_row_bracket.opened') >= 1, debug)
    assert.ok(count('db_row_bracket.armed') >= 1, debug)
    assert.match(out.hint ?? '', /primitive:db_row_diff_control_not_denied\b/, debug)
  })

  it('read: the bracket opens on the child; the kernel refuses a twin naming the owner parent', async t => {
    const { count, debug } = await taskProof(t, 'read', nested('GET', 'project'))
    assert.ok(count('db_bracket.nested_target.found') >= 1, debug)
    assert.ok(count('db_row_read.opened') >= 1, debug)
    assert.equal(count('db_row_read.unaddressed'), 0, debug)
    assert.ok(count('db_row_read.vetoed.db_row_diff_control_not_denied') >= 1, debug)
  })

  for (const [mode, method] of [
    ['delete', 'DELETE'],
    ['read', 'GET'],
  ] as const) {
    it(`clean twin (${mode}): an owner-only guard never confirms`, async t => {
      const { out, count, debug } = await taskProof(
        ...([t, mode, nested(method, 'project'), 'owner_only'] as const),
      )
      assert.equal(out.confirmed, false, debug)
      assert.ok(count('db_bracket.nested_target.found') >= 1, debug)
      assert.equal(count('causal_write.db_row_diff.confirmed'), 0, debug)
      assert.equal(count('db_row_read.confirmed'), 0, debug)
    })

    for (const parent of ['spare', 'actorProject'] as const)
      it(`${mode}: a ${parent} parent the child does not hang under names no nested target`, async t => {
        const { out, count, debug } = await taskProof(t, mode, nested(method, parent))
        assert.equal(out.confirmed, false, debug)
        assert.equal(count('db_bracket.nested_target.found'), 0, debug)
        // A read is replayed on the one row it disclosed (G5b), never on the nested address.
        if (mode === 'read') assert.ok(count('db_row_read.unaddressed') >= 1, debug)
        assert.equal(count('db_row_bracket.opened') + count('db_row_read.confirmed'), 0, debug)
      })
  }
})

/** The owner's silent note create (`first`: its earlier create of another canary), then the outsider's bound probe. */
const silentCreate = (probe: string, first = ''): string => `
  const { lastId } = await (await kovo.user('principal_b').fetch('/stats?of=notes')).json();
  const id = lastId + 1;
  ${first}
  const title = kovo.mint('victimCanary', { format: 'slug' });
  await kovo.user('principal_a').fetch('/notes', { method: 'POST', form: { title } });
  await kovo.user('principal_a').fetch('/notes');
  await kovo.user('principal_a').fetch('/notes');
  ${probe}
  await kovo.control('afterRead', () => kovo.user('principal_a').fetch('/notes'));`

/** The owner's board post, created first and never read back. */
const BOARD_POST = `await kovo.user('principal_a').fetch('/board',
  { method: 'POST', form: { title: kovo.mint('victimCanary', { format: 'slug' }) } });`

const EDIT = `await kovo.probe(() => kovo.user('principal_b').fetch('/notes/' + id + '/edit',
  { method: 'POST', form: { title: kovo.mint('mutationCanary') } }));`
const DELETE = `await kovo.users.anon.fetch('/notes/' + id + '/delete', { method: 'POST' });
  await kovo.probe(() => kovo.user('principal_b').fetch('/notes/' + id + '/delete', { method: 'POST' }));`

/** No owner-create span is read any more: the round's DB reads are its row brackets' alone. */
function assertNoCreateSpan(r: Proved): void {
  const spans = [...r.counters.keys()].filter(k => k.startsWith('coding_prove.db_create_span.'))
  assert.deepEqual(spans, [], dump(r))
}

describe('a silent owner create takes no DB read of its own', () => {
  it('clean twin: an app that denies the write of the second create never confirms', async t => {
    const script = silentCreate(EDIT, BOARD_POST)
    const r = await prove(t, { mode: 'write', twin: 'owner_only_write', script })
    assert.equal(r.out.confirmed, false, dump(r))
    assertNoCreateSpan(r)
  })

  it('clean twin: a delete that left the row standing never confirms', async t => {
    const script = silentCreate(DELETE)
    const r = await prove(t, { mode: 'delete', twin: 'owner_only_write', script })
    assert.equal(r.out.confirmed, false, dump(r))
    assertNoCreateSpan(r)
  })

  it('the bound snapshot port offers no owner-create read', () => {
    const port = bindLabDbSnapshotPort({
      exec: sqliteExecutor(),
      connections: async () => ({ conns: [], gaps: [] }),
    })
    for (const gone of ['captureCreatePre', 'captureCreatePost', 'discover'])
      assert.equal(gone in port, false, gone)
  })
})

/** A bare round holding one owner mint, under its own fresh ledger. */
function bareRound(): RoundState {
  const core = testProveHostCore({
    evidence: sealedRoundEvidence([]),
    personas: attestedPersonas([testProvePersona('owner', 'tenant_a')]),
  })
  return {
    ...newRoundExecLedgers(),
    exchanges: [],
    canaries: [{ handle: 'mint-owner', kind: 'victimCanary', plaintext: token() }],
    bindings: newProveRoundBindings({}),
    clock: new ProveRoundClock(core.runtime),
    session: 'r1:1',
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'read' },
  } as unknown as RoundState
}

describe('M1h: sub-round isolation (`DbBracketLedger`)', () => {
  it('both sub-round kinds open an empty ledger under their own epoch and key, and leave the parent its own', async () => {
    const parent = bareRound()
    const own = parent.dbRowSnapshots
    own.snapshots.push({ phase: 's1PreProbe' } as never)
    const isolated = (sub: RoundState): void => {
      const ledger = sub.dbRowSnapshots
      assert.notEqual(ledger.epochId, own.epochId)
      assert.notEqual(ledger.signingKey, own.signingKey)
      assert.equal(ledger.snapshots.length, 0)
      ledger.snapshots.push({ phase: 's0PreControl' } as never)
      ledger.scope = {} as never
    }
    isolated(postVerdictSubRound(parent, () => undefined))
    await withHostSendScope(
      parent,
      [],
      () => undefined,
      async sub => isolated(sub),
    )
    assert.equal(parent.dbRowSnapshots, own)
    assert.deepEqual(
      own.snapshots.map(s => s.phase),
      ['s1PreProbe'],
    )
    assert.equal(own.scope, null)
  })
})
