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
 * on a row located in `billing` (every other planted row in the app database) is read there; a write's canary may sit
 * in several cells of its one row, a read's in exactly one, and a copy no owner FK reaches still refuses either.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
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
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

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
      gaps: gap === true ? [{ reason: 'db_unreachable' as const, detail: 'ctr-billing' }] : [],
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
const upload = who => kovo.http(who, { method: 'POST', url: '/api/w/w1/media/upload', multipart: [
  { name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' },
] })
kovo.bind({ control: await upload('owner') })
await kovo.http('anonymous', 'POST /api/w/w1/media/folders', { json: { name: 'inbox' } })
${variant === 'envelope_sibling' ? "await kovo.http('anonymous', 'POST /api/w/w1/media/tags', { json: { name: 'x' } })" : ''}
await kovo.http('owner', '/api/w/w1/media')
await kovo.diff({ probe: () => upload('anonymous') })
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
  return { out, count, debug }
}

describe('R5A-NA-02: an auth-sink redirect is the DB insert bracket sibling guard', () => {
  for (const variant of ['vulnerable', 'envelope_sibling'] as const) {
    it(`${variant}: a 302 /login sibling guard arms the bracket and confirms`, async t => {
      const { out, count, debug } = await run(t, variant)
      assert.equal(out.confirmed, true, debug)
      assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
      assert.ok(count('confirmed') >= 1, debug)
    })
  }

  it('clean twin prg_sibling: a non-login 302 is no guard, so the bracket never arms', async t => {
    const { out, count, debug } = await run(t, 'prg_sibling')
    assert.equal(out.confirmed, false, debug)
    assert.ok(count('unarmed.db_insert_sibling_guard_missing') >= 1, debug)
    assert.equal(count('read.complete'), 0, debug)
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

/** The app database holds the owner's planted note; `billing` holds every invoice, the peer's planted one included. */
function billingLab(guard: 'broken' | 'owner_only'): Lab {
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
    INSERT INTO invoices (id, owner_id, title) VALUES ('${invoice}', 33, '${invoiceMark}');`,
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
      peer: [planted('invoices', invoice, invoiceMark, 33)],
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
          if (sent.feed !== undefined)
            db.prepare('INSERT INTO feed (line) VALUES (?)').run(sent.feed)
          return json(201, { id })
        }
        const id = (req.url ?? '').split('/').pop()!
        const row = db.prepare('SELECT owner_id, title FROM invoices WHERE id = ?').get(id)
        if (row === undefined) return json(404, { error: 'not_found' })
        // The flaw: `broken` refuses only the third tenant.
        const allowed = row.owner_id === me || (guard === 'broken' && actor === 'outsider')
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
  guard: 'broken' | 'owner_only' = 'broken',
) {
  const { host, counters } = await proveHost(t, billingLab(guard))
  const probe =
    mode === 'read' ? "{ method: 'GET', url }" : "{ method: 'PATCH', url, json: { paid: 1 } }"
  const script = `
    const c = kovo.mint('victimCanary', { format: 'slug' });
    const made = await kovo.http('owner', { method: 'POST', url: '/api/invoices', json: ${fields} });
    const url = '/api/invoices/' + (await made.json()).id;
    await kovo.diff({ probe: () => kovo.http('outsider', ${probe}) });`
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
    // The kernel sets the owner's own create aside only for a draw in exactly ONE cell of the whole read
    // (`rowCanaries`, `db-row-diff-run-vetoes.ts`), so this create still reads as a possible grant.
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

  it('read: a canary in two cells of its row is never bracketed (exactly one cell)', async t => {
    const { count, debug } = await billingProof(t, 'read', '{ title: c, memo: c }')
    assert.ok(count('db_canary_locate.row_ambiguous.multiple_cells') >= 1, debug)
    assert.equal(count('db_row_read.opened'), 0, debug)
  })
})
