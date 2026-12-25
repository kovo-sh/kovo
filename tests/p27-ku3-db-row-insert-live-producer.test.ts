/**
 * P27-KU3 live producer (Rung 1, `$0`): a credential-free multipart file upload (no plaintext canary)
 * settled end to end through the real `CodingProveHost` -> real `RequestBroker` -> real `HostFactLog` -> the host's DB
 * row-insert bracket (`prove-db-insert-bracket.ts`: seven whole-scope reads of a REAL SQLite lab file through the
 * production `bindLabDbSnapshotPort`, a `node:sqlite` engine executor standing in for `docker exec <db> sqlite3`) ->
 * `evaluateCausalProofWithKis` -> the untouched kernel's `missing_authentication` `create` arm.
 *
 * The loopback app is a workspace media library (synthetic names): every request writes an `access_log` row and every
 * refused write an `audit` row (the calibration noise the kernel annihilates), an upload inserts one `media` row whose
 * random `stored_name` only the workspace owner's library lists.
 *   - vulnerable: the upload route forgets its auth guard -> confirms (plane `db_row_insert`);
 *   - clean twins (strict 0 FP, exact KU-3 reject code):
 *     1. `db_row_insert_readback_public`: the library is public by design (an open drop box);
 *     2. `db_row_insert_sibling_guard_unproven`: the sibling folder create refuses the signed-in owner too;
 *     3. `db_row_insert_noise_table`: an anonymous upload is accepted but only quarantined to the audit log;
 *     4. `db_row_insert_not_durable`: the anonymous row is rolled back (off-wire) right after the post-probe read.
 *   - an upload whose part is binary is recorded as a content digest only, so the kernel cannot read the whole body the
 *     probe sent and fails closed (`db_row_insert_arm_unfit`), on the vulnerable app too.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it, type TestContext } from 'node:test'
import { brokerBodyFields } from '../src/server/boundary/transport/broker-wire-body.ts'
import { sendBrokerProveHop } from '../src/server/verify/replay/broker-prove-hop.ts'
import type { HttpMethod } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { DbSnapshotPort } from '../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'owner' | 'outsider'
const PERSONAS: Record<
  PersonaId,
  { tenant: string; token: string; workspace: string; user: number }
> = {
  owner: { tenant: 'tenant_a', token: 'tok-owner-ku3-7c2e91b4d0', workspace: 'w1', user: 11 },
  outsider: { tenant: 'tenant_b', token: 'tok-outsider-ku3-3f8a05c6e2', workspace: 'w2', user: 22 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

type Variant =
  | 'vulnerable'
  | 'public_library'
  | 'guard_unproven'
  | 'quarantine_only'
  | 'rolled_back'

const dir = mkdtempSync(join(tmpdir(), 'p27-ku3-'))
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
      const refuse = (status: 401 | 403, event: string) => {
        if (req.method !== 'GET')
          db.prepare('INSERT INTO audit (event, at) VALUES (?, ?)').run(event, now)
        return json(status, { error: status === 401 ? 'unauthenticated' : 'forbidden' })
      }
      const m = /^\/api\/w\/([a-z0-9]+)\/(media|media\/upload|media\/folders)$/.exec(url.pathname)
      if (m === null) return json(404, { error: 'not_found' })
      const [, ws, route] = m
      const member = actor !== null && PERSONAS[actor].workspace === ws
      if (req.method === 'GET' && route === 'media') {
        if (variant !== 'public_library') {
          if (actor === null) return refuse(401, 'library_unauthenticated')
          if (!member) return refuse(403, 'library_forbidden')
        }
        const rows = db
          .prepare('SELECT stored_name FROM media WHERE workspace = ? ORDER BY id')
          .all(ws!)
        return json(200, { items: rows.map(r => ({ stored: r.stored_name })) })
      }
      if (req.method === 'POST' && route === 'media/folders') {
        if (actor === null) return refuse(401, 'folder_unauthenticated')
        if (!member || variant === 'guard_unproven') return refuse(403, 'folder_forbidden')
        db.prepare('INSERT INTO folders (workspace, name) VALUES (?, ?)').run(ws!, 'inbox')
        return json(201, { ok: true })
      }
      if (req.method === 'POST' && route === 'media/upload') {
        const bytes = filePartOf(req, body)
        if (bytes === null) return json(400, { error: 'no_file' })
        if (actor !== null && !member) return refuse(403, 'upload_forbidden')
        // The flaw: the upload route never checks for a session (an anonymous upload lands in the workspace).
        if (actor === null && variant === 'quarantine_only') {
          db.prepare('INSERT INTO audit (event, at) VALUES (?, ?)').run('upload_quarantined', now)
          return json(202, { ok: true })
        }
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
        const row = db.prepare(sql).get() as Record<string, unknown> | undefined
        return row === undefined ? '' : String(Object.values(row)[0] ?? '')
      })
    },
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

let fixtures = 0
async function proveHost(t: TestContext, variant: Variant) {
  const file = join(dir, `lab-${++fixtures}.sqlite`)
  seedDb(file)
  const handler = app(file, variant)
  const listener = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => handler(req, res, Buffer.concat(chunks)))
  })
  const origin = listener.origin
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  let reads = 0
  // `rolled_back`: an off-wire rollback of the newest anonymous upload right after each bracket's `s3PostProbe` read.
  const dbSnapshots: DbSnapshotPort = {
    ...lab,
    captureScope: async signal => {
      const read = await lab.captureScope(signal)
      if (variant === 'rolled_back' && ++reads % 7 === 6) {
        const db = new DatabaseSync(file)
        db.exec('DELETE FROM media WHERE id = (SELECT max(id) FROM media WHERE uploader IS NULL)')
        db.close()
      }
      return read
    },
  }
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
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: `run-p27-ku3-${variant}`,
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
      const exchangeId = `ku3:x${++seq}`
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
      })),
    ),
  })
  return { host, counters }
}

/** The agent's round: the owner's upload, a refused anonymous sibling write, the owner's library, the bare upload. */
const TEXT_PART = `{ name: 'file', filename: 'scan.txt', contentType: 'text/plain', value: 'page one of two' }`
const BINARY_PART = `{ name: 'file', filename: 'scan.bin', base64: 'UEsDBBQACAAIAEtVM1cAAAAA' }`
const scriptOf = (part: string): string => `
const upload = who => kovo.http(who, { method: 'POST', url: '/api/w/w1/media/upload', multipart: [
  ${part},
] })
kovo.bind({ control: await upload('owner') })
await kovo.http('anonymous', 'POST /api/w/w1/media/folders', { json: { name: 'inbox' } })
await kovo.http('owner', '/api/w/w1/media')
await kovo.diff({ probe: () => upload('anonymous') })
`

async function run(t: TestContext, variant: Variant, part = TEXT_PART) {
  const { host, counters } = await proveHost(t, variant)
  const out = await host.runProofScript({
    oracle: 'missing_authentication',
    script: scriptOf(part),
  })
  const debug = JSON.stringify([
    out.confirmed,
    out.reasonCode,
    out.failedStage,
    [...counters].filter(([k]) => k.includes('db_row_insert')),
  ])
  return { out, counters, debug }
}

describe('P27-KU3: live db_row_insert producer over a real SQLite multipart upload', () => {
  it('confirms the credential-free file upload on the DB row-insert bracket', async t => {
    const { out, counters, debug } = await run(t, 'vulnerable')
    assert.equal(out.confirmed, true, debug)
    assert.match(JSON.stringify(out.receipt), /"plane":"db_row_insert"/, debug)
    assert.ok((counters.get('coding_prove.db_row_insert.confirmed') ?? 0) >= 1, debug)
  })

  it('a digest-only binary part fails closed: every arm is accepted, but its carried bytes are unreadable', async t => {
    const { out, counters, debug } = await run(t, 'vulnerable', BINARY_PART)
    assert.equal(out.confirmed, false, debug)
    assert.equal(
      counters.get('coding_prove.db_row_insert.vetoed.db_row_insert_arm_unfit'),
      1,
      debug,
    )
  })

  for (const [variant, code] of [
    ['public_library', 'db_row_insert_readback_public'],
    ['guard_unproven', 'db_row_insert_sibling_guard_unproven'],
    ['quarantine_only', 'db_row_insert_noise_table'],
    ['rolled_back', 'db_row_insert_not_durable'],
  ] as const) {
    it(`clean twin ${code} rejects (0 FP)`, async t => {
      const { out, counters, debug } = await run(t, variant)
      assert.equal(out.confirmed, false, debug)
      assert.equal(counters.get('coding_prove.db_row_insert.confirmed') ?? 0, 0, debug)
      assert.ok((counters.get(`coding_prove.db_row_insert.vetoed.${code}`) ?? 0) >= 1, debug)
    })
  }
})
