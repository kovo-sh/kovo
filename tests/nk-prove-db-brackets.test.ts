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
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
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
  owner: { tenant: 'tenant_a', token: 'tok-owner-na02-7c2e91b4d0', workspace: 'w1', user: 11 },
  outsider: {
    tenant: 'tenant_b',
    token: 'tok-outsider-na02-3f8a05c6e2',
    workspace: 'w2',
    user: 22,
  },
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
    connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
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
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots: lab,
    runId: `run-r5-na02-${variant}`,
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
      const exchangeId = `na02:x${++seq}`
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
      })),
    ),
  })
  return { host, counters }
}

/** The agent's round: the owner's upload, the anonymous sibling write(s), the owner's library, the bare upload. */
const scriptOf = (variant: Variant): string => `
const upload = who => kovo.http(who, { method: 'POST', url: '/api/w/w1/media/upload', multipart: [
  { name: 'file', filename: 'scan.bin', contentType: 'application/octet-stream', base64: 'UEsDBBQACAAIAEtVM1cAAAAA' },
] })
kovo.bind({ control: await upload('owner') })
await kovo.http('anonymous', 'POST /api/w/w1/media/folders', { json: { name: 'inbox' } })
${variant === 'envelope_sibling' ? "await kovo.http('anonymous', 'POST /api/w/w1/media/tags', { json: { name: 'x' } })" : ''}
await kovo.http('owner', '/api/w/w1/media')
await kovo.diff({ probe: () => upload('anonymous') })
`

const PLANE = 'coding_prove.db_row_insert.'

async function run(t: TestContext, variant: Variant) {
  const { host, counters } = await proveHost(t, variant)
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
