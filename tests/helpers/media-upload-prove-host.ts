/**
 * Loopback workspace media library (synthetic names) behind the real `CodingProveHost` -> `RequestBroker` ->
 * `HostFactLog` -> lab DB snapshot port over a real SQLite file. Every request writes an `access_log` row and every
 * refused write an `audit` row; an accepted upload inserts one `media` row only the owner's library lists.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, type TestContext } from 'node:test'
import { brokerBodyFields } from '../../src/server/boundary/transport/broker-wire-body.ts'
import { sendBrokerProveHop } from '../../src/server/verify/replay/broker-prove-hop.ts'
import type { HttpMethod } from '../../src/domain.ts'
import type { ResolvedPersona } from '../../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../../src/server/runtime/lab/db-plant.ts'
import type { DbSnapshotPort } from '../../src/server/runtime/lab/db-row-snapshot.ts'
import { bindLabDbSnapshotPort } from '../../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../../src/server/runtime/lab/sandbox-rule.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './disposable.ts'
import { printedRows, runFakeSqlite3Cli } from './fake-sqlite3-cli.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'owner' | 'outsider' | 'manager'
const PERSONAS: Record<PersonaId, { token: string; workspace: string; user: number }> = {
  owner: { token: 'tok-owner-ku3-7c2e91b4d0', workspace: 'w1', user: 11 },
  outsider: { token: 'tok-outsider-ku3-3f8a05c6e2', workspace: 'w2', user: 22 },
  manager: { token: 'tok-manager-ku3-5d1b60e9f7', workspace: 'w1', user: 33 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

interface Seat {
  readonly id: PersonaId
  readonly tenant: string
  readonly role: string
}
/** Who the run holds: an outsider of another tenant, or only the owner's tenant (an admin who sees all, and a viewer). */
const ROSTERS = {
  two_tenants: [
    { id: 'owner', tenant: 'tenant_a', role: 'member' },
    { id: 'outsider', tenant: 'tenant_b', role: 'member' },
  ],
  one_tenant: [
    { id: 'owner', tenant: 'tenant_a', role: 'member' },
    { id: 'manager', tenant: 'tenant_a', role: 'admin' },
    { id: 'outsider', tenant: 'tenant_a', role: 'viewer' },
  ],
} as const satisfies Record<string, readonly Seat[]>

/** The run's roster, and how the guarded folder create answers its member. */
export interface MediaUploadSetting {
  readonly roster: keyof typeof ROSTERS
  readonly folderReply: 'created' | 'post_redirect_get'
}

export type MediaUploadVariant =
  | 'vulnerable'
  | 'public_library'
  | 'guard_unproven'
  | 'quarantine_only'
  | 'rolled_back'
  | 'guarded_upload'

/** What an accepted anonymous upload answers: a plain `2xx`, or a `200` whose JSON body reads as an error envelope. */
export type AnonymousUploadReply = 'plain' | 'error_envelope'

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

function app(
  file: string,
  variant: MediaUploadVariant,
  reply: AnonymousUploadReply,
  folderReply: MediaUploadSetting['folderReply'],
) {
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
        if (folderReply === 'created') return json(201, { ok: true })
        res.writeHead(303, { location: `${url.pathname}/${randomBytes(4).readUInt32BE()}` })
        res.end()
        return
      }
      if (req.method === 'POST' && route === 'media/upload') {
        const bytes = filePartOf(req, body)
        if (bytes === null) return json(400, { error: 'no_file' })
        if (actor !== null && !member) return refuse(403, 'upload_forbidden')
        if (actor === null && variant === 'guarded_upload')
          return refuse(401, 'upload_unauthenticated')
        const accepted = (status: number) =>
          actor === null && reply === 'error_envelope'
            ? json(200, { error: 'preview_unavailable' })
            : json(status, { ok: true })
        // The flaw: the upload route never checks for a session (an anonymous upload lands in the workspace).
        if (actor === null && variant === 'quarantine_only') {
          db.prepare('INSERT INTO audit (event, at) VALUES (?, ?)').run('upload_quarantined', now)
          return accepted(202)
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
        return accepted(201)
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
      return runFakeSqlite3Cli(argv, dir, printedRows)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

function persona({ id, tenant, role }: Seat, origin: string): ResolvedPersona {
  const p = PERSONAS[id]
  return {
    id: `persona-${id}`,
    handle: id,
    roleLabel: `${role}:${tenant}`,
    tenantRef: tenant,
    originAllowlist: [origin],
    authKind: 'header',
    headerName: 'X-Session',
    secret: p.token,
    canaryMarkers: [],
    session: { headerType: 'header', value: p.token, adapterUsed: 'static' },
  } as ResolvedPersona
}

/** The signed-in persona of a request (`null`: anonymous) and whether it is a member of workspace `w1`. */
export function senderOf(req: IncomingMessage) {
  const session = String(req.headers['x-session'] ?? '')
  const actor = IDS.find(id => PERSONAS[id].token === session) ?? null
  return { actor, isMember: actor !== null && PERSONAS[actor].workspace === 'w1' }
}

let fixtures = 0
/** A fresh lab database file. */
export const newLabFile = (): string => join(dir, `lab-${++fixtures}.sqlite`)

/** The real prove host over the loopback media library and its real SQLite lab file. */
export async function mediaUploadProveHost(
  t: TestContext,
  variant: MediaUploadVariant,
  reply: AnonymousUploadReply = 'plain',
  setting: MediaUploadSetting = { roster: 'two_tenants', folderReply: 'created' },
  snapshots?: SnapshotPortOf,
) {
  const seats: readonly Seat[] = ROSTERS[setting.roster]
  const file = newLabFile()
  seedDb(file)
  const handler = app(file, variant, reply, setting.folderReply)
  const lab = { file, handler, seats, isRolledBack: variant === 'rolled_back' }
  return loopbackProveHost(t, lab, snapshots)
}

/** The run's kernel snapshot port, for a test that reads the sealed capsules back (default: none bound). */
export type SnapshotPortOf = (
  origin: string,
  seats: readonly Seat[],
) => CodingProveHostOptions['kernelSnapshots']

/** A loopback app over one SQLite lab file. */
export interface LoopbackApp {
  readonly file: string
  readonly handler: (req: IncomingMessage, res: ServerResponse, body: Buffer) => void
  readonly seats: readonly Seat[]
  readonly isRolledBack: boolean
}
export const TWO_TENANTS: readonly Seat[] = ROSTERS.two_tenants

/** The real prove host over any loopback app and its real SQLite lab file. */
export async function loopbackProveHost(
  t: TestContext,
  { file, handler, seats, isRolledBack }: LoopbackApp,
  snapshots?: SnapshotPortOf,
) {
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
      if (isRolledBack && ++reads % 7 === 6) {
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
    personas: new Map(seats.map(seat => [seat.id, persona(seat, origin)])),
    secrets: seats.map(({ id }) => ({
      value: PERSONAS[id].token,
      placeholder: `[redacted:${id}]`,
    })),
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
    ...(snapshots === undefined ? {} : { kernelSnapshots: snapshots(origin, seats) }),
    runId: `run-p27-ku3-${fixtures}`,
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
      seats.map(({ id, tenant, role }) => ({
        ...{ id, tenant, role },
        authenticated: true,
        routingHeaders: {},
      })),
    ),
  })
  return { host, counters, factLog }
}
