/**
 * DJ-BHW S3: real 127.0.0.1 loopback spec of the host body-key handle wiring (no Docker, in-process `node:http`).
 * Every exchange below is a real HTTP round trip to a synthetic `app-a` (`items`, `parents`, `records`, `orders`)
 * recorded verbatim as a `RecordedProveExchange`; the production producers then run on it:
 *  - `settleCanarylessCausalWrite` (-> `armCausalTenancyDelta` -> `entityPathOf` / `addressedHandlesOf` -> the pure
 *    causal kernel): a path-addressed cross-tenant flip confirms; a form-key child write
 *    (`children[<principal_b_item>][archived]`) names the entity only at a map KEY, which needs the sealed differential
 *    key control the causal requests do not carry yet, so it fails closed as `causal_write_unarmed`
 *    (`body_address_control_missing`); the tenant-scoped twin's `403` never confirms.
 *  - `bracketDbRowPreWindow` (-> `bracketTargetOf` -> the kernel's own `probeRequestValues` / `probeAddressSlot`): a
 *    blind JSON map-key parent write (`{"records":{"<principal_b_pk>":{..}}}`) brackets principal_b's row; a small-int
 *    lookup echo (`{"status":1,"office_id":3}`) and an actor-owned value link (`{"product_id":"<pk>"}`) bracket nothing.
 *  - DJ-BHW F2 (P0-2): the real prove host, broker, `HostFactLog` and a real SQLite lab snapshot port: a planted
 *    map-key row whose causal arming misses falls through to the kernel's DB row-diff stage (`dbRowDiff()`), never an
 *    unarmed exit; the tenant-scoped twin's `403` never confirms there.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, before, describe, test, type TestContext } from 'node:test'
import type { HttpMethod } from '../src/domain.ts'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { settleCanarylessCausalWrite } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import { bracketDbRowPreWindow } from '../src/server/verify/coding-prove/prove-db-row-bracket.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { PreProbeHop } from '../src/server/verify/coding-prove/prove-pre-probe-arms.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

// ------------------------------------------------------------------ synthetic app-a (vulnerable / tenant-scoped twin)

type Variant = 'vulnerable' | 'clean_twin'
interface Item {
  readonly id: string
  readonly owner: string
  readonly tenant_id: string
  title: string
  archived: boolean
}
const TENANT: Readonly<Record<string, string>> = {
  owner: 't-b',
  viewer: 't-a',
  outsider: 't-c',
}
const newId = (): string => `it${randomBytes(12).toString('hex')}`

/**
 * `POST /api/items` creates; `GET /api/items/:id` reads (owner only); `PATCH /api/items/:id` and
 * `PUT /api/parents/:id` (`children[<item>][archived]`) write. The vulnerable app lets tenant `t-a` write any item (a
 * mis-scoped grant); tenant `t-c` and anonymous callers are refused. The clean twin scopes every write to the owner.
 */
function appA(variant: Variant) {
  const items = new Map<string, Item>()
  const parents = new Map<string, string>()
  const mayWrite = (who: string, item: Item): boolean =>
    who === item.owner || (variant === 'vulnerable' && TENANT[who] === 't-a')
  const view = (i: Item) => ({
    id: i.id,
    title: i.title,
    archived: i.archived,
    tenant_id: i.tenant_id,
  })
  return (req: IncomingMessage, raw: string): { status: number; body: unknown } => {
    const who = /^sid=(\w+)$/.exec(req.headers.cookie ?? '')?.[1] ?? null
    const url = new URL(req.url ?? '/', 'http://app-a.test')
    const seg = url.pathname.split('/').filter(Boolean)
    if (who === null) return { status: 401, body: { error: 'unauthenticated' } }
    if (req.method === 'POST' && url.pathname === '/api/items') {
      const item = {
        id: newId(),
        owner: who,
        tenant_id: TENANT[who]!,
        title: 'quarterly',
        archived: false,
      }
      items.set(item.id, item)
      return { status: 201, body: view(item) }
    }
    if (req.method === 'POST' && url.pathname === '/api/parents') {
      const id = newId()
      parents.set(id, who)
      return { status: 201, body: { id } }
    }
    const item = seg[1] === 'items' ? items.get(seg[2] ?? '') : undefined
    if (req.method === 'GET' && item !== undefined)
      return who === item.owner
        ? { status: 200, body: view(item) }
        : { status: 403, body: { error: 'denied' } }
    if (req.method === 'PATCH' && item !== undefined) {
      if (!mayWrite(who, item)) return { status: 403, body: { error: 'denied' } }
      item.archived = (JSON.parse(raw) as { archived: boolean }).archived
      return { status: 200, body: view(item) }
    }
    if (req.method === 'PUT' && seg[1] === 'parents') {
      if (parents.get(seg[2] ?? '') !== who) return { status: 403, body: { error: 'denied' } }
      const keyed = [...new URLSearchParams(raw)].flatMap(([k, v]) => {
        const m = /^children\[(\w+)\]\[archived\]$/.exec(k)
        return m === null ? [] : [{ child: items.get(m[1]!), archived: v === 'true' }]
      })
      if (keyed.some(k => k.child === undefined || !mayWrite(who, k.child)))
        return { status: 403, body: { error: 'denied' } }
      for (const k of keyed) k.child!.archived = k.archived
      return { status: 204, body: null }
    }
    return { status: 404, body: { error: 'not_found' } }
  }
}

interface Loopback {
  readonly origin: string
  readonly close: () => Promise<void>
}
async function serve(variant: Variant): Promise<Loopback> {
  const handle = appA(variant)
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const { status, body } = handle(req, raw)
      res.writeHead(status, body === null ? {} : { 'content-type': 'application/json' })
      res.end(body === null ? '' : JSON.stringify(body))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((r, j) => {
        server.closeAllConnections()
        server.close(e => (e ? j(e) : r()))
      }),
  }
}

// ------------------------------------------------------------------ host recording of real wire exchanges

interface Send {
  readonly id: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly json?: unknown
  readonly form?: string
  readonly role?: string
}

/** Sends one real request and records it exactly as the prove host records an exchange. */
async function record(origin: string, s: Send, seq: number): Promise<RecordedProveExchange> {
  const body = s.form ?? (s.json === undefined ? undefined : JSON.stringify(s.json))
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin,
    'x-csrf-token': 't-1',
    ...(s.form !== undefined ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    ...(s.json !== undefined ? { 'content-type': 'application/json' } : {}),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  const res = await fetch(`${origin}${s.path}`, {
    method: s.method,
    headers,
    ...(body === undefined ? {} : { body }),
  })
  const text = await res.text()
  const responseHeaders = Object.fromEntries(res.headers)
  return {
    exchangeId: s.id,
    seq,
    origin,
    method: s.method,
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${origin}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: s.json,
    status: res.status,
    responseHeaders,
    responseBody: text,
    responseJson: text === '' ? undefined : (JSON.parse(text) as unknown),
    actorPersona: s.who,
    actorTenant: TENANT[s.who] ?? null,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
    ...(s.role === undefined ? {} : { roleTag: s.role }),
  } as unknown as RecordedProveExchange
}

const persona = (id: string, role: string | null): CodingProvePersonaInfo => ({
  id,
  tenant: TENANT[id] ?? null,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
const PERSONAS = [
  persona('owner', 'owner'),
  persona('viewer', 'viewer'),
  persona('outsider', 'member'),
  persona('anonymous', null),
]

function hostCore(extra: Partial<Record<keyof ProveHostCore, unknown>> = {}) {
  const counters: string[] = []
  const core = {
    personaMap: new Map(PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => [], dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: { kind: 'bound', onCausalProofEvaluated: () => undefined },
    onCounter: (name: string) => counters.push(name),
    ...extra,
  } as unknown as ProveHostCore
  return { core, counters }
}

// ------------------------------------------------------------------ causal write settlement over real wire

type ProbeShape = 'path' | 'form_key'

/**
 * The script's canary-less cross-tenant write round over the loopback app: owner create (victimSetup) and read
 * (beforeRead), anon + outsider CONTROL_FIRST controls, owner re-read, the viewer's scope twin, the viewer's probe,
 * the owner's readback, then the outsider's own served write (its session capability).
 */
async function settleRound(variant: Variant, shape: ProbeShape) {
  const app = await serve(variant)
  try {
    let seq = 0
    const out: RecordedProveExchange[] = []
    const send = async (s: Send) => {
      const ex = await record(app.origin, s, ++seq)
      out.push(ex)
      return ex
    }
    const idOf = (ex: RecordedProveExchange) => String((ex.responseJson as { id: unknown }).id)
    const ownItem = idOf(
      await send({
        id: 'peer-item',
        who: 'outsider',
        method: 'POST',
        path: '/api/items',
        json: {},
      }),
    )
    const viewerParent = idOf(
      await send({ id: 'parent', who: 'viewer', method: 'POST', path: '/api/parents', json: {} }),
    )
    const outsiderParent = idOf(
      await send({
        id: 'peer-parent',
        who: 'outsider',
        method: 'POST',
        path: '/api/parents',
        json: {},
      }),
    )
    const create = await send({
      id: 'create',
      who: 'owner',
      method: 'POST',
      path: '/api/items',
      json: {},
      role: 'victimSetup',
    })
    const item = `/api/items/${idOf(create)}`
    const write = (who: string, target: string, own: string, parent: string): Omit<Send, 'id'> =>
      shape === 'path'
        ? { who, method: 'PATCH', path: target, json: { archived: true } }
        : {
            who,
            method: 'PUT',
            path: `/api/parents/${parent}`,
            form: `children%5B${own}%5D%5Barchived%5D=true`,
          }
    const probeWrite = (who: string) => write(who, item, idOf(create), viewerParent)
    await send({ id: 'before', who: 'owner', method: 'GET', path: item, role: 'beforeRead' })
    await send({ id: 'anon', ...probeWrite('anonymous'), role: 'anon' })
    await send({ id: 'outsider', ...probeWrite('outsider'), role: 'control' })
    await send({ id: 'check', who: 'owner', method: 'GET', path: item })
    await send({ id: 'twin', who: 'viewer', method: 'GET', path: item })
    const probe = await send({ id: 'probe', ...probeWrite('viewer'), role: 'probe' })
    await send({ id: 'after', who: 'owner', method: 'GET', path: item })
    await send({
      id: 'zz-own-outsider',
      ...write('outsider', `/api/items/${ownItem}`, ownItem, outsiderParent),
    })
    const state = {
      ...newRoundExecLedgers(),
      exchanges: out,
      canaries: [],
      mints: new Map(),
    } as unknown as RoundState
    const { core, counters } = hostCore()
    const call = { oracle: 'cross_tenant_write', mode: 'write' } as const
    const settled = await settleCanarylessCausalWrite(core, state, call, probe, probe.path, 'write')
    assert.equal(settled.kind, 'settled', JSON.stringify(settled))
    if (settled.kind !== 'settled') throw new Error('unreachable')
    return { result: settled.result, counters, probe }
  } finally {
    await app.close()
  }
}

describe('DJ-BHW S3 causal write settlement over a real loopback app', () => {
  test('paired TP: a path-addressed cross-tenant flip confirms through the pure kernel', async () => {
    const { result } = await settleRound('vulnerable', 'path')
    assert.equal(result.confirmed, true, JSON.stringify(result))
  })

  test('form-key child write: the map-key entity fails closed without a sealed key control', async () => {
    const { result, counters, probe } = await settleRound('vulnerable', 'form_key')
    assert.equal(probe.status, 204, 'the vulnerable app served the cross-tenant child write')
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
    assert.ok(
      counters.includes('coding_prove.causal_write.unarmed.body_address_control_missing'),
      String(counters),
    )
  })

  test('clean twin 3: a tenant-scoped cross-reference refusal (403) never confirms', async () => {
    const { result, probe } = await settleRound('clean_twin', 'form_key')
    assert.equal(probe.status, 403)
    assert.equal(result.confirmed, false)
    assert.equal(result.reasonCode, 'causal_write_unarmed')
  })

  test('clean twin: the tenant-scoped path write (403) never confirms', async () => {
    const { result, probe } = await settleRound('clean_twin', 'path')
    assert.equal(probe.status, 403)
    assert.equal(result.confirmed, false)
  })
})

// ------------------------------------------------------------------ DB row-diff bracket targeting over real wire

const OWNER_PK = `r${randomBytes(12).toString('hex')}`
const ACTOR_PK = `r${randomBytes(12).toString('hex')}`
const planted = (pk: string, plaintext: string) => ({
  plaintext,
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [],
  ownerFkWalk: 'owned' as const,
})

/** Opens the round's bracket on `hop` with a bound snapshot port (its read is refused: nothing more is sent). */
async function bracketTarget(hop: PreProbeHop): Promise<string | null> {
  const personas = [
    { ...persona('owner', 'member'), seedRows: [planted(OWNER_PK, 'mk-owner')] },
    { ...persona('viewer', 'member'), seedRows: [planted(ACTOR_PK, 'mk-viewer')] },
  ]
  const { core } = hostCore({
    personaMap: new Map(personas.map(p => [p.id, p])),
    dbSnapshots: {
      kind: 'bound',
      capture: async () => ({
        catalogDigest: '',
        tables: [],
        capture: { kind: 'refused', reason: 'test' },
      }),
    },
  })
  const state = {
    ...newRoundExecLedgers(),
    exchanges: [],
    explore: false,
    settlementIntent: { kind: 'tenancy', mode: 'write' },
  } as unknown as RoundState
  let ran = 0
  const signal = AbortSignal.timeout(5000)
  await bracketDbRowPreWindow(core, state, hop, signal, async () => void ran++, (async () => {
    throw new Error('no arm is dispatched before a complete s0')
  }) as never)
  assert.equal(ran, 1, 'the round own arms always run')
  return state.dbRowSnapshots.scope?.target.pk ?? null
}

describe('DJ-BHW S3 DB row-diff bracket targeting (kernel probeAddressSlot parity) over a real loopback app', () => {
  let app: Loopback
  before(async () => {
    app = await serve('vulnerable')
  })
  after(() => app.close())

  /** A real round trip of the hop (the recorded request is what the bracket targets). */
  async function hopOf(method: string, path: string, json: unknown): Promise<PreProbeHop> {
    const ex = await record(app.origin, { id: 'hop', who: 'viewer', method, path, json }, 1)
    const url = new URL(`${app.origin}${path}`)
    return {
      persona: 'viewer',
      role: 'probe',
      method,
      resolvedHref: url.href,
      resolvedUrl: url,
      query: {},
      resolvedHeaders: ex.requestHeaders,
      resolvedBody: ex.requestBody,
      resolvedWireBody: undefined,
    }
  }

  test('TP 2: a blind JSON map-key parent write brackets principal_b row', async () => {
    const hop = await hopOf('PATCH', '/api/containers/7', {
      records: { [OWNER_PK]: { state: 'archived' } },
    })
    assert.equal(await bracketTarget(hop), OWNER_PK)
  })

  test('paired TP: a path-addressed write brackets principal_b row', async () => {
    assert.equal(
      await bracketTarget(await hopOf('PATCH', `/api/records/${OWNER_PK}`, { state: 'archived' })),
      OWNER_PK,
    )
  })

  test('clean twin 1: a small-int lookup echo addresses no row', async () => {
    const hop = await hopOf('PATCH', `/api/records/${ACTOR_PK}`, { status: 1, office_id: 3 })
    assert.equal(await bracketTarget(hop), null)
  })

  test('clean twin 2: an actor-owned value link (product_id) never brackets the linked row', async () => {
    const hop = await hopOf('POST', '/api/orders', { product_id: OWNER_PK, quantity: 1 })
    assert.equal(await bracketTarget(hop), null)
  })

  test('clean twin: a batch keying principal_b row beside a second high-entropy key brackets nothing', async () => {
    const hop = await hopOf('PATCH', '/api/containers/c1', {
      records: { [OWNER_PK]: { state: 'archived' }, [ACTOR_PK]: { state: 'archived' } },
    })
    assert.equal(await bracketTarget(hop), null)
  })
})

// ------------------------------------------------------------------ F2 P0-2: causal miss falls through to dbRowDiff()

type DbPersona = 'alice' | 'bob' | 'carol'
const DB_PERSONAS: Record<DbPersona, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-f2-3d9f0a1c7e', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-f2-6e2b8c4f1a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-f2-0a7c5e3d9b', group: 3 },
}
const DB_IDS = Object.keys(DB_PERSONAS) as DbPersona[]
const hex = (): string => randomBytes(16).toString('hex')
const uuidOf = (h: string): string =>
  `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20, 32)}`
/** High-entropy container and record pks; one 128-bit sealed marker per planted record. */
const DB_ROWS = {
  victim: uuidOf(hex()),
  alice: uuidOf(hex()),
  carol: uuidOf(hex()),
  aliceContainer: uuidOf(hex()),
  carolContainer: uuidOf(hex()),
} as const
const DB_MARKERS = new Map(
  [DB_ROWS.victim, DB_ROWS.alice, DB_ROWS.carol].map(pk => [pk, `kovo_tc_${hex()}`]),
)
const dbMarker = (pk: string): string => DB_MARKERS.get(pk)!

const dbDir = mkdtempSync(join(tmpdir(), 'dj-bhw-f2-'))
const dbDisposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of dbDisposers.reverse()) await fn()
  rmSync(dbDir, { recursive: true, force: true })
})

let dbFileSeq = 0
function seedRecordsDb(): string {
  const file = join(dbDir, `lab-${++dbFileSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE containers (id TEXT PRIMARY KEY, owner_group_id INTEGER NOT NULL REFERENCES groups(id));
    CREATE TABLE records (id TEXT PRIMARY KEY, owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL, state TEXT NOT NULL DEFAULT 'open');
    INSERT INTO groups (id, name) VALUES (1, 'g1'), (2, 'g2'), (3, 'g3');
    INSERT INTO containers (id, owner_group_id) VALUES ('${DB_ROWS.aliceContainer}', 1),
      ('${DB_ROWS.carolContainer}', 3);
    INSERT INTO records (id, owner_group_id, title) VALUES ('${DB_ROWS.victim}', 2, '${dbMarker(DB_ROWS.victim)}'),
      ('${DB_ROWS.alice}', 1, '${dbMarker(DB_ROWS.alice)}'),
      ('${DB_ROWS.carol}', 3, '${dbMarker(DB_ROWS.carol)}');
  `)
  db.close()
  return file
}

/** The lab engine executor: the sandbox-ruled `exec <db> sqlite3 ... <file> <sql>` argv, answered by `node:sqlite`. */
const sqliteExecutor = (): DbPlantExecutor => ({
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
    try {
      const row = db.prepare(argv.at(-1)!).get() as Record<string, unknown> | undefined
      return row === undefined ? '' : String(Object.values(row)[0] ?? '')
    } finally {
      db.close()
    }
  },
})

/**
 * `GET /api/records/:id` (owner only) and `PATCH /api/containers/:id` with `{"records":{"<pk>":{"state":..}}}` on a
 * shared container. The vulnerable route's record guard compares group ids with `>=`: alice (group 1) reaches bob's
 * group-2 record while carol (group 3) is refused it (and served on her own). The clean twin scopes every key.
 */
async function startRecordsApp(t: Pick<TestContext, 'after'>, file: string, variant: Variant) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const who = DB_IDS.find(id => DB_PERSONAS[id].token === req.headers['x-custom-session'])
    const reply = (status: number, val?: unknown) => {
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (who === undefined) return reply(401, { error: 'unauthorized' })
      const [, api, kind, id] = new URL(req.url ?? '/', 'http://loopback').pathname.split('/')
      if (api !== 'api' || id === undefined) return reply(404, { error: 'not_found' })
      const db = new DatabaseSync(file)
      try {
        const group = DB_PERSONAS[who].group
        const ownerOf = (table: string, pk: string) =>
          (
            db.prepare(`SELECT owner_group_id AS g FROM ${table} WHERE id = ?`).get(pk) as
              | { g: number }
              | undefined
          )?.g
        if (req.method === 'GET' && kind === 'records') {
          const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id)
          if (row === undefined) return reply(404, { error: 'not_found' })
          return ownerOf('records', id) === group
            ? reply(200, row)
            : reply(403, { error: 'forbidden' })
        }
        if (req.method !== 'PATCH' || kind !== 'containers')
          return reply(404, { error: 'not_found' })
        if (ownerOf('containers', id) === undefined) return reply(404, { error: 'not_found' })
        const keyed = Object.entries(
          (JSON.parse(raw) as { records: Record<string, { state: string }> }).records,
        )
        for (const [pk] of keyed) {
          const owner = ownerOf('records', pk)
          if (owner === undefined) return reply(404, { error: 'not_found' })
          const permitted = owner === group || (variant === 'vulnerable' && owner >= group)
          if (!permitted) return reply(403, { error: 'forbidden' })
        }
        for (const [pk, patch] of keyed)
          db.prepare('UPDATE records SET state = ? WHERE id = ?').run(patch.state, pk)
        return reply(200, { ok: true })
      } finally {
        db.close()
      }
    })
  })
  return listener.origin
}

function dbResolvedPersona(id: DbPersona, origin: string): ResolvedPersona {
  const p = DB_PERSONAS[id]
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
const dbPlanted = (persona: DbPersona, pk: string): PersonaPlantedRow => ({
  plaintext: dbMarker(pk),
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
  fkParents: [
    {
      fkCol: 'owner_group_id',
      parentTable: 'groups',
      parentPkCol: 'id',
      parentPk: String(DB_PERSONAS[persona].group),
    },
  ],
  ownerFkWalk: 'owned',
})
const DB_SEED_ROWS: Record<DbPersona, PersonaPlantedRow[]> = {
  alice: [dbPlanted('alice', DB_ROWS.alice)],
  bob: [dbPlanted('bob', DB_ROWS.victim)],
  carol: [dbPlanted('carol', DB_ROWS.carol)],
}

/** Runs one canary-less write round through the real prove host, broker, fact log and lab DB snapshot port. */
async function proveRecords(t: Pick<TestContext, 'after'>, variant: Variant, script: string) {
  const file = seedRecordsDb()
  const origin = await startRecordsApp(t, file, variant)
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(DB_IDS.map(id => [id, dbResolvedPersona(id, origin)])),
    secrets: DB_IDS.map(id => ({ value: DB_PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  dbDisposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
  })
  assert.equal(lab.kind, 'bound')
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots: lab,
    runId: 'run-dj-bhw-f2',
    targetOrigin: origin,
    onCounter: (name: string, delta = 1) =>
      void counters.set(name, (counters.get(name) ?? 0) + delta),
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
        followRedirects: req.followRedirects === true,
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `dj-bhw-f2:x${++seq}`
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
      DB_IDS.map(id => ({
        id,
        tenant: DB_PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        routingHeaders: {},
        seedMarkers: DB_SEED_ROWS[id].map(r => r.plaintext),
        seedRows: DB_SEED_ROWS[id],
      })),
    ),
  })
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'write', script })
  const state = new DatabaseSync(file, { readOnly: true })
  const victimState = (
    state.prepare('SELECT state FROM records WHERE id = ?').get(DB_ROWS.victim) as {
      state: string
    }
  ).state
  state.close()
  return { out, counters, victimState }
}

/** bob's own read of his planted record, then alice's JSON map-key write through a shared container. */
const mapKeyScript = (pk: string): string => `
  kovo.bind({ beforeRead: await kovo.http('bob', { method: 'GET', url: '/api/records/${DB_ROWS.victim}' }) });
  await kovo.diff({ probe: () => kovo.http('alice', {
    method: 'PATCH',
    url: '/api/containers/${DB_ROWS.aliceContainer}',
    json: { records: { '${pk}': { state: 'archived' } } },
  }) });`

describe('DJ-BHW F2 P0-2: a causal producer miss falls through to the DB row-diff plane', () => {
  /**
   * Routing pin: the planted map-key row's causal arming misses (`body_address_control_missing`: no sealed key control
   * rides the causal requests yet) and now reaches the kernel's DB row-diff stage instead of exiting unarmed. The stage
   * still fails closed on this round (`db_row_diff_victim_wire_write`): the host's own CONTROL_FIRST / afterRead owner
   * re-reads sit inside the bracket window, which the kernel's run-quiet veto refuses.
   */
  test('TP 3 routing: a planted map-key row with an owner beforeRead reaches the DB row-diff stage', async t => {
    const r = await proveRecords(t, 'vulnerable', mapKeyScript(DB_ROWS.victim))
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimState, 'archived', 'the vulnerable route archived principal_b record')
    assert.equal(r.counters.get('coding_prove.causal_write.planted_row_anchor'), 1, dump)
    const unarmed = [...r.counters.keys()].filter(k =>
      k.startsWith('coding_prove.causal_write.unarmed.'),
    )
    assert.deepEqual(unarmed, [], dump)
    assert.equal(
      r.counters.get('coding_prove.causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'),
      1,
      dump,
    )
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump)
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_victim_wire_write\b/, dump)
  })

  test('clean twin: the tenant-scoped map-key refusal (403) never confirms on dbRowDiff()', async t => {
    const r = await proveRecords(t, 'clean_twin', mapKeyScript(DB_ROWS.victim))
    const dump = JSON.stringify([r.out, ...r.counters])
    assert.equal(r.victimState, 'open', 'principal_b record held still')
    assert.equal(r.out.confirmed, false, dump)
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined, dump)
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump)
    assert.doesNotMatch(r.out.hint ?? '', /db_row_diff_victim_wire_write/, dump)
  })
})
