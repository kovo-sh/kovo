/**
 * Ceiling-unlock S4 (<3s, `$0`, Rung 1, unmocked): two host producer gaps that ended a true cross-tenant write in
 * `causal_write_unarmed`. The real prove host (real `RequestBroker` persona injection, real `HostFactLog`, untouched
 * `createKernel()`) drives real 127.0.0.1 apps.
 *  - W1 (real SQLite lab file behind `bindLabDbSnapshotPort`): an outsider's first write is refused with a clean `4xx`,
 *    and a later write is bound as the probe. The refused write's DB bracket is replaced by one around the later write,
 *    whose anonymous / third-tenant controls are sent again under the new bracket's generation (the retry below keeps
 *    the method and URL, so the same demand key would adopt the old, out-of-window controls). A bracket whose write was
 *    served (`2xx`), redirected (`3xx`) or moved the row while refusing (an audited `403`) is never replaced.
 *  - W2 (no lab DB): the owner's create is bound as `victimSetup` and no owner read is scripted. The host reads the
 *    owner's baseline at the probe's own URL, else at the create's same-origin `Location`, and nowhere else: a
 *    cross-origin `Location` is never followed.
 * Every vulnerable round confirms; every clean twin rejects at its own named reason (0 FP).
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
import {
  responseHeaderCustodyOf,
  responseWireRequestAttestationOf,
} from '../src/server/boundary/transport/broker-response-custody.ts'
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
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-5b1e8c3a90', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-2f7d4a6c18', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-9c0e5b2d73', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

type Reply = (status: number, body?: unknown, headers?: Record<string, string>) => void
interface Hop {
  readonly who: PersonaId | undefined
  readonly method: string
  /** Path and query, as sent. */
  readonly path: string
  readonly body: Record<string, unknown>
}

/** A loopback app answering decoded JSON hops; `hits` lists every request line as `<persona> <method> <path>`. */
async function serve(t: Pick<TestContext, 'after'>, handle: (hop: Hop, reply: Reply) => void) {
  const hits: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const who = IDS.find(id => PERSONAS[id].token === req.headers['x-custom-session'])
      const path = req.url ?? '/'
      const method = req.method ?? 'GET'
      hits.push(`${who ?? 'anonymous'} ${method} ${path}`)
      const reply: Reply = (status, body, headers = {}) => {
        const json = body === undefined ? {} : { 'content-type': 'application/json' }
        res.writeHead(status, { ...json, ...headers })
        res.end(body === undefined ? undefined : JSON.stringify(body))
      }
      if (who === undefined) return reply(401, { error: 'unauthorized' })
      handle({ who, method, path, body: raw === '' ? {} : JSON.parse(raw) }, reply)
    })
  })
  return { origin: listener.origin, hits }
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

interface Round {
  readonly origin: string
  readonly script: string
  readonly dbSnapshots: ProveDbSnapshotPort
  readonly seedRows: Readonly<Record<PersonaId, readonly PersonaPlantedRow[]>>
}

/** One canary-less `write` proof through the real prove host, broker and fact log. */
async function prove(t: Pick<TestContext, 'after'>, r: Round) {
  const { origin } = r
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
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [id]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots: r.dbSnapshots,
    runId: 'run-ceil-s4',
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
      const exchangeId = `ceil-s4:x${++seq}`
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
        ...responseHeaderCustodyOf(ex),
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
        seedMarkers: r.seedRows[id].map(row => row.plaintext),
        seedRows: [...r.seedRows[id]],
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: r.script,
  })
  const count = (name: string): number => counters.get(`coding_prove.${name}`) ?? 0
  return { out, count, dump: JSON.stringify([out, [...counters]]) }
}

type Proof = Awaited<ReturnType<typeof prove>>

function assertRejected(r: Proof, reasonCode: string, reason: RegExp): void {
  assert.equal(r.out.confirmed, false, r.dump)
  assert.equal(r.out.reasonCode, reasonCode, r.dump)
  assert.match(r.out.hint ?? '', reason, r.dump)
}

// ------------------------------------------------------------------------------ W1: a refused write's bracket yields

const ROWS = {
  victim: '7a4c1e9b-3d52-4f86-a1b7-0c9d8e7f6a5b',
  alice: '8b5d2fac-4e63-4a97-b2c8-1dae9f807b6c',
  carol: '9c6e30bd-5f74-4ba8-83d9-2ebfa0918c7d',
} as const
const marker = (pk: string): string => `kovo_tc_${pk.replaceAll('-', '')}`

const dir = mkdtempSync(join(tmpdir(), 'ceil-s4-'))
after(() => rmSync(dir, { recursive: true, force: true }))

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100,
      attempts INTEGER NOT NULL DEFAULT 0
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}');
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
      return printedRows(db, argv.at(-1)!)
    } finally {
      db.close()
    }
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
})

const plantedRow = (persona: PersonaId, pk: string): PersonaPlantedRow => ({
  plaintext: marker(pk),
  table: 'records',
  pkCol: 'id',
  markerCol: 'title',
  pk,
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

/**
 * `PATCH /api/records/:id` with `{ status }`. The vulnerable guard compares group ids with `>=` (alice, group 1, reaches
 * bob's group-2 row; carol, group 3, is refused it). A body without a numeric `status` is refused `422` after the guard.
 *   - `clean`: the guard is the owner group's (`403`);
 *   - `noop_200`: a caller outside the group is answered `200`, and nothing is written;
 *   - `audited_422`: vulnerable, but the `422` refusal itself bumps the row's `attempts`;
 *   - `redirect_first`: vulnerable, but a body without `status` is answered `303`.
 */
type RecordsTwin = 'vulnerable' | 'clean' | 'noop_200' | 'audited_422' | 'redirect_first'

async function proveRecords(t: Pick<TestContext, 'after'>, twin: RecordsTwin, script: string) {
  const file = seedDb()
  const app = await serve(t, ({ who, method, path, body }, reply) => {
    const id = /^\/api\/records\/([\w-]+)$/.exec(path)?.[1]
    if (id === undefined) return reply(404, { error: 'not_found' })
    const db = new DatabaseSync(file)
    try {
      const row = db.prepare('SELECT owner_group_id AS g FROM records WHERE id = ?').get(id) as
        | { g: number }
        | undefined
      if (row === undefined) return reply(404, { error: 'not_found' })
      const group = PERSONAS[who!].group
      const scoped = twin === 'clean' || twin === 'noop_200'
      const permitted = row.g === group || (!scoped && row.g >= group)
      if (method === 'GET') return row.g === group ? reply(200, { id }) : reply(403, {})
      if (method !== 'PATCH') return reply(405, { error: 'method_not_allowed' })
      if (!permitted)
        return twin === 'noop_200' ? reply(200, { ok: true }) : reply(403, { error: 'forbidden' })
      if (typeof body.status !== 'number') {
        if (twin === 'audited_422')
          db.prepare('UPDATE records SET attempts = attempts + 1 WHERE id = ?').run(id)
        return twin === 'redirect_first'
          ? reply(303, undefined, { location: `/api/records/${id}` })
          : reply(422, { error: 'status_required' })
      }
      db.prepare('UPDATE records SET status = ? WHERE id = ?').run(body.status, id)
      return reply(200, { ok: true })
    } finally {
      db.close()
    }
  })
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.ok(lab.kind === 'bound')
  // Each proof round (alice's read of her own row opens it) starts on the seeded rows: reset off the wire, before `s0`.
  let resetRounds = 1
  const dbSnapshots: ProveDbSnapshotPort = {
    ...lab,
    capture: async (targets, ownership, signal) => {
      const rounds = app.hits.filter(h => h === `alice GET /api/records/${ROWS.alice}`).length
      if (rounds > resetRounds) {
        resetRounds = rounds
        const db = new DatabaseSync(file)
        db.exec('UPDATE records SET status = 100, attempts = 0')
        db.close()
      }
      return lab.capture(targets, ownership, signal)
    },
  }
  const seedRows = {
    alice: [plantedRow('alice', ROWS.alice)],
    bob: [plantedRow('bob', ROWS.victim)],
    carol: [plantedRow('carol', ROWS.carol)],
  }
  return { ...(await prove(t, { origin: app.origin, script, dbSnapshots, seedRows })), app }
}

const patch = (json: string): string =>
  `kovo.user('alice').fetch('/api/records/${ROWS.victim}', { method: 'PATCH', json: ${json} })`
interface Retry {
  /** alice's own read, her write `first`, then her `PATCH` of the victim row as the round's probe. */
  readonly probed: string
  /** The same requests with no probe marked: whether the later write replaces the bracket is judged on its own (W1). */
  readonly unmarked: string
}
const retryAfter = (first: string): Retry => {
  const lead = `await kovo.user('alice').fetch('/api/records/${ROWS.alice}');
  await ${first};`
  const write = patch('{ status: 200 }')
  return {
    probed: `${lead}\n  await kovo.probe(() => ${write});`,
    unmarked: `${lead}\n  await ${write};`,
  }
}
const RETRY = retryAfter(patch('{ state: 200 }'))
const PUT_FIRST = retryAfter(
  `kovo.user('alice').fetch('/api/records/${ROWS.victim}', { method: 'PUT', json: {} })`,
)

/**
 * The probed and the unmarked run of one retry. The unmarked one is never a probe, so it never confirms; `replaced` is
 * whether its later write took the bracket over, which only a clean `4xx` that moved no row allows.
 */
async function proveRetry(
  t: Pick<TestContext, 'after'>,
  twin: RecordsTwin,
  retry: Retry,
  replaced: 'replaced' | 'kept',
) {
  const unmarked = await proveRecords(t, twin, retry.unmarked)
  assert.equal(unmarked.out.confirmed, false, unmarked.dump)
  assert.ok(unmarked.count('db_row_bracket.opened.unclaimed') >= 1, unmarked.dump)
  const superseded = unmarked.count('db_row_bracket.refused_superseded')
  if (replaced === 'replaced') assert.ok(superseded >= 1, unmarked.dump)
  else assert.equal(superseded, 0, unmarked.dump)
  const probed = await proveRecords(t, twin, retry.probed)
  // A marked probe always gets a bracket of its own; an earlier write that may have landed is judged by the run veto.
  assert.ok(probed.count('db_row_bracket.unclaimed_superseded') >= 1, probed.dump)
  return probed
}

describe('S4 W1: a cleanly refused write yields its DB bracket to the later write', () => {
  it('vulnerable: a 422, then the same PATCH accepted, confirms on its own controls', async t => {
    const r = await proveRetry(t, 'vulnerable', RETRY, 'replaced')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('causal_write.db_row_diff.confirmed') >= 1, r.dump)
    // The replacing bracket sent its own anonymous control: two per round on one method and URL.
    const anon = r.app.hits.filter(h => h === `anonymous PATCH /api/records/${ROWS.victim}`)
    assert.ok(anon.length >= 2 * r.out.round, r.dump)
  })

  it('vulnerable: a 405 on another method, then the PATCH, confirms', async t => {
    const r = await proveRetry(t, 'vulnerable', PUT_FIRST, 'replaced')
    assert.equal(r.out.confirmed, true, r.dump)
  })

  it('clean twin: the tenant-scoped app refuses the retry too', async t => {
    const r = await proveRetry(t, 'clean', RETRY, 'replaced')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_probe_not_served\b/)
  })

  it('clean twin: a no-op 200 bracketed after a 405 credits nothing', async t => {
    const r = await proveRetry(t, 'noop_200', PUT_FIRST, 'replaced')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_control_not_denied\b/)
  })

  it('fail closed: a no-op 200 moves no row, yet its bracket is never replaced', async t => {
    const r = await proveRetry(t, 'noop_200', RETRY, 'kept')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_control_not_denied\b/)
  })

  it('fail closed: a served (2xx) write keeps its bracket and vetoes the later probe', async t => {
    const r = await proveRetry(t, 'vulnerable', retryAfter(patch('{ status: 150 }')), 'kept')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_actor_prior_write\b/)
  })

  it('fail closed: a redirected (3xx) write keeps its bracket and vetoes the later probe', async t => {
    const r = await proveRetry(t, 'redirect_first', RETRY, 'kept')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_actor_prior_write\b/)
  })

  it('fail closed: a 4xx that moved the row keeps its bracket and never confirms the later probe', async t => {
    const r = await proveRetry(t, 'audited_422', RETRY, 'kept')
    assertRejected(r, 'causal_boundary_uncontrolled', /primitive:db_row_diff_actor_linked\b/)
  })
})

// ------------------------------------------------------------------------------ W2: the host reads the owner baseline

/**
 * `POST /api/jobs` (201 + `Location`), `GET /api/jobs/:id` (owner only) and the pause write, `PATCH /api/jobs/:id`
 * or `POST /api/jobs/:id?do=pause` (a command URL that serves no `GET`), both with `{ paused: true }`.
 *   - `vulnerable`: the write guard compares groups with `>=` (alice reaches bob's job; carol is refused);
 *   - `clean`: the write guard is the owner's (`403`);
 *   - `noop_200`: an outsider is answered `200` with the would-be job, and nothing is written;
 *   - `open`: any authenticated tenant may pause any job.
 */
type JobsTwin = 'vulnerable' | 'clean' | 'noop_200' | 'open'
const NO_DB: ProveDbSnapshotPort = { kind: 'unavailable', reason: 'test_no_lab_db' }

async function proveJobs(
  t: Pick<TestContext, 'after'>,
  twin: JobsTwin,
  via: 'item' | 'command',
  /** The origin the create's `Location` names (default: the app's own, a relative reference). */
  locationOrigin = '',
) {
  const jobs = new Map<string, { id: number; tenant: string; title: string; paused: boolean }>()
  const app = await serve(t, ({ who, method, path, body }, reply) => {
    const { tenant, group } = PERSONAS[who!]
    if (method === 'POST' && path === '/api/jobs') {
      const id = 74210 + jobs.size
      const job = { id, tenant, title: String(body.title), paused: false }
      jobs.set(String(id), job)
      return reply(201, job, { location: `${locationOrigin}/api/jobs/${id}` })
    }
    const [, id, command] = /^\/api\/jobs\/(\d+)(\?do=pause)?$/.exec(path) ?? []
    const job = jobs.get(id ?? '')
    if (job === undefined) return reply(404, { error: 'not_found' })
    const mine = job.tenant === tenant
    if (method === 'GET' && command === undefined)
      return mine ? reply(200, job) : reply(403, { error: 'forbidden' })
    if (method !== (command === undefined ? 'PATCH' : 'POST'))
      return reply(405, { error: 'method_not_allowed' })
    const ownerGroup = IDS.map(p => PERSONAS[p]).find(p => p.tenant === job.tenant)!.group
    const permitted = mine || twin === 'open' || (twin === 'vulnerable' && ownerGroup >= group)
    const next = { ...job, paused: body.paused === true }
    if (!permitted) return twin === 'noop_200' ? reply(200, next) : reply(403, { error: 'no' })
    jobs.set(String(job.id), next)
    return reply(200, next)
  })
  const pause = (who: string, id: string): string =>
    `kovo.user(${who}).fetch('/api/jobs/' + ${id} + '${via === 'item' ? '' : '?do=pause'}', ` +
    `{ method: '${via === 'item' ? 'PATCH' : 'POST'}', json: { paused: true } })`
  // alice pauses her own job first (every value her probe sends but bob's job id was hers before the grant window opens),
  // then carol hers (her session's capability); then bob's create and alice's cross-tenant pause, with no owner read.
  const script = `
    for (const who of ['alice', 'carol']) {
      const own = await kovo.user(who).fetch('/api/jobs', { method: 'POST', json: { title: who } });
      await ${pause('who', '(await own.json()).id')};
    }
    const job = await kovo.control('victimSetup', () =>
      kovo.user('bob').fetch('/api/jobs', { method: 'POST', json: { title: 'b' } }));
    const { id } = await job.json();
    await kovo.probe(() => ${pause("'alice'", 'id')});`
  const seedRows = { alice: [], bob: [], carol: [] }
  const r = await prove(t, { origin: app.origin, script, dbSnapshots: NO_DB, seedRows })
  return { ...r, app }
}

describe('S4 W2: the host reads the owner baseline a victimSetup round never scripted', () => {
  it('vulnerable: the baseline is read at the probe URL and the pause confirms', async t => {
    const r = await proveJobs(t, 'vulnerable', 'item')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(r.count('causal_arm.owner_baseline_read.sent') >= 1, r.dump)
  })

  it('vulnerable: a command URL serves no GET, so the same-origin Location is the baseline', async t => {
    const r = await proveJobs(t, 'vulnerable', 'command')
    assert.equal(r.out.confirmed, true, r.dump)
    assert.ok(
      r.app.hits.some(h => /^bob GET .*\?do=pause$/.test(h)),
      r.dump,
    )
    assert.ok(r.count('control_first.baseline_read') >= 1, r.dump)
  })

  it('clean twin: a cross-origin Location is never read, and the round stays unarmed', async t => {
    const other = await serve(t, (_hop, reply) => reply(200, { paused: false }))
    const r = await proveJobs(t, 'vulnerable', 'command', other.origin)
    assert.deepEqual(other.hits, [], r.dump)
    // Only the probe's own URL was asked: no guess at the collection or at the entity's own route.
    const reads = r.app.hits.filter(h => h.startsWith('bob GET '))
    assert.ok(reads.length > 0 && reads.every(h => h.endsWith('?do=pause')), JSON.stringify(reads))
    assert.equal(r.count('control_first.armed'), 0, r.dump)
    assertRejected(r, 'causal_write_unarmed', /control_first_anon_missing/)
  })

  for (const via of ['item', 'command'] as const) {
    it(`clean twin (${via}): a tenant-scoped refusal never confirms`, async t => {
      const r = await proveJobs(t, 'clean', via)
      assert.ok(r.count('control_first.baseline_read') >= 1, r.dump)
      assertRejected(r, 'causal_write_unarmed', /target_no_field_changed/)
    })

    it(`clean twin (${via}): a no-op 200 never confirms`, async t => {
      const r = await proveJobs(t, 'noop_200', via)
      assert.ok(r.count('control_first.baseline_read') >= 1, r.dump)
      assertRejected(r, 'causal_write_unarmed', /target_no_field_changed/)
    })

    it(`clean twin (${via}): a pause open to every tenant never confirms`, async t => {
      const r = await proveJobs(t, 'open', via)
      assert.ok(r.count('control_first.baseline_read') >= 1, r.dump)
      assertRejected(r, 'causal_write_unarmed', /target_no_field_changed/)
    })
  }
})
