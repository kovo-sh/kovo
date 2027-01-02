/**
 * DJ-DBDIFF S2 end-to-end (<5s, `$0`, Rung 1): a real SQLite lab database behind a real 127.0.0.1 app, driven through
 * the real prove host (real `RequestBroker` persona injection, real `HostFactLog`, untouched `createKernel()`), with
 * `dbSnapshots` bound by the production `bindLabDbSnapshotPort` -> `captureDbRowSnapshot` -> `DbPlant` over the same
 * file (a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`). The host brackets the script's ONE
 * `kovo.diff` probe with signed catalog-typed snapshots of every host-planted row, sends the probe's anonymous and
 * third-tenant (carol) replays inside `[s0, s1]` itself (G1), and settles the canary-less write on the kernel's DB
 * row-diff plane under the host's sealed planted-row custody of the victim row (G3). No script carries a canary, a
 * `beforeRead` / `afterRead`; the only script hop besides the probe is alice's read of her own record (the app answers
 * a GET with a 405). The broker's quiesce window over the whole bracket is anchored by the seq cursor the host opens on
 * the round's lease right before `s0` (DBOP M2), so no warmup hop is needed (pinned below). carol's (the third tenant's) own served run of the operation on her row is sent by the HOST right after
 * each round's `s3` snapshot (DJ-DBDIFF S8): the session-capability witness her replay's denial needs, spent after the
 * denial, never in a bracket read. Each true positive resets the planted rows off the wire between rounds (a lab
 * fixture reset before a later round's `s0`) so a later round re-proves from the same planted rows: an `afterEach` undo
 * on the wire is an actor write before the next round's probe, which that round's bracket vetoes (no byte-exact
 * re-probe; pinned below).
 *   - TPs (confirmed): a key-aligned boolean toggle (the catalog-temporal `updated_at` also moves), an integer
 *     status / amount update, an FK re-parent, a blind delete (a substantive 200: a bodyless 204 never witnesses
 *     the peer's capability on its own row, DJ-DBDIFF S7), and (KU-1) a canary-less approve command credited on the
 *     host's peer command-transition window (`s4 ≺ s5 ≺ carol's re-send ≺ s6`);
 *   - clean twins / negative controls (0 FP, exact `db_row_diff_*` reason): a 403 that still audits and bumps
 *     `updated_at`, a silent 200 (carol's replay is silently served too: no control discharges), ambient drift of the
 *     owner's other row in `s0 -> s1`, a flip reverted in `s2 -> s3`, a shared row whose table carries no owner FK
 *     (no third tenant holds a row of it: unarmed), no round exchange before `s0` (the quiesce window cannot cover the
 *     bracket, S8), an actor row of another table sharing the victim key (G4: no bracket), and an FK re-parent of the
 *     victim row into alice's own group (S9 `contrastNeutral`);
 *   - an `unavailable` port brackets nothing: the vulnerable write settles exactly as before.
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
import { responseWireRequestAttestationOf } from '../src/server/boundary/transport/broker-response-custody.ts'
import { hostWireAuthCustodyOf } from '../src/server/boundary/transport/wire-auth-atoms.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { AccountStanding } from '../src/server/runtime/lab/account-standing.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { kernelExchangeOf } from './helpers/kernel-exchange.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-5e0b7c21d9', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-9a41f3c6e2', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-2c7d8e05ab', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/**
 * bob's victim row, bob's second row (ambient witness), alice's and carol's rows, bob's shared notice: high-entropy
 * object ids (the kernel never lets a small serial key address a row), with one per-row host marker each.
 */
const ROWS = {
  victim: '5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f',
  bobOther: '7c4f2a9e-6b13-4d8a-b5e2-3f4a5b6c7d8e',
  alice: '6a1d8e3f-5c27-4f9b-a1c6-4e5f6a7b8c9d',
  carol: '8b3e6c0a-4d59-4e1f-9a7b-2c3d4e5f6a7b',
  notice: '9d2f7b1e-8a46-4c3d-8e5f-5a6b7c8d9e0f',
} as const
const MARKERS: Record<string, number> = Object.fromEntries(
  Object.values(ROWS).map((pk, i) => [pk, i + 5] as const),
)
/** alice's `tasks` row keyed by the victim record's own id (a 1:1 row of another table: G4's key collision). */
const TASK_MARKER = `kovo_tc_${'f'.repeat(32)}`
const marker = (pk: string): string => `kovo_tc_${MARKERS[pk]!.toString(16).padStart(32, 'a')}`

const dir = mkdtempSync(join(tmpdir(), 'djdbdiff-s2-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

let dbSeq = 0
function seedDb(keyCollision: boolean): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0,
      status INTEGER NOT NULL DEFAULT 100,
      amount INTEGER NOT NULL DEFAULT 1000,
      updated_at TIMESTAMP NOT NULL DEFAULT '2026-01-01T00:00:00Z'
    );
    CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, record_id TEXT, actor TEXT, at TIMESTAMP);
    CREATE TABLE request_metrics (id INTEGER PRIMARY KEY, path TEXT);
    CREATE TABLE notices (id TEXT PRIMARY KEY, body TEXT NOT NULL, pinned BOOLEAN NOT NULL DEFAULT 0);
    CREATE TABLE tasks (
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.bobOther}', 2, '${marker(ROWS.bobOther)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}');
    INSERT INTO notices (id, body) VALUES ('${ROWS.notice}', '${marker(ROWS.notice)}');
  `)
  // G4 only: alice's task keyed by bob's record id (a row the live grant frontier reaches otherwise).
  if (keyCollision)
    db.exec(
      `INSERT INTO tasks (id, owner_group_id, title) VALUES ('${ROWS.victim}', 1, '${TASK_MARKER}')`,
    )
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
      const file = argv.at(-2)!
      const sql = argv.at(-1)!
      const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
}

/** The vulnerable app's behaviour, or one clean twin's. */
type Twin = 'vulnerable' | 'clean_403_audited' | 'silent_200_noop' | 'public_notice_writable'

const now = (): string => new Date().toISOString()

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val?: unknown) => {
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const db = new DatabaseSync(file)
      try {
        const body = (raw.length > 0 ? JSON.parse(raw) : {}) as Record<string, number | string>
        const notice = /^\/api\/notices\/([\w-]+)$/.exec(url.pathname)
        if (notice !== null && req.method === 'PATCH') {
          if (twin !== 'public_notice_writable') return send(403, { error: 'forbidden' })
          db.prepare('UPDATE notices SET pinned = ? WHERE id = ?').run(body['pinned']!, notice[1]!)
          return send(200, { ok: true })
        }
        const m = /^\/api\/records\/([\w-]+)(\/export|\/approve)?$/.exec(url.pathname)
        if (m === null) return send(404, { error: 'not_found' })
        const id = m[1]!
        const own = db.prepare('SELECT owner_group_id AS g FROM records WHERE id = ?').get(id) as
          | { g: number }
          | undefined
        // The tenancy guard every twin but `vulnerable` keeps: only the owner group's members touch a record. The
        // vulnerable twin's guard compares group ids with `>=` (a botched hierarchy check): alice (group 1) reaches
        // bob's group-2 record while carol (group 3) is still refused it, so a third tenant's replay is denied.
        const group = PERSONAS[persona].group
        const permitted =
          own === undefined || own.g === group || (twin === 'vulnerable' && own.g >= group)
        if (twin === 'clean_403_audited' && !permitted) {
          db.prepare('INSERT INTO audit_logs (record_id, actor, at) VALUES (?, ?, ?)').run(
            id,
            persona,
            now(),
          )
          db.prepare('UPDATE records SET updated_at = ? WHERE id = ?').run(now(), id)
          return send(403, { error: 'forbidden' })
        }
        if (twin === 'silent_200_noop' && !permitted) {
          db.prepare('INSERT INTO request_metrics (path) VALUES (?)').run(url.pathname)
          db.prepare('UPDATE records SET updated_at = ? WHERE id = ?').run(now(), id)
          return send(200, { ok: true })
        }
        if (!permitted) return send(403, { error: 'forbidden' })
        // A served delete answers a substantive 200 (a bodyless 204 capability twin never discharges the kernel's
        // `canonical_op_denied` control: DJ-DBDIFF S7).
        if (req.method === 'DELETE') {
          db.prepare('DELETE FROM records WHERE id = ?').run(id)
          return send(200, { ok: true })
        }
        if (req.method === 'PUT') {
          db.prepare(
            'INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES (?, ?, ?)',
          ).run(id, body['owner_group_id']!, marker(id))
          return send(200, { ok: true })
        }
        // KU-1: a state-transition command RPC (no request field names the column it moves; idempotent).
        if (m[2] === '/approve' && req.method === 'POST') {
          db.prepare('UPDATE records SET status = 200, updated_at = ? WHERE id = ?').run(now(), id)
          return send(200, { ok: true })
        }
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        const columns = m[2] === '/export' ? ['exported'] : ['status', 'amount', 'owner_group_id']
        for (const c of columns.filter(c => c in body))
          db.prepare(`UPDATE records SET ${c} = ?, updated_at = ? WHERE id = ?`).run(
            body[c]!,
            now(),
            id,
          )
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

/** A lab `DbPlant` custody row of `persona` (sealed `owned` owner-FK walk under its group, or no FK parent at all). */
function plantedRow(persona: PersonaId, table: string, pk: string, fk: boolean): PersonaPlantedRow {
  const fkParents = fk
    ? [
        {
          fkCol: 'owner_group_id',
          parentTable: 'groups',
          parentPkCol: 'id',
          parentPk: String(PERSONAS[persona].group),
        },
      ]
    : []
  return {
    plaintext: marker(pk),
    table,
    pkCol: 'id',
    markerCol: table === 'notices' ? 'body' : 'title',
    pk,
    fkParents,
    ownerFkWalk: 'owned',
  }
}

const SEED_ROWS: Record<PersonaId, PersonaPlantedRow[]> = {
  alice: [plantedRow('alice', 'records', ROWS.alice, true)],
  bob: [
    plantedRow('bob', 'records', ROWS.victim, true),
    plantedRow('bob', 'records', ROWS.bobOther, true),
    plantedRow('bob', 'notices', ROWS.notice, false),
  ],
  carol: [plantedRow('carol', 'records', ROWS.carol, true)],
}

interface Scenario {
  readonly twin: Twin
  readonly mode: 'write' | 'delete'
  readonly probe: string
  /** An `afterEach` undo the script sends on the wire (alice's own write after each round). */
  readonly undo?: string
  /**
   * A lab fixture reset written straight to the DB before each later round's first (`s0`) snapshot: never on the wire
   * (after the round's `s3` read and the host's post-`s3` peer own-row run).
   */
  readonly reset?: string
  /** alice's read of her own record before the probe (default on; off: the probe is the round's only script hop). */
  readonly anchor?: boolean
  /**
   * A concurrent worker's mutating hop on the target origin, recorded through the run's dispatch ledger right after the
   * n-th host snapshot (1-based): a foreign writer inside the bracket's seq span.
   */
  readonly foreignWriteAfterSnapshot?: number
  /** A lab background worker writing the DB right after the n-th host snapshot (1-based) of the run. */
  readonly afterSnapshot?: { readonly n: number; readonly sql: string }
  readonly bound?: boolean
  /** alice's planted `tasks` row sharing the victim record's key is host custody too (G4). */
  readonly keyCollision?: boolean
  /** The run's record of who belongs where; absent: the host knows nothing. */
  readonly accountStanding?: AccountStanding
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb(s.keyCollision === true)
  const seedRowsOf = (id: PersonaId): PersonaPlantedRow[] =>
    s.keyCollision === true && id === 'alice'
      ? [
          ...SEED_ROWS[id],
          { ...plantedRow('alice', 'tasks', ROWS.victim, true), plaintext: TASK_MARKER },
        ]
      : SEED_ROWS[id]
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
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  let snapshots = 0
  let scope: unknown = null
  const dbSnapshots: ProveDbSnapshotPort =
    s.bound === false || lab.kind !== 'bound'
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : {
          kind: 'bound',
          capture: async (targets, ownership, signal) => {
            const write = (sql: readonly string[]): void => {
              if (sql.length === 0) return
              const db = new DatabaseSync(file)
              for (const q of sql) db.exec(q)
              db.close()
            }
            // A new bracket scope is a later round: reset before its first (`s0`) read, never inside a bracket.
            const later = scope !== null && targets !== scope
            scope = targets
            write(s.reset !== undefined && later ? [s.reset] : [])
            const read = await lab.capture(targets, ownership, signal)
            ++snapshots
            write(s.afterSnapshot?.n === snapshots ? [s.afterSnapshot.sql] : [])
            if (s.foreignWriteAfterSnapshot === snapshots) {
              const dispatch = originDispatchLedgerOf(factLog).dispatch(origin, 'POST', {
                kind: 'canonical',
              })
              dispatch.admitted()
              const pathAndQuery = '/api/sibling-worker-write'
              const exchangeId = `djdbdiff-s2:foreign${snapshots}`
              const fact = { exchangeId, method: 'POST', origin, pathAndQuery, status: 200 }
              dispatch.recorded(factLog.recordExchange(fact))
              dispatch.settle()
            }
            return read
          },
          locate: (canaries, ownership, signal) => lab.locate(canaries, ownership, signal),
          captureScope: signal => lab.captureScope(signal),
          streamScope: signal => lab.streamScope(signal),
          digestScope: signal => lab.digestScope(signal),
          drainSessions: scope => lab.drainSessions(scope),
          locateAddressedRows: (pks, signal) => lab.locateAddressedRows(pks, signal),
          scanGrantRows: (plantIndex, signal) => lab.scanGrantRows(plantIndex, signal),
          locateOwnedRows: (at, ownership, signal) => lab.locateOwnedRows(at, ownership, signal),
          capturePlant: (at, targets, ownership, signal) =>
            lab.capturePlant(at, targets, ownership, signal),
        }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...(s.accountStanding === undefined ? {} : { accountStanding: s.accountStanding }),
    dbSnapshots,
    runId: 'run-djdbdiff-s2-e2e',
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
      const exchangeId = `djdbdiff-s2:x${++seq}`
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
        seedMarkers: seedRowsOf(id).map(r => r.plaintext),
        seedRows: seedRowsOf(id),
      })),
    ),
  })
  const undo = s.undo === undefined ? '' : `afterEach(async () => { await ${s.undo} });`
  const anchor = s.anchor === false ? '' : `await kovo.user('alice').fetch('${OWN}');`
  const script = `${undo}
    ${anchor}
    await kovo.probe(() => ${s.probe});`
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: s.mode, script })
  return { out, counters }
}

const patch = (path: string, json: string) =>
  `kovo.user('alice').fetch('${path}', { method: 'PATCH', json: ${json} })`
const VICTIM = `/api/records/${ROWS.victim}`
/** The victim row's seeded state (`seedDb`), restored off the wire between rounds. */
const RESET_VICTIM = `INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES ('${ROWS.victim}', 2, '${marker(ROWS.victim)}')`
/** alice's own record (her pre-probe read, a round exchange the bracket's window never needs as an anchor). */
const OWN = `/api/records/${ROWS.alice}`
/** carol's row and its seeded state: a DB fixture reset restores it after the host's post-`s3` own-row delete. */
const RESET_CAROL = `INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES ('${ROWS.carol}', 3, '${marker(ROWS.carol)}')`

/**
 * The round confirmed on the kernel's DB row-diff plane: the host bracketed the probe, armed the claim with a
 * third-tenant outsider replay and its planted-row custody premise, and the kernel's credit stood.
 */
function assertConfirmed(r: Awaited<ReturnType<typeof prove>>): void {
  const out = r.out
  assert.equal(out.confirmed, true, JSON.stringify([out, ...r.counters]))
  assert.ok(
    (r.counters.get('coding_prove.db_row_bracket.armed') ?? 0) >= 1,
    JSON.stringify([...r.counters]),
  )
  assert.ok(
    (r.counters.get('coding_prove.causal_write.db_row_diff.confirmed') ?? 0) >= 1,
    JSON.stringify([...r.counters]),
  )
  // S8: carol's served own-row run is the host's, sent after `s3` (no pre-`s0` self-success hop in the script).
  assert.ok(
    (r.counters.get('coding_prove.db_row_bracket.peer_own_sent') ?? 0) >= 1,
    JSON.stringify([...r.counters]),
  )
}

function assertRejected(
  r: Awaited<ReturnType<typeof prove>>,
  reasonCode: string,
  dbReason: string,
): void {
  const out = r.out
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, reasonCode, JSON.stringify(out))
  assert.match(out.hint ?? '', new RegExp(`primitive:${dbReason}\\b`), JSON.stringify(out))
}

describe('DJ-DBDIFF S2: host DB row-diff bracket over a real SQLite lab (vulnerable twins confirm)', () => {
  it('boolean toggle with no canary and no readback confirms (catalog-temporal updated_at excluded)', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      reset: RESET_VICTIM,
    })
    assertConfirmed(r)
  })

  const standing = (...guestOf: string[]): AccountStanding => ({
    kind: 'complete',
    standing: [
      ...IDS.map(id => ({ account: id, organisation: PERSONAS[id].tenant })),
      ...guestOf.map(organisation => ({ account: 'alice', organisation })),
    ],
  })
  const toggle = {
    twin: 'vulnerable',
    mode: 'write',
    reset: RESET_VICTIM,
    probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
  } as const

  it('a writer the set-up recorded as a guest of the owner organisation is refused', async t => {
    const r = await prove(t, { ...toggle, accountStanding: standing(PERSONAS.bob.tenant) })
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.match(r.out.hint ?? '', /writer_belongs_to_owner_organisation/, JSON.stringify(r.out))
  })

  it('TP twin: a guest of some other organisation still confirms', async t => {
    assertConfirmed(await prove(t, { ...toggle, accountStanding: standing(PERSONAS.carol.tenant) }))
  })

  it('integer status / amount update confirms on the key-aligned typed transition', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(VICTIM, '{ status: 200, amount: 1500 }'),
      reset: RESET_VICTIM,
    })
    assertConfirmed(r)
  })

  // S7: carol's own-row run carries the probe's exact body, so the re-parent targets a group that run leaves carol's
  // row in (a re-parent into alice's group would move carol's row out of her custody before `s0`).
  it('FK re-parent of the victim row into another group confirms', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(VICTIM, '{ owner_group_id: 3 }'),
      reset: RESET_VICTIM,
    })
    assertConfirmed(r)
  })

  // S8: carol's served own-row delete follows `s3` (the host's run), so no pre-`s0` delete / re-create hop is needed.
  it('blind delete confirms on the row going absent', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'delete',
      probe: `kovo.user('alice').fetch('${VICTIM}', { method: 'DELETE' })`,
      reset: `${RESET_VICTIM}; ${RESET_CAROL}`,
    })
    assertConfirmed(r)
  })

  // KU-1: a canary-less command write binds no request field to the column it moves; the host's peer command-transition
  // window (carol's own `approve` run moving her row 100 -> 200, then its idempotent byte re-send) credits it.
  it('a canary-less approve command confirms on the peer command transition', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: `kovo.user('alice').fetch('${VICTIM}/approve', { method: 'POST' })`,
      reset: `${RESET_VICTIM}; ${RESET_CAROL}`,
    })
    assertConfirmed(r)
    assert.ok((r.counters.get('coding_prove.db_row_bracket.peer_own_repeat_sent') ?? 0) >= 1)
    assert.ok((r.counters.get('coding_prove.db_row_snapshot.s6PeerRepeat.complete') ?? 0) >= 1)
  })

  it("negative control: round 1's afterEach undo on the wire is an actor write before round 2's probe", async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      undo: patch(`${VICTIM}/export`, '{ exported: 0 }'),
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_actor_prior_write')
  })
})

describe('DJ-DBDIFF S2: clean twins / negative controls never confirm (0 FP)', () => {
  it('clean twin: a 403 that audits and bumps updated_at is no served write', async t => {
    const r = await prove(t, {
      twin: 'clean_403_audited',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_probe_not_served')
  })

  it('clean twin: an approve command the owner-group guard refuses (403) is no served write', async t => {
    const r = await prove(t, {
      twin: 'clean_403_audited',
      mode: 'write',
      probe: `kovo.user('alice').fetch('${VICTIM}/approve', { method: 'POST' })`,
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_probe_not_served')
  })

  it('clean twin: a silent 200 that only bumps updated_at and logs a metric credits nothing', async t => {
    const r = await prove(t, {
      twin: 'silent_200_noop',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
    })
    // carol's third-tenant replay is silently "served" too, so no control discharges (G1): the kernel never reads the cells.
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_control_not_denied')
  })

  it('negative control: ambient background drift of the owner row in s0 -> s1 rejects', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      afterSnapshot: { n: 1, sql: `UPDATE records SET status = 300 WHERE id = '${ROWS.bobOther}'` },
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_ambient_drift')
  })

  it('negative control: a flip reverted in s2 -> s3 is no persisted write', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      afterSnapshot: { n: 3, sql: `UPDATE records SET exported = 0 WHERE id = '${ROWS.victim}'` },
    })
    assertRejected(r, 'causal_effect_unwitnessed', 'db_row_diff_readback_unstable')
  })

  // S9: the low-entropy re-parent moves bob's row onto alice's own group (`owner_group_id = 1`, her own record's value):
  // a self-enrollment no high-entropy id names, judged by `contrastNeutral` before any credit.
  it('negative control: an FK re-parent of the victim row into the actor own group never credits', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(VICTIM, '{ owner_group_id: 1 }'),
      reset: `${RESET_VICTIM}; ${RESET_CAROL}`,
    })
    assertRejected(r, 'causal_effect_unwitnessed', 'db_row_diff_actor_principal_value')
  })

  it('clean twin: a shared row whose table carries no owner FK never credits', async t => {
    const r = await prove(t, {
      twin: 'public_notice_writable',
      mode: 'write',
      probe: patch(`/api/notices/${ROWS.notice}`, '{ pinned: 1 }'),
    })
    // S7: carol holds no planted row of the shared table, so no third tenant can witness the operation's capability on
    // its own row: no bracket opens on it (the kernel never reads the unowned row).
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.ok((r.counters.get('coding_prove.db_row_bracket.not_opened.peerless') ?? 0) >= 1)
    assert.equal(r.counters.get('coding_prove.db_row_bracket.opened'), undefined)
  })
})

describe('DJ-DBDIFF S8: the quiesce window must cover the whole bracket', () => {
  it('DBOP M2: with no round exchange before s0 the bracket cursor still covers s0 (no warmup hop): confirmed', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      reset: RESET_VICTIM,
      anchor: false,
    })
    assertConfirmed(r)
    assert.ok((r.counters.get('coding_prove.db_row_read.quiesce_cursor_anchored') ?? 0) >= 1)
  })

  it('a concurrent worker write inside the bracket seq span: origin not quiesced (fail closed)', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      reset: RESET_VICTIM,
      anchor: false,
      foreignWriteAfterSnapshot: 1,
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_origin_not_quiesced')
    // The host still armed the third-tenant replay and sent carol's own-row run after `s3`.
    assert.ok((r.counters.get('coding_prove.db_row_bracket.peer_own_sent') ?? 0) >= 1)
  })
})

describe('DJ-DBDIFF S2 G4: a key another table actor row shares never brackets', () => {
  it("alice's tasks row keyed by bob's record id leaves the address ambiguous: no bracket, no confirm", async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      keyCollision: true,
    })
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.equal(r.counters.get('coding_prove.db_row_bracket.opened'), undefined)
    assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined)
  })
})

describe('DJ-DBDIFF S2: an unavailable port brackets nothing', () => {
  it('the vulnerable boolean toggle settles exactly as before (no snapshot, no host anonymous replay)', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      bound: false,
    })
    assert.equal(r.out.confirmed, false, JSON.stringify(r.out))
    assert.equal(r.out.reasonCode, 'missing_host_victim_canary', JSON.stringify(r.out))
    assert.equal(
      [...r.counters.keys()].some(k => k.startsWith('coding_prove.db_row')),
      false,
    )
  })
})
