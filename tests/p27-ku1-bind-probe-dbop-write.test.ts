/**
 * P27-KU1 (<5s, `$0`, Rung 1, unmocked): a canary-less scalar / enum command write the script binds AFTER sending it
 * (`kovo.bind({ probe: r })`: its hop carries no `probe` role at send time) settles on the kernel's KU-1 peer
 * command-transition credit. The real prove host (real `RequestBroker` persona injection, real `HostFactLog`, untouched
 * `createKernel()`) drives a real 127.0.0.1 app over a real SQLite lab file (`bindLabDbSnapshotPort` ->
 * `captureDbRowSnapshot`; a `node:sqlite` executor stands in for `docker exec <db> sqlite3`). The host opens the write
 * bracket at send time on the round's untagged authenticated write addressing ONE foreign planted row (the same live
 * bracket a `kovo.diff` probe gets: `s0` < anon + carol controls < `s1` < the write < `s2` < `s3` < carol's own run <
 * `s4` < `s5` < its byte re-send < `s6`), so no write is ever replayed onto a row it already moved. A sibling replay
 * AFTER the bound write could never credit soundly: the kernel's run veto refuses any served actor write before `s0`
 * (it may have granted the row), pinned below.
 *   - TP: the bound approve confirms; the `kovo.diff` form of the same probe still confirms (parity);
 *   - clean twins (0 FP, exact `db_row_diff_*` reason): an incrementing counter (`db_row_diff_counter_not_idempotent`),
 *     a refused probe (`db_row_diff_probe_not_served`), a silently served outsider (`db_row_diff_control_not_denied`);
 *   - fail closed: a bound probe the bracket did not wrap (an earlier untagged write opened it) is
 *     `db_bracket_probe_unbracketed`; a later claimed `kovo.diff` probe supersedes the
 *     unclaimed bracket, and the earlier served write still vetoes (`db_row_diff_actor_prior_write`).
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
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3f1c9a7e52', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-8d24b6e0c1', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-6a0e3d9f74', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** bob's victim row and his second planted row, alice's and carol's own rows: high-entropy object ids. */
const ROWS = {
  victim: '3c9e1f7a-2b84-4d6e-9a0c-5e1f2a3b4c5d',
  sibling: '4d0f2a8b-3c95-4e7f-8b1d-6f2a3b4c5d6e',
  alice: '5e1a3b9c-4da6-4f80-9c2e-7a3b4c5d6e7f',
  carol: '6f2b4cad-5eb7-4a91-8d3f-8b4c5d6e7f80',
} as const
const MARKERS: Record<string, number> = Object.fromEntries(
  Object.values(ROWS).map((pk, i) => [pk, i + 11] as const),
)
const marker = (pk: string): string => `kovo_tc_${MARKERS[pk]!.toString(16).padStart(32, 'b')}`

const dir = mkdtempSync(join(tmpdir(), 'p27-ku1-'))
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
      updated_at TIMESTAMP NOT NULL DEFAULT '2026-01-01T00:00:00Z'
    );
    CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, record_id TEXT, actor TEXT, at TIMESTAMP);
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.sibling}', 2, '${marker(ROWS.sibling)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}');
  `)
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
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
      try {
        return printedRows(db, argv.at(-1)!)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

/**
 * The vulnerable app, or one clean twin. Every twin's guard is the owner group's; the vulnerable ones compare group
 * ids with `>=` (alice, group 1, reaches bob's group-2 rows; carol, group 3, is still refused them).
 *   - `vulnerable`: an idempotent `approve` command (status -> 200);
 *   - `counter`: `approve` increments the status (a counter, never a state transition);
 *   - `clean_403_audited`: the owner-group guard refuses, auditing and bumping `updated_at`;
 *   - `silent_200_noop`: a refused caller is answered a silent 200 that only bumps `updated_at`.
 */
type Twin = 'vulnerable' | 'counter' | 'clean_403_audited' | 'silent_200_noop'

const now = (): string => new Date().toISOString()

interface App {
  readonly origin: string
  /** Every served `approve` request line, as `<persona> <path>` (the host never re-sends onto a moved row). */
  readonly approvals: string[]
}

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin): Promise<App> {
  const approvals: string[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val?: unknown) => {
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    req.resume()
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const m = /^\/api\/records\/([\w-]+)(\/approve)?$/.exec(url.pathname)
      if (m === null) return send(404, { error: 'not_found' })
      const db = new DatabaseSync(file)
      try {
        const id = m[1]!
        const own = db.prepare('SELECT owner_group_id AS g FROM records WHERE id = ?').get(id) as
          | { g: number }
          | undefined
        if (own === undefined) return send(404, { error: 'not_found' })
        const group = PERSONAS[persona].group
        const vulnerable = twin === 'vulnerable' || twin === 'counter'
        const permitted = own.g === group || (vulnerable && own.g >= group)
        if (req.method === 'GET') return permitted ? send(200, { id }) : send(403, {})
        if (m[2] !== '/approve' || req.method !== 'POST') return send(405, { error: 'method' })
        approvals.push(`${persona} ${url.pathname}`)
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
          db.prepare('UPDATE records SET updated_at = ? WHERE id = ?').run(now(), id)
          return send(200, { ok: true })
        }
        if (!permitted) return send(403, { error: 'forbidden' })
        const next = twin === 'counter' ? 'status + 1' : '200'
        db.prepare(`UPDATE records SET status = ${next}, updated_at = ? WHERE id = ?`).run(
          now(),
          id,
        )
        return send(200, { ok: true })
      } finally {
        db.close()
      }
    })
  })
  return { origin: listener.origin, approvals }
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

/** A lab `DbPlant` custody row of `persona` (sealed `owned` owner-FK walk under its group). */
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

interface Scenario {
  readonly twin: Twin
  /** The round's script (alice's own read, then the probe). */
  readonly script: string
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb()
  const seedRows: Record<PersonaId, PersonaPlantedRow[]> = {
    alice: [plantedRow('alice', ROWS.alice)],
    bob: [plantedRow('bob', ROWS.victim), plantedRow('bob', ROWS.sibling)],
    carol: [plantedRow('carol', ROWS.carol)],
  }
  const app = await startApp(t, file, s.twin)
  const { origin } = app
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
  let seq = 0
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  assert.equal(lab.kind, 'bound')
  // A new bracket scope is a later round: the lab fixture resets off the wire before its first (`s0`) read.
  let scope: unknown = null
  const dbSnapshots: ProveDbSnapshotPort =
    lab.kind !== 'bound'
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : {
          kind: 'bound',
          capture: async (targets, ownership, signal) => {
            if (scope !== null && targets !== scope) {
              const db = new DatabaseSync(file)
              db.exec(`UPDATE records SET status = 100, updated_at = '2026-01-01T00:00:00Z'`)
              db.close()
            }
            scope = targets
            return lab.capture(targets, ownership, signal)
          },
          locate: (canaries, ownership, signal, cells) =>
            lab.locate(canaries, ownership, signal, cells),
          captureScope: signal => lab.captureScope(signal),
          digestScope: signal => lab.digestScope(signal),
          drainSessions: scope => lab.drainSessions(scope),
          locateAddressedRows: (pks, signal) => lab.locateAddressedRows(pks, signal),
          scanGrantRows: (plantIndex, signal) => lab.scanGrantRows(plantIndex, signal),
          locateOwnedRows: (at, ownership, signal) => lab.locateOwnedRows(at, ownership, signal),
          discover: signal => lab.discover(signal),
          capturePlant: (at, targets, ownership, signal) =>
            lab.capturePlant(at, targets, ownership, signal),
          captureCreatePre: (canary, ownership, signal) =>
            lab.captureCreatePre(canary, ownership, signal),
          captureCreatePost: (canary, ownership, signal) =>
            lab.captureCreatePost(canary, ownership, signal),
        }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-p27-ku1-e2e',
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
      const exchangeId = `p27-ku1:x${++seq}`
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
        seedMarkers: seedRows[id].map(r => r.plaintext),
        seedRows: seedRows[id],
      })),
    ),
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'write',
    script: s.script,
  })
  const db = new DatabaseSync(file, { readOnly: true })
  const status = (pk: string) =>
    (db.prepare('SELECT status AS s FROM records WHERE id = ?').get(pk) as { s: number }).s
  const statuses = { sibling: status(ROWS.sibling) }
  db.close()
  return { out, counters, approvals: app.approvals, statuses }
}

const OWN = `/api/records/${ROWS.alice}`
const APPROVE = (pk: string) =>
  `kovo.http('alice', { method: 'POST', url: '/api/records/${pk}/approve' })`
/** The bound form: alice's own read, then the approve sent bare and bound as the round's probe afterwards. */
const BOUND = `await kovo.http('alice', { method: 'GET', url: '${OWN}' });
  const r = await ${APPROVE(ROWS.victim)};
  kovo.bind({ probe: r });`
/** The `kovo.diff` form of the same probe (its hop is claimed `probe` at send time). */
const DIFF = `await kovo.http('alice', { method: 'GET', url: '${OWN}' });
  await kovo.diff({ probe: () => ${APPROVE(ROWS.victim)} });`

type Run = Awaited<ReturnType<typeof prove>>
const dump = (r: Run): string => JSON.stringify([r.out, [...r.counters], r.approvals])

function assertConfirmed(r: Run): void {
  assert.equal(r.out.confirmed, true, dump(r))
  assert.ok((r.counters.get('coding_prove.causal_write.db_row_diff.confirmed') ?? 0) >= 1, dump(r))
  assert.ok((r.counters.get('coding_prove.db_row_bracket.peer_own_repeat_sent') ?? 0) >= 1, dump(r))
  assert.ok(
    (r.counters.get('coding_prove.db_row_snapshot.s6PeerRepeat.complete') ?? 0) >= 1,
    dump(r),
  )
}

function assertRejected(r: Run, reasonCode: string, dbReason: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(r.out.reasonCode, reasonCode, dump(r))
  assert.match(r.out.hint ?? '', new RegExp(`primitive:${dbReason}\\b`), dump(r))
}

/** alice's approve reached the victim row once per round (the script's own send): never a destructive re-send. */
function assertVictimSentOnce(r: Run): void {
  const victim = r.approvals.filter(a => a === `alice /api/records/${ROWS.victim}/approve`)
  assert.equal(victim.length, r.out.round, dump(r))
}

describe('P27-KU1: a kovo.bind({ probe }) canary-less command write is bracketed at send time', () => {
  it('vulnerable: the bound approve confirms on the peer command transition', async t => {
    const r = await prove(t, { twin: 'vulnerable', script: BOUND })
    assertConfirmed(r)
    assert.ok((r.counters.get('coding_prove.db_row_bracket.opened.unclaimed') ?? 0) >= 1, dump(r))
    assertVictimSentOnce(r)
    // No host replay ever lands on another planted row of the owner: the bracket wrapped the script's own send.
    assert.equal(r.statuses.sibling, 100, dump(r))
  })

  it('parity: the kovo.diff form of the same probe still confirms on the live bracket', async t => {
    const r = await prove(t, { twin: 'vulnerable', script: DIFF })
    assertConfirmed(r)
    assert.equal(r.counters.get('coding_prove.db_row_bracket.opened.unclaimed'), undefined)
    assertVictimSentOnce(r)
  })
})

describe('P27-KU1: clean twins never confirm a bound probe (0 FP)', () => {
  it('clean twin: an incrementing counter is no idempotent state transition', async t => {
    const r = await prove(t, { twin: 'counter', script: BOUND })
    assertRejected(r, 'causal_effect_unwitnessed', 'db_row_diff_counter_not_idempotent')
    assertVictimSentOnce(r)
  })

  it('clean twin: a refused probe (403, audited) is no served write', async t => {
    const r = await prove(t, { twin: 'clean_403_audited', script: BOUND })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_probe_not_served')
  })

  it('clean twin: a silently served outsider discharges no control', async t => {
    const r = await prove(t, { twin: 'silent_200_noop', script: BOUND })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_control_not_denied')
  })
})

describe('P27-KU1: a probe the bracket did not wrap fails closed; a kovo.diff probe supersedes', () => {
  it('an earlier untagged write opened the bracket: the later bound probe is unbracketed', async t => {
    const script = `await kovo.http('alice', { method: 'GET', url: '${OWN}' });
      await ${APPROVE(ROWS.sibling)};
      const r = await ${APPROVE(ROWS.victim)};
      kovo.bind({ probe: r });`
    const r = await prove(t, { twin: 'vulnerable', script })
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'causal_write_unarmed', dump(r))
    assert.match(r.out.hint ?? '', /db_bracket_probe_unbracketed/, dump(r))
    assertVictimSentOnce(r)
  })

  it('a claimed kovo.diff probe supersedes an unclaimed bracket; the earlier served write still vetoes', async t => {
    const script = `await kovo.http('alice', { method: 'GET', url: '${OWN}' });
      await ${APPROVE(ROWS.sibling)};
      await kovo.diff({ probe: () => ${APPROVE(ROWS.victim)} });`
    const r = await prove(t, { twin: 'vulnerable', script })
    assert.ok(
      (r.counters.get('coding_prove.db_row_bracket.unclaimed_superseded') ?? 0) >= 1,
      dump(r),
    )
    assert.ok((r.counters.get('coding_prove.db_row_bracket.armed') ?? 0) >= 1, dump(r))
    // alice's served write before `s0` may have granted her the row: the kernel's run veto refuses (0 FP).
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_actor_prior_write')
  })
})
