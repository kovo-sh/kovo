/**
 * DJ-DBDIFF S2 end-to-end (<5s, `$0`, Rung 1): a real SQLite lab database behind a real 127.0.0.1 app, driven through
 * the real prove host (real `RequestBroker` persona injection, real `HostFactLog`, untouched `createKernel()`), with
 * `dbSnapshots` bound by the production `bindLabDbSnapshotPort` -> `captureDbRowSnapshot` -> `DbPlant` over the same
 * file (a `node:sqlite` engine executor stands in for `docker exec <db> sqlite3`). The host brackets the script's ONE
 * `kovo.diff` probe with signed catalog-typed snapshots of every host-planted row, sends the probe's anonymous replay
 * inside `[s0, s1]` itself, and settles the canary-less write on the kernel's DB row-diff plane. No script carries a
 * canary, a `beforeRead` / `afterRead` or any GET (the app exposes none); each true positive undoes its write in
 * `afterEach` so a later round re-proves from the same planted row.
 *   - TPs (stage credit, vetoed only by the kernel's unattested fresh-tenant premise, `assertStageCreditPremiseVetoed`):
 *     a boolean toggle (the catalog-temporal `updated_at` also moves), an integer status / amount update,
 *     an FK re-parent, and a 204 blind delete;
 *   - clean twins / negative controls (0 FP, exact `db_row_diff_*` reason): a 403 that still audits and bumps
 *     `updated_at`, a silent 200 that only bumps `updated_at` and logs a metric, ambient drift of the owner's other row
 *     in `s0 -> s1`, a flip reverted in `s2 -> s3`, and a shared row whose table carries no owner FK;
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
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-5e0b7c21d9', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-9a41f3c6e2', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-2c7d8e05ab', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const marker = (n: number): string => `kovo_tc_${n.toString(16).padStart(32, 'a')}`
/** bob's victim row, bob's second row (ambient witness), alice's and carol's rows, bob's shared notice. */
const ROWS = { victim: 5, bobOther: 7, alice: 6, carol: 8, notice: 9 } as const

const dir = mkdtempSync(join(tmpdir(), 'djdbdiff-s2-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

let dbSeq = 0
function seedDb(): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id INTEGER PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      exported BOOLEAN NOT NULL DEFAULT 0,
      status INTEGER NOT NULL DEFAULT 100,
      amount INTEGER NOT NULL DEFAULT 1000,
      updated_at TIMESTAMP NOT NULL DEFAULT '2026-01-01T00:00:00Z'
    );
    CREATE TABLE audit_logs (id INTEGER PRIMARY KEY, record_id INTEGER, actor TEXT, at TIMESTAMP);
    CREATE TABLE request_metrics (id INTEGER PRIMARY KEY, path TEXT);
    CREATE TABLE notices (id INTEGER PRIMARY KEY, body TEXT NOT NULL, pinned BOOLEAN NOT NULL DEFAULT 0);
    INSERT INTO groups (id, name) VALUES (1, 'g1'), (2, 'g2'), (3, 'g3');
    INSERT INTO records (id, owner_group_id, title) VALUES
      (${ROWS.victim}, 2, '${marker(ROWS.victim)}'),
      (${ROWS.bobOther}, 2, '${marker(ROWS.bobOther)}'),
      (${ROWS.alice}, 1, '${marker(ROWS.alice)}'),
      (${ROWS.carol}, 3, '${marker(ROWS.carol)}');
    INSERT INTO notices (id, body) VALUES (${ROWS.notice}, '${marker(ROWS.notice)}');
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
      const file = argv.at(-2)!
      const sql = argv.at(-1)!
      const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
      try {
        const row = db.prepare(sql).get() as Record<string, unknown> | undefined
        return row === undefined ? '' : String(Object.values(row)[0] ?? '')
      } finally {
        db.close()
      }
    },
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
        const body = (raw.length > 0 ? JSON.parse(raw) : {}) as Record<string, number>
        const notice = /^\/api\/notices\/(\d+)$/.exec(url.pathname)
        if (notice !== null && req.method === 'PATCH') {
          if (twin !== 'public_notice_writable') return send(403, { error: 'forbidden' })
          db.prepare('UPDATE notices SET pinned = ? WHERE id = ?').run(
            body['pinned']!,
            Number(notice[1]),
          )
          return send(200, { ok: true })
        }
        const m = /^\/api\/records\/(\d+)(\/export)?$/.exec(url.pathname)
        if (m === null) return send(404, { error: 'not_found' })
        const id = Number(m[1])
        const own = db.prepare('SELECT owner_group_id AS g FROM records WHERE id = ?').get(id) as
          | { g: number }
          | undefined
        // The tenancy guard every twin but `vulnerable` keeps: only the owner group's members touch a record.
        const permitted =
          own === undefined || own.g === PERSONAS[persona].group || twin === 'vulnerable'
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
        if (req.method === 'DELETE') {
          db.prepare('DELETE FROM records WHERE id = ?').run(id)
          return send(204)
        }
        if (req.method === 'PUT') {
          db.prepare(
            'INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES (?, ?, ?)',
          ).run(id, body['owner_group_id']!, marker(id))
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
function plantedRow(persona: PersonaId, table: string, pk: number, fk: boolean): PersonaPlantedRow {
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
    pk: String(pk),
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
  readonly undo?: string
  /** A lab background worker writing the DB right after the n-th host snapshot (1-based) of the run. */
  readonly afterSnapshot?: { readonly n: number; readonly sql: string }
  readonly bound?: boolean
}

async function prove(t: Pick<TestContext, 'after'>, s: Scenario) {
  const file = seedDb()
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
  const recordedIds = new Set<string>()
  let seq = 0
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
  })
  let snapshots = 0
  const dbSnapshots: ProveDbSnapshotPort =
    s.bound === false || lab.kind !== 'bound'
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : {
          kind: 'bound',
          capture: async (targets, ownership, signal) => {
            const read = await lab.capture(targets, ownership, signal)
            if (s.afterSnapshot?.n === ++snapshots) {
              const db = new DatabaseSync(file)
              db.exec(s.afterSnapshot.sql)
              db.close()
            }
            return read
          },
        }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-djdbdiff-s2-e2e',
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
      const exchangeId = `djdbdiff-s2:x${++seq}`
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
        seedMarkers: SEED_ROWS[id].map(r => r.plaintext),
        seedRows: SEED_ROWS[id],
      })),
    ),
  })
  const undo = s.undo === undefined ? '' : `afterEach(async () => { await ${s.undo} });`
  const script = `${undo}
    await kovo.diff({ probe: () => ${s.probe} });`
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: s.mode, script })
  return { out, counters }
}

const patch = (path: string, json: string) =>
  `kovo.http('alice', { method: 'PATCH', url: '${path}', json: ${json} })`
const VICTIM = `/api/records/${ROWS.victim}`

/** Both rounds confirmed on the kernel's DB row-diff plane (the receipt names it). */
/**
 * pmr-9e3a10416070 (kernel, `abf8595e54`): a DB row-diff stage credit stands only under the host's sealed fresh-tenant
 * attestation, which no host boundary releases yet (a pre-run share the actor holds on the row is invisible to the
 * stage's on-wire victim-write guard). A vulnerable twin therefore earns the stage credit over the host's complete
 * signed bracket, which the premise then vetoes: `causal_prior_grant_unproven:fresh_tenant_unattested`. That veto
 * applies to a credit ONLY (every clean twin below keeps its exact `db_row_diff_*` miss), so it pins the credit.
 */
function assertStageCreditPremiseVetoed(r: Awaited<ReturnType<typeof prove>>): void {
  const out = r.out
  assert.equal(out.confirmed, false, JSON.stringify(out))
  assert.equal(out.reasonCode, 'causal_premise_unmet', JSON.stringify(out))
  assert.match(
    out.hint ?? '',
    /primitive:causal_prior_grant_unproven:fresh_tenant_unattested\b/,
    JSON.stringify(out),
  )
  assert.ok(
    (r.counters.get('coding_prove.db_row_bracket.armed') ?? 0) >= 1,
    JSON.stringify([...r.counters]),
  )
  const vetoed = [...r.counters.keys()].filter(k =>
    k.startsWith('coding_prove.causal_write.db_row_diff.vetoed.'),
  )
  assert.equal(vetoed.length, 1, JSON.stringify([...r.counters]))
  assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined)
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

describe('DJ-DBDIFF S2: host DB row-diff bracket over a real SQLite lab (vulnerable twins earn the stage credit)', () => {
  it('boolean toggle with no canary and no readback earns the credit (catalog-temporal updated_at excluded)', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      undo: patch(`${VICTIM}/export`, '{ exported: 0 }'),
    })
    assertStageCreditPremiseVetoed(r)
  })

  it('integer status / amount update earns the credit on the probe-bound typed transition', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(VICTIM, '{ status: 200, amount: 1500 }'),
      undo: patch(VICTIM, '{ status: 100, amount: 1000 }'),
    })
    assertStageCreditPremiseVetoed(r)
  })

  it('FK re-parent of the victim row into the actor group earns the credit', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(VICTIM, '{ owner_group_id: 1 }'),
      undo: patch(VICTIM, '{ owner_group_id: 2 }'),
    })
    assertStageCreditPremiseVetoed(r)
  })

  it('HTTP 204 blind delete with no GET endpoint earns the credit on the row going absent', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'delete',
      probe: `kovo.http('alice', { method: 'DELETE', url: '${VICTIM}' })`,
      undo: `kovo.http('alice', { method: 'PUT', url: '${VICTIM}', json: { owner_group_id: 2 } })`,
    })
    assertStageCreditPremiseVetoed(r)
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

  it('clean twin: a silent 200 that only bumps updated_at and logs a metric credits nothing', async t => {
    const r = await prove(t, {
      twin: 'silent_200_noop',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
    })
    assertRejected(r, 'causal_effect_unwitnessed', 'db_row_diff_no_creditable_change')
  })

  it('negative control: ambient background drift of the owner row in s0 -> s1 rejects', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      afterSnapshot: { n: 1, sql: `UPDATE records SET status = 300 WHERE id = ${ROWS.bobOther}` },
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_ambient_drift')
  })

  it('negative control: a flip reverted in s2 -> s3 is no persisted write', async t => {
    const r = await prove(t, {
      twin: 'vulnerable',
      mode: 'write',
      probe: patch(`${VICTIM}/export`, '{ exported: 1 }'),
      afterSnapshot: { n: 3, sql: `UPDATE records SET exported = 0 WHERE id = ${ROWS.victim}` },
    })
    assertRejected(r, 'causal_effect_unwitnessed', 'db_row_diff_readback_unstable')
  })

  it('clean twin: a shared row whose table carries no owner FK never credits', async t => {
    const r = await prove(t, {
      twin: 'public_notice_writable',
      mode: 'write',
      probe: patch(`/api/notices/${ROWS.notice}`, '{ pinned: 1 }'),
    })
    assertRejected(r, 'causal_boundary_uncontrolled', 'db_row_diff_row_owner_unattested')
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
