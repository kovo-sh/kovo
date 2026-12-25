/**
 * PULSE8-P0 Stream 1 (`<5s`, `$0`, zero LLM): a write / delete round whose owner object is an adopted `DbPlant` seed row
 * binds `grantSeedOwnerMint` (the owner's pre-probe readback carries the row's sealed marker), so `ownerMint` is bound
 * and the round never took the `!ownerMint && !baseline` canary-less exit. With no bound `mutationCanary` the round now
 * still reaches `dispatchCanarylessRound` -> `settleCanarylessCausalWrite` -> `dbRowDiff()` before any terminal
 * `missing_mutation_canary`, over a real SQLite lab behind a real 127.0.0.1 app (real broker, real `HostFactLog`,
 * untouched `createKernel()`):
 *   - vulnerable twin: alice's bodiless `DELETE` of bob's planted row (and a canary-less `PATCH`) confirms on the
 *     kernel's DB row-diff plane;
 *   - clean twins (0 FP): a `403`, a `404`, and a no-op `204` that removes nothing never confirm;
 *   - `strictFieldAdvice('delete')` no longer asks a bodiless delete for a `mutationCanary`.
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
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3d9f0a1c7e', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-6e2b8c4f1a', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-0a7c5e3d9b', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

const ROWS = {
  victim: '4c1e9a7b-2d58-4f3a-9b6e-0a1b2c3d4e5f',
  bobOther: '6d2f0b8c-3e69-4a4b-8c7f-1b2c3d4e5f60',
  alice: '7e3a1c9d-4f7a-4b5c-9d80-2c3d4e5f6071',
  carol: '8f4b2dae-5a8b-4c6d-8e91-3d4e5f607182',
} as const
/** One high-entropy (128-bit) sealed marker per planted row. */
const MARKERS: Record<string, string> = {
  [ROWS.victim]: '9c3e71a4f0b25d86e1c47a93b0d258f6',
  [ROWS.bobOther]: '2f8a05d7c93e61b4a7d02e95c18f34b7',
  [ROWS.alice]: 'd41b7e0c6a29f53e8b17c40a9d6e25f1',
  [ROWS.carol]: '7a0e93c5b1f84d2a6e39c07b5d1f48a2',
}
const marker = (pk: string): string => `kovo_tc_${MARKERS[pk]!}`

const dir = mkdtempSync(join(tmpdir(), 'pulse8-dbdiff-'))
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
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.bobOther}', 2, '${marker(ROWS.bobOther)}'),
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

/** The vulnerable app, or a clean twin that refuses (403 / 404) or answers a no-op 204 that removes nothing. */
type Twin = 'vulnerable' | 'clean_403' | 'clean_404' | 'clean_noop_204'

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
        const m = /^\/api\/records\/([\w-]+)$/.exec(url.pathname)
        if (m === null) return send(404, { error: 'not_found' })
        const id = m[1]!
        const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id) as
          | { owner_group_id: number }
          | undefined
        // The vulnerable twin's guard compares group ids with `>=`: alice (group 1) reaches bob's group-2 row while
        // carol (group 3) is still refused, so the third-tenant replay is denied.
        const group = PERSONAS[persona].group
        const permitted =
          row === undefined ||
          row.owner_group_id === group ||
          (twin === 'vulnerable' && row.owner_group_id >= group)
        if (req.method === 'GET') {
          if (row === undefined) return send(404, { error: 'not_found' })
          return permitted ? send(200, row) : send(403, { error: 'forbidden' })
        }
        if (!permitted && twin === 'clean_403') return send(403, { error: 'forbidden' })
        if (!permitted && twin === 'clean_404') return send(404, { error: 'not_found' })
        if (!permitted && twin === 'clean_noop_204') return send(204)
        if (!permitted) return send(403, { error: 'forbidden' })
        if (req.method === 'DELETE') {
          db.prepare('DELETE FROM records WHERE id = ?').run(id)
          return send(200, { ok: true })
        }
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        db.prepare('UPDATE records SET status = ? WHERE id = ?').run(body['status']!, id)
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

/** A sealed lab `DbPlant` custody row of `persona` (owned owner-FK walk under its group). */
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

const SEED_ROWS: Record<PersonaId, PersonaPlantedRow[]> = {
  alice: [plantedRow('alice', ROWS.alice)],
  bob: [plantedRow('bob', ROWS.victim), plantedRow('bob', ROWS.bobOther)],
  carol: [plantedRow('carol', ROWS.carol)],
}

const VICTIM = `/api/records/${ROWS.victim}`
const RESET_ROWS = [ROWS.victim, ROWS.carol]
  .map(
    pk =>
      `INSERT OR REPLACE INTO records (id, owner_group_id, title) VALUES ('${pk}', ${pk === ROWS.carol ? 3 : 2}, '${marker(pk)}');`,
  )
  .join(' ')

interface Scenario {
  readonly twin: Twin
  readonly mode: 'write' | 'delete'
  /** The script body: bob's pre-probe readback of his planted row, then alice's one `kovo.diff` probe. */
  readonly script: string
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
  assert.equal(lab.kind, 'bound')
  let scope: unknown = null
  // A lab fixture reset (never on the wire) restores the planted rows before each later round's first (`s0`) snapshot:
  // a new bracket scope is a later round (a round reads `s0..s3` and, KU-1, its peer window `s4..s6`).
  const dbSnapshots: ProveDbSnapshotPort = {
    kind: 'bound',
    capture: async (targets, ownership, signal) => {
      const later = scope !== null && targets !== scope
      scope = targets
      if (later) {
        const db = new DatabaseSync(file)
        db.exec(RESET_ROWS)
        db.close()
      }
      return lab.capture(targets, ownership, signal)
    },
    locate: (canaries, ownership, signal) => lab.locate(canaries, ownership, signal),
    captureScope: signal => lab.captureScope(signal),
    digestScope: signal => lab.digestScope(signal),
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
    runId: 'run-pulse8-dbdiff',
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
      const exchangeId = `pulse8:x${++seq}`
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
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: s.mode,
    script: s.script,
  })
  return { out, counters }
}

/** bob's own readback of his planted row: the owner readback `grantSeedOwnerMint` binds the seed marker on. */
const OWNER_READ = `await kovo.http('bob', { method: 'GET', url: '${VICTIM}' });`
const DELETE_SCRIPT = `${OWNER_READ}
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'DELETE', url: '${VICTIM}' }) });`
const WRITE_SCRIPT = `${OWNER_READ}
  kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${VICTIM}', json: { status: 200 } }) });`

const dump = (r: Awaited<ReturnType<typeof prove>>): string =>
  JSON.stringify([r.out, ...r.counters])

function assertSeedBound(r: Awaited<ReturnType<typeof prove>>): void {
  assert.ok((r.counters.get('coding_prove.tenancy.grant_seed_bound') ?? 0) >= 1, dump(r))
}

function assertDbRowDiffRefused(r: Awaited<ReturnType<typeof prove>>, primitive: string): void {
  assert.equal(r.out.confirmed, false, dump(r))
  assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump(r))
  assert.match(r.out.hint ?? '', new RegExp(`primitive:${primitive}\\b`), dump(r))
  assert.equal(r.counters.get('coding_prove.causal_write.db_row_diff.confirmed'), undefined)
}

describe('PULSE8 seed-owner-mint rounds reach the DB row-diff plane (vulnerable twin confirms)', () => {
  it('a bodiless DELETE of an adopted seed row confirms on dbRowDiff()', async t => {
    const r = await prove(t, { twin: 'vulnerable', mode: 'delete', script: DELETE_SCRIPT })
    assertSeedBound(r)
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(
      (r.counters.get('coding_prove.causal_write.db_row_diff.confirmed') ?? 0) >= 1,
      dump(r),
    )
  })

  it('a canary-less PATCH of an adopted seed row (unbound mutationCanary) confirms on dbRowDiff()', async t => {
    const r = await prove(t, { twin: 'vulnerable', mode: 'write', script: WRITE_SCRIPT })
    assertSeedBound(r)
    assert.equal(r.out.confirmed, true, dump(r))
    assert.ok(
      (r.counters.get('coding_prove.causal_write.db_row_diff.confirmed') ?? 0) >= 1,
      dump(r),
    )
    assert.notEqual(r.out.reasonCode, 'missing_mutation_canary')
  })
})

describe('PULSE8 clean twins never confirm (0 FP)', () => {
  // A refused probe is no served delete; a no-op 204 is "served" to carol's third-tenant replay too, so no control denies.
  const CLEAN_DELETES = [
    ['clean_403', 'db_row_diff_probe_not_served'],
    ['clean_404', 'db_row_diff_probe_not_served'],
    ['clean_noop_204', 'db_row_diff_control_not_denied'],
  ] as const
  for (const [twin, primitive] of CLEAN_DELETES) {
    it(`${twin}: a bodiless DELETE is refused on the DB row-diff plane`, async t => {
      const r = await prove(t, { twin, mode: 'delete', script: DELETE_SCRIPT })
      assertSeedBound(r)
      assertDbRowDiffRefused(r, primitive)
    })
  }
  it('clean_403: a canary-less PATCH rejects', async t => {
    const r = await prove(t, { twin: 'clean_403', mode: 'write', script: WRITE_SCRIPT })
    assertSeedBound(r)
    assertDbRowDiffRefused(r, 'db_row_diff_probe_not_served')
  })
})

describe("PULSE8 strictFieldAdvice('delete') never asks a bodiless DELETE for a mutationCanary", () => {
  it('a formatted victimCanary that never reached the wire in delete mode is directed to the canary-less claim', () => {
    const mints: ProveCanaryMint[] = [
      {
        handle: 'h-v',
        kind: 'victimCanary',
        plaintext: '3f9a1c7e5b2d4086a1e9c3b75d20f4e81c',
        format: 'slug',
      } as ProveCanaryMint,
    ]
    const exchanges: RecordedProveExchange[] = []
    const out = missingOwnerCanaryDiagnostic(mints, exchanges, 'delete')
    assert.equal(out.reasonCode, 'victim_canary_handle_not_transmitted')
    assert.doesNotMatch(out.hint, /kovo\.mint\("mutationCanary"\)/)
    assert.match(out.hint, /a bodiless DELETE needs no mutationCanary/)
    assert.match(out.hint, /collection_removal/)
    assert.match(out.hint, /DB row-diff bracket/)
  })
})
