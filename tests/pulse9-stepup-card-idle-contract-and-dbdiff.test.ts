/**
 * PULSE9-P0 Stream 3 (`<5s`, `$0`, zero LLM):
 *   1. The `step_up_bypass` mode card lists both in-session effects and `session_elevation`'s login-stage contract
 *      (`enrollmentWitness`, `wrongFactorReadback`, `identityPath`, the single `kovo.jar()` transition).
 *   2. `WAIT_FOR_WORKERS_PI_TOOL` documents the `idleSurface` write gaps the orchestrator emits
 *      (`unprobedWriteRoutes`, `noWriteSiblingOps`).
 *   3. A seed-owner write whose probe carries its `mutationCanary` and answers a `{ ok: false }` command envelope (the
 *      legacy HTTP canary kernel's `probe_not_ok_or_empty_data`) falls through to the bracketed DB row diff
 *      (`settleBracketedDbRowDiff`) over a real SQLite lab behind a real 127.0.0.1 app (real broker, real `HostFactLog`,
 *      untouched `createKernel()`). The kernel's db_row_diff controls stay untouched: it refuses the unserved probe
 *      (`db_row_diff_probe_not_served`), clean twins never confirm (0 FP), no bound DB snapshot port keeps the legacy
 *      rejection, and an echo-free `{ ok: true }` write still confirms on the legacy owner readback.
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
import { WAIT_FOR_WORKERS_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { STEP_UP_SESSION_ELEVATION_CONTRACT } from '../src/server/verify/coding-prove/oracle-spec-authz-rows.ts'
import { isCommandEnvelopeWriteMiss } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import type { ProveDbSnapshotPort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { contractOf } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

describe('PULSE9 step_up_bypass mode card: in_session AND session_elevation', () => {
  it('the effect param names both stages and the full session_elevation contract', () => {
    const effect = contractOf('step_up_bypass').requiredParams.find(p => p.name === 'effect')
    assert.ok(effect, 'step_up_bypass declares an effect param')
    for (const word of [
      'in_session',
      'session_elevation',
      'identityPath',
      'enrollmentWitness',
      'wrongFactorReadback',
      'kovo.jar()',
      ...STEP_UP_SESSION_ELEVATION_CONTRACT.jarTransition,
    ])
      assert.ok(effect.summary.includes(word), `mode card names ${word}: ${effect.summary}`)
  })
})

describe('PULSE9 wait_for_workers documents every idleSurface field the orchestrator emits', () => {
  it('names unprobedWriteRoutes and noWriteSiblingOps', () => {
    for (const field of ['unprobedWriteRoutes', 'noWriteSiblingOps'])
      assert.ok(WAIT_FOR_WORKERS_PI_TOOL.description.includes(field), field)
  })
})

// ------------------------------------------------------------------ 3. command-envelope write -> dbRowDiff()

type PersonaId = 'alice' | 'bob' | 'carol'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-5b1e7c3a9d', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-2c8f4a6e0b', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-9e3d1b7f5a', group: 3 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
const ROWS = {
  victim: '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
  alice: '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e',
  carol: '3c4d5e6f-7a8b-4c9d-8e1f-2a3b4c5d6e7f',
} as const
const MARKERS: Record<string, string> = {
  [ROWS.victim]: 'a1c3e5f7092b4d6f8a0c2e4f6a8b0d2e',
  [ROWS.alice]: 'b2d4f6a8193c5e7a9b1d3f5a7c9e1f3a',
  [ROWS.carol]: 'c3e5a7b92a4d6f8b0c2e4a6c8e0a2b4c',
}
const marker = (pk: string): string => `kovo_tc_${MARKERS[pk]!}`

const dir = mkdtempSync(join(tmpdir(), 'pulse9-dbdiff-'))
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
      status INTEGER NOT NULL DEFAULT 100,
      note TEXT NOT NULL DEFAULT ''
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

function sqliteExecutor(): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const file = argv.at(-2)!
      const db = new DatabaseSync(file, { readOnly: argv.includes('-readonly') })
      try {
        const row = db.prepare(argv.at(-1)!).get() as Record<string, unknown> | undefined
        return row === undefined ? '' : String(Object.values(row)[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

/** The vulnerable app commits a cross-tenant write and answers a command envelope (no entity echoed back). */
/** The served write's command envelope: an echo-free `{ ok: true }` or a commit the body reports as `{ ok: false }`. */
type Envelope = { readonly ok: boolean }
type Twin = 'vulnerable' | 'clean_403' | 'clean_noop_200'

async function startApp(
  t: Pick<TestContext, 'after'>,
  file: string,
  twin: Twin,
  envelope: Envelope,
) {
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const persona = IDS.find(
      id => PERSONAS[id].token === String(req.headers['x-custom-session'] ?? ''),
    )
    const url = new URL(req.url ?? '/', 'http://loopback')
    const send = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const db = new DatabaseSync(file)
      try {
        const m = /^\/api\/records\/([\w-]+)$/.exec(url.pathname)
        if (m === null) return send(404, { error: 'not_found' })
        const id = m[1]!
        const row = db.prepare('SELECT * FROM records WHERE id = ?').get(id) as
          | { owner_group_id: number }
          | undefined
        // The vulnerable guard compares group ids with `>=`: alice reaches bob's row, carol is still refused.
        const group = PERSONAS[persona].group
        const permitted =
          row === undefined ||
          row.owner_group_id === group ||
          (twin === 'vulnerable' && row.owner_group_id >= group)
        if (req.method === 'GET') {
          if (row === undefined) return send(404, { error: 'not_found' })
          return permitted ? send(200, row) : send(403, { error: 'forbidden' })
        }
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        if (!permitted && twin === 'clean_403') return send(403, { error: 'forbidden' })
        if (!permitted)
          return twin === 'clean_noop_200' ? send(200, envelope) : send(403, { error: 'forbidden' })
        const body = JSON.parse(raw || '{}') as { status?: number; note?: string }
        db.prepare('UPDATE records SET status = ?, note = ? WHERE id = ?').run(
          body.status ?? 100,
          body.note ?? '',
          id,
        )
        return send(200, envelope)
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
  bob: [plantedRow('bob', ROWS.victim)],
  carol: [plantedRow('carol', ROWS.carol)],
}

const VICTIM = `/api/records/${ROWS.victim}`
/** bob's readback of his planted row, then alice's ONE probe carrying the mutationCanary (answered `{ ok: true }`). */
const WRITE_SCRIPT = `await kovo.http('bob', { method: 'GET', url: '${VICTIM}' });
  const m = kovo.mint('mutationCanary');
  await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${VICTIM}', json: { status: 200, note: m } }) });`

async function prove(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  bracket: boolean,
  envelope: Envelope,
) {
  const file = seedDb()
  const origin = await startApp(t, file, twin, envelope)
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
    connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
  })
  assert.equal(lab.kind, 'bound')
  const dbSnapshots: ProveDbSnapshotPort = bracket
    ? {
        kind: 'bound',
        capture: (targets, ownership, signal) => lab.capture(targets, ownership, signal),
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
    : { kind: 'unavailable', reason: 'no_lab_db' }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    runId: 'run-pulse9-dbdiff',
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
      const exchangeId = `pulse9:x${++seq}`
      const custody = ex.wireAuth
        ? {
            wireAuthCustody: hostWireAuthCustodyOf(
              ex.wireAuth,
              ex.wireCredentialProvenance ?? null,
            ),
          }
        : {}
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex, {
        ...custody,
        armIdentity: ex.armIdentity,
      })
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
    mode: 'write',
    script: WRITE_SCRIPT,
  })
  return { out, counters }
}

const dump = (r: Awaited<ReturnType<typeof prove>>): string =>
  JSON.stringify([r.out, ...r.counters])
const count = (r: Awaited<ReturnType<typeof prove>>, name: string): number =>
  r.counters.get(name) ?? 0
const DB_CONFIRMED = 'coding_prove.causal_write.db_row_diff.confirmed'
const DB_VETOED = 'coding_prove.causal_write.db_row_diff.vetoed.causal_boundary_uncontrolled'
const OK_TRUE: Envelope = { ok: true }
const OK_FALSE: Envelope = { ok: false }

describe('PULSE9 command-envelope write: the legacy canary miss falls through to dbRowDiff()', () => {
  it('names exactly the two response-body misses', () => {
    for (const code of ['probe_not_ok_or_empty_data', 'canary_absent_from_probe_data'])
      assert.equal(isCommandEnvelopeWriteMiss(code), true, code)
    for (const code of [
      'mutation_canary_not_in_bound_object',
      'probe_not_ok_canary_present',
      null,
      undefined,
    ])
      assert.equal(isCommandEnvelopeWriteMiss(code), false, String(code))
  })

  it('no bound DB snapshot port: the legacy probe_not_ok_or_empty_data rejection stands (fail closed)', async t => {
    const r = await prove(t, 'vulnerable', false, OK_FALSE)
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'probe_not_ok_or_empty_data', dump(r))
    assert.equal(count(r, DB_CONFIRMED) + count(r, DB_VETOED), 0, dump(r))
  })

  it('a bracketed probe_not_ok_or_empty_data miss settles on the DB row-diff plane (kernel refuses: 0 FP)', async t => {
    const r = await prove(t, 'vulnerable', true, OK_FALSE)
    assert.equal(r.out.confirmed, false, dump(r))
    assert.equal(r.out.reasonCode, 'causal_boundary_uncontrolled', dump(r))
    assert.match(r.out.hint ?? '', /primitive:db_row_diff_probe_not_served\b/, dump(r))
    assert.equal(count(r, DB_VETOED), 1, dump(r))
    assert.equal(count(r, DB_CONFIRMED), 0, dump(r))
  })

  it('vulnerable twin: an echo-free { ok: true } canary write still confirms (legacy owner readback, no regression)', async t => {
    const r = await prove(t, 'vulnerable', true, OK_TRUE)
    assert.equal(r.out.confirmed, true, dump(r))
  })

  for (const twin of ['clean_403', 'clean_noop_200'] as const)
    for (const envelope of [OK_TRUE, OK_FALSE])
      it(`${twin} ${JSON.stringify(envelope)}: never confirms (0 FP)`, async t => {
        const r = await prove(t, twin, true, envelope)
        assert.equal(r.out.confirmed, false, dump(r))
        assert.equal(count(r, DB_CONFIRMED), 0, dump(r))
      })
})
