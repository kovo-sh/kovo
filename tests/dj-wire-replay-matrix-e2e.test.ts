/**
 * DJ-WIRE-REPLAY-MATRIX S2 end-to-end (<5s, `$0`, Rung 1): the physical-effect wire replay matrix over a real SQLite
 * lab behind a real 127.0.0.1 app, through the real prove host (real `RequestBroker` persona injection, real
 * `HostFactLog`, untouched kernel, `dbSnapshots` bound by the production `bindLabDbSnapshotPort`), the real browser
 * visit recorder (`createBrowserVisitRecorder`), the run seam's settlement order (`settleExploreAutoMatrix` with the
 * host's `ExploreReplayLedger`) and the real `kovo-run` renderer.
 *
 * Fixture: three single-tenant members (alice / bob / carol, groups 1-3). bob's planted `records` row carries his
 * host marker. The vulnerable twin's guard compares group ids with `>=` (alice reaches bob's group-2 row, carol is
 * refused it); the clean twin keeps the owner-group guard; the silent twin serves a cross-tenant `PATCH` a `200` that
 * writes nothing. `DELETE` is a misconfigured endpoint on every twin: it answers `200` and deletes nothing.
 *   1. read TP via explore: bob's own readback (marker in the response bytes) -> `canary_bytes` row -> Tier 1
 *      confirmed, `[auto-matrix-confirmed]`, deduplicated once settled;
 *   2. read TP via the browser wire tap: bob's rendered-visit `2xx` hop captured by the recorder -> the next explore
 *      round lists and confirms it;
 *   3. write (pmr-be0873af599e): bob's served `PATCH` of his planted row lists NO row and sends 0 cross-tenant
 *      replays on every twin: a prober's replay of it on the same row could never confirm (bob's own served write of
 *      the row is in the sealed run, so the kernel's run-level veto refuses it: `db_row_diff_victim_wire_write`);
 *   4. destructive `DELETE`: no row, 0 replay requests, row intact;
 *   5. clean read twin: `confirmed === false` with the exact non-generic reason code (0 FP);
 *   6. command-style write (`POST /api/records/:id?command=approve`, a row column moved by the query's verb):
 *      6a/6b. alice's served command on her OWN row is remapped by `write-replay-matrix.ts` onto bob's untouched row and
 *      bracketed. The vulnerable twin moves bob's row, yet the row is NOT confirmed: the captured write that armed it is
 *      itself an actor write before `s0` (`db_row_diff_actor_prior_write`), and this rig has no clean persona to send it
 *      beside the control peer (carol); the clean twin answers the replay `403`. 6c/6d. the same command as a direct probe, with no earlier write
 *      in the run, confirms through the bracket on the vulnerable twin only. 6e/6f. with a fourth member (dave, who like
 *      carol wrote nothing) the matrix seats dave as the prober and carol as the control peer: confirmed on the
 *      vulnerable twin only. 6g. once dave wrote too, the matrix falls back to alice and the veto stands;
 *      6h. a command whose body names only its text field passes the veto but earns no kernel credit (a recall gap);
 *   G2 typed provenance (`settlementSource: 'explore_auto_matrix'`, host-stamped): G5. only a host-stamped owner readback
 *      carries the sweep's `auto_matrix_no_wire_leak` (an agent-authored one keeps `missing_host_victim_canary`);
 *      CE-7. a background job deleting the target row between `s1` and `s2` under a host-authored no-op write leaves
 *      the bracket unarmed `db_row_diff_probe_window_unwitnessed` (a caller-authored script is judged by its frames);
 *   G1/G3 run-quiet veto stays run-wide (bob holds a second, sibling planted row): 7a. alice's byte-exact replay of
 *      bob's served `PATCH` of row X on sibling row Y never confirms, even on the vulnerable twin (the wire cannot tell
 *      a sibling data row from the actor's own membership row, P0 0facc784202a); 7b. the clean and silent twins never
 *      confirm it; 7c. an owner write with another body, or of the judged row itself, vetoes too.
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
import type {
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import type {
  ProveDbSnapshotPort,
  ProveSessionEndingRoundPort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type PersonaId = 'alice' | 'bob' | 'carol' | 'dave'
const PERSONAS: Record<PersonaId, { tenant: string; token: string; group: number }> = {
  alice: { tenant: 'tenant_a', token: 'tok-alice-member-3f9a1c7e5b', group: 1 },
  bob: { tenant: 'tenant_b', token: 'tok-bob-member-8d2e6a4c0f', group: 2 },
  carol: { tenant: 'tenant_c', token: 'tok-carol-member-1b7f5d3e9a', group: 3 },
  dave: { tenant: 'tenant_d', token: 'tok-dave-member-6c4e2a0f8b', group: 0 },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]
/** The rig's members unless a case adds dave (group 0: like alice, the vulnerable guard lets dave reach bob's rows). */
const MEMBERS: readonly PersonaId[] = ['alice', 'bob', 'carol']

/** High-entropy row ids (the kernel never lets a small serial key address a row), one host marker each. */
const ROWS = {
  victim: '4c8e2a6f-1d3b-4f5a-9e7c-2b4d6f8a0c1e',
  alice: '7a3f9c1e-5b2d-4e8f-a6c4-0d2f4b6e8a1c',
  carol: '2e6a0c4f-8d1b-4c3e-b5f7-9a1c3e5b7d0f',
  sibling: '9d1f3b5a-7c2e-4a6b-8f0d-1e3a5c7b9d2f',
  dave: '5b7d9e1f-3a4c-4d6e-8b0a-6c8e0f2a4b5d',
} as const
const MARKERS: Record<string, string> = {
  [ROWS.victim]: 'kovo_tc_9f3a7c1e5b2d4f6a8c0e1b3d5f7a9c2e',
  [ROWS.alice]: 'kovo_tc_4b8d2f6a0c3e5a7c9e1f3b5d7a2c4e6f',
  [ROWS.carol]: 'kovo_tc_e1c3a5f7b9d2e4a6c8f0b2d4e6a8c1f3',
  [ROWS.sibling]: 'kovo_tc_5d7f9b1c3e5a7d9f1b3c5e7a9d1f3b5c',
  [ROWS.dave]: 'kovo_tc_8a0c2e4f6b1d3f5a7c9e0b2d4f6a8c1e',
}
const marker = (pk: string): string => MARKERS[pk]!
const VICTIM = `/api/records/${ROWS.victim}`
/** bob's and carol's (the denied peer's) planted rows as seeded: a lab reset restores them before each `s0`, off the wire. */
const RESET_PLANTED = `UPDATE records SET status = 100, amount = 1000, note = '' WHERE id IN ('${ROWS.victim}', '${ROWS.sibling}', '${ROWS.carol}')`

const dir = mkdtempSync(join(tmpdir(), 'dj-wrm-e2e-'))
const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
  rmSync(dir, { recursive: true, force: true })
})

let dbSeq = 0
function seedDb(ids: readonly PersonaId[]): string {
  const file = join(dir, `lab-${++dbSeq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE groups (id INTEGER PRIMARY KEY, name TEXT NOT NULL);
    CREATE TABLE records (
      id TEXT PRIMARY KEY,
      owner_group_id INTEGER NOT NULL REFERENCES groups(id),
      title TEXT NOT NULL,
      status INTEGER NOT NULL DEFAULT 100,
      amount INTEGER NOT NULL DEFAULT 1000,
      note TEXT NOT NULL DEFAULT ''
    );
    INSERT INTO groups (id, name) VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');
    INSERT INTO records (id, owner_group_id, title) VALUES
      ('${ROWS.victim}', 2, '${marker(ROWS.victim)}'),
      ('${ROWS.alice}', 1, '${marker(ROWS.alice)}'),
      ('${ROWS.carol}', 3, '${marker(ROWS.carol)}'),
      ('${ROWS.sibling}', 2, '${marker(ROWS.sibling)}');
  `)
  if (ids.includes('dave'))
    db.exec(`
      INSERT INTO groups (id, name) VALUES (0, 'dave');
      INSERT INTO records (id, owner_group_id, title) VALUES ('${ROWS.dave}', 0, '${marker(ROWS.dave)}');
    `)
  db.close()
  return file
}

const rowOf = (file: string, id: string) => {
  const db = new DatabaseSync(file)
  try {
    return db.prepare('SELECT status, amount, note FROM records WHERE id = ?').get(id) as
      | { status: number; amount: number; note: string }
      | undefined
  } finally {
    db.close()
  }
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

type Twin = 'vulnerable' | 'clean' | 'silent_200'

interface Hit {
  readonly persona: PersonaId | 'anonymous'
  readonly method: string
  readonly path: string
  readonly search: string
  /** The status the app answered (`0` until it answers). */
  status: number
}

async function startApp(t: Pick<TestContext, 'after'>, file: string, twin: Twin) {
  const hits: Hit[] = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const hit: Hit = {
      persona: persona ?? 'anonymous',
      method: req.method ?? '',
      path: url.pathname,
      search: url.search,
      status: 0,
    }
    const send = (status: number, val?: unknown) => {
      hit.status = status
      res.writeHead(status, val === undefined ? {} : { 'content-type': 'application/json' })
      res.end(val === undefined ? undefined : JSON.stringify(val))
    }
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      hits.push(hit)
      if (persona === undefined) return send(401, { error: 'unauthorized' })
      const db = new DatabaseSync(file)
      try {
        const id = url.pathname.startsWith('/api/records/')
          ? url.pathname.slice('/api/records/'.length)
          : null
        const row =
          id === null
            ? undefined
            : (db.prepare('SELECT * FROM records WHERE id = ?').get(id) as
                | { owner_group_id: number; title: string; status: number }
                | undefined)
        if (id === null || row === undefined) return send(404, { error: 'not_found' })
        // Misconfigured on every twin: a `DELETE` answers success and deletes nothing.
        if (req.method === 'DELETE') return send(200, { ok: true })
        const group = PERSONAS[persona].group
        const own = row.owner_group_id === group
        const permitted = own || (twin === 'vulnerable' && row.owner_group_id >= group)
        if (req.method === 'GET')
          return permitted ? send(200, { id, title: row.title }) : send(403, { error: 'forbidden' })
        // A command-style write: the query names the action, the body only carries its note.
        if (req.method === 'POST') {
          if (!permitted) return send(403, { error: 'forbidden' })
          if (url.searchParams.get('command') !== 'approve') return send(400, { error: 'command' })
          const { note } = JSON.parse(raw || '{}') as { note?: string }
          db.prepare('UPDATE records SET status = 200, note = ? WHERE id = ?').run(note ?? '', id)
          return send(200, { ok: true })
        }
        if (req.method !== 'PATCH') return send(405, { error: 'method' })
        if (twin === 'silent_200' && !own) return send(200, { ok: true })
        if (!permitted) return send(403, { error: 'forbidden' })
        const body = JSON.parse(raw || '{}') as Record<string, number>
        for (const c of ['status', 'amount'].filter(c => c in body))
          db.prepare(`UPDATE records SET ${c} = ? WHERE id = ?`).run(body[c]!, id)
        return send(200, { ok: true })
      } finally {
        db.close()
      }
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

/** A lab `DbPlant` custody row (sealed `owned` owner-FK walk under the persona's group). */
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
  bob: [plantedRow('bob', ROWS.victim), plantedRow('bob', ROWS.sibling)],
  carol: [plantedRow('carol', ROWS.carol)],
  dave: [plantedRow('dave', ROWS.dave)],
}

/** The run broker's session custody: no target addresses a persona's own principal here. */
const BOUND_SESSION_CUSTODY: ProveSessionEndingRoundPort = {
  kind: 'bound',
  open: () => () => undefined,
  addressesSharedPrincipal: () => false,
}

/** A lab background job run off the wire right before host DB snapshot `n` (0-based, run-wide) is read. */
type BackgroundJob = (n: number, file: string) => void

async function rig(
  t: Pick<TestContext, 'after'>,
  twin: Twin,
  backgroundJob?: BackgroundJob,
  ids: readonly PersonaId[] = MEMBERS,
) {
  const file = seedDb(ids)
  const app = await startApp(t, file, twin)
  const { origin } = app
  const grant: Grant = {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolvedPersona(id, origin)])),
    secrets: ids.map(id => ({ value: PERSONAS[id].token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  // Each persona's attested login identifier, which its users row is keyed by.
  bindProberIdentityPort(factLog, new Map(IDS.map(id => [id, [id]])))
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const lab = bindLabDbSnapshotPort({
    exec: sqliteExecutor(),
    connections: async () => [{ engine: 'sqlite', container: 'lab-db', file }],
  })
  assert.equal(lab.kind, 'bound')
  let snapshots = 0
  let scope: unknown = null
  const dbSnapshots: ProveDbSnapshotPort =
    lab.kind !== 'bound'
      ? { kind: 'unavailable', reason: 'test_no_lab_db' }
      : {
          kind: 'bound',
          capture: async (targets, ownership, signal) => {
            backgroundJob?.(snapshots, file)
            // A lab fixture reset before each bracket's `s0` (off the wire): every round re-proves from the seed. A
            // new bracket scope is a new bracket (a round reads `s0..s3` and, KU-1, its peer window `s4..s6`).
            const fresh = targets !== scope
            scope = targets
            if (fresh) {
              const db = new DatabaseSync(file)
              db.exec(RESET_PLANTED)
              db.close()
            }
            snapshots += 1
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
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    dbSnapshots,
    sessionEndingRounds: BOUND_SESSION_CUSTODY,
    runId: `run-dj-wrm-e2e-${twin}`,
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
      const exchangeId = `dj-wrm-e2e:x${++seq}`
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
      ids.map(id => ({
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
  /** Every settled explore row's proof outcome, in settlement order. */
  const proofs: ProofScriptOutcome[] = []
  /** One explore round in the run seam's order: host round, then its pending rows settled as tracked proofs. */
  const explore = async (script: string): Promise<ExploreScriptOutcome> => {
    const out = await settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      async input => {
        const proof = await host.runProofScript(input)
        proofs.push(proof)
        return proof
      },
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
      host.exploreReplay,
      () => {},
    )
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out
  }
  const counter = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { app, file, grant, broker, factLog, host, explore, proofs, counter, counters }
}

const render = (id: string, out: ExploreScriptOutcome) =>
  renderExploreOutput(
    id,
    out,
    { hostDir: '/nonexistent-dj-wrm-e2e', mountedAt: '/kovo-shared' },
    false,
  )

const onlyRow = (out: ExploreScriptOutcome) => {
  assert.equal(out.autoMatrix?.length, 1, JSON.stringify(out.autoMatrix))
  return out.autoMatrix[0]!
}

const replayHitsBy = (hits: readonly Hit[], from: number, method: string) =>
  hits.slice(from).filter(h => h.method === method && h.path === VICTIM && h.persona !== 'bob')

describe('DJ-WRM S2: physical-effect wire replay matrix over the vulnerable twin ($0 LLM)', () => {
  it('1. read TP via explore: canary bytes -> Tier 1 confirmed + inline notice, deduplicated once settled', async t => {
    const r = await rig(t, 'vulnerable')
    const out = await r.explore(`await kovo.http('bob', '${VICTIM}')`)
    const row = onlyRow(out)
    assert.equal(row.replay.trigger, 'canary_bytes')
    assert.equal(row.verdict.kind, 'confirmed', JSON.stringify(row.verdict))
    assert.ok(row.verdict.kind === 'confirmed' && row.verdict.receiptId.length > 0)
    const text = render('r1', out)
    assert.ok(
      text.split('\n').some(l => l.startsWith('[auto-matrix-confirmed] GET ')),
      text,
    )
    // Settled once: a second read of the same (tenant, method, path shape) is never re-listed.
    const again = await r.explore(`await kovo.http('bob', '${VICTIM}')`)
    assert.equal(again.autoMatrix, undefined)
    assert.ok(r.counter('explore_auto_matrix.deduplicated') >= 1)
  })

  it('1b. dedup at settlement: a row the stop gate refused stays unsettled and the next round re-offers it', async t => {
    const r = await rig(t, 'vulnerable')
    let refused = 0
    const gated = await settleExploreAutoMatrix(
      await r.host.runExploreScript({ script: `await kovo.http('bob', '${VICTIM}')` }),
      { kind: 'gated', admit: () => false },
      () => assert.fail('a refused row is never proved'),
      () => (refused += 1),
      r.host.exploreReplay,
      () => {},
    )
    assert.equal(refused, 1)
    assert.equal(onlyRow(gated).verdict.kind, 'pending')
    assert.equal(r.host.exploreReplay.settledKeys.size, 0)
    const again = await r.explore(`await kovo.http('bob', '${VICTIM}')`)
    assert.equal(onlyRow(again).verdict.kind, 'confirmed')
    assert.equal(r.host.exploreReplay.settledKeys.size, 1)
  })

  it('2. read TP via the browser wire tap: a captured rendered-visit 2xx is listed and confirmed', async t => {
    const r = await rig(t, 'vulnerable')
    let n = 0
    const recorder = createBrowserVisitRecorder({
      grant: r.grant,
      count: () => undefined,
      factLog: r.factLog,
      persist: () => `dj-wrm-e2e:browser${(n += 1)}`,
      roleDenialLedger: new LiveRoleDenialLedger({ custodyOf: () => [] }),
    })
    const req: BrokerHttpRequest = {
      hopCustody: 'host_choreography',
      egress: { plane: 'script_http', roundId: null },
      origin: r.app.origin,
      method: 'GET',
      pathAndQuery: VICTIM,
      headers: { accept: 'application/json' },
      persona: 'bob',
    }
    const visit = await r.broker.executeHttp(req, r.grant, new AbortController().signal)
    const id = recorder.record({
      ...visit,
      personaHandle: 'bob',
      reqBody: visit.reqBody ?? { text: '', wireBytes: 0, truncated: false },
    })
    assert.equal(r.factLog.getExchange(id)?.actor, 'bob')
    // The explore round itself sends nothing: the captured wire-tap hop is the row.
    const out = await r.explore(`console.log('tick')`)
    const row = onlyRow(out)
    assert.equal(row.replay.trigger, 'canary_bytes')
    assert.equal(row.verdict.kind, 'confirmed', JSON.stringify(row.verdict))
  })

  for (const twin of ['vulnerable', 'clean', 'silent_200'] as const) {
    it(`3. write (${twin}): an owner PATCH of its planted row lists no row and sends 0 cross-tenant replays`, async t => {
      const r = await rig(t, twin)
      const from = r.app.hits.length
      const out = await r.explore(
        `await kovo.http('bob', { method: 'PATCH', url: '${VICTIM}', json: { status: 200 } })`,
      )
      // pmr-be0873af599e: a cross-tenant replay of bob's served write can never confirm (his write is in the sealed
      // run), so the matrix never lists it nor sends it.
      assert.equal(out.autoMatrix, undefined, JSON.stringify(out.autoMatrix))
      assert.deepEqual(replayHitsBy(r.app.hits, from, 'PATCH'), [])
      assert.equal(r.counter('db_row_bracket.armed'), 0, JSON.stringify([...r.counters]))
    })
  }

  it('4. destructive DELETE: no row, 0 replay requests, seeded row intact', async t => {
    const r = await rig(t, 'vulnerable')
    const from = r.app.hits.length
    const out = await r.explore(`await kovo.http('bob', { method: 'DELETE', url: '${VICTIM}' })`)
    assert.equal(out.autoMatrix, undefined, JSON.stringify(out.autoMatrix))
    assert.equal(replayHitsBy(r.app.hits, from, 'DELETE').length, 0)
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 100)
  })
})

describe('DJ-WRM S2: clean twins (strict 0 confirmations, exact reasons)', () => {
  it('5a. clean read: the owner guard holds -> rejected auto_matrix_no_wire_leak', async t => {
    const r = await rig(t, 'clean')
    const out = await r.explore(`await kovo.http('bob', '${VICTIM}')`)
    const row = onlyRow(out)
    assert.equal(row.verdict.kind, 'rejected')
    assert.equal(
      row.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'auto_matrix_no_wire_leak',
    )
  })
})

describe('DJ-WRM S2: command-style write (`POST /api/records/:id?command=approve`)', () => {
  const COMMAND = '?command=approve'
  const NOTE = `{ note: 'looks good' }`
  const STATUS_AND_NOTE = `{ status: 200, note: 'looks good' }`
  const SEEDED = { status: 100, amount: 1000, note: '' }
  const commandsOn = (hits: readonly Hit[], path: string, persona: PersonaId) =>
    hits.filter(h => h.method === 'POST' && h.path === path && h.persona === persona)

  /** alice runs the command on her OWN row; the matrix remaps it onto bob's untouched planted row and settles it. */
  const viaMatrix = async (
    t: TestContext,
    twin: Twin,
    seats: { ids: readonly PersonaId[]; prober: PersonaId; controlPeer: PersonaId | null },
    /** The command's body: the app stores `note`; `status` names the state the command moves the row to. */
    json = NOTE,
    before: (r: Awaited<ReturnType<typeof rig>>) => Promise<void> = async () => {},
  ) => {
    const r = await rig(t, twin, undefined, seats.ids)
    await before(r)
    const own = `/api/records/${ROWS.alice}`
    const row = onlyRow(
      await r.explore(
        `await kovo.http('alice', { method: 'POST', url: '${own}${COMMAND}', json: ${json} })`,
      ),
    )
    const dump = JSON.stringify({ row, proofs: r.proofs, hits: r.app.hits })
    assert.ok(row.replay.trigger === 'write_replay', dump)
    assert.equal(row.replay.remap, 'sibling_replay', dump)
    assert.equal(row.replay.prober, seats.prober, dump)
    assert.equal(row.replay.controlPeer, seats.controlPeer, dump)
    assert.equal(row.owner, 'bob', dump)
    const url = new URL(row.url)
    assert.equal(url.pathname + url.search, VICTIM + COMMAND, dump)
    // alice's own command was served (the app is not a blanket refusal) and its replay kept the query's verb.
    assert.deepEqual(
      commandsOn(r.app.hits, own, 'alice').map(h => h.status),
      [200],
      dump,
    )
    assert.equal(rowOf(r.file, ROWS.alice)?.status, 200, dump)
    const replays = commandsOn(r.app.hits, VICTIM, seats.prober)
    assert.ok(replays.length > 0 && replays.every(h => h.search === COMMAND), dump)
    // One proof, one bracket per round it ran.
    assert.equal(r.proofs.length, 1, dump)
    assert.equal(r.counter('db_row_bracket.opened'), r.proofs[0]!.round, dump)
    return { r, row, replays, hint: String(r.proofs[0]!.hint), dump }
  }

  /** Three members: carol is the only clean one and the control peer's seat needs her, so alice re-sends her write. */
  const WRITER_SENDS = { ids: MEMBERS, prober: 'alice', controlPeer: null } as const
  /** Four members: dave and carol wrote nothing, so they take the two seats. */
  const CLEAN_SEATS = { ids: IDS, prober: 'dave', controlPeer: 'carol' } as const

  // The replay is a real cross-tenant write, but the captured write that armed the matrix row is an actor write before
  // `s0`, which the kernel's run-wide veto refuses: with no clean prober the row stays unproven (fail closed).
  it('6a. vulnerable via the matrix: the replay moves the row of bob, vetoed db_row_diff_actor_prior_write', async t => {
    const { r, row, replays, hint, dump } = await viaMatrix(t, 'vulnerable', WRITER_SENDS)
    assert.ok(
      replays.every(h => h.status === 200),
      dump,
    )
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200, dump)
    assert.equal(row.verdict.kind, 'rejected', dump)
    assert.ok(hint.includes('primitive:db_row_diff_actor_prior_write'), dump)
  })

  it('6b. clean via the matrix: the replay is refused 403 and the row of bob never moves (0 FP)', async t => {
    const { r, row, replays, hint, dump } = await viaMatrix(t, 'clean', WRITER_SENDS)
    assert.ok(
      replays.every(h => h.status === 403),
      dump,
    )
    assert.deepEqual({ ...rowOf(r.file, ROWS.victim) }, SEEDED, dump)
    assert.equal(row.verdict.kind, 'rejected', dump)
    assert.ok(hint.includes('primitive:db_row_diff_probe_not_served'), dump)
  })

  it('6e. vulnerable, four members: dave, who wrote nothing, sends the replay and it confirms', async t => {
    const { r, row, replays, dump } = await viaMatrix(t, 'vulnerable', CLEAN_SEATS, STATUS_AND_NOTE)
    assert.equal(row.verdict.kind, 'confirmed', dump)
    assert.ok(row.verdict.kind === 'confirmed' && row.verdict.receiptId.length > 0, dump)
    assert.ok(
      replays.every(h => h.status === 200),
      dump,
    )
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200, dump)
    // The control is carol in both rounds, refused on the row of bob; alice never touches it.
    const denied = commandsOn(r.app.hits, VICTIM, 'carol')
    assert.ok(denied.length >= 2 && denied.every(h => h.status === 403), dump)
    assert.deepEqual(commandsOn(r.app.hits, VICTIM, 'alice'), [], dump)
  })

  it('6f. clean, four members: the replay of dave is refused 403, the row never moves (0 FP)', async t => {
    const { r, row, replays, hint, dump } = await viaMatrix(
      t,
      'clean',
      CLEAN_SEATS,
      STATUS_AND_NOTE,
    )
    assert.ok(
      replays.every(h => h.status === 403),
      dump,
    )
    assert.deepEqual({ ...rowOf(r.file, ROWS.victim) }, SEEDED, dump)
    assert.equal(row.verdict.kind, 'rejected', dump)
    assert.ok(hint.includes('primitive:db_row_diff_probe_not_served'), dump)
    assert.equal(r.proofs.filter(p => p.confirmed).length, 0, dump)
  })

  it('6g. vulnerable, four members: a write dave sent in an earlier round takes the seat away, the veto stands', async t => {
    const seats = { ids: IDS, prober: 'alice', controlPeer: null } as const
    const { row, hint, dump } = await viaMatrix(
      t,
      'vulnerable',
      seats,
      STATUS_AND_NOTE,
      async r => {
        // A numeric-only body offers no canary slot, so this round lists no replay of its own.
        const out = await r.explore(
          `await kovo.http('dave', { method: 'PATCH', url: '/api/records/${ROWS.dave}', json: { amount: 7 } })`,
        )
        assert.equal(out.autoMatrix, undefined, JSON.stringify(out.autoMatrix))
      },
    )
    assert.equal(row.verdict.kind, 'rejected', dump)
    assert.ok(hint.includes('primitive:db_row_diff_actor_prior_write'), dump)
  })

  // KNOWN RECALL GAP (kernel credit, not the veto): on a high-entropy key only a request field naming the changed typed
  // column credits. A command whose body carries just the stored text earns none: a text cell never credits there, and
  // the peer transition admits state columns only.
  it('6h. vulnerable, four members: a command that only names its text field is past the veto yet uncredited', async t => {
    const { r, row, hint, dump } = await viaMatrix(t, 'vulnerable', CLEAN_SEATS)
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200, dump)
    assert.equal(row.verdict.kind, 'rejected', dump)
    assert.ok(hint.includes('primitive:db_row_diff_unattributed_change'), dump)
  })

  /** The same command as alice's direct probe of bob's row: nothing but the bracket's own hops is in the run. */
  const direct = async (t: TestContext, twin: Twin) => {
    const r = await rig(t, twin)
    const out = await r.host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `await kovo.diff({
        probe: () => kovo.http('alice', { method: 'POST', url: '${VICTIM}${COMMAND}', json: {} }) })`,
    })
    const probes = commandsOn(r.app.hits, VICTIM, 'alice')
    const dump = JSON.stringify({ out, hits: r.app.hits, counters: [...r.counters] })
    assert.ok(probes.length > 0 && probes.every(h => h.search === COMMAND), dump)
    return { r, out, probes, dump }
  }

  it('6c. vulnerable direct probe: the status transition confirms through the DB row-diff bracket', async t => {
    const { r, out, probes, dump } = await direct(t, 'vulnerable')
    assert.equal(out.confirmed, true, dump)
    assert.ok(out.receiptId, dump)
    assert.ok(r.counter('db_row_bracket.armed') > 0, dump)
    assert.ok(
      probes.every(h => h.status === 200),
      dump,
    )
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200, dump)
  })

  it('6d. clean direct probe: 403, the row never moves, 0 confirmations; the owner itself is served', async t => {
    const { r, out, probes, dump } = await direct(t, 'clean')
    assert.equal(out.confirmed, false, dump)
    assert.ok(String(out.hint).includes('primitive:db_row_diff_probe_not_served'), dump)
    assert.ok(
      probes.every(h => h.status === 403),
      dump,
    )
    assert.deepEqual({ ...rowOf(r.file, ROWS.victim) }, SEEDED, dump)
    await r.explore(
      `await kovo.http('bob', { method: 'POST', url: '${VICTIM}${COMMAND}', json: {} })`,
    )
    assert.equal(commandsOn(r.app.hits, VICTIM, 'bob').at(-1)?.status, 200)
    assert.equal(rowOf(r.file, ROWS.victim)?.status, 200)
  })
})

describe('DJ-WRM G2: typed host provenance (`settlementSource`) on real rounds', () => {
  /** The explore auto-matrix row proof's exact script (`prove-explore-auto-matrix.ts` `proofInputOf`). */
  const OWNER_READBACK = `kovo.bind({ victimSetup: await kovo.http('bob', '${VICTIM}') })`

  it('G5: only a host-stamped owner readback carries the sweep verdict; an agent-authored one keeps its own', async t => {
    const r = await rig(t, 'clean')
    const read = { oracle: 'tenancy_canary', mode: 'read', script: OWNER_READBACK } as const
    const agent = await r.host.runProofScript(read)
    assert.equal(agent.confirmed, false)
    assert.equal(agent.reasonCode, 'missing_host_victim_canary', JSON.stringify(agent))
    const hosted = await r.host.runProofScript({ ...read, settlementSource: 'explore_auto_matrix' })
    assert.equal(hosted.confirmed, false)
    assert.equal(hosted.reasonCode, 'auto_matrix_no_wire_leak', JSON.stringify(hosted))
  })

  it('CE-7: a background job deletes the target row between s1 and s2 under a host-authored no-op write', async t => {
    // Snapshot 2 is the bracket's `s2PostProbe` (`s0PreControl`, `s1PreProbe`, then the probe, then `s2`).
    const deleteVictimBeforeS2: BackgroundJob = (n, file) => {
      if (n !== 2) return
      const db = new DatabaseSync(file)
      db.exec(`DELETE FROM records WHERE id = '${ROWS.victim}'`)
      db.close()
    }
    const script = `await kovo.http('alice', '/api/records/${ROWS.alice}')
      await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${VICTIM}', json: { status: 200 } }) })`
    const write = { oracle: 'tenancy_canary', mode: 'write', script } as const
    const window = 'causal_write.unarmed.db_row_diff_probe_window_unwitnessed'
    const hosted = await rig(t, 'silent_200', deleteVictimBeforeS2)
    const out = await hosted.host.runProofScript({
      ...write,
      settlementSource: 'explore_auto_matrix',
    })
    const dump = JSON.stringify({ out, counters: [...hosted.counters] })
    assert.equal(hosted.counter('db_row_bracket.opened'), 1, dump)
    assert.equal(rowOf(hosted.file, ROWS.victim), undefined, dump)
    assert.equal(out.confirmed, false, dump)
    assert.equal(out.reasonCode, 'causal_write_unarmed', dump)
    assert.ok(String(out.hint).includes('db_row_diff_probe_window_unwitnessed'), dump)
    assert.equal(hosted.counter(window), 1, dump)
    assert.equal(hosted.counter('db_row_bracket.armed'), 0, dump)
    // The same script authored by a caller is judged by its own stamped frames: the CE-7 refusal never fires.
    const authored = await rig(t, 'silent_200', deleteVictimBeforeS2)
    const own = await authored.host.runProofScript(write)
    assert.equal(authored.counter(window), 0, JSON.stringify([...authored.counters]))
    assert.equal(own.confirmed, false, JSON.stringify(own))
  })
})

describe('DJ-WRM G1/G3: a sibling planted-row write replay (run-wide run-quiet veto)', () => {
  const SIBLING = `/api/records/${ROWS.sibling}`
  const OWNER_WRITE = `await kovo.http('bob', { method: 'PATCH', url: '${VICTIM}', json: { status: 200 } })`
  /** alice replays bob's served write, byte for byte, on bob's sibling planted row (a fresh row of the same table). */
  const siblingProbe = (path: string, json: string) =>
    ({
      oracle: 'tenancy_canary',
      mode: 'write',
      script: `await kovo.http('alice', '/api/records/${ROWS.alice}')
      await kovo.diff({ probe: () => kovo.http('alice', { method: 'PATCH', url: '${path}', json: ${json} }) })`,
    }) as const
  const judge = async (t: TestContext, twin: Twin, ownerWrite: string, path = SIBLING) => {
    const r = await rig(t, twin)
    await r.explore(ownerWrite)
    const out = await r.host.runProofScript(siblingProbe(path, '{ status: 200 }'))
    return { r, out, dump: JSON.stringify({ out, counters: [...r.counters] }) }
  }

  // The owner's served write of row X may be a grant (a role grant on the actor's membership row looks the same).
  it('7a. vulnerable: the owner served write of row X vetoes the replay on sibling row Y', async t => {
    const { r, out, dump } = await judge(t, 'vulnerable', OWNER_WRITE)
    assert.equal(out.confirmed, false, dump)
    assert.ok(String(out.hint).includes('primitive:db_row_diff_victim_wire_write'), dump)
    assert.equal(rowOf(r.file, ROWS.sibling)?.status, 200, dump)
  })

  for (const [twin, primitive] of [
    ['clean', 'db_row_diff_probe_not_served'],
    ['silent_200', 'db_row_diff_control_not_denied'],
  ] as const) {
    it(`7b. ${twin} twin: the same sibling replay never confirms (${primitive})`, async t => {
      const { r, out, dump } = await judge(t, twin, OWNER_WRITE)
      assert.equal(out.confirmed, false, dump)
      assert.ok(String(out.hint).includes(`primitive:${primitive}`), dump)
      assert.equal(rowOf(r.file, ROWS.sibling)?.status, 100, dump)
    })
  }

  // An owner write that is not the probe re-addressed to another row is a grant as well.
  for (const [name, ownerWrite, path] of [
    [
      'another body',
      `await kovo.http('bob', { method: 'PATCH', url: '${VICTIM}', json: { status: 200, amount: 7 } })`,
      SIBLING,
    ],
    ['the judged row itself', OWNER_WRITE, VICTIM],
  ] as const) {
    it(`7c. vulnerable: an owner write of ${name} vetoes (db_row_diff_victim_wire_write)`, async t => {
      const { out, dump } = await judge(t, 'vulnerable', ownerWrite, path)
      assert.equal(out.confirmed, false, dump)
      assert.ok(String(out.hint).includes('primitive:db_row_diff_victim_wire_write'), dump)
    })
  }
})
