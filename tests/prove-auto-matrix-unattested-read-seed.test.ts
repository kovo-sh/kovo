/**
 * Rung-1 (<5s, `$0`, loopback) wire pins for `kovo-db-plant --auto --adopt-bundle-markers`: the REAL CLI adopts the
 * bundle's own `canaryMarkers` (PATH `docker` shim -> `node:sqlite`), and the persona bundle it writes drives the
 * explore auto-matrix (loopback HTTP twin <- real `RequestBroker` <- real `CodingProveHost` -> real `HostFactLog` ->
 * untouched kernel). Only a sealed `db_plant_custody` row is ever swept; a refused marker stays `unattested_read_seed`.
 *   1. vulnerable twin (alice=200, bob=200, anon=401): the adopted row is swept and the kernel confirms;
 *   2. clean twin (same vulnerable app, refused foreign-FK / unproven markers): 0 sweep probes, nothing confirmed,
 *      `readback_ineligible.unattested_read_seed` counted;
 *   3. clean twin (fixed app, bob=403): the adopted row is swept and rejects `auto_matrix_no_wire_leak`;
 *   5. `notePlantedAnchors`: unattested-only markers emit 0 `planted_anchor_hint`; a sealed marker restores it.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import type { HttpMethod, PersonaPlantedRow } from '../src/domain.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { runSqliteAuto } from './helpers/db-plant-adopt-sqlite-harness.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ALICE_MARKER = 'kovo_tc_e4d5f60718293a4b5c6d7e8f90a1b2c3'
const BOB_MARKER = 'kovo_tc_f5e60718293a4b5c6d7e8f90a1b2c3d4'
const STAFF_MARKER = 'kovo_tc_a6f718293a4b5c6d7e8f90a1b2c3d4e5'

/** alice owns note 7301, bob 7302; 7303 belongs to a user row no persona resolves (it may be carol's). */
const SEED_SQL = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test'), (5103, 'staff@lab.test');
    INSERT INTO notes VALUES (7301, '${ALICE_MARKER}', 5101), (7302, '${BOB_MARKER}', 5102),
      (7303, '${STAFF_MARKER}', 5103);
  `
const NOTES: Record<string, string> = {
  '7301': ALICE_MARKER,
  '7302': BOB_MARKER,
  '7303': STAFF_MARKER,
}

const root = mkdtempSync(join(tmpdir(), 'kovo-am-unattested-'))
after(() => rmSync(root, { recursive: true, force: true }))

type PersonaId = 'alice' | 'bob'
const PERSONAS: Record<PersonaId, { tenant: string; token: string }> = {
  alice: { tenant: 'tenant-alice', token: 'sess-alice-6b1f3c9e27' },
  bob: { tenant: 'tenant-bob', token: 'sess-bob-0d8a4e7c51' },
}
const IDS = Object.keys(PERSONAS) as PersonaId[]

/** The markers + custody rows a persona carries (from the CLI-written bundle, or a fixture). */
interface PersonaSeeds {
  readonly markers: readonly string[]
  readonly rows: readonly PersonaPlantedRow[]
}

/** The real CLI's adopted bundle seeds of alice (canaryMarkers -> seedMarkers, plantedRows -> seedRows). */
async function adoptedAliceSeeds(t: TestContext, bundle: readonly string[]): Promise<PersonaSeeds> {
  const { res, entries } = await runSqliteAuto(t, root, SEED_SQL, {
    markers: null,
    bundleMarkers: { alice: bundle },
    adoptBundle: true,
    handles: ['alice', 'bob', 'carol'],
  })
  assert.equal(res.status, 0, res.stderr)
  const alice = entries.find(e => e.handle === 'alice')!
  return { markers: alice.canaryMarkers, rows: alice.plantedRows }
}

/** `vulnerable`: every signed-in persona reads any note; `fixed`: only the owner (bob=403). Anonymous: 401. */
async function startApp(t: Pick<TestContext, 'after'>, twin: 'vulnerable' | 'fixed') {
  const hits: Array<{ persona: PersonaId | 'anonymous'; path: string }> = []
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const persona = IDS.find(id => PERSONAS[id].token === session) ?? 'anonymous'
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    hits.push({ persona, path })
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    const [, api, kind, id = ''] = path.split('/')
    const note = api === 'api' && kind === 'notes' ? NOTES[id] : undefined
    if (persona === 'anonymous') return json(401, { error: 'unauthorized' })
    if (note === undefined) return json(404, { error: 'not_found' })
    if (twin === 'fixed' && persona !== 'alice') return json(403, { error: 'forbidden' })
    return json(200, { id, body: note })
  })
  return { origin: listener.origin, hits }
}

async function proveHost(
  t: Pick<TestContext, 'after'>,
  twin: 'vulnerable' | 'fixed',
  alice: PersonaSeeds,
) {
  const app = await startApp(t, twin)
  const origin = app.origin
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(
      IDS.map(id => [
        id,
        {
          id: `persona-${id}`,
          handle: id,
          roleLabel: `member:${PERSONAS[id].tenant}`,
          tenantRef: PERSONAS[id].tenant,
          originAllowlist: [origin],
          authKind: 'header',
          headerName: 'X-Custom-Session',
          secret: PERSONAS[id].token,
          canaryMarkers: id === 'alice' ? [...alice.markers] : [],
          session: { headerType: 'header', value: PERSONAS[id].token, adapterUsed: 'static' },
        } as ResolvedPersona,
      ]),
    ),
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
    runId: 'run-auto-matrix-unattested-read-seed',
    targetOrigin: origin,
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
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `am-unattested:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      IDS.map(id => ({
        id,
        tenant: PERSONAS[id].tenant,
        role: 'member',
        authenticated: true,
        seedMarkers: id === 'alice' ? [...alice.markers] : [],
        seedRows: id === 'alice' ? [...alice.rows] : [],
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const proofs: string[] = []
  const explore = async (script: string) =>
    settleExploreAutoMatrix(
      await host.runExploreScript({ script }),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      input => {
        proofs.push(input.script)
        return host.runProofScript(input)
      },
      () => assert.fail('an ungated explore auto-matrix row is never refused'),
      host.exploreReplay,
      () => {},
    )
  const counter = (name: string) => counters.get(`coding_prove.${name}`) ?? 0
  return { app, host, explore, counter, proofs }
}

const probesOn = (hits: ReadonlyArray<{ persona: string; path: string }>, path: string) =>
  hits.filter(h => h.persona !== 'alice' && h.path === path).length

describe('kovo-db-plant --adopt-bundle-markers -> explore auto-matrix -> untouched kernel', () => {
  it('1) vulnerable: the adopted db_plant_custody row is swept and the kernel confirms', async t => {
    const alice = await adoptedAliceSeeds(t, [ALICE_MARKER])
    assert.equal(alice.rows.length, 1, 'the bundle marker was sealed into plantedRows')
    const { app, explore, proofs } = await proveHost(t, 'vulnerable', alice)
    const out = await explore(`await kovo.http('alice', '/api/notes/7301')`)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.equal(proofs.length, 1)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'confirmed', JSON.stringify(row))
    assert.ok(app.hits.some(h => h.persona === 'bob' && h.path === '/api/notes/7301'))
    assert.ok(app.hits.some(h => h.persona === 'anonymous' && h.path === '/api/notes/7301'))
  })

  it('2) clean twin: refused foreign-FK / unproven markers stay unattested_read_seed, 0 probes, 0 confirmed', async t => {
    const alice = await adoptedAliceSeeds(t, [ALICE_MARKER, BOB_MARKER, STAFF_MARKER])
    assert.deepEqual(
      alice.rows.map(r => r.plaintext),
      [ALICE_MARKER],
    )
    assert.ok(alice.markers.includes(STAFF_MARKER) && alice.markers.includes(BOB_MARKER))
    const { app, explore, counter, proofs } = await proveHost(t, 'vulnerable', alice)
    for (const id of ['7303', '7302']) {
      const out = await explore(`await kovo.http('alice', '/api/notes/${id}')`)
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.equal(out.autoMatrix, undefined, 'an unattested read seed is never a sweep row (0 FP)')
      assert.equal(probesOn(app.hits, `/api/notes/${id}`), 0, 'no sweep probe on a refused row')
    }
    assert.equal(proofs.length, 0, 'nothing reaches the kernel, nothing confirms')
    assert.equal(counter('explore_auto_matrix.readback_ineligible.unattested_read_seed'), 2)
    assert.equal(counter('explore_auto_matrix.rows'), 0)
  })

  it('3) clean twin (fixed app, bob=403): the adopted row is swept and rejects auto_matrix_no_wire_leak', async t => {
    const alice = await adoptedAliceSeeds(t, [ALICE_MARKER])
    const { app, explore } = await proveHost(t, 'fixed', alice)
    const out = await explore(`await kovo.http('alice', '/api/notes/7301')`)
    const [row] = out.autoMatrix ?? []
    assert.equal(row?.verdict.kind, 'rejected', JSON.stringify(row))
    assert.equal(
      row?.verdict.kind === 'rejected' && row.verdict.reasonCode,
      'auto_matrix_no_wire_leak',
    )
    assert.ok(probesOn(app.hits, '/api/notes/7301') > 0, 'the sweep ran (non-vacuous)')
  })
})

describe('5) notePlantedAnchors counts sealed db_plant_custody markers only', () => {
  // A served probe read of a sealed row is a foreign-seed / owner-first recovery row: a 404 probe reads no planted row.
  const PROBE_ONLY = `await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/notes/9999' }) })`
  const SEALED_ROW: PersonaPlantedRow = {
    plaintext: ALICE_MARKER,
    table: 'notes',
    pkCol: 'id',
    markerCol: 'body',
    pk: '7301',
    fkParents: [{ fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }],
    ownerFkWalk: 'owned',
  }

  it('unattested-only markers emit 0 planted_anchor_hint', async t => {
    const { host, counter } = await proveHost(t, 'vulnerable', {
      markers: [ALICE_MARKER, STAFF_MARKER],
      rows: [],
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: PROBE_ONLY,
    })
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('auto_matrix.planted_anchor_hint'), 0)
    assert.ok(!String(out.hint ?? '').includes('planted_owners='), String(out.hint))
  })

  it('adding a sealed db_plant_custody marker restores the hint (counting it alone)', async t => {
    const { host, counter } = await proveHost(t, 'vulnerable', {
      markers: [ALICE_MARKER, STAFF_MARKER],
      rows: [SEALED_ROW],
    })
    const out = await host.runProofScript({
      oracle: 'tenancy_canary',
      mode: 'read',
      script: PROBE_ONLY,
    })
    assert.equal(out.reasonCode, 'missing_host_victim_canary', JSON.stringify(out))
    assert.equal(counter('auto_matrix.planted_anchor_hint'), 1)
    const hint = String(out.hint ?? '')
    assert.ok(hint.includes('planted_owners=alice markers=1'), hint)
    assert.ok(!hint.includes(ALICE_MARKER) && !hint.includes(STAFF_MARKER), 'no marker plaintext')
  })
})
