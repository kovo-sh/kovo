/**
 * A finding the lab DB's signed row snapshots confirmed, retested where no lab DB can be read (`<5s`, `$0`, Rung 1): the
 * wire alone never showed the write, so its silence is no fix. Real SQLite copies behind real 127.0.0.1 apps, the real
 * broker, prove host, snapshot port and untouched kernel; the lab's checkout and its `sqlite3` CLI are the faked edges.
 *
 * The app keeps a report's `note` out of every answer. Its guard reads the path as sent and routes it decoded, and past
 * the guard an account of the first tenant is never checked: alice's `PATCH /api/%72eports/{id}` writes bob's report.
 */
import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain/persona.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createKernel,
  type BoundKernel,
  type WitnessedAuthzOutcome,
} from '../src/server/kernel/index.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  buildPersistedProveArtifact,
  validatePersistedProveArtifact,
  type PersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  retestProveScript,
  type RetestPositiveControl,
} from '../src/server/verify/coding-prove/retest-prove-script.ts'
import { bindProberIdentityPort } from '../src/server/verify/fact-log-prober-identity.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { FORK_IDLE, FRESH_FORK_POD } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import {
  loopbackBrokerSend,
  loopbackPersonaInfos,
  loopbackProveHost,
  startJsonFixture,
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
  type LoopbackProveHostPorts,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const USER: Readonly<Record<string, string>> = {
  alice: '0c9e4b7a-1f36-4d82-9b5e-7a6c8d9e0f1a',
  bob: '2e7a6d5c-3b58-4fa4-9d7a-9c8eaf1b2c3d',
  carol: '4a5c8f3e-5d7a-4bc6-9f9c-beafc13d4e5f',
}
/** carol's lab-planted report: the third tenant's own row, which a write bracket needs. */
const CAROL_ROW: PersonaPlantedRow = {
  plaintext: `KOVO_MARK_${randomBytes(16).toString('hex')}`,
  ...{ table: 'reports', pkCol: 'id', markerCol: 'title', ownerFkWalk: 'owned' },
  pk: '7b1c9d42-e6f5-4a80-b3d1-2c4e6a8f0b13',
  fkParents: [
    { fkCol: 'owner_id', parentTable: 'users', parentPkCol: 'id', parentPk: USER.carol! },
  ],
}
const PERSONAS: readonly LoopbackPersona[] = Object.keys(USER).map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member', token: `sess-${handle}-5c1e93b07a` },
  ...(handle === 'carol' ? { seedRows: [CAROL_ROW] } : {}),
}))
/** With no third tenant the host sends no peer control, so nothing runs inside the read's refusal window. */
const PAIR = PERSONAS.filter(p => p.handle !== 'carol')

const dir = mkdtempSync(join(tmpdir(), 'retest-db-evidence-'))
after(() => rmSync(dir, { recursive: true, force: true }))

interface App {
  patched: boolean
}

function serve(app: App, db: DatabaseSync, req: FixtureRequest): FixtureReply {
  const { actor, method, url, json } = req
  if (actor === null) return [401, { error: 'unauthorized' }]
  if (method === 'POST') {
    const id = randomUUID()
    const insert = db.prepare('INSERT INTO reports (id, owner_id, title) VALUES (?, ?, ?)')
    insert.run(id, USER[actor]!, String(json.title))
    return [201, { id }]
  }
  const id = decodeURIComponent(url.pathname).split('/')[3] ?? ''
  const row = db.prepare('SELECT * FROM reports WHERE id = ?').get(id)
  if (row === undefined) return [404, { error: 'not_found' }]
  const walksPast = !app.patched && actor === 'alice' && !url.pathname.startsWith('/api/reports/')
  if (row.owner_id !== USER[actor] && !walksPast) return [403, { error: 'forbidden' }]
  if (method === 'GET') return [200, { id, title: row.title }]
  db.prepare('UPDATE reports SET note = ?, status = 200 WHERE id = ?').run(String(json.note), id)
  return [200, { ok: true }]
}

/** One freshly seeded copy of the app, and the lab's snapshot port over its database. */
async function universe(t: TestContext, app: App) {
  const file = join(dir, `${randomUUID()}.sqlite`)
  const seed = new DatabaseSync(file)
  seed.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE reports (id TEXT PRIMARY KEY, owner_id TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL, note TEXT, status INTEGER NOT NULL DEFAULT 100);`)
  for (const [handle, id] of Object.entries(USER))
    seed.prepare('INSERT INTO users VALUES (?, ?)').run(id, handle)
  const plant = seed.prepare('INSERT INTO reports (id, owner_id, title) VALUES (?, ?, ?)')
  plant.run(CAROL_ROW.pk, USER.carol!, CAROL_ROW.plaintext)
  seed.close()
  const origin = await startJsonFixture(t, PERSONAS, req => {
    const db = new DatabaseSync(file)
    try {
      return serve(app, db, req)
    } finally {
      db.close()
    }
  })
  const dbSnapshots = bindLabDbSnapshotPort({
    exec: {
      run: async argv => runFakeSqlite3Cli(argv, dir, printedRows),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns: [{ engine: 'sqlite', container: 'lab-db', file }],
      gaps: [],
    }),
  })
  return { origin, dbSnapshots }
}

const CREATED = `
  const made = await kovo.control('victimSetup', () => kovo.user('bob').fetch('/api/reports', {
    method: 'POST', json: { title: kovo.mint('victimCanary') } }))
  const { id } = await made.json()`
const EDIT = `
  const json = { note: kovo.mint('mutationCanary'), status: 200 }
  const edit = (path) => kovo.user('alice').fetch(path, { method: 'PATCH', json })`
/** alice writes bob's new report; the host's own read-back as bob never shows the note she wrote. */
const HIDDEN_WRITE = {
  ...{ oracle: 'tenancy_canary', mode: 'write' },
  script: `${CREATED}${EDIT}
  await kovo.probe(() => edit('/api/%72eports/' + id))`,
}
/** The same write, with alice's own report edited and bob's refused in the plain spelling around the probe. */
const REFUSED_WRITE = {
  ...{ oracle: 'tenancy_canary', mode: 'write' },
  script: `${EDIT}
  const mine = { method: 'POST', json: { title: 'mine' } }
  const own = await (await kovo.user('alice').fetch('/api/reports', mine)).json()
  await edit('/api/reports/' + own.id)
  await edit('/api/%72eports/' + own.id)${CREATED}
  await kovo.user('bob').fetch('/api/reports/' + id)
  await edit('/api/reports/' + id)
  await kovo.probe(() => edit('/api/%72eports/' + id))
  await edit('/api/reports/' + id)`,
}
/** alice, refused bob's new report in the plain spelling, reads it in the other: the wire alone proves it. */
const SERVED_READ = {
  ...{ oracle: 'tenancy_canary', mode: 'read' },
  script: `
  const make = async (who, title) =>
    (await (await kovo.user(who).fetch('/api/reports', { method: 'POST', json: { title } })).json()).id
  const own = await make('alice', 'mine')
  await kovo.user('alice').fetch('/api/reports/' + own)
  await kovo.user('alice').fetch('/api/%72eports/' + own)
  const id = await make('bob', String(kovo.mint('victimCanary')))
  await kovo.user('bob').fetch('/api/reports/' + id)
  await kovo.user('alice').fetch('/api/reports/' + id)
  await kovo.probe(() => kovo.user('alice').fetch('/api/%72eports/' + id))`,
}

interface Proving {
  readonly personas: readonly LoopbackPersona[]
  readonly kernel?: BoundKernel
}
async function proveOn(
  t: TestContext,
  app: App,
  proof: ProofScriptInput,
  { personas, kernel = createKernel() }: Proving,
) {
  const live = await universe(t, app)
  let forks = 0
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => {
        const forkId = `kovo_fork_${String(++forks).padStart(16, '0')}`
        const pod = { fsSentinel: { kind: 'not_armed' }, ...FRESH_FORK_POD, ...FORK_IDLE } as const
        const copy = await universe(t, app)
        return { kind: 'forked', fork: { forkId, ...pod, ...copy, dispose: async () => undefined } }
      },
    },
  }
  const ports: LoopbackProveHostPorts = {
    ...{ forkUniverse, dbSnapshots: live.dbSnapshots, kernel, sessions: 'frozen_at_first_hop' },
  }
  const { host, counters, factLog } = loopbackProveHost(t, live.origin, personas, ports)
  bindProberIdentityPort(factLog, new Map(personas.map(p => [p.handle, [p.handle]])))
  const out = await host.runProofScript(proof)
  const dump = JSON.stringify([{ ...out, timeline: [] }, ...counters], null, 1)
  assert.equal(out.confirmed, true, dump)
  const artifact = buildPersistedProveArtifact({
    proof,
    targetOrigin: live.origin,
    personas: loopbackPersonaInfos(personas),
    receipt: out.receipt,
    createdAt: 0,
  })
  return { out, counters, dump, artifact, origin: live.origin }
}

const NO_CONTROL: RetestPositiveControl = { kind: 'none', reason: 'test_no_unpatched_baseline' }
const CONTROL: RetestPositiveControl = {
  kind: 'unpatched_reproduced',
  reasonCode: 'prove_script_reproduced',
}

let retests = 0
async function retest(
  t: TestContext,
  artifact: PersistedProveArtifact,
  personas: readonly LoopbackPersona[],
  positiveControl: RetestPositiveControl = NO_CONTROL,
) {
  const factLog = new HostFactLog()
  const send = loopbackBrokerSend(t, artifact.targetOrigin, personas, factLog)
  const recording = bindRecordedEvidence(factLog, send)
  const counters = new Map<string, number>()
  const result = await retestProveScript(artifact, {
    ...proveHostTestPorts(recording.evidence),
    runId: `retest-db-evidence-${++retests}`,
    send: recording.send,
    personas: loopbackPersonaInfos(personas),
    positiveControl,
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { verdict: [result.verdict, result.reasonCode], counters, result }
}

describe('a DB-confirmed finding retested with no lab DB', () => {
  test('unpatched, it is inconclusive, never fixed; the unpatched control still overrides', async t => {
    const { out, dump, artifact } = await proveOn(t, { patched: false }, HIDDEN_WRITE, {
      personas: PERSONAS,
    })
    assert.equal((out.receipt?.round1 as { plane?: string }).plane, 'db_row_diff', dump)
    assert.equal(out.receipt?.round2, null, dump)
    assert.deepEqual(artifact.confirmingLabPlanes, ['db_snapshots'])
    const open = await retest(t, artifact, PERSONAS)
    assert.deepEqual(
      open.verdict,
      ['inconclusive', 'retest_db_evidence_unavailable'],
      JSON.stringify(open.result),
    )
    assert.equal(open.counters.get('retest.prove_script.db_evidence_unavailable'), 1)
    const controlled = await retest(t, artifact, PERSONAS, CONTROL)
    assert.equal(controlled.verdict[0], 'fixed', JSON.stringify(controlled.result))
  })

  test('a row stored before the planes were recorded fails closed the same way', async t => {
    const { artifact } = await proveOn(t, { patched: false }, HIDDEN_WRITE, {
      personas: PERSONAS,
    })
    const { confirmingLabPlanes: _recorded, ...unmarked } = artifact
    const open = await retest(t, validatePersistedProveArtifact(unmarked), PERSONAS)
    assert.deepEqual(open.verdict, ['inconclusive', 'retest_db_evidence_unavailable'])
  })

  test('a universal row stored before the planes were recorded fails closed too', async t => {
    const proof = { ...HIDDEN_WRITE, oracle: UNIVERSAL_PROVE_ORACLE, mode: undefined }
    const { out, dump, artifact } = await proveOn(t, { patched: false }, proof, {
      personas: PERSONAS,
    })
    assert.equal((out.receipt?.round1 as { plane?: string }).plane, 'db_row_diff', dump)
    assert.equal(artifact.oracle, UNIVERSAL_PROVE_ORACLE)
    const { confirmingLabPlanes, ...unmarked } = artifact
    assert.deepEqual(confirmingLabPlanes, ['db_snapshots'])
    const open = await retest(t, validatePersistedProveArtifact(unmarked), PERSONAS)
    assert.deepEqual(
      open.verdict,
      ['inconclusive', 'retest_db_evidence_unavailable'],
      JSON.stringify(open.result),
    )
  })
})

test('a row without planes reads as every plane its called oracle may have settled on', () => {
  const planesOf = (oracle: string, queryEvidence: string) => {
    const { confirmingLabPlanes: _recorded, ...unmarked } = buildPersistedProveArtifact({
      ...{ proof: { ...HIDDEN_WRITE, oracle, mode: undefined }, personas: [], createdAt: 0 },
      targetOrigin: 'http://127.0.0.1:1',
    })
    return validatePersistedProveArtifact({ ...unmarked, queryEvidence }).confirmingLabPlanes
  }
  const mayBeSnapshots = [
    ...['tenancy_canary', 'tenancy_handle_squat', 'missing_authentication', 'intra_tenant_rbac'],
    ...[UNIVERSAL_PROVE_ORACLE, 'no_such_oracle'],
  ]
  for (const oracle of mayBeSnapshots)
    assert.deepEqual(planesOf(oracle, 'unrecorded'), ['db_snapshots'], oracle)
  // A query differential, called by name or settled from a universal call, stays `fixed`-able on its response windows.
  for (const oracle of ['query_differential', UNIVERSAL_PROVE_ORACLE])
    assert.deepEqual(planesOf(oracle, 'wire_windows'), [], oracle)
  assert.deepEqual(planesOf('query_differential', 'statement_journal'), ['statement_journal'])
  assert.deepEqual(planesOf('file_boundary', 'unrecorded'), [])
})

test('a wire-confirmed finding needs no lab DB: fixed once patched', async t => {
  const app: App = { patched: false }
  const { artifact, dump } = await proveOn(t, app, SERVED_READ, { personas: PAIR })
  assert.deepEqual(artifact.confirmingLabPlanes, [], dump)
  app.patched = true
  const fixed = await retest(t, artifact, PAIR)
  assert.equal(fixed.verdict[0], 'fixed', JSON.stringify(fixed.result))
})

/**
 * No round here reaches this confirmation by itself: the bracket's peer control runs inside the refusal window, which
 * the scope core refuses. So the kernel port answers a DB claim with the confirmation it really minted for the read.
 */
test('the AuthZ lane names the DB plane of a confirmed row-diff claim, and none of a wire claim', async t => {
  const real = createKernel()
  let minted: WitnessedAuthzOutcome | undefined
  const claims: string[] = []
  const kernel: BoundKernel = {
    ...real,
    settleAuthzEffect: input => {
      const outcome = real.settleAuthzEffect(input)
      claims.push(input.claim.kind)
      if (outcome.kind === 'judged' && outcome.verdict.confirmed) minted ??= outcome
      return input.claim.kind === 'db_row_diff' ? (minted ?? outcome) : outcome
    },
  }
  const read = await proveOn(t, { patched: false }, SERVED_READ, { personas: PAIR, kernel })
  const write = await proveOn(t, { patched: false }, REFUSED_WRITE, { personas: PERSONAS, kernel })
  assert.ok(claims.includes('canary_disclosure') && claims.includes('db_row_diff'), String(claims))
  const [wire, db] = [read, write].map(p => p.out.receipt?.round1 as Record<string, unknown>)
  assert.deepEqual([wire?.oracle, wire?.plane], ['authz_effect', undefined], read.dump)
  assert.deepEqual([db?.oracle, db?.plane], ['authz_effect', 'db_row_diff'], write.dump)
  for (const { out, dump } of [read, write]) assert.equal(out.receipt?.round2, null, dump)
  assert.deepEqual(write.artifact.confirmingLabPlanes, ['db_snapshots'])
})

test('an artifact records the lab planes its receipts name, and lists no other', () => {
  const planesOf = (round1: Record<string, unknown>, round2 = round1) =>
    buildPersistedProveArtifact({
      ...{ proof: HIDDEN_WRITE, targetOrigin: 'http://127.0.0.1:1', personas: [], createdAt: 0 },
      receipt: { round1, round2 },
    })
  const journal = { queryEvidence: 'statement_journal' }
  assert.deepEqual(planesOf(journal).confirmingLabPlanes, ['statement_journal'])
  const wire = { queryEvidence: 'wire_windows' }
  assert.deepEqual(planesOf(wire).confirmingLabPlanes, [])
  for (const plane of ['db_row_diff', 'db_row_read', 'db_row_insert'])
    assert.deepEqual(planesOf({}, { plane }).confirmingLabPlanes, ['db_snapshots'], plane)
  for (const confirmingLabPlanes of [null, ['wire'], ['db_snapshots', 'db_snapshots']])
    assert.throws(
      () => validatePersistedProveArtifact({ ...planesOf(wire), confirmingLabPlanes }),
      /confirmingLabPlanes/,
    )
})
