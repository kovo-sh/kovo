/**
 * A provisioned sensor that cannot answer fails the loopback proof by name, and a plane the run never had does not (<5s, $0).
 * Real prove host, broker, lab DB binding, callback broker and statement log over 127.0.0.1; the faults are injected at
 * the lab's `docker exec`, its sensor stream, its egress relay and its fork checkout.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { tmpdir } from 'node:os'
import { describe, test, type TestContext } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { runStatementJournalPort } from '../src/server/orchestration/run-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { mintLabFsSentinel, removeLabFsSentinel } from '../src/server/runtime/lab/oss-onboarder.ts'
import { LabSqliteStatementLog } from '../src/server/runtime/lab/lab-sqlite-statement-log.ts'
import '../src/server/storage/oob-relay.ts'
import { bindBrokerOobCustody } from '../src/server/verify/coding-prove/oob/carrier-mint.ts'
import { PROVE_OOB_DRAIN_WINDOW } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import {
  labFsSentinelPortOf,
  type ProveForkUniverse,
  type ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { degradedProvisionedSensorsOf } from '../src/server/verify/coding-prove/prove-sensor-readiness.ts'
import { CREATED, prove as proveOverDb, probeOf } from './helpers/db-bracket-peer-loopback.ts'
import { FORK_IDLE, FRESH_FORK_POD, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { forkableAtS0 } from './helpers/forkable-at-s0.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import {
  LOOPBACK_RUN_ID,
  loopbackProveHost,
  startJsonFixture,
  type LoopbackPersona,
  type LoopbackProveHostPorts,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONAS: readonly LoopbackPersona[] = ['alice', 'bob', 'carol'].map(handle => ({
  ...{ handle, tenant: `tenant-${handle}`, role: 'member' },
  token: `sess-${handle}-${randomBytes(8).toString('hex')}`,
}))

/** An owner-only records app that answers any other path with a plain 200. */
function startApp(t: TestContext): Promise<string> {
  const owners = new Map<string, string>()
  return startJsonFixture(t, PERSONAS, ({ actor, method, url }) => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (!url.pathname.startsWith('/r')) return [200, { items: [] }]
    if (method === 'POST') {
      const id = String(7001 + owners.size)
      owners.set(id, actor)
      return [201, { id }]
    }
    const isOwner = owners.get(url.pathname.slice('/r/'.length)) === actor
    return isOwner ? [200, { ok: true }] : [403, { error: 'forbidden' }]
  })
}

type Proof = Parameters<ReturnType<typeof loopbackProveHost>['host']['runProofScript']>[0]

const DB_PROOF: Proof = {
  ...{ oracle: 'tenancy_canary', mode: 'write' },
  script: `${CREATED}\n${probeOf('PATCH', "{ note: kovo.mint('mutationCanary') }")}`,
}
const STATEMENT_PROOF: Proof = {
  ...{ oracle: 'query_differential', mode: 'sqli_boolean' },
  script: `const m = kovo.mint('booleanPair', { baseValue: '7', style: 'single_quote' })
    for (const [role, v] of [['baseline', m.base], ['trueArm', m.trueArm], ['falseArm', m.falseArm]])
      await kovo.control(role, () => kovo.user('alice').fetch('/notes', { query: { q: v } }))`,
}
const SENTINEL_PROOF: Proof = {
  ...{ oracle: 'file_boundary', mode: 'out_of_root_read' },
  script: `const s = kovo.mint('fsSentinel', { webRoot: '/srv/app/public' })
    await kovo.probe(() => kovo.user('alice').fetch('/file', { query: { name: s.path } }))`,
}
const OOB_PROOF: Proof = {
  oracle: 'oob_custody',
  script: `const live = kovo.mint('oobCanary')
    await kovo.probe(() =>
      kovo.user('alice').fetch('/preview', { method: 'POST', json: { url: live } }))`,
}

/** The lab DB port the run session binds, over a lab whose `docker exec` always fails, or that holds no database. */
const labDb = (lab: 'exec_fails' | 'no_database') =>
  bindLabDbSnapshotPort({
    exec: {
      run: () => Promise.reject(new Error('injected: the engine is gone')),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    connections: async () => ({
      conns:
        lab === 'exec_fails' ? [{ engine: 'sqlite', container: 'lab-db', file: '/db.sqlite' }] : [],
      gaps: [],
    }),
  })

function sqliteJournal(stream: 'whole' | 'loses_records') {
  const drained = async () => ({ kind: 'drained' }) as const
  const log = new LabSqliteStatementLog(drained, drained)
  const port = runStatementJournalPort(
    { statementLogsFor: () => [], sqliteStatementLogFor: () => log },
    LOOPBACK_RUN_ID,
  )
  return {
    port,
    onRequest: () => (stream === 'loses_records' ? log.gap('sqlite_sensor_lost') : undefined),
  }
}

/** A lab that mounts a sentinel dir, whose forks were launched with `fsSentinel`. */
function sentinelLab(t: TestContext, fsSentinel: ProveForkUniverse['fsSentinel']) {
  const mount = mintLabFsSentinel({ baseDir: tmpdir() })
  t.after(() => removeLabFsSentinel(mount))
  const forkUniverse: ProveForkUniversePort = {
    kind: 'bound',
    port: {
      forkability: forkableAtS0,
      fork: async () => ({
        kind: 'forked',
        fork: {
          ...{ forkId: 'kovo_fork_0000000000000001', origin: await startApp(t) },
          ...{ dbSnapshots: NO_FORK_DB, fsSentinel },
          ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
        },
      }),
    },
  }
  return { fsSentinels: labFsSentinelPortOf(mount, 'unused'), forkUniverse }
}

async function oobLab(t: TestContext, origin: string, relay: 'bound' | 'absent') {
  const canary = new CanaryBroker()
  await canary.startListener({ host: '127.0.0.1', port: 0 })
  t.after(async () => {
    await canary.stopListener()
    canary.closeOob()
  })
  return bindBrokerOobCustody(canary, LOOPBACK_RUN_ID, origin, {
    ...{ kind: 'lab', origins: new Set([origin]), relay },
    targetContainers: () => new Set(['c-app']),
  })
}

const run = (t: TestContext, origin: string, proof: Proof, ports: LoopbackProveHostPorts) =>
  loopbackProveHost(t, origin, PERSONAS, ports).host.runProofScript(proof)

/** The proof call rejects, and its message names exactly this sensor, plane and reason. */
const failsNaming = (proof: Promise<unknown>, diagnostic: string) =>
  assert.rejects(proof, (err: unknown) => {
    assert.ok(err instanceof assert.AssertionError, String(err))
    const [first, ...others] = err.actual as string[]
    assert.ok(first?.startsWith(`${diagnostic} (x`), String(first))
    assert.deepEqual(others, [])
    return true
  })

describe('a provisioned sensor that cannot answer fails the proof by name', () => {
  test('db_diff: the engine behind the lab database is gone', async t => {
    const ports = { dbSnapshots: labDb('exec_fails') }
    const diagnostic = 'db_diff on live_lab_db: locate_database_unverified'
    await failsNaming(run(t, await startApp(t), DB_PROOF, ports), diagnostic)
  })

  test('statement_journal: the sensor stream lost records during the probe', async t => {
    const { port, onRequest } = sqliteJournal('loses_records')
    const origin = await startJsonFixture(t, PERSONAS, () => {
      onRequest()
      return [200, { items: [] }]
    })
    const diagnostic =
      'statement_journal on db_server_journal: sqlite_host_sensor_sqlite_sensor_lost'
    await failsNaming(run(t, origin, STATEMENT_PROOF, { statementJournal: port }), diagnostic)
  })

  test('fs_sentinel: the fork does not carry the mount of its lab', async t => {
    const origin = await startApp(t)
    const fork = { kind: 'not_carried', why: 'target_occupied' } as const
    const diagnostic = 'fs_sentinel on fork_sentinel_mount: not_carried_target_occupied'
    await failsNaming(run(t, origin, SENTINEL_PROOF, sentinelLab(t, fork)), diagnostic)
  })

  test('oob: no relay can name the container behind a callback', async t => {
    const origin = await startApp(t)
    const ports = { oobCustody: await oobLab(t, origin, 'absent') }
    await failsNaming(run(t, origin, OOB_PROOF, ports), 'oob on callback_broker: lab_relay_absent')
  })

  test('a test that injects the fault itself may declare it', async t => {
    const ports = { dbSnapshots: labDb('exec_fails'), sensorFaults: 'injected' } as const
    const out = await run(t, await startApp(t), DB_PROOF, ports)
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

describe('a plane the run never had is skipped', () => {
  for (const [name, proof] of [
    ['db_diff', DB_PROOF],
    ['statement_journal', STATEMENT_PROOF],
    ['fs_sentinel', SENTINEL_PROOF],
    ['oob', OOB_PROOF],
  ] as const)
    test(`${name}: unbound`, async t => {
      const out = await run(t, await startApp(t), proof, {})
      assert.equal(out.confirmed, false, JSON.stringify(out))
    })

  test('db_diff: a lab that holds no database', async t => {
    const out = await run(t, await startApp(t), DB_PROOF, { dbSnapshots: labDb('no_database') })
    assert.equal(out.confirmed, false, JSON.stringify(out))
  })
})

describe('a healthy provisioned sensor passes', () => {
  test('db_diff: the bracket reads the foreign write', async t => {
    const script = `${CREATED}\n${probeOf('PATCH', '{ exported: 1 }')}`
    const r = await proveOverDb(t, 'peer_denied', 'write', () => script)
    assert.ok(r.count('sensors.db_diff.mutated') > 0, r.dump)
  })

  test('statement_journal: the log is read whole', async t => {
    const { port } = sqliteJournal('whole')
    const origin = await startApp(t)
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { statementJournal: port })
    await host.runProofScript(STATEMENT_PROOF)
    assert.ok((counters.get('coding_prove.query_diff.statement_probe_sent') ?? 0) > 0)
  })

  test('fs_sentinel: the live mount carries the tree', async t => {
    const origin = await startApp(t)
    const { fsSentinels } = sentinelLab(t, { kind: 'not_armed' })
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS, { fsSentinels })
    await host.runProofScript(SENTINEL_PROOF)
    assert.ok((counters.get('coding_prove.sensors.fs_sentinel.planted') ?? 0) > 0)
  })

  test('oob: a silent canary behind a bound relay', async t => {
    const origin = await startApp(t)
    const ports = { oobCustody: await oobLab(t, origin, 'bound') }
    using _narrowed = PROVE_OOB_DRAIN_WINDOW.narrowForTests(300)
    const { host, counters } = loopbackProveHost(t, origin, PERSONAS, ports)
    await host.runProofScript(OOB_PROOF)
    assert.ok((counters.get('coding_prove.sensors.oob.minted_silent') ?? 0) > 0)
  })
})

test('a failed bracket read is named by phase; an unasked plane and an app that moved a grant are not faults', () => {
  const oob = { kind: 'unprovisioned' } as const
  const dbOf = (...captures: readonly { kind: 'refused'; reason: string }[]) =>
    degradedProvisionedSensorsOf({
      oob,
      db: {
        ...{ kind: 'provisioned', plane: 'fork_db' },
        reads: captures.map(capture => ({ phase: 's1PreProbe', capture })),
      },
    })
  assert.deepEqual(dbOf({ kind: 'refused', reason: 'read_failed: engine said no' }), [
    { sensor: 'db_diff', plane: 'fork_db', reason: 's1PreProbe_refused_read_failed' },
  ])
  assert.deepEqual(dbOf(), [])
  assert.deepEqual(dbOf({ kind: 'refused', reason: 'undeclared_grant_moved:shares' }), [])
})
