/**
 * Where a tests-only machine may be placed, over the real registry loader, admission code and CLIs: a test-only shard at
 * the start or as a late join takes it; nothing else ever does, also when it is the only node with room.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { createMemoryLeaseStore, transactPlacement } from '../scripts/lib/pool-leases.mjs'
import { JOB_PROFILES } from '../scripts/lib/pool-profiles.mjs'
import { loadPoolConfig } from '../scripts/lib/pool-registry.mts'
import { preEnqueuePoolLibs } from '../scripts/lib/pre-enqueue-shard-run.mts'
import { parseRemoteProbe } from '../scripts/lib/pool-node-probe.mts'
import { countChecks } from '../scripts/lib/pool-shard-floor-foreign.mts'
import { IDLE_PROBE, probeFixture } from './helpers/pool-probe-fixture.ts'
import {
  fanoutRig,
  headOf,
  LINUX,
  MAC,
  MAC_ENTRY,
  MAC_PROBE,
  PRIMARY,
  ranOn,
} from './helpers/tests-only-fanout-rig.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const JOB = 'pre-enqueue-check'
type Row = Parameters<Awaited<ReturnType<typeof preEnqueuePoolLibs>>['pickWithLeases']>[0][number]
type Decision = {
  readonly action: string
  readonly node?: string
  readonly reason?: string
  readonly headroom?: { readonly freeCores: number; readonly freeRamGb: number }
}
const { leaseInflight, pickWithLeases } = (await import(
  '../scripts/pool-scheduler.mjs' as string
)) as {
  leaseInflight: (leases: readonly object[], now: number) => Record<string, object>
  pickWithLeases: (
    nodes: Row[],
    o: { job: string; minHeadroom: number },
    lease: { store: object; now: number; env: object },
  ) => { decision: Decision; lease: { id: string } | null }
}

/** The Mac as the loader and the probe parser read it. */
const mac = (entry: object, probe: string): Row => {
  const env = { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: LINUX }, entry] }) }
  const node = loadPoolConfig({ env, includeTestsOnlyNodes: true }).find(n => n.testsOnly)
  return { ...node, online: true, ...parseRemoteProbe(probe) } as unknown as Row
}

test('admission: 10 cores and 16 GiB (13 free) with reserveRamGb 2 take one shard, never a second', async () => {
  const lib = await preEnqueuePoolLibs()
  const env = { KOVO_STATE_DIR: '/nonexistent/tests-only' }
  const node = mac(MAC_ENTRY, MAC_PROBE)
  const store = createMemoryLeaseStore()
  const t0 = Date.now()
  const pick = (row: Row, now: number, into: object = store) =>
    pickWithLeases(
      [row],
      { job: JOB, minHeadroom: lib.SHARD_GATE_MIN_HEADROOM },
      { store: into, now, env },
    )
  const first = pick(node, t0)
  assert.equal(first.decision.action, 'place', JSON.stringify(first.decision))
  assert.equal(first.decision.headroom?.freeCores, 8.5)
  assert.equal(first.decision.headroom?.freeRamGb, 11)
  // At once, and once the lease's launch cost has faded while the running shard shows neither CPU nor memory yet.
  for (const later of [0, 10 * 60_000]) {
    const second = pick(node, t0 + later)
    assert.equal(second.decision.action, 'wait', JSON.stringify(second.decision))
    // The floor pick, which a check tries next, refuses it too.
    const lease = { node: MAC, jobKind: JOB, cores: 8, ramGb: 8, startedAt: t0 }
    const floor = lib.selectCheckFloorNode([node], leaseInflight([lease], t0 + later), {
      lastPlacedAt: {},
      cleanHeldShards: 1,
      checksByNode: countChecks([lease], JOB),
      shardCores: 8,
    }) as Decision
    assert.equal(floor.action, 'wait', JSON.stringify(floor))
  }
  // The default reserve of 6 GiB leaves 7: refused.
  const { reserveRamGb: _r, ...unreserved } = MAC_ENTRY
  const refused = pick(mac(unreserved, MAC_PROBE), t0, createMemoryLeaseStore())
  assert.equal(refused.decision.action, 'wait')
  assert.equal(refused.decision.reason, 'insufficient_ram')
})

describe('the fan-out', { concurrency: 3 }, () => {
  test('shard 1 stays on the primary and its checks are never retried on a tests-only node', async t => {
    const rig = fanoutRig(t, { probes: { [LINUX]: null }, loseChecks: true })
    const { out, runs, stderr } = await rig.fanout({})
    assert.equal(out.kind, 'inconclusive', stderr)
    assert.ok(headOf(runs, MAC).length > 0, 'the only node with room did get a test shard')
    assert.deepEqual(
      runs.filter(r => r.kind === 'checks').map(r => r.node),
      [PRIMARY],
    )
  })

  /** Every one of `macs` runs a check of one process; returns that process, whose end frees them all. */
  const occupy = (t: TestContext, rig: ReturnType<typeof fanoutRig>, macs: readonly string[]) => {
    const sleeper = spawnSync('sh', ['-c', 'sleep 60 >/dev/null 2>&1 & echo $!'], {
      encoding: 'utf8',
    })
    const owner = Number(sleeper.stdout)
    assert.ok(owner > 0, sleeper.stderr)
    t.after(() => {
      if (existsSync(`/proc/${owner}`)) process.kill(owner, 'SIGKILL')
    })
    const lease = {
      jobKind: JOB,
      pid: owner,
      ttlMs: 600_000,
      cores: 8,
      ramGb: 8,
      containers: 0,
    }
    for (const node of macs) {
      const held = transactPlacement({
        path: rig.env.KOVO_POOL_LEASES_PATH,
        jobKind: JOB,
        now: Date.now(),
        journal: false,
        trackGateDemand: false,
        select: () => ({ action: 'place', node }),
        lease: () => lease,
      } as unknown as Parameters<typeof transactPlacement>[0])
      assert.ok(held.lease)
    }
    return owner
  }

  test('a tests-only node that frees up joins late', async t => {
    const rig = fanoutRig(t, { probes: { [LINUX]: null } })
    const owner = occupy(t, rig, [MAC])
    const { out, runs, stderr } = await rig.fanout({
      [PRIMARY]: { kill: owner, holdFor: `${MAC}:stream` },
    })
    assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
    assert.match(stderr, new RegExp(`PRE_ENQUEUE_LATE_JOIN shard=2@${MAC}`))
    assert.ok(headOf(runs, MAC).length > 0)
  })

  test('tests-only nodes that free up together all join, and every file runs once', async t => {
    const macs = [MAC, 'rig-mac-2', 'rig-mac-3']
    const files = Array.from({ length: 24 }, (_, i) => `tests/g${i}.test.ts`)
    const rig = fanoutRig(t, { probes: { [LINUX]: null }, moreMacs: macs.slice(1), files })
    const owner = occupy(t, rig, macs)
    // One machine alone would empty the queue before a next look could add another.
    const { out, runs, stderr } = await rig.fanout({
      [PRIMARY]: { kill: owner, holdFor: `${macs[2]}:stream` },
    })
    assert.ok(out.kind === 'conclusive' && out.value.result.ok, stderr)
    for (const m of macs) assert.ok(headOf(runs, m).length > 0, `${m} got no files\n${stderr}`)
    const ran = [PRIMARY, ...macs].flatMap(n => ranOn(runs, n))
    assert.deepEqual(ran.sort(), [...files].sort())
    const ledger = JSON.parse(readFileSync(String(rig.env.KOVO_POOL_LEASES_PATH), 'utf8')) as {
      leases: unknown[]
    }
    assert.deepEqual(ledger.leases, [], 'no lease is left')
  })
})

/** A registry with a busy (or idle) ordinary node beside an idle Mac, and an ssh that records every call. */
function pool(t: TestContext, linux: string | null) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-tests-only-pool-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const ssh = join(dir, 'ssh')
  const calls = join(dir, 'ssh-calls')
  writeFileSync(ssh, `#!/bin/sh\necho "$*" >> '${calls}'\nexit 255\n`)
  chmodSync(ssh, 0o755)
  const {
    NODE_TEST_CONTEXT: _c,
    KOVO_POOL_LEASES_OFF: _l,
    KOVO_POOL_REMOTE: _r,
    ...base
  } = process.env
  const nodes = [{ name: 'local', disabled: true }, { name: LINUX }, MAC_ENTRY]
  const env: NodeJS.ProcessEnv = {
    ...base,
    HOME: dir,
    KOVO_STATE_DIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes }),
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ [LINUX]: linux, [MAC]: MAC_PROBE }),
    KOVO_SSH_BIN: ssh,
    KOVO_SCP_BIN: ssh,
  }
  const cli = (...args: string[]) =>
    spawnSync(process.execPath, ['scripts/pool-scheduler.mjs', ...args], {
      cwd: REPO,
      env,
      encoding: 'utf8',
    })
  return { env, calls, cli }
}

test('no job kind is ever placed on a tests-only node, also when it is the only one with room', t => {
  const { cli } = pool(t, null)
  const r = cli('status', '--json')
  assert.equal(r.status, 0, r.stderr)
  const status = JSON.parse(r.stdout) as {
    nodes: { name: string }[]
    testsOnlyNodes: { name: string }[]
    recommendations: Record<string, Decision>
  }
  const names = (rows: { name: string }[]) => rows.map(n => n.name)
  assert.deepEqual([names(status.nodes), names(status.testsOnlyNodes)], [[LINUX], [MAC]])
  assert.deepEqual(Object.keys(status.recommendations), Object.keys(JOB_PROFILES))
  for (const d of Object.values(status.recommendations)) assert.notEqual(d.action, 'place')
  for (const job of ['coding-worker', 'merge-gate', 'merge-train-check', JOB]) {
    const pick = cli('pick', '--job', job, '--json')
    assert.equal(pick.status, 3, `${job}: ${pick.stdout}${pick.stderr}`)
    assert.ok(!pick.stdout.includes(MAC), pick.stdout)
  }
  assert.match(cli('status').stdout, new RegExp(`^${MAC} +online\\(tests only\\)`, 'm'))
})

test('an operation of a host without packages (runPoolOp) never reaches a tests-only node', t => {
  const run = (linux: string | null) => {
    const { env, calls } = pool(t, linux)
    const op = pathToFileURL(join(REPO, 'scripts/lib/pool-op.mts')).href
    const offload = pathToFileURL(join(REPO, 'scripts/lib/post-job-remote-offload.mts')).href
    // The real transport behind a wrapper: the pool otherwise serves only repositories it knows.
    const script = `
      const { poolOpPorts, runPoolOp } = await import(${JSON.stringify(op)})
      const { spawnPoolScheduler } = await import(${JSON.stringify(offload)})
      const r = runPoolOp({ label: 'fmt', script: 'scripts/lib/pool-oxfmt-node.mts', input: {},
        repo: process.cwd(), tree: 'none', refs: [], waitForCapacity: false, timeoutMs: 1000,
        here: () => 'ran on this host', decode: v => v },
        { ...poolOpPorts(), scheduler: (...a) => spawnPoolScheduler(...a) })
      console.log(JSON.stringify(r))`
    // A repo of its own with a local main: the operation resolves refs/heads/main before it picks a node.
    const repo = mkdtempSync(join(tmpdir(), 'kovo-tests-only-repo-'))
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const git = (...args: string[]) =>
      assert.equal(
        spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd: repo })
          .status,
        0,
      )
    git('init', '-q', '-b', 'main')
    git('commit', '-q', '--allow-empty', '-m', 'base')
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return { ...(JSON.parse(r.stdout) as { kind: string; reason: string }), log: r.stderr, calls }
  }
  const alone = run(null)
  assert.equal(alone.kind, 'no_verdict')
  assert.ok(!`${alone.reason}${alone.log}`.includes(MAC), alone.log)
  assert.ok(!existsSync(alone.calls), 'no node was contacted')
  // The same call does reach an ordinary node with room: the refusal above is about the machine.
  const beside = run(IDLE_PROBE)
  assert.match(`${beside.reason}${beside.log}`, new RegExp(LINUX))
  assert.ok(!`${beside.reason}${beside.log}`.includes(MAC))
})
