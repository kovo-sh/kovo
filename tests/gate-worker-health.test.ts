/**
 * Gate worker health (TRAIN-RELIABILITY f): a gate failure that passes on another host is host-specific evidence, one
 * that fails on >= 2 hosts is real; a host whose host-specific rate clearly exceeds the fleet's is skipped by
 * merge-gate placement until a probe re-run of its last host-specific file passes on it; the last healthy remote
 * host is never drained. The `--status` / `--probe` CLI runs as a real process.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type HealthRow,
  appendHealthRows,
  computeHealth,
  drainUnhealthyGateNodes,
  gateWorkerHealthPath,
  probeDrainedHosts,
  readHealthRows,
  selectDrained,
} from '../scripts/lib/gate-worker-health.mts'
import {
  createGateHealthRecorder,
  gateLogHostRuns,
} from '../scripts/lib/gate-worker-health-evidence.mts'
import { createMemoryLeaseStore } from '../scripts/lib/pool-leases.mjs'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
type Pick = (
  nodes: unknown[],
  opts: Record<string, unknown>,
  leaseOpts: Record<string, unknown>,
) => { decision: { action: string; node?: string } }
const { pickWithLeases } = (await import(
  new URL('../scripts/pool-scheduler.mjs', import.meta.url).href
)) as {
  pickWithLeases: Pick
}
const CLI = join(ROOT, 'scripts/lib/gate-worker-health.mts')
const A = 'tests/alpha.test.ts'
const B = 'tests/beta.test.ts'
const R = 'tests/red.test.ts'
const BASE = 'b'.repeat(40)
const TIP = 'c'.repeat(40)
const HALF = 'd'.repeat(40)
const quiet = () => {}

function stateDir(t: { after: (fn: () => void) => void }): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-gate-health-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

const fileMs = (files: readonly string[]) =>
  `GATE_FILE_MS ${JSON.stringify(Object.fromEntries(files.map(f => [f, 100])))}`

function gateLog(dir: string, name: string, body: string): string {
  const p = join(dir, `${name}.log`)
  writeFileSync(p, body)
  return p
}

const POOL = [
  { name: 'local', local: true, interactive: false },
  { name: 'w1', host: 'kovo-w1', local: false, interactive: false },
  { name: 'w2', host: 'kovo-w2', local: false, interactive: false },
  { name: 'w3', host: 'kovo-w3', local: false, interactive: false },
]

const runs = (node: string, total: number, hit: number, file = A): HealthRow[] =>
  Array.from({ length: total }, (_, i) => ({
    kind: 'gate_run',
    at: '2026-12-13T00:00:00.000Z',
    node,
    hostSpecific: i < hit ? [file] : [],
    real: [],
  }))

/** w1: 3 host-specific failures in 6 gates; w2 / w3 clean over 20 each. */
const seedUnhealthyW1 = (dir: string) =>
  appendHealthRows(dir, [...runs('w1', 6, 3), ...runs('w2', 20, 0), ...runs('w3', 20, 0)], quiet)

test('gate log parsing: single-node placement header vs sharded sections', () => {
  const single =
    'GATE_PLACEMENT node=w1 host=kovo-w1 reason=placed scores=none\n' +
    `${fileMs([A, B])}\nFLAKE_RETRY_FAIL: ${A} — failed again in isolation (hard FAIL)\n`
  assert.deepEqual(gateLogHostRuns(single, 'kovo-w1', TIP), [
    { node: 'w1', sha: TIP, ran: [A, B], failed: [A], gate: true },
  ])
  const sharded =
    'GATE_PLACEMENT node=sharded:w1+w2 host=sharded:w1+w2 reason=sharded scores=none\n' +
    `[sharded-gate] FAIL: shard 1/2 @ w1 exited 1; siblings cancelled\n  FAIL ${B} (1 unlisted)\n` +
    `\n==== shard 1/2 @ w1 (exit 1)\n${fileMs([B])}\nFAIL ${B} (1 unlisted)\n` +
    `\n==== shard 2/2 @ w2 (exit 0, cancelled)\n${fileMs([A])}\n`
  assert.deepEqual(gateLogHostRuns(sharded, 'sharded:w1+w2', TIP), [
    { node: 'w1', sha: TIP, ran: [B], failed: [B], gate: true },
    { node: 'w2', sha: TIP, ran: [A], failed: [], gate: true },
  ])
})

test('evidence: fails on one host + passes elsewhere = host-specific; fails on two hosts = real', t => {
  const dir = stateDir(t)
  const rec = createGateHealthRecorder({
    stateDir: dir,
    dryRun: false,
    now: () => 0,
    say: quiet,
    nodes: () => POOL,
  })
  // w1: A failed twice (FLAKE_RETRY_FAIL) and R failed; w2 ran A clean (a retry of the same tip).
  rec.gate({
    host: 'kovo-w1',
    sha: TIP,
    unavailable: false,
    logPath: gateLog(
      dir,
      'g1',
      `GATE_PLACEMENT node=w1 host=kovo-w1 reason=placed scores=none\n${fileMs([A, R])}\n` +
        `FLAKE_RETRY_FAIL: ${A} — failed again in isolation (hard FAIL)\nFAIL ${R} (1 unlisted)\n`,
    ),
  })
  rec.gate({
    host: 'kovo-w2',
    sha: TIP,
    unavailable: false,
    logPath: gateLog(
      dir,
      'g2',
      `GATE_PLACEMENT node=w2 host=kovo-w2 reason=placed scores=none\n${fileMs([A])}\n`,
    ),
  })
  // The base re-run on w3 (ssh host alias) reproduces R: R fails everywhere.
  rec.rerun({
    host: 'kovo-w3',
    sha: BASE,
    files: [A, R],
    verdict: { kind: 'conclusive', value: { [R]: [] } },
  })
  // An inconclusive re-run or unavailable gate is no evidence.
  rec.rerun({
    host: 'kovo-w2',
    sha: BASE,
    files: [R],
    verdict: { kind: 'inconclusive', fault: 'crash', detail: 'x' },
  })
  rec.gate({
    host: 'kovo-w3',
    sha: TIP,
    unavailable: true,
    logPath: gateLog(dir, 'g3', `FAIL ${A} (1 unlisted)\n`),
  })
  assert.deepEqual(rec.flush(), [])
  const rows = readHealthRows(dir, quiet)
  assert.deepEqual(
    rows.map(r => (r.kind === 'gate_run' ? [r.node, r.hostSpecific, r.real] : null)),
    [
      ['w1', [A], [R]],
      ['w2', [], []],
    ],
  )
})

test('evidence: a pass on another tree (base re-run, bisect half) is never host-specific; same tip is', t => {
  const dir = stateDir(t)
  const rec = createGateHealthRecorder({
    stateDir: dir,
    dryRun: false,
    now: () => 0,
    say: quiet,
    nodes: () => POOL,
  })
  // The batch's branch breaks A and B: the gate on w1 fails both at TIP.
  const failAB = `${fileMs([A, B])}\nFAIL ${A} (1 unlisted)\nFAIL ${B} (1 unlisted)\n`
  const placed = (n: string) =>
    `GATE_PLACEMENT node=${n} host=kovo-${n} reason=placed scores=none\n`
  rec.gate({
    host: 'kovo-w1',
    sha: TIP,
    unavailable: false,
    logPath: gateLog(dir, 'g', placed('w1') + failAB),
  })
  // MAIN_RED base re-runs (local + w2) pass A and B at BASE (no branch there); a bisect half without the culprit
  // passes them on w3 at HALF. Different trees: no evidence against w1.
  for (const host of ['local', 'kovo-w2'])
    rec.rerun({ host, sha: BASE, files: [A, B], verdict: { kind: 'conclusive', value: {} } })
  rec.gate({
    host: 'kovo-w3',
    sha: HALF,
    unavailable: false,
    logPath: gateLog(dir, 'h', `${placed('w3')}${fileMs([A, B])}\n`),
  })
  rec.flush()
  const first = readHealthRows(dir, quiet).filter(r => r.kind === 'gate_run')
  assert.deepEqual(
    first.map(r => (r.kind === 'gate_run' ? [r.node, r.hostSpecific, r.real] : null)),
    [
      ['w1', [], []],
      ['w3', [], []],
    ],
  )
  // A gate of the SAME tip on w2 passes A (and never ran B): A is host-specific to w1, B is neither.
  rec.gate({
    host: 'kovo-w1',
    sha: TIP,
    unavailable: false,
    logPath: gateLog(dir, 'g2', placed('w1') + failAB),
  })
  rec.gate({
    host: 'kovo-w2',
    sha: TIP,
    unavailable: false,
    logPath: gateLog(dir, 'g3', `${placed('w2')}${fileMs([A])}\n`),
  })
  rec.flush()
  const [row] = readHealthRows(dir, quiet).slice(first.length)
  assert.ok(row?.kind === 'gate_run' && row.node === 'w1')
  assert.deepEqual([row.hostSpecific, row.real], [[A], []])
})

test('health: a host whose host-specific rate clearly exceeds the fleet is unhealthy; noise is not', t => {
  const dir = stateDir(t)
  seedUnhealthyW1(dir)
  const byNode = Object.fromEntries(computeHealth(readHealthRows(dir, quiet)).map(h => [h.node, h]))
  assert.equal(byNode.w1?.unhealthy, true)
  assert.equal(byNode.w1?.lastFile, A)
  assert.deepEqual([byNode.w1?.fleetHostSpecific, byNode.w1?.fleetRuns], [0, 40])
  assert.equal(byNode.w2?.unhealthy, false)
  // One host-specific failure is no recurrence; the same rate as the fleet is not "clearly above".
  assert.equal(computeHealth(runs('w1', 2, 1)).find(h => h.node === 'w1')?.unhealthy, false)
  const even = computeHealth([...runs('w1', 10, 3), ...runs('w2', 10, 3), ...runs('w3', 10, 3)])
  assert.ok(even.every(h => !h.unhealthy))
})

test('placement: merge-gate pick skips the unhealthy host; other jobs still see it', t => {
  const dir = stateDir(t)
  seedUnhealthyW1(dir)
  const env = { ...process.env, KOVO_GATE_STATE_DIR: dir }
  const live = (name: string, o: Record<string, unknown> = {}) => ({
    name,
    local: name === 'local',
    interactive: false,
    ...(name === 'local' ? {} : { host: `kovo-${name}` }),
    online: true,
    load1: name === 'w1' ? 0 : 4,
    load5: 0,
    nproc: 32,
    memTotalKb: 256 * 1024 * 1024,
    memAvailKb: 240 * 1024 * 1024,
    hasClaude: false,
    hasDocker: true,
    hasKvm: true,
    diskAvailGb: 200,
    activeContainers: 0,
    standingWarmContainers: 0,
    activeEphemeralContainers: 0,
    heavyProcs: { total: 0 },
    ...o,
  })
  const nodes = ['local', 'w1', 'w2', 'w3'].map(n => live(n))
  const lines: string[] = []
  assert.deepEqual(
    drainUnhealthyGateNodes(nodes, { env, say: l => lines.push(l) }).map(n => n.name),
    ['local', 'w2', 'w3'],
  )
  assert.match(
    lines.join('\n'),
    /GATE_HEALTH_DRAIN node=w1 host_specific=3\/6 \(50%\) fleet=0\/40 \(0%\) probe=tests\/alpha/,
  )
  const pick = (job: string, extra: Record<string, unknown> = {}) =>
    pickWithLeases(nodes, { job, dryRun: true, ...extra }, { store: createMemoryLeaseStore(), env })
      .decision
  // w1 is the idlest node: only the health drain keeps the merge gate off it, also when pinned to it.
  assert.notEqual(pick('merge-gate').node, 'w1')
  assert.notEqual(pick('merge-gate', { nodeName: 'w1' }).action, 'place')
  assert.equal(pick('worker-gate').node, 'w1')
})

test('placement: the last healthy remote host is never drained', t => {
  const dir = stateDir(t)
  seedUnhealthyW1(dir)
  const health = computeHealth(readHealthRows(dir, quiet))
  const remote = (name: string, online = true) => ({ name, host: `kovo-${name}`, online })
  // w2 and w3 offline: w1 is the only live remote, so it stays placeable.
  const lone = [
    { name: 'local', local: true },
    remote('w1'),
    remote('w2', false),
    remote('w3', false),
  ]
  assert.deepEqual(selectDrained(lone, health), [])
  // Every live remote unhealthy: the worst (w2) is drained, the last one (w1) stays placeable.
  const both = computeHealth([...runs('w1', 6, 5), ...runs('w2', 6, 6, B), ...runs('w3', 60, 0)])
  assert.ok(both.filter(h => h.node !== 'w3').every(h => h.unhealthy))
  const pool = [{ name: 'local', local: true }, remote('w1'), remote('w2'), remote('w3', false)]
  assert.deepEqual(
    selectDrained(pool, both).map(h => h.node),
    ['w2'],
  )
})

test('probe: a passing re-run of the last host-specific file restores the host; a failing one keeps it drained', async t => {
  const dir = stateDir(t)
  seedUnhealthyW1(dir)
  const probes: string[] = []
  const probe = (reproduce: boolean) =>
    probeDrainedHosts({
      stateDir: dir,
      nodes: POOL,
      now: () => 0,
      say: quiet,
      rerun: async req => {
        probes.push(`${req.host}:${req.file}`)
        return { kind: 'conclusive', value: reproduce ? { [req.file]: [] } : {} }
      },
    })
  assert.deepEqual(
    (await probe(true)).map(r => r.kind === 'probe' && r.pass),
    [false],
  )
  assert.deepEqual(
    selectDrained(POOL, computeHealth(readHealthRows(dir, quiet))).map(h => h.node),
    ['w1'],
  )
  assert.deepEqual(
    (await probe(false)).map(r => r.kind === 'probe' && r.pass),
    [true],
  )
  assert.deepEqual(probes, [`kovo-w1:${A}`, `kovo-w1:${A}`])
  assert.deepEqual(selectDrained(POOL, computeHealth(readHealthRows(dir, quiet))), [])
  assert.equal((await probe(false)).length, 0) // nothing drained: nothing probed
})

test('ledger: torn lines are skipped with telemetry, never fatal', t => {
  const dir = stateDir(t)
  appendHealthRows(dir, runs('w1', 1, 1), quiet)
  writeFileSync(
    gateWorkerHealthPath(dir),
    `${readFileSync(gateWorkerHealthPath(dir), 'utf8')}{"kind":"gate_r\n`,
  )
  const lines: string[] = []
  assert.equal(readHealthRows(dir, l => lines.push(l)).length, 1)
  assert.match(lines.join('\n'), /GATE_WORKER_HEALTH_MALFORMED: skipped 1/)
})

test('CLI (real process): --status prints per-host rates and the drained host; --probe honours the lock', t => {
  const dir = stateDir(t)
  seedUnhealthyW1(dir)
  const env = { ...process.env, KOVO_GATE_STATE_DIR: dir, KOVO_COMPUTE_POOL: JSON.stringify(POOL) }
  const status = spawnSync(process.execPath, [CLI, '--status'], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(status.status, 0, status.stderr)
  assert.match(
    status.stdout,
    /GATE_WORKER_HEALTH node=w1 runs=6 host_specific=3 rate=50% fleet_rate=0% state=drained last=tests\/alpha\.test\.ts/,
  )
  assert.match(
    status.stdout,
    /GATE_WORKER_HEALTH node=w2 runs=20 host_specific=0 rate=0% fleet_rate=11\.5% state=healthy/,
  )
  const json = spawnSync(process.execPath, [CLI, '--status', '--json'], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.deepEqual(JSON.parse(json.stdout).drained, ['w1'])
  // A live probe holder (this test process) -> the CLI probe skips instead of double-probing.
  writeFileSync(join(dir, 'gate-worker-health.probe.pid'), `${process.pid}\n`)
  const sha = 'a'.repeat(40)
  const probe = spawnSync(process.execPath, [CLI, '--probe', '--repo', ROOT, '--sha', sha], {
    env,
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(probe.status, 0, probe.stderr)
  assert.match(probe.stdout, /GATE_HEALTH_PROBE skipped: another probe holds the lock/)
  const usage = spawnSync(process.execPath, [CLI], { env, encoding: 'utf8', timeout: 20_000 })
  assert.equal(usage.status, 2)
})
