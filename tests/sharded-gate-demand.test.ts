/**
 * Sharded merge gate registers gate demand before its single-node fallback (scripts/lib/remote-sharded-gate.mts):
 * the REAL pool-leases ledger (temp file) + real `transactPlacement` / `selectNode` / SHARD_GATE_MIN_HEADROOM over
 * stub probe rows, a fake clock for the bounded re-probe wait, real shard child processes, and a real
 * `pool-scheduler.mjs status` process (ssh shim) reading the demand mid-wait. Hermetic, < 5s.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { GATE_DEMAND_TTL_MS } from '../scripts/lib/pool-gate-demand.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const GB = 1024 * 1024

/** A passing shard: worker-gate's shard summary with the planned file count (aggregateGateShards input). */
const SHARD_JS = `
const [spec, files] = process.argv.slice(1)
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('Fast-test summary (1.0s): ' + files + '/' + files + ' files passed, 0 failed ' +
  '(4/4 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
console.log('worker-gate: PASS (1s)')
`

/** Probe rows the real `selectNode` scores: 32 cores, RAM never the bottleneck; load 31 is below shard headroom. */
const probeNode = (name: string, load1: number) => ({
  name,
  host: `h-${name}`,
  online: true,
  local: false,
  interactive: false,
  nproc: 32,
  load1,
  memTotalKb: 64 * GB,
  memAvailKb: 64 * GB,
  diskFreeGb: 500,
})

/** Point the real ledger + journal at a temp dir for this test (restored after). */
function tempLedger(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-demand-'))
  const ledger = join(dir, 'pool-leases.json')
  const prior = {
    leases: process.env.KOVO_POOL_LEASES_PATH,
    events: process.env.KOVO_POOL_EVENTS_PATH,
  }
  process.env.KOVO_POOL_LEASES_PATH = ledger
  process.env.KOVO_POOL_EVENTS_PATH = join(dir, 'pool-events.jsonl')
  t.after(() => {
    for (const [k, v] of [
      ['KOVO_POOL_LEASES_PATH', prior.leases],
      ['KOVO_POOL_EVENTS_PATH', prior.events],
    ] as const)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, ledger }
}

const readLedger = (path: string) =>
  JSON.parse(readFileSync(path, 'utf8')) as {
    gateDemand: { ts: number; label: string } | null
    leases: { id: string }[]
  }

/** `pool-scheduler.mjs status` as a real process over the same ledger (one idle ssh-shim box). */
function schedulerStatus(dir: string, ledger: string): string {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const ssh = join(bin, 'ssh')
  const line = `0 0 32 ${64 * GB} ${60 * GB} 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 0 0`
  writeFileSync(
    ssh,
    `#!/bin/sh\ncase "$6" in\n  box-a) echo "${line}" ;;\n  *) exit 255 ;;\nesac\n`,
  )
  chmodSync(ssh, 0o755)
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'box-a', host: 'box-a' }]),
    KOVO_POOL_LEASES_OFF: '',
  })
  const r = spawnSync(process.execPath, [join(ROOT, 'scripts', 'pool-scheduler.mjs'), 'status'], {
    cwd: ROOT,
    env,
    encoding: 'utf8',
    timeout: 10_000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

/** Selected fast-test files the demand wait predicts savings over (2 files: K=2 halves the fast suites). */
const SELECTED = ['tests/d0a.test.ts', 'tests/d0b.test.ts']
/** Per-file timing so huge that the predicted savings dwarf every wait ceiling (the TTL-capped wait governs). */
const HUGE_FILE_MS = () => 1e12

/**
 * Production placement / release / demand-wait bounds over stub probe rows (`rows()` re-read every probe) and the
 * real ledger; `onSleep` runs at every re-probe wait while a fake clock advances by the slept ms. The timings store
 * is written at the first placement: each SELECTED file weighs `fileMs(best pick capacity)`.
 */
async function demandHarness(
  t: TestContext,
  dir: string,
  rows: () => ReturnType<typeof probeNode>[],
  onSleep: (round: number) => void,
  fileMs: (capacity: number) => number = HUGE_FILE_MS,
) {
  const real = await poolLibs()
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: rows() }),
    startLeaseHeartbeat: () => () => {},
  }))
  let clock = 0
  let rounds = 0
  const logs: string[] = []
  const planned: number[] = []
  const timingsPath = join(dir, 'gate-test-timings.json')
  let seeded = false
  const selections: string[] = []
  const deps: ShardedGateDeps = {
    ...prod,
    placeNodes: async () => {
      const round = await prod.placeNodes()
      if (!seeded && round.nodes.length > 0) {
        seeded = true
        const ms = fileMs(round.nodes[0].capacity)
        const files = Object.fromEntries(SELECTED.map(f => [f, ms]))
        writeFileSync(timingsPath, JSON.stringify({ version: 1, files }))
      }
      return round
    },
    selectFiles: async req => {
      selections.push(req.tipSha)
      return {
        kind: 'selected',
        lane: 'full',
        reason: 'touches code/config path: tsconfig.json',
        files: SELECTED,
        total: SELECTED.length,
      }
    },
    now: () => clock,
    sleep: async ms => {
      onSleep(++rounds)
      clock += ms
      await new Promise(r => setImmediate(r))
    },
    planShards: async (_req, caps) => {
      planned.push(caps.length)
      const lists = caps.map((_, i) => [`tests/d${i}a.test.ts`, `tests/d${i}b.test.ts`])
      const spec = (i: number) => `${i + 1}/${caps.length}`
      return {
        kind: 'planned',
        lane: 'full',
        reason: 'touches code/config path: tsconfig.json',
        files: 2 * caps.length,
        total: 2 * caps.length,
        expected: Object.fromEntries(lists.map((f, i) => [spec(i), f.length])),
        lists: Object.fromEntries(lists.map((f, i) => [spec(i), f])),
      }
    },
    shardArgv: (_req, shard) => [
      process.execPath,
      '-e',
      SHARD_JS,
      shard.spec,
      String(shard.files.length),
    ],
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath,
  }
  return { deps, req, logs, planned, selections, rounds: () => rounds, clock: () => clock }
}

test('1 qualifying node records a gate demand; a second node freeing mid-wait shards with K=2', async t => {
  const { dir, ledger } = tempLedger(t)
  let freed = false
  const statuses: string[] = []
  const demands: unknown[] = []
  const h = await demandHarness(
    t,
    dir,
    () => [probeNode('n1', 0), probeNode('n2', freed ? 0 : 31)],
    () => {
      demands.push(readLedger(ledger).gateDemand?.label)
      statuses.push(schedulerStatus(dir, ledger))
      freed = true
    },
  )
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.rc], [true, 0], log)
  assert.match(r?.host ?? '', /^sharded:n[12]\+n[12]$/)
  assert.deepEqual(h.planned, [2], 'K=2 after the wait')
  assert.deepEqual(demands, ['merge-gate'], 'the demand is in the ledger while waiting')
  assert.match(statuses[0], /gate demand: ACTIVE \(merge-gate/)
  const { maxMs, pollMs } = await h.deps.demandWait()
  const line = `SHARD_GATE_DEMAND nodes=1 waited_ms=${pollMs} outcome=sharded`
  const predicted = `predicted_single_ms=\\d+ predicted_sharded_ms=\\d+ bound_ms=${maxMs}`
  assert.match(
    log.split('\n')[0],
    new RegExp(`^\\[sharded-gate\\] ${line} ${predicted}$`),
    'gate header',
  )
  assert.match(log, new RegExp(`^GATE_TIMING .* K=2 weights=\\S+ ${line} ${predicted}$`, 'm'))
  assert.ok(h.logs.some(l => l.includes(line)))
  assert.deepEqual(
    h.selections,
    [h.req.tipSha],
    'the selection resolves once for the wait and the plan',
  )
  await new Promise(r => setImmediate(r))
  const after = readLedger(ledger)
  assert.equal(after.gateDemand, null, 'the sharded placement cleared the demand')
  assert.deepEqual(after.leases, [], 'every shard lease released')
})

test('no node ever frees: bounded wait (<= GATE_DEMAND_TTL_MS), then single-node fallback with outcome=single', async t => {
  const { dir, ledger } = tempLedger(t)
  const h = await demandHarness(
    t,
    dir,
    () => [probeNode('n1', 0), probeNode('n2', 31)],
    () => {},
  )
  const { maxMs, pollMs } = await h.deps.demandWait()
  assert.ok(pollMs > 0 && maxMs <= GATE_DEMAND_TTL_MS, JSON.stringify({ maxMs, pollMs }))
  assert.equal(await runShardedRemoteGate(h.req, h.deps), null)
  assert.equal(h.rounds(), Math.floor(maxMs / pollMs), 'one re-probe per poll within the bound')
  assert.ok(h.clock() <= maxMs)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.match(
    log.trim(),
    new RegExp(
      `^\\[sharded-gate\\] SHARD_GATE_DEMAND nodes=1 waited_ms=${h.clock()} outcome=single ` +
        `predicted_single_ms=\\d+ predicted_sharded_ms=\\d+ bound_ms=${maxMs}$`,
    ),
  )
  assert.match(h.logs.join('\n'), /sharded gate skipped .*1 headless node\(s\).*single-node gate/)
  assert.deepEqual(h.planned, [])
  await new Promise(r => setImmediate(r))
  const after = readLedger(ledger)
  assert.equal(
    after.gateDemand?.label,
    'merge-gate',
    'the demand stays for the single-node gate pick',
  )
  assert.deepEqual(after.leases, [], 'the lone pick lease is released')
})

test('one online headless node never records a demand nor waits; 2 free nodes shard at once', async t => {
  const { dir, ledger } = tempLedger(t)
  let rows = [probeNode('n1', 0)]
  const h = await demandHarness(
    t,
    dir,
    () => rows,
    () => assert.fail('no wait expected'),
  )
  assert.equal(await runShardedRemoteGate(h.req, h.deps), null)
  assert.equal(readLedger(ledger).gateDemand, null)
  assert.doesNotMatch(readFileSync(h.req.logPath, { encoding: 'utf8', flag: 'a+' }), /SHARD_GATE/)
  rows = [probeNode('n1', 0), probeNode('n2', 0)]
  const r = await runShardedRemoteGate(h.req, h.deps)
  assert.deepEqual([r?.ok, h.planned], [true, [2]])
  assert.doesNotMatch(readFileSync(h.req.logPath, 'utf8'), /SHARD_GATE_DEMAND/)
})

test('predicted savings of 20s and no node frees: the wait stops at ~20s with outcome=single', async t => {
  const { dir } = tempLedger(t)
  // Each selected file weighs 20s of one pick's capacity: one node 40s, K=2 20s => 20s predicted savings.
  const h = await demandHarness(
    t,
    dir,
    () => [probeNode('n1', 0), probeNode('n2', 31)],
    () => {},
    capacity => 20_000 * capacity,
  )
  const { maxMs, pollMs } = await h.deps.demandWait()
  assert.ok(maxMs > 20_000 && pollMs < 20_000, JSON.stringify({ maxMs, pollMs }))
  assert.equal(await runShardedRemoteGate(h.req, h.deps), null)
  assert.equal(
    Math.round(h.clock()),
    20_000,
    'waited exactly the predicted savings, not the placement wait',
  )
  assert.equal(h.rounds(), Math.ceil(20_000 / pollMs), 'the last sleep is clipped to the bound')
  const log = readFileSync(h.req.logPath, 'utf8').trim()
  assert.equal(
    log,
    '[sharded-gate] SHARD_GATE_DEMAND nodes=1 waited_ms=20000 outcome=single ' +
      'predicted_single_ms=40000 predicted_sharded_ms=20000 bound_ms=20000',
  )
  assert.deepEqual(h.planned, [])
})

test('a second node freeing at 10s (inside the 20s predicted savings) shards with K=2', async t => {
  const { dir, ledger } = tempLedger(t)
  let clock = () => 0
  const h = await demandHarness(
    t,
    dir,
    () => [probeNode('n1', 0), probeNode('n2', clock() >= 10_000 ? 0 : 31)],
    () => {},
    capacity => 20_000 * capacity,
  )
  clock = h.clock
  const prodWait = await h.deps.demandWait()
  const deps: ShardedGateDeps = {
    ...h.deps,
    demandWait: async () => ({ ...prodWait, pollMs: 5_000 }),
  }
  const r = await runShardedRemoteGate(h.req, deps)
  assert.deepEqual([r?.ok, r?.rc], [true, 0])
  assert.deepEqual(h.planned, [2], 'K=2 once the node frees')
  assert.equal(h.clock(), 10_000)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.equal(
    log.split('\n')[0],
    '[sharded-gate] SHARD_GATE_DEMAND nodes=1 waited_ms=10000 outcome=sharded ' +
      'predicted_single_ms=40000 predicted_sharded_ms=20000 bound_ms=20000',
  )
  await new Promise(r => setImmediate(r))
  assert.deepEqual(readLedger(ledger).leases, [], 'every shard lease released')
})
