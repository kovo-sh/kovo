/**
 * Sharded merge gate late join (scripts/lib/remote-sharded-gate.mts + sharded-gate-run.mts): one leased node and a
 * recorded gate demand start shard 1 at once (static/tsc/unwired + its head, every other file queued); a second node
 * passing shard headroom attaches as shard 2 mid-run. Hermetic, < 5s: the REAL pool-leases ledger (temp file) + real
 * `transactPlacement` / `selectNode` / SHARD_GATE_MIN_HEADROOM over stub probe rows, the real planner, real shard
 * processes running the REAL shard-side stream helper with batches delivered by the REAL ssh deliverer through an
 * ssh shim, and a real `pool-scheduler.mjs status` process reading the demand mid-run.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import {
  defaultShardedGateDeps,
  poolLibs,
  runShardedRemoteGate,
  type Shard,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import { GATE_DEMAND_TTL_MS } from '../scripts/lib/pool-gate-demand.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** Fake shard: the REAL unit pool + gate batch source over a stub unit runner (FAKE_TIMINGS ms). */
const FAKE_SHARD = join(ROOT, 'tests', 'helpers', 'fake-stream-shard.ts')
const GB = 1024 * 1024

/** Shard that WANTs batch 1 with a valid inbox, waits for it, then SIGKILLs itself (a late node dying mid-batch). */
const CLAIMER_JS = `
const fs = require('node:fs')
const [root, token, spec] = process.argv.slice(1)
const inbox = root + '/.kovo/gate-batches/' + token
fs.mkdirSync(inbox, { recursive: true })
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('[gate-batch] WANT ' + token + ' 1 ' + inbox)
const wait = () => {
  if (!fs.existsSync(inbox + '/1')) return setTimeout(wait, 10)
  process.kill(process.pid, 'SIGKILL')
}
wait()
`

/** 24 files, 5..28 ms each (396 ms predicted), known to the gate timings store the real planner reads. */
const FILES = Array.from(
  { length: 24 },
  (_, i) => `tests/late-${String(i).padStart(2, '0')}.test.ts`,
)
const MS = Object.fromEntries(FILES.map((f, i) => [f, 5 + i]))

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

/** A node no shard can take (every lane): CPU saturated AND billed merge-gate RAM short (headroom + floor refuse). */
const starved = (name: string) => ({ ...probeNode(name, 31), memAvailKb: GB })

/** A gate's selected files and their gate-store timings (the real planner and the widening rule read both). */
interface Work {
  readonly files: readonly string[]
  readonly ms: Record<string, number>
}
const LATE_WORK: Work = { files: FILES, ms: MS }

/** Point the real ledger + journal, the ssh shim and the fake runner's timings at a temp dir (restored after). */
function tempEnv(t: TestContext, work: Work) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-late-'))
  const ledger = join(dir, 'pool-leases.json')
  const timingsPath = join(dir, 'gate-test-timings.json')
  writeFileSync(timingsPath, JSON.stringify({ version: 1, files: work.ms }))
  const shim = join(dir, 'ssh-shim.sh')
  writeFileSync(shim, '#!/usr/bin/env bash\nexec bash -c "${@: -1}"\n', { mode: 0o755 })
  const set = {
    KOVO_POOL_LEASES_PATH: ledger,
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_SSH_BIN: shim,
    FAKE_TIMINGS: timingsPath,
  }
  const prior = Object.fromEntries(Object.keys(set).map(k => [k, process.env[k]]))
  Object.assign(process.env, set)
  t.after(() => {
    for (const [k, v] of Object.entries(prior))
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, ledger, timingsPath }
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

/** Fake shard node: its own worktree dir; worker-gate's markers around the REAL stream helper. */
function shardCmd(dir: string, shard: Shard, runner: string): string[] {
  const root = join(dir, `node-${shard.spec.replace('/', '_')}`)
  mkdirSync(root, { recursive: true })
  const script =
    `cd ${root} && echo 'worker-gate shard: ${shard.spec} (static/tsc/unwired run only on shard 1)' && ` +
    `node ${runner} --token ${shard.token} --head-csv ${shard.files.join(',')} --factor 1 && ` +
    `echo 'worker-gate: PASS (1s)'`
  return ['bash', '-c', script]
}

/**
 * Production placement / attach / release / demand-clear / planner / delivery over stub probe rows (`rows()` re-read
 * every probe) and the real ledger. Each attach-probe wait records the requested ms, runs `onSleep(round)` and
 * really waits 15ms (the production poll is seconds; the gate must not idle on it).
 */
async function lateHarness(
  t: TestContext,
  rows: () => ReturnType<typeof probeNode>[],
  onSleep: (round: number) => void,
  argvOf: (dir: string, shard: Shard, runner: string) => string[] = shardCmd,
  work: Work = LATE_WORK,
) {
  const env = tempEnv(t, work)
  const real = await poolLibs()
  const prod = defaultShardedGateDeps(async () => ({
    ...real,
    loadPoolConfig: () => [],
    probePool: async () => ({ nodes: rows() }),
    startLeaseHeartbeat: () => () => {},
  }))
  const runner = FAKE_SHARD
  const logs: string[] = []
  const sleeps: number[] = []
  const planned: number[][] = []
  const deps: ShardedGateDeps = {
    ...prod,
    // Late join is the scoped lanes' start; the full lane tops up to 2 shards at once
    // (gate-full-scope-sharded-placement.test.ts).
    selectFiles: async () => ({
      kind: 'selected',
      lane: 'graph',
      reason: 'merge gate graph-scoped: selected fast tests',
      files: work.files,
      total: work.files.length,
    }),
    planShards: async (req, caps, selection) => {
      planned.push([...caps])
      return prod.planShards(req, caps, selection)
    },
    sleep: async ms => {
      sleeps.push(ms)
      onSleep(sleeps.length)
      await delay(15)
    },
    shardArgv: (_req, shard) => argvOf(env.dir, shard, runner),
    log: m => void logs.push(m),
  }
  const req: ShardedGateRequest = {
    repo: env.dir,
    baseSha: 'a'.repeat(40),
    tipSha: 'b'.repeat(40),
    baseRef: 'main',
    label: 'batch',
    logPath: join(env.dir, 'gate.log'),
    gateCmd: 'bash scripts/worker-gate.sh',
    timingsPath: env.timingsPath,
    priorityLane: 'landing',
    shardRequest: DEFAULT_SHARD_REQUEST,
    placeFirst: async () =>
      assert.fail('a shard node was leased at start: shard 1 is never placed'),
  }
  return { ...env, deps, prod, req, logs, sleeps, planned }
}

/** Selected file -> how many GATE_FILE_MS entries ran it, across every shard log that exists. */
function ranCounts(req: ShardedGateRequest, shards: number): Map<string, number> {
  const seen = new Map<string, number>()
  for (let k = 1; k <= shards; k++)
    for (const m of readFileSync(`${req.logPath}.shard-${k}`, 'utf8').matchAll(
      /^GATE_FILE_MS (\{.*\})$/gm,
    ))
      for (const f of Object.keys(JSON.parse(m[1]))) seen.set(f, (seen.get(f) ?? 0) + 1)
  return seen
}

const assertExactlyOnce = (seen: Map<string, number>, files: readonly string[] = FILES) => {
  assert.deepEqual([...seen.keys()].sort(), [...files].sort())
  assert.ok(
    [...seen.values()].every(n => n === 1),
    JSON.stringify([...seen]),
  )
}

const settle = () => new Promise(r => setTimeout(r, 20))

test('no node frees: shard 1/2 starts at once, drains the whole queue, late_join_ms=never, demand cleared at the end', async t => {
  const statuses: string[] = []
  const demands: unknown[] = []
  let h: Awaited<ReturnType<typeof lateHarness>> | null = null
  h = await lateHarness(
    t,
    () => [probeNode('n1', 0), starved('n2')],
    round => {
      demands.push(readLedger(h!.ledger).gateDemand?.label)
      if (round === 1) statuses.push(schedulerStatus(h!.dir, h!.ledger))
    },
  )
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.rc, r?.unavailable, r?.host], [true, 0, false, 'sharded:n1'], log)
  assert.equal(h.planned.length, 1)
  assert.equal(h.planned[0].length, 2, 'provisional K=2 over the held node capacity')
  assert.equal(h.planned[0][0], h.planned[0][1])
  assert.match(readFileSync(`${h.req.logPath}.shard-1`, 'utf8'), /^worker-gate shard: 1\/2 /m)
  assertExactlyOnce(ranCounts(h.req, 1))
  assert.ok(h.sleeps.length > 0, 'the attach probe ran while shard 1 worked')
  const prodPoll = await h.prod.attachPollMs()
  assert.ok(prodPoll > 0 && prodPoll <= GATE_DEMAND_TTL_MS, String(prodPoll))
  assert.ok(
    h.sleeps.every(ms => ms === prodPoll),
    'the attach probe reuses the merge-gate placement poll',
  )
  assert.ok(demands.length > 0 && demands.every(d => d === 'merge-gate'), JSON.stringify(demands))
  assert.match(statuses[0], /gate demand: ACTIVE \(merge-gate/)
  assert.doesNotMatch(log, /SHARD_GATE_LATE_JOIN|waited_ms=/)
  const timing =
    /^GATE_TIMING .* K=2 weights=n1:1\.00 walls_ms=\d+ spread_ms=0 batches=(\d+)\/(\d+) (.*)$/m
  const m = timing.exec(log)
  assert.ok(m, log)
  assert.equal(m[1], m[2], 'shard 1 ran every tail batch')
  assert.ok(Number(m[2]) > 1, 'the provisional head and the tail were queued')
  assert.equal(m[3], 'SHARD_GATE_DEMAND nodes=1 shard1=n1 late_join_ms=never')
  assert.ok(h.logs.some(l => /1\/2@n1=\d+ \+ 2\/2 late-joins/.test(l)))
  await settle()
  const after = readLedger(h.ledger)
  assert.equal(after.gateDemand, null, 'the gate end cleared its demand')
  assert.deepEqual(after.leases, [], 'the shard-1 lease is released')
  // An attach probe that resolves after the gate ended neither leases nor records a demand.
  const n1 = { name: 'n1', host: 'h-n1', leaseId: '', capacity: 1 }
  assert.deepEqual(await h.prod.attachNode([n1], () => false), { node: null, demand: false })
  assert.deepEqual(readLedger(h.ledger), after)
})

test('the late shard dies mid-batch: its claimed batch is never a pass, the gate fails closed as inconclusive', async t => {
  let freed = false
  const h = await lateHarness(
    t,
    () => [probeNode('n1', 0), freed ? probeNode('n2', 0) : starved('n2')],
    () => void (freed = true),
    (dir, shard, runner) =>
      shard.spec === '2/2'
        ? [process.execPath, '-e', CLAIMER_JS, join(dir, 'node-2'), shard.token ?? '', shard.spec]
        : shardCmd(dir, shard, runner),
  )
  const r = await runShardedRemoteGate(h.req, h.deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.unavailable], [false, true], log)
  assert.match(log, /^\[sharded-gate\] SHARD_GATE_LATE_JOIN shard=2\/2@n2 /m)
  assert.match(log, /^\[sharded-gate\] INCONCLUSIVE \(crash\): shard 2\/2 @ n2: killed by /m)
  assert.doesNotMatch(log, /^\[sharded-gate\] PASS/m)
  await settle()
  const after = readLedger(h.ledger)
  assert.deepEqual([after.gateDemand, after.leases], [null, []])
})

/** Pool rows: n1 idle, every other node starved (eligible, no shard now) until `free` lists it. */
const widenRows = (free: ReadonlySet<string>) => () =>
  ['n1', 'n2', 'n3', 'n4'].map(n => (n === 'n1' || free.has(n) ? probeNode(n, 0) : starved(n)))

test("widening stops once a joiner's head outweighs the queued work per running shard; the cover stays exact", async t => {
  // 4 x 300 ms heads + 4 x 25 ms tail: joiners 1-2 pay, a 3rd (head 300 ms vs 400 ms queued over 3 shards) does not.
  const big = ['a', 'b', 'c', 'd'].map(x => `tests/big-${x}.test.ts`)
  const small = [0, 1, 2, 3].map(i => `tests/small-${i}.test.ts`)
  const ms = Object.fromEntries([...big.map(f => [f, 300]), ...small.map(f => [f, 25])])
  const files = [...big, ...small]
  const all = new Set(['n2', 'n3', 'n4'])
  const free = new Set<string>()
  // Explicit event, not wall-clock: every shard (1 and the joiners) holds before its first WANT until the widening
  // decision is logged, so no batch is claimed between probes and the queue the rule reads is the planned one.
  let barrier = ''
  const open = () => writeFileSync(barrier, '')
  const held = (dir: string, shard: Shard, runner: string) => {
    const [sh, c, script] = shardCmd(dir, shard, runner)
    return [sh, c, `while [ ! -e ${barrier} ]; do sleep 0.01; done; ${script}`]
  }
  const h = await lateHarness(
    t,
    widenRows(free),
    round => {
      all.forEach(n => free.add(n))
      if (round > 2) open() // past the stated stop: release so the sleeps assertion reports it
    },
    held,
    { files, ms },
  )
  barrier = join(h.dir, 'widen-decided')
  const deps: ShardedGateDeps = {
    ...h.deps,
    log: m => {
      h.deps.log(m)
      if (/SHARD_GATE_WIDEN_STOP|SHARD_GATE_LATE_JOIN shard=4\//.test(m)) open()
    },
  }
  const r = await runShardedRemoteGate(h.req, deps)
  const log = readFileSync(h.req.logPath, 'utf8')
  assert.deepEqual([r?.ok, r?.unavailable], [true, false], log)
  assert.match(r?.host ?? '', /^sharded:n1\+n\d\+n\d$/)
  assert.equal(h.sleeps.length, 2, 'no probe after the stop')
  assert.match(
    log,
    /^\[sharded-gate\] SHARD_GATE_WIDEN_STOP joined=2\/3 queued_ms=\d+ next_ms=300 running=3$/m,
  )
  assertExactlyOnce(ranCounts(h.req, 3), files)
  assert.match(
    log,
    /^GATE_TIMING .* K=4 .* batches=(\d+)\/\1 SHARD_GATE_DEMAND nodes=1 shard1=n1 late_join_ms=\d+,\d+$/m,
  )
  await settle()
  const after = readLedger(h.ledger)
  assert.deepEqual([after.gateDemand, after.leases], [null, []])
})
