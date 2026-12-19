/**
 * MT-THROUGHPUT d: reversible `AllowedCPUs=` gate pinning on `merge_checks_first` nodes + the per-shard
 * `GATE_SHARD_PLACEMENT` log line. Hermetic (< 5s): fake `run` / `readFile`, systemd PATH shims for the real CLI,
 * and fake shard child processes for the real sharded-gate run.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import {
  defaultShardedGateDeps,
  runShardedRemoteGate,
  type Shard,
  type ShardNode,
  type ShardedGateDeps,
  type ShardedGateRequest,
} from '../scripts/lib/remote-sharded-gate.mts'
import {
  computeGateCpuPinPlan,
  GATE_CPU_PIN_OTHER_SLICES,
} from '../scripts/lib/worker-memcap-proportional.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MEMCAP_CLI = join(REPO_ROOT, 'scripts/lib/worker-memcap.mjs')
const memcap = await import(pathToFileURL(MEMCAP_CLI).href)

type Call = string[]
const HOST = { totalMemBytes: 64 * 1024 ** 3, cpuCount: 32 }
const REGISTRY = [
  { name: 'local', interactive: true },
  { name: 'kovo-worker-1' },
  { name: 'kovo-worker-3' },
]
const UID = process.getuid?.() ?? 0
const CG = '/fx/cg'
const STATE = '/fx/state'
const SUBTREE = `${CG}/user.slice/user-${UID}.slice/user@${UID}.service/cgroup.subtree_control`
const PIN_FILE = `${STATE}/gate-cpu-pin.json`
const OTHER = ['kovo-workers.slice', 'kovo-advisory.slice', 'kovo-bench.slice']

/** Expand `0-27` / `28-31` / `3` to CPU indexes. */
const expand = (range: string) =>
  range.split(',').flatMap(part => {
    const [a, b = a] = part.split('-').map(Number)
    return Array.from({ length: b - a + 1 }, (_, i) => a + i)
  })

interface Fixture {
  node: string
  config?: unknown
  subtree?: string
}
/** resolveGateSlice over a fake systemd (`run`) and fake files: returns its result, every call and logs. */
function gateSlice({ node, config, subtree = 'cpuset cpu memory pids' }: Fixture) {
  const files: Record<string, string> = { [SUBTREE]: subtree }
  if (config !== undefined)
    files[PIN_FILE] = typeof config === 'string' ? config : JSON.stringify(config)
  const readFile = (p: string) => {
    if (Object.hasOwn(files, p)) return files[p]
    throw Object.assign(new Error(`ENOENT ${p}`), { code: 'ENOENT' })
  }
  const calls: Call[] = []
  const env = {
    KOVO_WORKER_MEM_CAP: '1',
    KOVO_POOL_NODE: node,
    KOVO_STATE_DIR: STATE,
    KOVO_CGROUP_ROOT: CG,
    HOME: '/fx/home',
  }
  const run = (cmd: string, args: string[]) => (calls.push([cmd, ...args]), { status: 0 })
  const r = memcap.resolveGateSlice({
    env,
    run,
    platform: 'linux',
    registry: REGISTRY,
    host: HOST,
    readFile,
  })
  return { r, calls }
}
const isPin = (c: Call) => c.some(a => a.startsWith('AllowedCPUs='))
const pinCalls = (calls: Call[]) => calls.filter(isPin).map(c => c.slice(4).join(' '))

describe('computeGateCpuPinPlan', () => {
  it('32 CPUs -> gates 0-27, others 28-31; every size >= 8 is a disjoint full cover leaving >= 2 non-gate CPUs', () => {
    assert.deepEqual(computeGateCpuPinPlan(32), { gatesCpus: '0-27', otherCpus: '28-31' })
    for (let n = 8; n <= 256; n++) {
      const plan = computeGateCpuPinPlan(n)
      assert.ok(plan, String(n))
      const gates = expand(plan.gatesCpus)
      const other = expand(plan.otherCpus)
      assert.deepEqual(
        [...gates, ...other],
        Array.from({ length: n }, (_, i) => i),
        `cover n=${n}`,
      )
      assert.ok(other.length >= 2 && gates.length > other.length, `n=${n}`)
    }
  })
  it('small or bogus hosts are never pinned', () => {
    for (const n of [4, 7, 0, -1, Number.NaN, 12.5])
      assert.equal(computeGateCpuPinPlan(n), null, String(n))
  })
  it('the non-gate range covers every other kovo child slice', () => {
    assert.deepEqual([...GATE_CPU_PIN_OTHER_SLICES], OTHER)
  })
})

describe('resolveGateSlice AllowedCPUs= pinning (fake systemd)', () => {
  const baseline = gateSlice({ node: 'kovo-worker-3' })

  it('no config file: unpinned and the existing systemctl calls only', () => {
    assert.equal(baseline.r.ok, true)
    assert.equal(baseline.r.cpuPin, 'unpinned')
    assert.deepEqual(pinCalls(baseline.calls), [])
    const sets = baseline.calls.filter(c => c[2] === 'set-property').map(c => c[4])
    assert.deepEqual(sets, ['kovo.slice', 'kovo-gates.slice'])
  })

  it('enabled on merge_checks_first + cpuset delegated: separate runtime AllowedCPUs= calls, cpuPin 0-27', () => {
    const { r, calls } = gateSlice({
      node: 'kovo-worker-3',
      config: { enabled: true, nodes: ['kovo-worker-3'] },
    })
    assert.deepEqual([r.ok, r.cpuPin], [true, '0-27'])
    assert.deepEqual(pinCalls(calls), [
      'kovo-gates.slice AllowedCPUs=0-27',
      ...OTHER.map(s => `${s} AllowedCPUs=28-31`),
    ])
    for (const c of calls.filter(isPin))
      assert.deepEqual(c.slice(0, 4), ['systemctl', '--user', 'set-property', '--runtime'])
    assert.deepEqual(
      calls.filter(c => !isPin(c)),
      baseline.calls,
      'weight/cap + probe calls stay byte-identical',
    )
  })

  it('negative control: a general node is never pinned, even when listed and enabled', () => {
    const config = { enabled: true, nodes: ['kovo-worker-1', 'kovo-worker-3'] }
    const { r, calls } = gateSlice({ node: 'kovo-worker-1', config })
    assert.deepEqual([r.ok, r.cpuPin], [true, 'unpinned'])
    assert.deepEqual(pinCalls(calls), [])
    const off = gateSlice({
      node: 'kovo-worker-1',
      config: { enabled: false, nodes: ['kovo-worker-1'] },
    })
    assert.deepEqual(pinCalls(off.calls), [], 'nor ever cleared')
  })

  it('negative control: cpuset not delegated fails safe to unpinned (gate still sliced, warning logged)', () => {
    const { r, calls } = gateSlice({
      node: 'kovo-worker-3',
      config: { enabled: true, nodes: ['kovo-worker-3'] },
      subtree: 'cpu memory pids',
    })
    assert.deepEqual([r.ok, r.cpuPin, r.reason], [true, 'unpinned', null])
    assert.deepEqual(pinCalls(calls), [])
    const logs: string[] = []
    const direct = memcap.applyGateCpuPin({
      env: { KOVO_POOL_NODE: 'kovo-worker-3', KOVO_STATE_DIR: STATE, KOVO_CGROUP_ROOT: CG },
      run: () => assert.fail('no systemctl call without cpuset'),
      host: HOST,
      readFile: (p: string) =>
        p === PIN_FILE ? '{"enabled":true,"nodes":["kovo-worker-3"]}' : 'cpu memory pids',
      log: (l: string) => logs.push(l),
    })
    assert.deepEqual([direct.cpus, direct.decision.kind], ['unpinned', 'unavailable'])
    assert.equal(logs.length, 1)
    assert.match(
      logs[0],
      /^worker-memcap: gate_cpu_pin \{.*"reason":"cpuset-unavailable:delegation-missing:cpuset@/,
    )
  })

  it('enabled: false clears AllowedCPUs= on every slice and leaves the weight calls byte-identical', () => {
    const { r, calls } = gateSlice({
      node: 'kovo-worker-3',
      config: { enabled: false, nodes: ['kovo-worker-3'] },
    })
    assert.deepEqual([r.ok, r.cpuPin], [true, 'unpinned'])
    assert.deepEqual(
      pinCalls(calls),
      ['kovo-gates.slice', ...OTHER].map(s => `${s} AllowedCPUs=`),
    )
    assert.deepEqual(
      calls.filter(c => !isPin(c)),
      baseline.calls,
    )
    const unlisted = gateSlice({
      node: 'kovo-worker-3',
      config: { enabled: true, nodes: ['kovo-worker-9'] },
    })
    assert.equal(pinCalls(unlisted.calls).length, 4, 'a node dropped from the list reverts too')
    const broken = gateSlice({ node: 'kovo-worker-3', config: '{"enabled":"yes"' })
    assert.deepEqual(
      [broken.r.cpuPin, pinCalls(broken.calls).length],
      ['unpinned', 4],
      'malformed file fails safe',
    )
  })

  it('a failed pin call never leaves a half-pinned split: every slice is cleared, unpinned reported', () => {
    const calls: Call[] = []
    const r = memcap.applyGateCpuPin({
      env: { KOVO_POOL_NODE: 'kovo-worker-3', KOVO_STATE_DIR: STATE, KOVO_CGROUP_ROOT: CG },
      run: (cmd: string, args: string[]) => {
        calls.push([cmd, ...args])
        return {
          status: args.includes('kovo-bench.slice') && args.at(-1) !== 'AllowedCPUs=' ? 1 : 0,
        }
      },
      host: HOST,
      readFile: (p: string) =>
        p === PIN_FILE ? '{"enabled":true,"nodes":["kovo-worker-3"]}' : 'cpuset cpu memory',
      log: () => {},
    })
    assert.equal(r.cpus, 'unpinned')
    assert.deepEqual(
      pinCalls(calls).slice(4),
      ['kovo-gates.slice', ...OTHER].map(s => `${s} AllowedCPUs=`),
    )
  })
})

describe('worker-memcap CLI (real process, systemd PATH shims)', () => {
  const rig = (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cpu-pin-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const log = join(dir, 'calls.log')
    for (const tool of ['systemd-run', 'systemctl']) {
      writeFileSync(join(bin, tool), `#!/usr/bin/env bash\necho "${tool} $*" >> "${log}"\nexit 0\n`)
      chmodSync(join(bin, tool), 0o755)
    }
    writeFileSync(join(dir, 'compute-pool.json'), JSON.stringify({ nodes: REGISTRY }))
    const manager = join(dir, 'cg', 'user.slice', `user-${UID}.slice`, `user@${UID}.service`)
    mkdirSync(manager, { recursive: true })
    writeFileSync(join(manager, 'cgroup.subtree_control'), 'cpuset cpu memory pids\n')
    const env: Record<string, string> = {
      PATH: `${bin}:${process.env.PATH ?? ''}`,
      HOME: dir,
      KOVO_STATE_DIR: dir,
      KOVO_POOL_OFF: '1',
      KOVO_WORKER_MEM_CAP: '1',
      KOVO_POOL_NODE: 'kovo-worker-3',
      KOVO_CGROUP_ROOT: join(dir, 'cg'),
    }
    const cli = (...args: string[]) =>
      spawnSync(process.execPath, [MEMCAP_CLI, ...args], { env, encoding: 'utf8', timeout: 30_000 })
    const calls = () =>
      existsSync(log) ? readFileSync(log, 'utf8').split('\n').filter(Boolean) : []
    return { dir, cli, calls }
  }

  it('--cpu-pin on|off writes the A/B toggle (default nodes: the merge_checks_first nodes)', t => {
    const { dir, cli } = rig(t)
    const file = join(dir, 'gate-cpu-pin.json')
    const on = cli('--cpu-pin', 'on')
    assert.equal(on.status, 0, on.stderr)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), {
      enabled: true,
      nodes: ['kovo-worker-3'],
    })
    const off = cli('--cpu-pin', 'off')
    assert.equal(off.status, 0, off.stderr)
    assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')), {
      enabled: false,
      nodes: ['kovo-worker-3'],
    })
    assert.equal(cli('--cpu-pin', 'maybe').status, 2)
  })

  it('gate-slice-argv on kovo-worker-3 with pinning on: AllowedCPUs= calls + the GATE_CPU_PIN marker', t => {
    const { cli, calls } = rig(t)
    assert.equal(cli('--cpu-pin', 'on').status, 0)
    const r = cli('gate-slice-argv')
    // The CLI sizes from this same host (os.availableParallelism / totalmem).
    if (memcap.proportionalSliceCaps('headless').kind === 'no_budget') {
      assert.equal(r.status, 3, r.stdout + r.stderr)
      assert.match(r.stderr, /^worker-memcap: GATE_CPU_PIN=unpinned$/m)
      return
    }
    assert.equal(r.status, 0, r.stdout + r.stderr)
    const plan = computeGateCpuPinPlan(availableParallelism())
    const pins = calls().filter(l => l.includes('AllowedCPUs='))
    if (!plan) {
      assert.deepEqual(pins, [])
      assert.match(r.stderr, /^worker-memcap: GATE_CPU_PIN=unpinned$/m)
      return
    }
    assert.deepEqual(pins, [
      `systemctl --user set-property --runtime kovo-gates.slice AllowedCPUs=${plan.gatesCpus}`,
      ...OTHER.map(
        s => `systemctl --user set-property --runtime ${s} AllowedCPUs=${plan.otherCpus}`,
      ),
    ])
    assert.match(r.stderr, new RegExp(`^worker-memcap: GATE_CPU_PIN=${plan.gatesCpus}$`, 'm'))
  })
})

describe('GATE_SHARD_PLACEMENT (real sharded gate, fake shard processes)', () => {
  const SHARD_JS = `
const [spec, pin] = process.argv.slice(1)
if (pin !== 'none') console.error('worker-memcap: GATE_CPU_PIN=' + pin)
console.log('worker-gate shard: ' + spec + ' (static/tsc/unwired run only on shard 1)')
console.log('Fast-test summary (1.0s): 2/2 files passed, 0 failed ' +
  '(10/10 cases passed, 0 unlisted fail, 0 quarantined fail, 0 skipped)')
console.log('  PASS         1.0s  fast behavioral suites / quarantine / orphan check')
console.log('')
console.log('worker-gate: PASS (1s)')
`
  it('lists every shard node, shard role, node role and pinned cpus right after an unchanged GATE_TIMING', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-shard-placement-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const nodes: ShardNode[] = [1, 2, 3].map(i => ({
      name: `kovo-worker-${i}`,
      host: `w${i}`,
      leaseId: `L${i}`,
      capacity: 8,
    }))
    const lists = Object.fromEntries(
      nodes.map((_, i) => [`${i + 1}/3`, [`tests/s${i + 1}a.test.ts`, `tests/s${i + 1}b.test.ts`]]),
    )
    const selected = Object.values(lists).flat()
    const logs: string[] = []
    const deps: ShardedGateDeps = {
      ...defaultShardedGateDeps(),
      placeNodes: async () => ({ nodes, unplaced: [], demand: false }),
      release: () => {},
      heartbeat: () => () => {},
      selectFiles: async () => ({
        kind: 'selected',
        lane: 'full',
        reason: 'fixture',
        files: selected,
        total: selected.length,
      }),
      planShards: async () => ({
        kind: 'planned',
        lane: 'graph',
        reason: 'fixture',
        files: selected.length,
        total: selected.length + 1,
        lists,
        batches: [],
      }),
      shardArgv: (_req: ShardedGateRequest, shard: Shard) => [
        process.execPath,
        '-e',
        SHARD_JS,
        shard.spec,
        shard.node.name === 'kovo-worker-3' ? '0-27' : 'none',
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
      timingsPath: join(dir, 'gate-test-timings.json'),
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      placeFirst: async () => assert.fail('shard 1 is never placed'),
    }
    const r = await runShardedRemoteGate(req, deps)
    const log = readFileSync(req.logPath, 'utf8')
    assert.ok(r?.ok, log)
    const lines = log.split('\n')
    const at = lines.findIndex(l => l.startsWith('GATE_TIMING '))
    assert.match(lines[at], /^GATE_TIMING .* walls_ms=\d+,\d+,\d+ spread_ms=\d+ batches=0\/0$/)
    const m = /^GATE_SHARD_PLACEMENT shards=(\S+)$/.exec(lines[at + 1])
    assert.ok(m, log)
    const rows = m[1]
      .split(',')
      .map(row => /^(\d+\/3)@([\w-]+):(\w+):(\w+):cpus=([\w-]+)$/.exec(row)?.slice(1))
    assert.deepEqual(
      rows.map(row => row && [row[0], row[1], row[3], row[4]]),
      [
        ['1/3', 'kovo-worker-1', 'general', 'unpinned'],
        ['2/3', 'kovo-worker-2', 'general', 'unpinned'],
        ['3/3', 'kovo-worker-3', 'merge_checks_first', '0-27'],
      ],
    )
    assert.ok(
      rows.every(row => row && ['checks', 'tests', 'shared'].includes(row[2])),
      m[1],
    )
    assert.ok(logs.includes(`merge-batch: ${lines[at + 1]}`), 'the same line reaches deps.log')
  })
})
