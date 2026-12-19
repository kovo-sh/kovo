/**
 * Fleet Phase 2a pool lifecycle + standby VM (FLEET-BURST-DEFAULT: outage/manual --burst):
 *  (a) pool-scheduler `selectNode` never places on a `draining` / `terminated` / `preempted` node and places on
 *      `online` ones (an unset `state` is `online`);
 *  (b) pool-registry parses `state` / `ephemeral` / `standby`, fails closed on bad values, defaults
 *      `autoBurstOnSaturation` to false, and persists lifecycle transitions in compute-pool.json;
 *  (c) scripts/standby-worker.mts refuses an automatic start while any LAN worker answers, starts on a LAN outage or
 *      `--burst`, drains before deallocating, and runs `--status` / `--dry-run`, over a mock az runner and as a real
 *      process with PATH `az` and KOVO_SSH_BIN shims. Zero live Azure or SSH calls;
 *  (d) `--reconcile` auto-burst / idle teardown over a mocked shed probe, clock and state store: 2 consecutive
 *      saturated probes burst, the daily burst budget blocks bursts and drains, shed recovery + 15m idle drains, a
 *      lease resets the idle timer, and deallocation waits out the 60s lease fence.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import type { NodeLifecycle, PoolNodeConfig } from '../scripts/lib/pool-registry.mts'
import {
  loadPoolConfig,
  loadPoolOptions,
  PoolConfigError,
  writeNodeLifecycle,
} from '../scripts/lib/pool-registry.mts'
import {
  DAILY_BURST_BUDGET_MS,
  classifyShed,
  decideStart,
  exitCodeOf,
  lanWorkers,
  parsePowerState,
  parseStandbyArgs,
  runStandby,
  type AzRun,
  type ReconcileState,
  type ShedProbe,
  type StandbyCommand,
  type StandbyDeps,
  type StandbyResult,
} from '../scripts/standby-worker.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'standby-worker.mts')
const pool = (await import(new URL('../scripts/pool-scheduler.mjs', import.meta.url).href)) as {
  selectNode(
    nodes: readonly Record<string, unknown>[],
    jobKind?: string,
  ): {
    action: string
    node?: string
    reason?: string
    rejected?: { node: string; reason: string }[]
  }
}

const SCRATCH = mkdtempSync(join(tmpdir(), 'standby-worker-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
let scratchSeq = 0
const scratchDir = () => {
  const dir = join(SCRATCH, String(scratchSeq++))
  mkdirSync(dir, { recursive: true })
  return dir
}

const GB = 1024 * 1024
const probed = (name: string, o: Record<string, unknown> = {}) => ({
  name,
  local: false,
  interactive: false,
  host: name,
  online: true,
  load1: 0,
  load5: 0,
  nproc: 64,
  memTotalKb: 256 * GB,
  memAvailKb: 240 * GB,
  hasClaude: true,
  hasDocker: true,
  hasKvm: true,
  heavyProcs: { total: 0 },
  ...o,
})

describe('pool-scheduler selectNode skips non-online lifecycle states', () => {
  it('places on the online node and rejects draining / terminated / preempted ones', () => {
    // The parked nodes are the biggest and idlest: only the lifecycle gate keeps jobs off them.
    const big = { nproc: 192, memTotalKb: 1024 * GB, memAvailKb: 1000 * GB }
    const nodes = [
      probed('drain-1', { ...big, state: 'draining' }),
      probed('gone-1', { ...big, state: 'terminated' }),
      probed('evicted-1', { ...big, state: 'preempted' }),
      probed('lan-1', { state: 'online' }),
    ]
    const d = pool.selectNode(nodes)
    assert.equal(d.action, 'place')
    assert.equal(d.node, 'lan-1')
    assert.deepEqual(
      (d.rejected ?? []).filter(r => r.reason.startsWith('not_online:')),
      [
        { node: 'drain-1', reason: 'not_online:draining' },
        { node: 'gone-1', reason: 'not_online:terminated' },
        { node: 'evicted-1', reason: 'not_online:preempted' },
      ],
    )
  })

  it('places normally on nodes with no state (online by default)', () => {
    const d = pool.selectNode([probed('lan-1'), probed('lan-2')])
    assert.equal(d.action, 'place')
    assert.deepEqual(d.rejected ?? [], [])
  })

  it('waits when every node is parked', () => {
    const d = pool.selectNode([probed('drain-1', { state: 'draining' })])
    assert.equal(d.action, 'wait')
    assert.deepEqual(d.rejected, [{ node: 'drain-1', reason: 'not_online:draining' }])
  })
})

const STANDBY = { provider: 'azure', resourceGroup: 'kovo-standby-rg', vmName: 'kovo-standby-1' }
const registryEnv = (spec: unknown) => ({ KOVO_COMPUTE_POOL: JSON.stringify(spec) })
const quiet = { warn: () => {} }

describe('pool-registry lifecycle / ephemeral / standby schema', () => {
  it('parses state, ephemeral and standby, leaving legacy entries untouched', () => {
    const env = registryEnv({
      nodes: [
        'local',
        { name: 'lan-1' },
        { name: 'azure-1', state: 'terminated', ephemeral: true, standby: STANDBY },
      ],
    })
    const [local, lan, azure] = loadPoolConfig({ env, ...quiet })
    assert.equal('state' in local!, false)
    assert.deepEqual(lan, { name: 'lan-1', local: false, host: 'lan-1', interactive: false })
    assert.equal(azure?.state, 'terminated')
    assert.equal(azure?.ephemeral, true)
    assert.deepEqual(azure?.standby, STANDBY)
  })

  it('fails closed on an unknown state, a non-boolean ephemeral and a malformed standby', () => {
    const bad = [
      { name: 'n1', state: 'sleeping' },
      { name: 'n1', ephemeral: 'yes' },
      { name: 'n1', standby: { ...STANDBY, provider: 'gcp' } },
      { name: 'n1', standby: { ...STANDBY, vmName: 'bad name' } },
      { name: 'n1', standby: { ...STANDBY, resourceGroup: 'ends-with-dot.' } },
      { name: 'local', standby: STANDBY },
    ]
    for (const node of bad)
      assert.throws(() => loadPoolConfig({ env: registryEnv([node]), ...quiet }), PoolConfigError)
  })

  it('defaults autoBurstOnSaturation to false and reads it only from the object form', () => {
    assert.deepEqual(loadPoolOptions({ env: registryEnv(['lan-1']) }), {
      autoBurstOnSaturation: false,
    })
    assert.deepEqual(loadPoolOptions({ env: registryEnv({ nodes: ['lan-1'] }) }), {
      autoBurstOnSaturation: false,
    })
    assert.deepEqual(
      loadPoolOptions({ env: registryEnv({ nodes: ['lan-1'], autoBurstOnSaturation: true }) }),
      { autoBurstOnSaturation: true },
    )
    assert.throws(
      () =>
        loadPoolOptions({ env: registryEnv({ nodes: ['lan-1'], autoBurstOnSaturation: 'on' }) }),
      PoolConfigError,
    )
    const noRegistry = { KOVO_STATE_DIR: scratchDir() }
    assert.deepEqual(loadPoolOptions({ env: noRegistry }), { autoBurstOnSaturation: false })
  })

  it('persists lifecycle transitions in compute-pool.json and refuses an env registry', () => {
    const dir = scratchDir()
    const path = join(dir, 'compute-pool.json')
    const spec = {
      autoBurstOnSaturation: false,
      nodes: ['lan-1', { name: 'azure-1', standby: STANDBY }],
    }
    writeFileSync(path, JSON.stringify(spec))
    const env = { KOVO_STATE_DIR: dir }
    assert.equal(writeNodeLifecycle('azure-1', 'draining', { env }), 'online')
    assert.equal(writeNodeLifecycle('lan-1', 'preempted', { env }), 'online')
    assert.equal(writeNodeLifecycle('azure-1', 'terminated', { env }), 'draining')
    const saved = JSON.parse(readFileSync(path, 'utf8'))
    assert.equal(saved.autoBurstOnSaturation, false)
    assert.deepEqual(saved.nodes, [
      { name: 'lan-1', state: 'preempted' },
      { name: 'azure-1', standby: STANDBY, state: 'terminated' },
    ])
    assert.throws(() => writeNodeLifecycle('nope', 'online', { env }), PoolConfigError)
    assert.throws(
      () => writeNodeLifecycle('lan-1', 'online', { env: { ...env, ...registryEnv(['lan-1']) } }),
      PoolConfigError,
    )
  })
})

const node = (name: string, o: Partial<PoolNodeConfig> = {}): PoolNodeConfig => ({
  name,
  local: name === 'local',
  interactive: false,
  ...o,
})
const NODES: readonly PoolNodeConfig[] = [
  node('local'),
  node('lan-1'),
  node('lan-2'),
  node('burst-1', { ephemeral: true }),
  node('azure-1', { state: 'terminated', standby: STANDBY as PoolNodeConfig['standby'] }),
]

type Harness = {
  deps: StandbyDeps
  azCalls: string[][]
  probes: string[]
  transitions: [string, string][]
}
function harness(o: {
  online?: readonly string[]
  autoBurstOnSaturation?: boolean
  azExit?: number
  azStdout?: string
  leases?: number | null
  nodes?: readonly PoolNodeConfig[]
}): Harness {
  const h: Harness = { deps: undefined as never, azCalls: [], probes: [], transitions: [] }
  h.deps = {
    nodes: o.nodes ?? NODES,
    options: { autoBurstOnSaturation: o.autoBurstOnSaturation ?? false },
    az: async args => {
      h.azCalls.push([...args])
      const run: AzRun = {
        exit: { kind: 'exited', code: o.azExit ?? 0 },
        stdout: o.azStdout ?? '',
        stderr: o.azExit ? 'ERROR: (AuthorizationFailed)' : '',
      }
      return run
    },
    probeOnline: async n => {
      h.probes.push(n.name)
      return (o.online ?? []).includes(n.name)
    },
    liveLeases: () => (o.leases === undefined ? 0 : o.leases),
    setLifecycle: (name, state) => void h.transitions.push([name, state]),
    probeShed: async () => {
      throw new Error('probeShed: only --reconcile probes the shed')
    },
    now: () => T0,
    loadReconcileState: () => ({ kind: 'ok', state: null }),
    saveReconcileState: () => {
      throw new Error('saveReconcileState: only --reconcile persists tick state')
    },
  }
  return h
}
const startCmd = (o: Partial<Extract<StandbyCommand, { kind: 'start' }>> = {}): StandbyCommand => ({
  kind: 'start',
  node: null,
  dryRun: false,
  burst: false,
  ...o,
})
const T0 = Date.UTC(2026, 11, 15, 10, 0, 0)
const AZ_TARGET = ['--resource-group', 'kovo-standby-rg', '--name', 'kovo-standby-1']

describe('standby-worker start policy (autoBurstOnSaturation: false)', () => {
  it('decideStart: outage or --burst start; any online LAN worker refuses', () => {
    const off = { autoBurstOnSaturation: false }
    assert.deepEqual(decideStart({ kind: 'burst' }), { kind: 'start', trigger: 'burst' })
    assert.deepEqual(decideStart({ kind: 'auto', onlineLanWorkers: 0, options: off }), {
      kind: 'start',
      trigger: 'outage',
    })
    assert.deepEqual(decideStart({ kind: 'auto', onlineLanWorkers: 1, options: off }), {
      kind: 'refuse',
      reason: 'auto_burst_off',
    })
    assert.deepEqual(
      decideStart({ kind: 'auto', onlineLanWorkers: 3, options: { autoBurstOnSaturation: true } }),
      { kind: 'refuse', reason: 'saturation_needs_reconcile' },
    )
  })

  it('counts only remote, non-ephemeral, non-standby nodes as LAN workers', () => {
    assert.deepEqual(
      lanWorkers(NODES).map(n => n.name),
      ['lan-1', 'lan-2'],
    )
  })

  it('refuses an automatic start while a LAN worker is online (no az call)', async () => {
    const h = harness({ online: ['lan-2'] })
    const r = await runStandby(startCmd(), h.deps)
    assert.deepEqual(r, {
      kind: 'refused',
      node: 'azure-1',
      decision: { kind: 'refuse', reason: 'auto_burst_off' },
      onlineLanWorkers: 1,
    })
    assert.equal(exitCodeOf(r), 0)
    assert.deepEqual(h.probes.sort(), ['lan-1', 'lan-2'])
    assert.deepEqual(h.azCalls, [])
    assert.deepEqual(h.transitions, [])
  })

  it('a one-shot --start of an opted-in pool leaves saturation bursts to --reconcile', async () => {
    const h = harness({ online: ['lan-1', 'lan-2'], autoBurstOnSaturation: true })
    const r = await runStandby(startCmd(), h.deps)
    assert.equal(r.kind, 'refused')
    assert.deepEqual(h.azCalls, [])
  })

  it('starts on a LAN outage: az vm start, then state online', async () => {
    const h = harness({ online: [] })
    const r = await runStandby(startCmd(), h.deps)
    assert.deepEqual(r, { kind: 'started', node: 'azure-1', trigger: 'outage', state: 'online' })
    assert.deepEqual(h.azCalls, [['vm', 'start', ...AZ_TARGET]])
    assert.deepEqual(h.transitions, [['azure-1', 'online']])
  })

  it('starts on --burst without probing the LAN', async () => {
    const h = harness({ online: ['lan-1', 'lan-2'] })
    const r = await runStandby(startCmd({ burst: true }), h.deps)
    assert.deepEqual(r, { kind: 'started', node: 'azure-1', trigger: 'burst', state: 'online' })
    assert.deepEqual(h.probes, [])
    assert.deepEqual(h.azCalls, [['vm', 'start', ...AZ_TARGET]])
  })

  it('a failed az start is an infra fault (exit 75) and records no transition', async () => {
    const h = harness({ azExit: 1 })
    const r = await runStandby(startCmd({ burst: true }), h.deps)
    assert.equal(r.kind, 'fault')
    assert.equal(exitCodeOf(r), 75)
    assert.match(r.kind === 'fault' ? r.detail : '', /AuthorizationFailed/)
    assert.deepEqual(h.transitions, [])
  })

  it('a signaled az start is an infra fault too', async () => {
    const h = harness({})
    const killed = {
      ...h.deps,
      az: async () => ({ exit: { kind: 'signaled', signal: 'SIGKILL' }, stdout: '', stderr: '' }),
    }
    const r = await runStandby(startCmd({ burst: true }), killed as StandbyDeps)
    assert.deepEqual(r.kind === 'fault' ? r.fault : r.kind, 'crash')
    assert.deepEqual(h.transitions, [])
  })
})

describe('standby-worker --deallocate / --status / --dry-run', () => {
  const online = NODES.map(n => (n.name === 'azure-1' ? { ...n, state: 'online' as const } : n))
  const dealloc: StandbyCommand = { kind: 'deallocate', node: 'azure-1', dryRun: false }

  it('drains first and waits (exit 3) while leases are live, without calling az', async () => {
    const h = harness({ nodes: online, leases: 2 })
    const r = await runStandby(dealloc, h.deps)
    assert.deepEqual(r, { kind: 'wait', node: 'azure-1', state: 'draining', liveLeases: 2 })
    assert.equal(exitCodeOf(r), 3)
    assert.deepEqual(h.transitions, [['azure-1', 'draining']])
    assert.deepEqual(h.azCalls, [])
  })

  it('deallocates a drained node: draining -> az vm deallocate -> terminated', async () => {
    const h = harness({ nodes: online, leases: 0 })
    const r = await runStandby(dealloc, h.deps)
    assert.deepEqual(r, { kind: 'deallocated', node: 'azure-1', state: 'terminated' })
    assert.deepEqual(h.azCalls, [['vm', 'deallocate', ...AZ_TARGET]])
    assert.deepEqual(h.transitions, [
      ['azure-1', 'draining'],
      ['azure-1', 'terminated'],
    ])
  })

  it('never deallocates when the lease ledger cannot attest the drain', async () => {
    const h = harness({ nodes: online, leases: null })
    const r = await runStandby(dealloc, h.deps)
    assert.equal(r.kind, 'fault')
    assert.equal(exitCodeOf(r), 75)
    assert.deepEqual(h.azCalls, [])
    assert.deepEqual(h.transitions, [['azure-1', 'draining']])
  })

  it('--status reports lifecycle plus the VM power state', async () => {
    const h = harness({ azStdout: 'PowerState/deallocated\n' })
    const r = await runStandby({ kind: 'status', node: null, dryRun: false }, h.deps)
    assert.deepEqual(r, {
      kind: 'status',
      node: 'azure-1',
      state: 'terminated',
      power: 'deallocated',
    })
    assert.equal(h.azCalls[0]?.slice(0, 2).join(' '), 'vm get-instance-view')
    assert.equal(parsePowerState('PowerState/running'), 'running')
    assert.equal(parsePowerState('garbage'), 'unknown')
  })

  it('--dry-run plans start / deallocate / status with zero az calls and zero writes', async () => {
    const h = harness({ nodes: online, online: [] })
    const start = await runStandby(startCmd({ dryRun: true }), h.deps)
    assert.deepEqual(start, {
      kind: 'planned',
      node: 'azure-1',
      op: 'start',
      az: ['vm', 'start', ...AZ_TARGET],
      transitions: ['online'],
      decision: { kind: 'start', trigger: 'outage' },
    })
    const down = await runStandby({ ...dealloc, dryRun: true }, h.deps)
    assert.deepEqual(down.kind === 'planned' ? down.transitions : down, ['draining', 'terminated'])
    const status = await runStandby({ kind: 'status', node: null, dryRun: true }, h.deps)
    assert.equal(status.kind, 'planned')
    assert.deepEqual(h.azCalls, [])
    assert.deepEqual(h.transitions, [])
  })

  it('needs --node when the registry has several standby nodes', async () => {
    const two = [...NODES, node('azure-2', { standby: STANDBY as PoolNodeConfig['standby'] })]
    const r = await runStandby(startCmd({ burst: true }), harness({ nodes: two }).deps)
    assert.equal(r.kind, 'usage')
    assert.equal(exitCodeOf(r), 2)
    const bad = await runStandby({ kind: 'status', node: 'lan-1', dryRun: false }, harness({}).deps)
    assert.equal(bad.kind, 'usage')
  })

  it('parses the CLI flags', () => {
    assert.deepEqual(parseStandbyArgs(['--burst']), {
      kind: 'start',
      node: null,
      dryRun: false,
      burst: true,
    })
    assert.deepEqual(parseStandbyArgs(['--deallocate', '--node', 'azure-1', '--dry-run']), {
      kind: 'deallocate',
      node: 'azure-1',
      dryRun: true,
    })
    for (const argv of [[], ['--start', '--status'], ['--status', '--burst'], ['--bogus']])
      assert.equal(parseStandbyArgs(argv).kind, 'usage')
  })
})

const MIN = 60_000
const shed = (r1: number | null, r2: number | null, poolSaturated = false): ShedProbe => ({
  nodes: [
    { name: 'lan-1', online: r1 !== null, freeRatio: r1 },
    { name: 'lan-2', online: r2 !== null, freeRatio: r2 },
  ],
  poolSaturated,
})
const SATURATED = shed(0.1, 0.05)
const RECOVERED = shed(0.5, 0.4)

/** A reconcile world: mocked shed probe, clock, lease count and state store; lifecycle follows setLifecycle. */
function reconcileWorld(o: {
  lifecycle: NodeLifecycle
  autoBurstOnSaturation?: boolean
  state?: ReconcileState
  azExit?: number
}) {
  const base = harness({ autoBurstOnSaturation: o.autoBurstOnSaturation ?? true, azExit: o.azExit })
  const w = {
    lifecycle: o.lifecycle,
    clock: T0,
    probe: SATURATED,
    leases: 0 as number | null,
    saved: new Map<string, ReconcileState>(o.state ? [['azure-1', o.state]] : []),
    azCalls: base.azCalls,
    transitions: base.transitions,
  }
  const deps = (): StandbyDeps => ({
    ...base.deps,
    nodes: NODES.map(n => (n.name === 'azure-1' ? { ...n, state: w.lifecycle } : n)),
    liveLeases: () => w.leases,
    setLifecycle: (name, state) => {
      base.transitions.push([name, state])
      w.lifecycle = state
    },
    probeShed: async lan => {
      assert.deepEqual(
        lan.map(n => n.name),
        ['lan-1', 'lan-2'],
      )
      return w.probe
    },
    now: () => w.clock,
    loadReconcileState: name => ({ kind: 'ok', state: w.saved.get(name) ?? null }),
    saveReconcileState: (name, state) => void w.saved.set(name, state),
  })
  const tick = async (dryRun = false) => {
    const cmd: StandbyCommand = {
      kind: 'reconcile',
      node: null,
      dryRun,
      dailyBurstBudgetMs: DAILY_BURST_BUDGET_MS,
    }
    return runStandby(cmd, deps())
  }
  return { w, tick }
}
const actionOf = (r: StandbyResult) => (r.kind === 'reconciled' ? r.action : r)
const AZ_START = ['vm', 'start', ...AZ_TARGET]
const AZ_DEALLOC = ['vm', 'deallocate', ...AZ_TARGET]
const spentState = (runtimeMs: number, running: boolean): ReconcileState => ({
  saturatedStreak: 0,
  idleSince: null,
  drainingSince: null,
  runtimeDay: '2026-12-15',
  runtimeMs,
  lastTickAt: T0 - MIN,
  running,
})

describe('standby-worker --reconcile (auto-burst + idle teardown, mocked probe/clock/az)', () => {
  it('classifyShed: outage, <15% max headroom or pool_saturated, >=35% on 2 nodes, ambiguity', () => {
    assert.deepEqual(classifyShed(shed(null, null)), { kind: 'outage' })
    assert.equal(classifyShed(SATURATED).kind, 'saturated')
    assert.equal(classifyShed(shed(0.6, 0.6, true)).kind, 'saturated')
    assert.equal(classifyShed(shed(0.149, null)).kind, 'saturated')
    assert.equal(classifyShed(shed(0.15, 0.1)).kind, 'steady')
    assert.deepEqual(classifyShed(RECOVERED), { kind: 'recovered', recoveredNodes: 2 })
    assert.deepEqual(classifyShed(shed(0.9, null)), { kind: 'steady', maxFreeRatio: 0.9 })
    const blind = {
      nodes: [{ name: 'lan-1', online: true, freeRatio: null }],
      poolSaturated: false,
    }
    assert.equal(classifyShed(blind).kind, 'ambiguous')
  })

  it('1 saturated probe does not burst (anti-flap); the 2nd consecutive one bursts UP', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated' })
    const first = await tick()
    assert.deepEqual(actionOf(first), { kind: 'hold', reason: 'anti_flap' })
    assert.equal(exitCodeOf(first), 0)
    assert.deepEqual(w.azCalls, [])
    w.clock += MIN
    const second = await tick()
    assert.deepEqual(actionOf(second), { kind: 'start', trigger: 'saturation' })
    assert.equal(second.kind === 'reconciled' ? second.lifecycle : '', 'online')
    assert.deepEqual(w.azCalls, [AZ_START])
    assert.deepEqual(w.transitions, [['azure-1', 'online']])
    assert.equal(w.saved.get('azure-1')?.saturatedStreak, 0)
    assert.equal(w.saved.get('azure-1')?.running, true)
  })

  it('a pool_saturated status counts as saturated; a calm probe between breaks the streak', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated' })
    w.probe = shed(0.6, 0.5, true)
    await tick()
    w.probe = shed(0.6, 0.5)
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'shed_ok' })
    w.probe = shed(0.6, 0.5, true)
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'anti_flap' })
    assert.deepEqual(actionOf(await tick()), { kind: 'start', trigger: 'saturation' })
    assert.deepEqual(w.azCalls, [AZ_START])
  })

  it('never bursts on saturation with autoBurstOnSaturation false; an outage still starts', async () => {
    const off = reconcileWorld({ lifecycle: 'terminated', autoBurstOnSaturation: false })
    await off.tick()
    assert.deepEqual(actionOf(await off.tick()), { kind: 'hold', reason: 'auto_burst_off' })
    assert.deepEqual(off.w.azCalls, [])
    // The saturated streak carries into the outage: LAN pressure never let up.
    off.w.probe = shed(null, null)
    assert.deepEqual(actionOf(await off.tick()), { kind: 'start', trigger: 'outage' })
    const fresh = reconcileWorld({ lifecycle: 'terminated', autoBurstOnSaturation: false })
    fresh.w.probe = shed(null, null)
    assert.deepEqual(actionOf(await fresh.tick()), { kind: 'hold', reason: 'anti_flap' })
    assert.deepEqual(actionOf(await fresh.tick()), { kind: 'start', trigger: 'outage' })
  })

  it('an ambiguous probe never bursts and resets the streak', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated' })
    await tick()
    w.probe = { nodes: [{ name: 'lan-1', online: true, freeRatio: null }], poolSaturated: false }
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'shed_ambiguous' })
    w.probe = SATURATED
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'anti_flap' })
    assert.deepEqual(w.azCalls, [])
  })

  it('the daily 8h budget blocks a burst UP', async () => {
    const { w, tick } = reconcileWorld({
      lifecycle: 'terminated',
      state: spentState(DAILY_BURST_BUDGET_MS, false),
    })
    await tick()
    const r = await tick()
    assert.deepEqual(actionOf(r), { kind: 'hold', reason: 'daily_budget_spent' })
    assert.deepEqual(r.kind === 'reconciled' ? r.budget : r, {
      usedMs: DAILY_BURST_BUDGET_MS,
      budgetMs: DAILY_BURST_BUDGET_MS,
    })
    assert.deepEqual(w.azCalls, [])
  })

  it('crossing the budget drains at once, then deallocates at 0 leases after the 60s fence', async () => {
    // Running since the last tick a minute ago, 30s short of the budget: this tick accrues past it.
    const { w, tick } = reconcileWorld({
      lifecycle: 'online',
      state: spentState(DAILY_BURST_BUDGET_MS - 30_000, true),
    })
    w.leases = 2
    assert.deepEqual(actionOf(await tick()), { kind: 'drain', why: 'daily_budget_spent' })
    assert.deepEqual(w.transitions, [['azure-1', 'draining']])
    w.clock += 30_000
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'leases_live' })
    w.leases = 0
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'lease_fence' })
    assert.deepEqual(w.azCalls, [])
    w.clock += 30_000
    const down = await tick()
    assert.deepEqual(actionOf(down), { kind: 'deallocate' })
    assert.equal(down.kind === 'reconciled' ? down.lifecycle : '', 'terminated')
    assert.deepEqual(w.azCalls, [AZ_DEALLOC])
    assert.equal(w.saved.get('azure-1')?.running, false)
    // Still spent today: saturation cannot bring it back up.
    w.clock += MIN
    await tick()
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'daily_budget_spent' })
    assert.deepEqual(w.azCalls, [AZ_DEALLOC])
  })

  it('the daily runtime resets at UTC midnight', async () => {
    const lateDay = Date.UTC(2026, 11, 15, 23, 59, 0)
    const state = { ...spentState(DAILY_BURST_BUDGET_MS, false), lastTickAt: lateDay }
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated', state })
    w.clock = Date.UTC(2026, 11, 16, 0, 1, 0)
    await tick()
    assert.deepEqual(actionOf(await tick()), { kind: 'start', trigger: 'saturation' })
  })

  it('shed recovery + 0 leases waits under 15m and drains + deallocates DOWN at >= 15m', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'online' })
    w.probe = RECOVERED
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'idle_wait' })
    w.clock += 15 * MIN - 1
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'idle_wait' })
    assert.deepEqual(w.transitions, [])
    w.clock += 1
    assert.deepEqual(actionOf(await tick()), { kind: 'drain', why: 'shed_recovered_idle' })
    w.clock += MIN
    assert.deepEqual(actionOf(await tick()), { kind: 'deallocate' })
    assert.deepEqual(w.azCalls, [AZ_DEALLOC])
    assert.deepEqual(w.transitions, [
      ['azure-1', 'draining'],
      ['azure-1', 'terminated'],
    ])
  })

  it('recovery on only 1 LAN node, or a shed dip, resets the idle timer', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'online' })
    w.probe = RECOVERED
    await tick()
    w.clock += 10 * MIN
    w.probe = shed(0.5, 0.2)
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'shed_ok' })
    w.probe = RECOVERED
    w.clock += 10 * MIN
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'idle_wait' })
    assert.equal(w.saved.get('azure-1')?.idleSince, w.clock)
    assert.deepEqual(w.transitions, [])
  })

  it('an active standby lease resets the idle timer and holds the drain behind the 60s fence', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'online' })
    w.probe = RECOVERED
    await tick()
    w.clock += 10 * MIN
    w.leases = 1
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'standby_busy' })
    assert.equal(w.saved.get('azure-1')?.idleSince, null)
    w.clock += 10 * MIN
    w.leases = 0
    const restart = w.clock
    await tick()
    w.clock = restart + 15 * MIN - 1
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'idle_wait' })
    w.clock = restart + 15 * MIN
    assert.deepEqual(actionOf(await tick()), { kind: 'drain', why: 'shed_recovered_idle' })
    // A placement that read `online` just before the flip lands its lease inside the fence.
    w.clock += 20_000
    w.leases = 1
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'leases_live' })
    w.clock += 50_000
    w.leases = 0
    assert.deepEqual(actionOf(await tick()), { kind: 'deallocate' })
    assert.deepEqual(w.azCalls, [AZ_DEALLOC])
  })

  it('a draining standby with no recorded drain start begins its fence now', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'draining' })
    assert.deepEqual(actionOf(await tick()), { kind: 'hold', reason: 'lease_fence' })
    w.clock += MIN
    assert.deepEqual(actionOf(await tick()), { kind: 'deallocate' })
  })

  it('fails closed (exit 75, no az) when the lease ledger cannot attest the standby leases', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'online' })
    w.probe = RECOVERED
    w.leases = null
    const r = await tick()
    assert.equal(r.kind, 'fault')
    assert.equal(exitCodeOf(r), 75)
    w.lifecycle = 'draining'
    assert.equal((await tick()).kind, 'fault')
    assert.deepEqual(w.azCalls, [])
  })

  it('a failed az start persists nothing, so the next tick retries the burst', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated', azExit: 1 })
    await tick()
    const r = await tick()
    assert.equal(r.kind, 'fault')
    assert.equal(w.saved.get('azure-1')?.saturatedStreak, 1)
    assert.equal(w.lifecycle, 'terminated')
  })

  it('a corrupt state file fails closed (exit 75) before probing or calling az', async () => {
    const h = harness({ autoBurstOnSaturation: true }) // its probeShed throws if reached
    const corrupt = { kind: 'corrupt', detail: 'standby-reconcile.json: Unexpected token' } as const
    const r = await runStandby(
      { kind: 'reconcile', node: null, dryRun: false, dailyBurstBudgetMs: DAILY_BURST_BUDGET_MS },
      { ...h.deps, loadReconcileState: () => corrupt },
    )
    assert.deepEqual(r.kind === 'fault' ? [r.fault, r.detail] : r, ['setup', corrupt.detail])
    assert.equal(exitCodeOf(r), 75)
    assert.deepEqual(h.azCalls, [])
  })

  it('--dry-run reports the tick with zero az calls, writes or state saves', async () => {
    const { w, tick } = reconcileWorld({ lifecycle: 'terminated' })
    await tick()
    const r = await tick(true)
    assert.deepEqual(actionOf(r), { kind: 'start', trigger: 'saturation' })
    assert.deepEqual(w.azCalls, [])
    assert.deepEqual(w.transitions, [])
    assert.equal(w.saved.get('azure-1')?.saturatedStreak, 1)
  })

  it('parses --reconcile and --max-daily-burst-hours', () => {
    assert.deepEqual(parseStandbyArgs(['--reconcile']), {
      kind: 'reconcile',
      node: null,
      dryRun: false,
      dailyBurstBudgetMs: DAILY_BURST_BUDGET_MS,
    })
    const four = parseStandbyArgs(['--reconcile', '--max-daily-burst-hours', '4'])
    assert.equal(four.kind === 'reconcile' ? four.dailyBurstBudgetMs : 0, 4 * 3_600_000)
    const bad = [
      ['--reconcile', '--max-daily-burst-hours', '0'],
      ['--reconcile', '--max-daily-burst-hours', '25'],
      ['--reconcile', '--max-daily-burst-hours', 'lots'],
      ['--start', '--max-daily-burst-hours', '4'],
      ['--reconcile', '--burst'],
      ['--reconcile', '--status'],
    ]
    for (const argv of bad) assert.equal(parseStandbyArgs(argv).kind, 'usage', argv.join(' '))
  })
})

describe('standby-worker real process (PATH az shim + KOVO_SSH_BIN shim)', () => {
  const PROBE_LINE = '0.1 0.1 8 16000000 8000000 1 1'
  function fixture(o: {
    lanAnswers: boolean
    standbyState: string
    liveLease?: boolean
    probeLine?: string
    autoBurstOnSaturation?: boolean
  }) {
    const dir = scratchDir()
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const azLog = join(dir, 'az.log')
    writeFileSync(
      join(bin, 'az'),
      `#!/bin/sh\necho "$*" >> "${azLog}"\n[ "$2" = get-instance-view ] && echo PowerState/running\nexit 0\n`,
    )
    const ssh = join(bin, 'ssh-shim')
    writeFileSync(
      ssh,
      o.lanAnswers ? `#!/bin/sh\necho "${o.probeLine ?? PROBE_LINE}"\n` : '#!/bin/sh\nexit 255\n',
    )
    for (const f of ['az', 'ssh-shim']) chmodSync(join(bin, f), 0o755)
    const nodes = ['local', 'lan-1', { name: 'azure-1', standby: STANDBY, state: o.standbyState }]
    const autoBurstOnSaturation = o.autoBurstOnSaturation ?? false
    writeFileSync(join(dir, 'compute-pool.json'), JSON.stringify({ autoBurstOnSaturation, nodes }))
    const now = Date.now()
    const lease = { id: 'l1', pid: process.pid, node: 'azure-1', jobKind: 'tsc', startedAt: now }
    const leases = o.liveLease ? [{ ...lease, ttlMs: 600_000, expiresAt: now + 600_000 }] : []
    writeFileSync(join(dir, 'leases.json'), JSON.stringify({ version: 2, leases }))
    const run = (...argv: string[]) => {
      const { KOVO_COMPUTE_POOL: _envRegistry, ...inherited } = process.env
      const env = {
        ...inherited,
        KOVO_STATE_DIR: dir,
        KOVO_SSH_BIN: ssh,
        KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
        PATH: `${bin}:${process.env.PATH}`,
      }
      const r = spawnSync(process.execPath, [SCRIPT, ...argv], { env, encoding: 'utf8' })
      return { status: r.status, out: r.stdout ? JSON.parse(r.stdout) : null, stderr: r.stderr }
    }
    const azCalls = () => {
      try {
        return readFileSync(azLog, 'utf8').trim().split('\n')
      } catch {
        return [] // no az.log: the shim never ran
      }
    }
    const state = () =>
      JSON.parse(readFileSync(join(dir, 'compute-pool.json'), 'utf8')).nodes[2].state as string
    const reconcileState = () =>
      JSON.parse(readFileSync(join(dir, 'standby-reconcile.json'), 'utf8'))['azure-1']
    return { run, azCalls, state, reconcileState }
  }
  const AZ = 'vm start --resource-group kovo-standby-rg --name kovo-standby-1'

  it('--start on a LAN outage runs az vm start and records state online', () => {
    const f = fixture({ lanAnswers: false, standbyState: 'terminated' })
    const r = f.run('--start')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.out.kind, 'started')
    assert.equal(r.out.trigger, 'outage')
    assert.deepEqual(f.azCalls(), [AZ])
    assert.equal(f.state(), 'online')
  })

  it('--start with a LAN worker answering refuses and never calls az', () => {
    const f = fixture({ lanAnswers: true, standbyState: 'terminated' })
    const r = f.run('--start')
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.out.kind, 'refused')
    assert.deepEqual(f.azCalls(), [])
    assert.equal(f.state(), 'terminated')
  })

  it('--burst starts even with the LAN online', () => {
    const f = fixture({ lanAnswers: true, standbyState: 'terminated' })
    const r = f.run('--burst')
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(f.azCalls(), [AZ])
  })

  it('--deallocate waits on a live lease (draining), then deallocates once drained', () => {
    const busy = fixture({ lanAnswers: true, standbyState: 'online', liveLease: true })
    const waited = busy.run('--deallocate')
    assert.equal(waited.status, 3, waited.stderr)
    assert.equal(busy.state(), 'draining')
    assert.deepEqual(busy.azCalls(), [])
    const idle = fixture({ lanAnswers: true, standbyState: 'draining' })
    const done = idle.run('--deallocate')
    assert.equal(done.status, 0, done.stderr)
    assert.deepEqual(idle.azCalls(), [
      'vm deallocate --resource-group kovo-standby-rg --name kovo-standby-1',
    ])
    assert.equal(idle.state(), 'terminated')
  })

  it('--reconcile bursts UP only on the 2nd consecutive saturated LAN probe', () => {
    // load 8 on 8 cores, 0.5 GB free: the LAN worker has no headroom.
    const f = fixture({
      lanAnswers: true,
      standbyState: 'terminated',
      probeLine: '8 8 8 16000000 500000 1 1',
      autoBurstOnSaturation: true,
    })
    const first = f.run('--reconcile')
    assert.equal(first.status, 0, first.stderr)
    assert.deepEqual(first.out.action, { kind: 'hold', reason: 'anti_flap' })
    assert.equal(first.out.shed.kind, 'saturated')
    assert.deepEqual(f.azCalls(), [])
    assert.equal(f.reconcileState().saturatedStreak, 1)
    const second = f.run('--reconcile')
    assert.equal(second.status, 0, second.stderr)
    assert.deepEqual(second.out.action, { kind: 'start', trigger: 'saturation' })
    assert.deepEqual(f.azCalls(), [AZ])
    assert.equal(f.state(), 'online')
    assert.equal(f.reconcileState().running, true)
  })

  it('--reconcile on an idle shed holds and never calls az', () => {
    const f = fixture({
      lanAnswers: true,
      standbyState: 'terminated',
      probeLine: '0.1 0.1 64 256000000 240000000 1 1',
      autoBurstOnSaturation: true,
    })
    for (const _ of [1, 2]) {
      const r = f.run('--reconcile')
      assert.equal(r.status, 0, r.stderr)
      assert.deepEqual(r.out.action, { kind: 'hold', reason: 'shed_ok' }, JSON.stringify(r.out))
    }
    assert.deepEqual(f.azCalls(), [])
    assert.equal(f.state(), 'terminated')
  })

  it('--status queries the VM; --dry-run never calls az', () => {
    const f = fixture({ lanAnswers: false, standbyState: 'terminated' })
    const planned = f.run('--start', '--dry-run')
    assert.equal(planned.out.kind, 'planned')
    assert.deepEqual(f.azCalls(), [])
    assert.equal(f.state(), 'terminated')
    const status = f.run('--status')
    assert.equal(status.status, 0, status.stderr)
    assert.equal(status.out.power, 'running')
    assert.equal(f.azCalls().length, 1)
    assert.equal(f.run('--status', '--burst').status, 2)
  })
})
