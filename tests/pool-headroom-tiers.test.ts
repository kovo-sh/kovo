/**
 * Pool headroom tiers (scripts/lib/pool-headroom.mjs + pool-heavy-procs.mjs + pool-disk-quota.mjs):
 * per-kind active-CPU heavy weights with a 180s ramp (local census == remote awk breakdown), the phantom local 0%
 * lockout, PSI ceilings, standing-vs-ephemeral container admission, the `headlessOnly` tier, right-sized gates,
 * distinct insufficient_cores / insufficient_ram / pool_saturated waits, and the all-kinds disk floor. Plus the
 * registry-driven `SandboxRuntime` capability tier (scripts/lib/pool-registry.mts) and scripts/pool-join.sh's
 * print-only REMEDIATE contract (real-process runs behind ssh / sudo PATH shims).
 * Hermetic: injected node state, ps snapshots, and temp cgroup/proc trees.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(REPO_ROOT, 'scripts', f)).href
const pool = await import(lib('pool-scheduler.mjs'))
const dq = await import(lib('lib/pool-disk-quota.mjs'))
const hr = await import(lib('lib/pool-headroom.mjs'))
const reg = await import(lib('lib/pool-registry.mts'))
const POOL_JOIN_SH = join(REPO_ROOT, 'scripts', 'pool-join.sh')

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>
const node = (name: string, o: AnyNode = {}): AnyNode => {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
    heavyProcs: { total: 0 },
    ...o,
  }
}

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-headroom-tiers-'))
  roots.push(d)
  return d
}
const awk = (args: string[], input: string) => {
  const r = spawnSync('awk', [...args, pool.REMOTE_HEAVY_PROC_AWK], {
    input: `${input}\n`,
    encoding: 'utf8',
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout.trim()
}
/** Run the real REMOTE_PROBE_SCRIPT with `ps` shadowed by a snapshot printer ($HOME/.local/bin leads PATH). */
const remoteProbe = (ps: string) => {
  const home = tmp()
  mkdirSync(join(home, '.local', 'bin'), { recursive: true })
  writeFileSync(join(home, 'ps.txt'), `${ps}\n`)
  writeFileSync(join(home, '.local', 'bin', 'ps'), `#!/bin/sh\ncat "${join(home, 'ps.txt')}"\n`, {
    mode: 0o755,
  })
  const r = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
    encoding: 'utf8',
    env: { HOME: home, PATH: '/usr/bin:/bin' },
  })
  assert.equal(r.status, 0, r.stderr)
  return pool.parseRemoteProbe(r.stdout)
}

/** The desktop that read 0%: 5 settled `claude` rooms + 1 headless chromium (+ its helpers) at load1 < 3. */
const ROOMS_PS = [
  ...[101, 102, 103, 104, 105].map(g => `${g} Sl 7200 /home/u/.local/bin/claude --resume`),
  '200 Sl 5400 /usr/lib/chromium/chromium --headless --remote-debugging-port=0',
  '200 Sl 5400 /usr/lib/chromium/chromium --type=renderer',
  '200 Sl 5400 /usr/lib/chromium/chromium --type=gpu-process',
  '300 Ssl 9000 /usr/bin/dockerd -H fd://',
].join('\n')

describe('heavy-process active-CPU weights (phantom local 0% lockout)', () => {
  it('5 idle claude rooms + 1 chromium at load1 < 3 keep > 50% CPU headroom where the flat burst read 0%', () => {
    const census = pool.countHeavyProcesses(ROOMS_PS)
    assert.deepEqual([census.claude, census.chromium, census.total], [5, 1, 6])
    assert.deepEqual(census.kindCores, {
      tsc: 0,
      nodeTest: 0,
      docker: 0,
      chromium: 1,
      claude: 0.5,
      tooling: 0,
      gate: 0,
    })
    for (const nproc of [16, 32]) {
      const fixed = pool.computeHeadroom(node('local', { nproc, load1: 2.6, heavyProcs: census }))
      assert.ok(fixed.freeCpuRatio > 0.5, `${nproc} cores: cpu headroom ${fixed.freeCpuRatio}`)
      assert.equal(fixed.heavyBurstCores, 1.5)
    }
    const phantom = pool.computeHeadroom(
      node('local', { nproc: 16, load1: 2.6, heavyProcs: { total: 6 } }),
    )
    assert.equal(phantom.freeCpuRatio, 0, 'the flat 2-cores-per-group legacy reading')
  })

  it('a group reserves its fresh weight at launch and fades linearly to settled over the 45s ramp', () => {
    assert.equal(pool.HEAVY_RAMP_MS, 45_000)
    assert.equal(pool.HEAVY_RAMP_MS, pool.LAUNCH_CPU_DECAY_MS, 'one load1-lag window')
    assert.deepEqual(
      [0, 9, 45, 3600, NaN].map(age => pool.heavyGroupCores('claude', age)),
      [2, 1.62, 0.1, 0.1, 0.1],
    )
    assert.equal(pool.heavyGroupCores('gate', 0), pool.JOB_PROFILES['worker-gate'].cores)
    const ps = [
      '10 Sl 0 claude',
      '11 Sl 9 claude',
      '12 S 18 bash scripts/worker-gate.sh',
      '12 R 40 node --test a.ts',
    ]
    const c = pool.countHeavyProcesses(ps.join('\n'))
    assert.deepEqual([c.kindCores.claude, c.kindCores.gate, c.total], [3.62, 5.6, 3])
  })

  it('remote awk breakdown matches the local census (counts + ramped cores) through REMOTE_PROBE_SCRIPT', () => {
    const ps = [
      ROOMS_PS,
      '400 Sl 30 claude -p x',
      '401 S 120 npx tsx a.ts',
      '402 Z 1 [node] <defunct>',
    ].join('\n')
    const local = pool.countHeavyProcesses(ps)
    assert.equal(awk([], ps), String(local.total), 'default mode still prints the bare total')
    assert.deepEqual(pool.parseHeavyField(awk(['-v', 'by=1'], ps)), local)
    const remote = remoteProbe(ps)
    assert.deepEqual(remote?.heavyProcs, local)
    assert.deepEqual(
      pool.computeHeadroom(node('kovo-worker-1', { heavyProcs: remote?.heavyProcs })),
      pool.computeHeadroom(node('kovo-worker-1', { heavyProcs: local })),
    )
    assert.deepEqual(
      pool.parseHeavyField('3'),
      { total: 3 },
      'legacy probes keep the flat fallback',
    )
    for (const bad of ['', 'x', '3:1,2:1.0', '-1'])
      assert.equal(pool.parseHeavyField(bad), null, bad)
  })

  it('tracked in-flight jobs absorb the lightest groups first (conservative), legacy totals stay flat', () => {
    const census = pool.countHeavyProcesses(
      ['1 S 9000 claude', '2 S 9000 claude', '3 S 9000 tsc -b'].join('\n'),
    )
    assert.equal(pool.untrackedHeavyCores(census, 0), 2.2)
    assert.equal(pool.untrackedHeavyCores(census, 2), 2)
    assert.equal(pool.untrackedHeavyCores(census, 5), 0)
    assert.equal(pool.untrackedHeavyCores({ total: 4 }, 1), 3 * pool.HEAVY_PROC_BURST_CORES)
  })
})

/** kovo-worker-4 (load1 3.9 / 24 cores read 0%): ONE `worker-gate.sh --shard 1/2`, phases forked under `set -m`. */
const GATE_TREE_PS = (base: number, age: number) => {
  const gate = `bash scripts/worker-gate.sh --shard 1/2`
  const [root, tscPhase, fastPhase, staticPhase] = [base, base + 17, base + 284, base + 1711]
  return [
    `${base - 5} 500 ${base - 5} Ss ${age} tailscaled be-child ssh --uid=1000 --cmd=bash -c ${gate}`,
    `${base - 4} ${base - 5} ${base - 4} Ss ${age} bash -c cd ~/guardian-lab/repo && ${gate}`,
    `${root} ${base - 4} ${root} S ${age} ${gate}`,
    `${tscPhase} ${root} ${tscPhase} S ${age} ${gate}`,
    `${tscPhase + 1} ${tscPhase} ${tscPhase} R ${age} node node_modules/typescript/bin/tsc --noEmit`,
    `${fastPhase} ${root} ${fastPhase} S ${age} ${gate}`,
    `${fastPhase + 1} ${fastPhase} ${fastPhase} S ${age} node scripts/run-fast-tests.mjs --jobs 4`,
    `${fastPhase + 2} ${fastPhase + 1} ${fastPhase} R ${age} node --test --test-concurrency=4 tests/a.test.ts`,
    `${staticPhase} ${root} ${staticPhase} S ${age} ${gate}`,
    `${staticPhase + 1} ${staticPhase} ${staticPhase} S ${age} sh -c npx tsx scripts/check-x.ts`,
    `${staticPhase + 2} ${staticPhase + 1} ${staticPhase} R ${age} npx tsx scripts/check-x.ts`,
  ]
}
const DAEMONS_PS = [
  '1 0 1 Ss 90000 /sbin/init',
  '500 1 500 Ssl 90000 /usr/sbin/tailscaled --state=/var/lib/tailscale/tailscaled.state',
]
/** The same listing as the pre-fix `pgid stat etimes args` columns (drop pid + ppid). */
const pgidView = (lines: string[]) => lines.map(l => l.split(' ').slice(2).join(' ')).join('\n')
const zeroKinds = { tsc: 0, nodeTest: 0, docker: 0, chromium: 0, claude: 0, tooling: 0, gate: 0 }

describe('heavy census groups one process tree, not one process group', () => {
  const parity = (ps: string) => {
    const local = pool.countHeavyProcesses(ps)
    assert.equal(awk([], ps), String(local.total))
    assert.deepEqual(pool.parseHeavyField(awk(['-v', 'by=1'], ps)), local)
    return local
  }

  it('kovo-worker-4: one worker-gate owning 4 phase pgids counts as ONE gate (JS == awk == remote probe)', () => {
    const lines = [...DAEMONS_PS, ...GATE_TREE_PS(3604200, 600)]
    const c = parity(lines.join('\n'))
    assert.deepEqual([c.gate, c.total], [1, 1])
    assert.deepEqual(c.kindCores, { ...zeroKinds, gate: 2 })
    assert.equal(pool.countHeavyProcesses(pgidView(lines)).gate, 4, 'the pre-fix per-pgid reading')
    assert.deepEqual(remoteProbe(lines.join('\n'))?.heavyProcs, c)
    const h = pool.computeHeadroom(
      node('kovo-worker-4', { nproc: 24, load1: 3.9, heavyProcs: c }),
      {
        cores: 2,
        jobs: 1,
      },
    )
    assert.equal(h.heavyBurstCores, 0, 'the tracked gate lease absorbs its whole tree')
    assert.ok(h.freeCpuRatio > 0.6, `cpu headroom ${h.freeCpuRatio}`)
  })

  it('two independent gates on one node still count as two', () => {
    const ps = [...DAEMONS_PS, ...GATE_TREE_PS(3604200, 600), ...GATE_TREE_PS(3700000, 9)].join(
      '\n',
    )
    const c = parity(ps)
    assert.deepEqual([c.gate, c.total], [2, 2])
    assert.equal(c.kindCores.gate, 2 + 6.8)
  })

  it('a tree reserves its heaviest member: a fresh gate under a settled claude room keeps the gate burst', () => {
    const ps = [
      ...DAEMONS_PS,
      '700 1 700 Sl 7200 /home/u/.local/bin/claude --resume',
      '701 700 701 Ss 0 bash -c -l bash scripts/worker-gate.sh --preflight',
      '702 701 702 S 0 bash scripts/worker-gate.sh --preflight',
      '703 702 703 R 0 node node_modules/typescript/bin/tsc --noEmit',
      '800 1 800 Sl 7200 /home/u/.local/bin/claude --resume',
    ].join('\n')
    const c = parity(ps)
    assert.deepEqual([c.claude, c.gate, c.total], [1, 1, 2])
    assert.deepEqual(c.kindCores, { ...zeroKinds, claude: 0.1, gate: 8 })
  })

  it('lines without ancestry stay their own group; tree roots sharing a pgid still merge', () => {
    const ps = [
      '40 S 9000 tsc -b',
      '41 S 9000 tsc -b',
      'node --test tests/bare.test.ts',
      '900 77777 900 S 9000 claude',
      '901 1 950 S 9000 npm run t',
      '902 901 950 S 9000 tsc -b',
      '903 901 950 S 9000 node --test tests/x.test.ts',
      '904 904 904 S 9000 tsc -b',
    ].join('\n')
    const c = parity(ps)
    assert.deepEqual([c.tsc, c.nodeTest, c.claude, c.total], [4, 1, 1, 6])
  })

  it('the remote probe runs the tree columns for the heavy census and pgid columns for the bench census', () => {
    const home = tmp()
    mkdirSync(join(home, '.local', 'bin'), { recursive: true })
    writeFileSync(
      join(home, 'tree.txt'),
      `${[...DAEMONS_PS, ...GATE_TREE_PS(3604200, 600)].join('\n')}\n`,
    )
    writeFileSync(
      join(home, 'pgid.txt'),
      '60 S 50 node scripts/arena-race.mjs\n61 S 50 node scripts/arena-race.mjs\n',
    )
    const shim = `#!/bin/sh\ncase "$2" in pid=*) cat "${home}/tree.txt";; *) cat "${home}/pgid.txt";; esac\n`
    writeFileSync(join(home, '.local', 'bin', 'ps'), shim, { mode: 0o755 })
    const r = spawnSync('/bin/sh', ['-c', pool.REMOTE_PROBE_SCRIPT], {
      encoding: 'utf8',
      env: { HOME: home, PATH: '/usr/bin:/bin' },
    })
    assert.equal(r.status, 0, r.stderr)
    const probed = pool.parseRemoteProbe(r.stdout)
    assert.deepEqual([probed?.heavyProcs?.gate, probed?.heavyProcs?.total], [1, 1])
    assert.equal(probed?.benchmarkProcs, 2)
  })
})

describe('PSI ceilings', () => {
  const PSI_CPU =
    'some avg10=12.00 avg60=40.00 avg300=5.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n'
  const PSI_MEM =
    'some avg10=0.00 avg60=10.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=2.00 avg300=0.00 total=0\n'

  const some = (peak: number) => ({ avg10: peak, avg60: peak, peak })
  const pressure = (cpu: number | null, mem: number | null) => ({
    cpu: cpu == null ? null : some(cpu),
    memory: mem == null ? null : some(mem),
    io: null,
    procsRunning: null,
    procsBlocked: null,
    unreadable: [],
  })

  it('caps cpu at 1 - cpu% and ram at 1 - 4 x mem%; unknown PSI never caps', () => {
    const h = pool.computeHeadroom(node('kovo-worker-1', { pressure: pressure(40, 10) }))
    assert.deepEqual(
      [h.psiCpuCeiling, h.freeCpuRatio, h.psiMemCeiling, h.freeRamRatio],
      [0.6, 0.6, 0.6, 0.6],
    )
    const none = pool.computeHeadroom(node('kovo-worker-1', { pressure: pressure(null, null) }))
    assert.deepEqual([none.freeCpuRatio, none.psiCpuCeiling], [1, 1])
    const stalled = node('kovo-worker-1', { pressure: pressure(null, 30) })
    assert.equal(
      pool.selectNode([stalled, node('kovo-worker-2', { load1: 12 })], 'coding-worker').node,
      'kovo-worker-2',
    )
  })

  it('local probe reads /proc/pressure (max avg10/avg60); the remote fast line follows the bench field', async () => {
    const files: Record<string, string> = {
      '/proc/pressure/cpu': PSI_CPU,
      '/proc/pressure/memory': PSI_MEM,
    }
    const s = await pool.probeLocal(pool.DEFAULT_POOL[0], {
      env: { PATH: '' },
      loadavg: () => [1, 1, 1],
      cpuCount: 8,
      readFile: (p: string) => files[p] ?? 'MemTotal: 16777216 kB\nMemAvailable: 8388608 kB\n',
      exists: () => false,
      ps: async () => '',
      disk: () => ({}),
      containers: () => ({}),
    })
    assert.deepEqual([s.pressure.cpu.peak, s.pressure.memory.peak, s.pressure.io], [40, 10, null])
    const p = pool.parseRemoteProbe(
      `0.5 0.4 32 96000000 70000000 1 1 1 0:0,0,0,0,0,0,0:0,0,0,0,0,0,0 ${30 * GB} 5 ${GB} 3 -1 -1 0 0` +
        ' 2.5 7.5 -1 -1 1 0.5 4 0\n',
    )
    assert.deepEqual(
      [
        p.pressure.cpu.peak,
        p.pressure.memory,
        p.standingWarmContainers,
        p.activeEphemeralContainers,
        p.heavyProcs.total,
      ],
      [7.5, null, 3, 2, 0],
    )
    const live = remoteProbe('')
    assert.ok(live && 'pressure' in live && 'standingWarmContainers' in live, JSON.stringify(live))
  })
})

describe('standing warm vs active ephemeral containers', () => {
  const HEX = (c: string) => c.repeat(64)
  const UPTIME_S = 10_000
  const statLine = (pid: number, startSec: number) =>
    `${pid} (my app) S ${Array(18).fill(0).join(' ')} ${startSec * 100} 0 0`
  /** [id, pid, startSec, cpuSec] -> standing iff age >= 600s and lifetime avg < 0.1 cores. */
  const CONTAINERS: [string, number, number, number][] = [
    [HEX('a'), 11, 1, 5], // resting warm-farm container: ~3h old, 5 CPU-seconds
    [HEX('b'), 12, UPTIME_S - 60, 30], // fresh scan container
    [HEX('c'), 13, 1, 5000], // old but busy (long-running scan)
  ]

  it('local probe and remote awk agree; unreadable containers count as active', () => {
    const root = tmp()
    const scopes = [...CONTAINERS.map(([id]) => id), HEX('d')].map(id =>
      join(root, 'cg', `docker-${id}.scope`),
    )
    const files: Record<string, string> = { '/proc/uptime': `${UPTIME_S}.00 1.00` }
    CONTAINERS.forEach(([, pid, start, cpu], i) => {
      mkdirSync(join(root, 'proc', String(pid)), { recursive: true })
      files[join(scopes[i], 'cgroup.procs')] = `${pid}\n${pid + 100}\n`
      files[join(scopes[i], 'cpu.stat')] = `usage_usec ${cpu * 1e6}\nuser_usec 1\n`
      files[join(scopes[i], 'memory.current')] = String(GB * 1024)
      files[`/proc/${pid}/stat`] = statLine(pid, start)
      writeFileSync(join(root, 'proc', String(pid), 'stat'), `${statLine(pid, start)}\n`)
    })
    files[join(scopes[3], 'memory.current')] = '0'
    for (const s of scopes) mkdirSync(s, { recursive: true })
    for (const [p, body] of Object.entries(files)) if (p.startsWith(root)) writeFileSync(p, body)
    const local = dq.probeLocalContainerActivity({
      readdir: (p: string) => {
        if (p === '/sys/fs/cgroup') return ['system.slice']
        if (p === '/sys/fs/cgroup/system.slice')
          return scopes.map(s => s.slice(s.lastIndexOf('/') + 1))
        throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
      readFile: (p: string) => {
        const key = p.replace('/sys/fs/cgroup/system.slice', join(root, 'cg'))
        if (files[key] === undefined) throw Object.assign(new Error('absent'), { code: 'ENOENT' })
        return files[key]
      },
    })
    assert.deepEqual(local, { standingWarmContainers: 1, activeEphemeralContainers: 3 })
    const r = spawnSync(
      'awk',
      ['-v', `up=${UPTIME_S}`, '-v', `pr=${join(root, 'proc')}`, dq.REMOTE_CONTAINER_AWK],
      {
        input: `${scopes.join('\n')}\n`,
        encoding: 'utf8',
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), `4 ${3 * GB} 1`, 'count rssKb standing')
    assert.deepEqual(
      dq.parseRemoteDiskFields([300 * GB, 4, 3 * GB, 1]).activeEphemeralContainers,
      3,
    )
  })

  it('the container ceiling counts active ephemeral containers only; without the split it counts all', () => {
    const farm = node('kovo-worker-1', {
      diskAvailGb: 300,
      activeContainers: 60,
      standingWarmContainers: 50,
      activeEphemeralContainers: 10,
    })
    assert.equal(dq.dockerAdmission(farm), null)
    assert.equal(pool.selectNode([farm], 'flash-scan').node, 'kovo-worker-1')
    assert.equal(
      dq.dockerAdmission({ ...farm, activeEphemeralContainers: 48 }),
      'containers_saturated',
    )
    const legacy = node('kovo-worker-1', { diskAvailGb: 300, activeContainers: 60 })
    assert.equal(dq.dockerAdmission(legacy), 'containers_saturated')
  })
})

describe('headlessOnly tier, right-sized gates, and wait reasons', () => {
  const HEADLESS_ONLY = [
    'warm-farm',
    'flash-scan',
    'bench-scan',
    'kvm-cert',
    'docker-build',
    'lab-witness',
  ]

  it('the desktop receives 0 headlessOnly jobs, even when it is the freest node', () => {
    assert.deepEqual(
      Object.keys(pool.JOB_PROFILES)
        .filter(k => pool.JOB_PROFILES[k].headlessOnly)
        .sort(),
      [...HEADLESS_ONLY].sort(),
    )
    for (const kind of HEADLESS_ONLY) {
      const busyWorker = node('kovo-worker-1', { load1: 12 })
      const d = pool.selectNode([node('local'), busyWorker], kind)
      assert.equal(d.node, 'kovo-worker-1', kind)
      assert.deepEqual(d.rejected, [{ node: 'local', reason: 'headless_only' }], kind)
      const alone = pool.selectNode([node('local')], kind)
      assert.deepEqual([alone.action, alone.reason], ['wait', 'no_eligible_node'], kind)
    }
    const headlessLocal = node('local', { interactive: false })
    assert.equal(
      pool.selectNode([headlessLocal], 'warm-farm').node,
      'local',
      'a local marked headless is eligible',
    )
    assert.equal(pool.selectNode([node('local')], 'coding-worker').node, 'local')
  })

  it('merge-gate / worker-gate reserve 8 cores: worker-gate fits a 49% headroom desktop', () => {
    assert.deepEqual(
      ['merge-gate', 'worker-gate'].map(k => pool.JOB_PROFILES[k].cores),
      [8, 8],
    )
    const usable = 32 * 0.6
    const desktop = node('local', { load1: usable * 0.51 })
    assert.equal(pool.computeHeadroom(desktop).effectiveFreeRatio, 0.49)
    const d = pool.selectNode([desktop], 'worker-gate')
    assert.deepEqual([d.action, d.node], ['place', 'local'])
  })

  it('insufficient_cores / insufficient_ram are distinct from pool_saturated', () => {
    assert.deepEqual(pool.CAPACITY_WAIT_REASONS, [
      'pool_saturated',
      'insufficient_cores',
      'insufficient_ram',
      'nodes_unavailable',
      'gates_saturated',
      'gate_cores_reserved',
      'gate_priority',
    ])
    const small = node('kovo-worker-1', { nproc: 8, load1: 3 }) // 6.8 usable, 3.8 free (56%)
    const cores = pool.selectNode([small], 'kvm-cert')
    assert.deepEqual(
      [cores.action, cores.reason, cores.bestNode],
      ['wait', 'insufficient_cores', 'kovo-worker-1'],
    )
    const lowRam = node('kovo-worker-1', { memTotalKb: 40 * GB, memAvailKb: 20 * GB }) // 14 free of 34 (41%)
    assert.equal(pool.selectNode([lowRam], 'kvm-cert').reason, 'insufficient_ram')
    const saturated = node('kovo-worker-1', { load1: 25 })
    assert.equal(pool.selectNode([saturated], 'generic').reason, 'pool_saturated')
    // 26% headroom (7.2 free cores) is below the healthy bar but above the 15% / 4-core headless gate floor.
    const nearly = node('kovo-worker-1', { load1: 20 })
    assert.equal(pool.selectNode([nearly], 'kvm-cert').action, 'place')
    assert.equal(pool.selectNode([saturated], 'kvm-cert').reason, 'pool_saturated')
  })

  it('transient refusals (offline / disk_low / containers_saturated) wait; only permanent ones are final', () => {
    assert.deepEqual(hr.TRANSIENT_REFUSAL_REASONS, [
      'offline',
      'disk_low',
      'containers_saturated',
      'gates_saturated',
      'gate_cores_reserved',
    ])
    const full = node('kovo-worker-1', { diskAvailGb: 300, activeContainers: 48 })
    const transient = [
      full,
      node('kovo-worker-1', { online: false }),
      node('kovo-worker-1', { diskAvailGb: 5 }),
    ]
    for (const n of transient) {
      const d = pool.selectNode([node('local'), n], 'bench-scan')
      assert.deepEqual([d.action, d.reason, d.bestNode], ['wait', 'nodes_unavailable', null])
      assert.ok(pool.CAPACITY_WAIT_REASONS.includes(d.reason))
      assert.ok(hr.TRANSIENT_REFUSAL_REASONS.includes(d.rejected[1].reason))
    }
    // Clean twin: every node refused permanently (headless_only + requires_docker) stays a final no-node.
    const noDocker = node('kovo-worker-1', { hasDocker: false })
    const d = pool.selectNode([node('local'), noDocker], 'bench-scan')
    assert.deepEqual(d.rejected, [
      { node: 'local', reason: 'headless_only' },
      { node: 'kovo-worker-1', reason: 'requires_docker' },
    ])
    assert.equal(d.reason, 'no_eligible_node')
    assert.ok(!pool.CAPACITY_WAIT_REASONS.includes(d.reason))
  })

  it('every kind honours the disk floor: 8 GiB for any job, 25 GiB for Docker kinds', () => {
    const tight = node('kovo-worker-1', { diskAvailGb: 5 })
    assert.equal(pool.admissionRefusal(tight, pool.JOB_PROFILES['worker-gate']), 'disk_low')
    assert.equal(dq.diskAdmission(node('w', { diskAvailGb: 20 }), pool.JOB_PROFILES.tsc), null)
    assert.equal(
      dq.diskAdmission(node('w', { diskAvailGb: 20 }), pool.JOB_PROFILES['bench-scan']),
      'disk_low',
    )
    assert.equal(
      dq.diskAdmission(node('w', { diskAvailGb: null }), pool.JOB_PROFILES['bench-scan']),
      null,
    )
  })
})

describe('registry-driven pool discovery and the SandboxRuntime capability tier (SANDBOX-RULE)', () => {
  const REGISTRY = [
    { name: 'local' },
    { name: 'box-rootless', sandboxRuntime: 'podman_rootless_delegated' },
    { name: 'box-rootful', sandboxRuntime: 'docker_rootful' },
    { name: 'box-undeclared' },
    { name: 'box-parked', sandboxRuntime: 'podman_rootless_delegated', disabled: true },
  ]
  const names = (nodes: { name: string }[]) => nodes.map(n => n.name)

  it('nodes come from loadPoolConfig; untrusted targets reach only verified rootless nodes', () => {
    const warnings: string[] = []
    const nodes = reg.loadPoolConfig({
      env: { KOVO_COMPUTE_POOL: JSON.stringify({ nodes: REGISTRY }) },
      warn: (m: string) => warnings.push(m),
    })
    assert.deepEqual(warnings, [])
    assert.deepEqual(names(nodes), ['local', 'box-rootless', 'box-rootful', 'box-undeclared'])
    assert.equal('sandboxRuntime' in nodes[3], false, 'undeclared stays absent (registry shape)')
    assert.deepEqual(names(reg.sandboxEligibleNodes(nodes, 'untrusted_target')), ['box-rootless'])
    assert.deepEqual(names(reg.sandboxEligibleNodes(nodes, 'trusted_rootful')), [
      'box-rootless',
      'box-rootful',
    ])
    assert.deepEqual(names(reg.sandboxEligibleNodes(nodes, 'none')), names(nodes))
    const fallback = reg.loadPoolConfig({ env: {}, exists: () => false })
    assert.deepEqual(reg.sandboxEligibleNodes(fallback, 'untrusted_target'), [], 'fail closed')
    for (const bad of ['docker_rootless', 'PODMAN', true, null]) {
      const env = { KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'w', sandboxRuntime: bad }]) }
      assert.throws(() => reg.loadPoolConfig({ env }), reg.PoolConfigError, String(bad))
    }
  })

  it('the probe classifies podman_rootless_delegated only with every rootless prerequisite verified', () => {
    const FULL = {
      podman: 'rootless',
      cgroup: 'v2',
      cgroup_delegate: 'cpuset,cpu,io,memory,pids',
      userns: 'enabled',
      subids: 'allocated',
      docker: 'ok',
    }
    const full = reg.parseSandboxProbe(FULL)
    assert.deepEqual(reg.sandboxGaps(full), [])
    assert.equal(reg.classifySandboxRuntime(full), 'podman_rootless_delegated')
    const twins: [Record<string, string | undefined>, string][] = [
      [{ cgroup_delegate: 'cpuset,cpu,io,memory' }, 'delegate-missing-pids'],
      [{ cgroup_delegate: '' }, 'delegate-missing-memory'],
      [{ podman: 'rootful' }, 'podman-rootful'],
      [{ podman: undefined }, 'podman-missing'],
      [{ podman: 'garbled' }, 'podman-missing'],
      [{ cgroup: 'v1' }, 'cgroup-v1'],
      [{ userns: 'disabled' }, 'userns-disabled'],
      [{ subids: undefined }, 'subids-missing'],
    ]
    for (const [patch, gap] of twins) {
      const p = reg.parseSandboxProbe({ ...FULL, ...patch })
      assert.ok(reg.sandboxGaps(p).includes(gap), `${JSON.stringify(patch)} -> ${gap}`)
      assert.equal(reg.classifySandboxRuntime(p), 'docker_rootful', JSON.stringify(patch))
      assert.equal(reg.classifySandboxRuntime({ ...p, docker: 'down' }), 'none')
      assert.equal(reg.sandboxAdmits(reg.classifySandboxRuntime(p), 'untrusted_target'), false)
    }
  })

  it('JOB_PROFILES enumerate every container consumer: target apps are untrusted, builds trusted_rootful', () => {
    const kinds = (c: string) =>
      Object.keys(pool.JOB_PROFILES)
        .filter(k => pool.JOB_PROFILES[k].sandbox === c)
        .sort()
    assert.deepEqual(kinds('untrusted_target'), [
      'bench-scan',
      'flash-scan',
      'lab-witness',
      'warm-farm',
    ])
    assert.deepEqual(kinds('trusted_rootful'), ['docker-build'])
    for (const [k, p] of Object.entries(pool.JOB_PROFILES) as [string, AnyNode][]) {
      assert.ok(reg.SANDBOX_CONSUMERS.includes(p.sandbox), k)
      if (p.requiresDocker) assert.notEqual(p.sandbox, 'none', `${k} needs a declared runtime`)
    }
  })
})

describe('pool-join.sh: registry-driven sandbox view and print-only REMEDIATE (real process)', () => {
  const cleanEnv = (extra: Record<string, string>) => {
    const env: NodeJS.ProcessEnv = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', ...extra }
    for (const k of ['KOVO_COMPUTE_POOL', 'KOVO_STATE_DIR', 'KOVO_WARM_FARM_HOST']) delete env[k]
    return env
  }
  const shim = (dir: string, name: string, body: string) =>
    writeFileSync(join(dir, name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
  const lines = (stdout: string, tag: string) =>
    stdout.split('\n').filter(l => l.startsWith(`pool-join: ${tag} `))

  it('--register-only discovers the registry, filters by sandboxRuntime, and keeps a recorded runtime', () => {
    const root = tmp()
    const config = join(root, 'compute-pool.json')
    writeFileSync(config, JSON.stringify({ nodes: REGISTRY_FOR_JOIN }, null, 2))
    const run = (target: string) =>
      spawnSync('bash', [POOL_JOIN_SH, target, '--register-only', '--pool-config', config], {
        cwd: REPO_ROOT,
        env: cleanEnv({}),
        encoding: 'utf8',
        timeout: 20_000,
      })
    const fresh = run('box-new')
    assert.equal(fresh.status, 0, fresh.stderr)
    assert.deepEqual(lines(fresh.stdout, 'SANDBOX_POOL'), [
      'pool-join: SANDBOX_POOL consumer=untrusted_target kinds=bench-scan,warm-farm,flash-scan,lab-witness nodes=box-rootless',
      'pool-join: SANDBOX_POOL consumer=trusted_rootful kinds=docker-build nodes=box-rootless,box-rootful',
    ])
    const entry = (name: string) =>
      JSON.parse(readFileSync(config, 'utf8')).nodes.find((n: AnyNode) => n.name === name)
    assert.equal(
      'sandboxRuntime' in entry('box-new'),
      false,
      'unprobed registration verifies nothing',
    )
    const rejoin = run('box-rootless')
    assert.equal(rejoin.status, 0, rejoin.stderr)
    assert.equal(entry('box-rootless').sandboxRuntime, 'podman_rootless_delegated')
    assert.ok(lines(rejoin.stdout, 'SANDBOX_POOL')[0].endsWith('nodes=box-rootless'), rejoin.stdout)
  })

  it('a node with root-only + rootless gaps gets REMEDIATE text while sudo is never executed', () => {
    const root = tmp()
    const bin = join(root, 'bin')
    const home = join(root, 'home')
    mkdirSync(bin, { recursive: true })
    mkdirSync(home, { recursive: true })
    const sudoMark = join(root, 'sudo-ran')
    const sshLog = join(root, 'ssh.log')
    shim(bin, 'sudo', `touch "${sudoMark}"; exit 97`)
    shim(bin, 'nproc', 'echo 1')
    shim(bin, 'podman', 'echo false') // `podman info` Rootless=false: a host-independent gap
    shim(bin, 'docker', 'exit 1')
    // Host RAM (/proc/meminfo) is pinned to 1 TiB so a small CI runner cannot add a ram-below-floor problem.
    const realAwk = spawnSync('bash', ['-c', 'command -v awk'], { encoding: 'utf8' }).stdout.trim()
    assert.ok(realAwk.startsWith('/'), 'awk resolves to an absolute path')
    shim(
      bin,
      'awk',
      `[[ "\${!#}" == /proc/meminfo ]] && { echo 1073741824; exit 0; }\nexec "${realAwk}" "$@"`,
    )
    shim(
      bin,
      'ssh',
      [
        'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; shift',
        `printf '%s\\n' "$1" >>"${sshLog}"`,
        `HOME="${home}" exec bash -c "$1"`,
      ].join('\n'),
    )
    const repo = (dir: string) => {
      mkdirSync(dir, { recursive: true })
      for (const args of [
        ['init', '-q', '-b', 'main'],
        [
          '-c',
          'user.name=t',
          '-c',
          'user.email=t@t.local',
          'commit',
          '-q',
          '--allow-empty',
          '-m',
          'x',
        ],
      ]) {
        const g = spawnSync('git', args, { cwd: dir, env: cleanEnv({}), encoding: 'utf8' })
        assert.equal(g.status, 0, g.stderr)
      }
      return dir
    }
    const config = join(root, 'state', 'compute-pool.json')
    const r = spawnSync(
      'bash',
      [
        POOL_JOIN_SH,
        'box-gappy',
        '--repo-dir',
        repo(join(root, 'guardian')),
        '--foundry-dir',
        repo(join(root, 'foundry')),
        '--pool-config',
        config,
      ],
      {
        cwd: REPO_ROOT,
        env: cleanEnv({ KOVO_SSH_BIN: join(bin, 'ssh'), PATH: `${bin}:${process.env.PATH}` }),
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
    assert.match(
      r.stdout,
      /FAILED node=box-gappy step=preflight reason=cpus-1-below-\d+,docker-unreachable/,
    )
    const sandbox = lines(r.stdout, 'SANDBOX')
    assert.equal(sandbox.length, 1, r.stdout)
    assert.match(
      sandbox[0],
      /runtime=none podman=rootful .*gaps=podman-rootful/,
      'docker down + any gap => none',
    )
    const remediate = lines(r.stdout, 'REMEDIATE')
    assert.equal(remediate.length, 2, 'root-only + rootless sandbox REMEDIATE')
    assert.match(remediate[1], /rootless sandbox incomplete .*Print-only/)
    assert.ok(r.stdout.includes('NOTE podman runs rootful'), r.stdout)
    const printed = r.stdout.split('\n').filter(l => l.startsWith('ssh -t box-gappy '))
    assert.equal(printed.length, 1, 'ONE bare root-only line; rootless fixes print as FIX lines')
    assert.ok(printed[0].includes('sudo usermod -aG docker'), r.stdout)
    assert.equal(existsSync(sudoMark), false, 'REMEDIATE is print-only: sudo never ran')
    assert.doesNotMatch(readFileSync(sshLog, 'utf8'), /\bsudo\b/, 'no remote script carries sudo')
    assert.equal(existsSync(config), false, 'a failed preflight registers nothing')
  })

  it('statically: every sudo token lives inside a REMEDIATE array that is only ever printed', () => {
    const text = readFileSync(POOL_JOIN_SH, 'utf8').split('\n')
    const code = text.map((l, i) => ({ n: i + 1, l })).filter(({ l }) => !/^\s*#/.test(l))
    const sudo = code.filter(({ l }) => /\bsudo\b/.test(l))
    assert.ok(sudo.length >= 8, 'root-only and rootless REMEDIATE fixes are both present')
    for (const { n, l } of sudo) {
      const arr = l.search(/\b(?:root|rootless)_fix\+?=\(/)
      assert.ok(
        arr >= 0 && arr < l.search(/\bsudo\b/),
        `line ${n} runs sudo outside REMEDIATE: ${l}`,
      )
    }
    for (const { n, l } of code.filter(({ l }) => /\$\{(?:root|rootless)_fix\[@\]\}/.test(l)))
      assert.match(
        l,
        /printf '%s && '|_fix=\(/,
        `line ${n} expands a REMEDIATE array outside printf`,
      )
    assert.deepEqual(
      code.filter(({ l }) => /\beval\b|\$fix\b|"\$\{fix/.test(l) && !/printf "ssh -t/.test(l)),
      [],
      'the joined fix string is only ever printed',
    )
  })
})

const REGISTRY_FOR_JOIN = [
  'local',
  { name: 'box-rootless', sandboxRuntime: 'podman_rootless_delegated' },
  { name: 'box-rootful', sandboxRuntime: 'docker_rootful' },
  { name: 'box-undeclared' },
]
