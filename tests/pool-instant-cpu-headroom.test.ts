/**
 * POOL-INSTANT-CPU (a + b): idle workers must not report phantom CPU saturation for minutes after a merge gate.
 *  a. `/proc/stat` `cpu ` jiffies sampled CPU_SAMPLE_WINDOW_MS apart give `cpuBusyRatio`; computeHeadroom bills the
 *     measured busy cores instead of the lagging `load1` EMA (load1 stays the fallback when the ratio is unknown).
 *  b. CPU PSI ceilings read `avg10` (recover in ~10s); memory / IO keep `max(avg10, avg60)`.
 * The remote snippet runs in a REAL `sh` + `awk` (a PATH `sleep` shim advances the fixture counters), and the
 * scheduler CLI runs end to end through an `ssh` PATH shim that executes the shipped probe script on this host.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const url = (...p: string[]) => pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href
const probe = await import(url('lib', 'pool-psi-probe.mts'))
const pool = await import(url('pool-scheduler.mjs'))
const headroom = await import(url('lib', 'pool-headroom.mjs'))

const GB = 1024 * 1024
type AnyNode = Record<string, unknown>

/** `/proc/stat` with an aggregate `cpu ` line: user nice system idle iowait irq softirq steal guest guest_nice. */
const stat = (busy: number, idle: number, iowait = 0) =>
  `cpu  ${busy} 0 0 ${idle} ${iowait} 0 0 0 5000 5000\n` +
  `cpu0 ${busy} 0 0 ${idle} ${iowait} 0 0 0 0 0\nprocs_running 1\nprocs_blocked 0\n`

const pressure = (o: AnyNode = {}): AnyNode => ({
  cpu: null,
  memory: null,
  io: null,
  procsRunning: null,
  procsBlocked: null,
  cpuBusyRatio: null,
  unreadable: [],
  ...o,
})
const headless = (o: AnyNode = {}): AnyNode => ({
  name: 'kw-1',
  host: 'kw-1',
  online: true,
  interactive: false,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 96 * GB,
  memAvailKb: 90 * GB,
  ...o,
})

const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'pool-instant-cpu-'))
  tmpRoots.push(dir)
  return dir
}

describe('parseProcStatCpuTotals + computeInstantBusyCores', () => {
  it('sums user..steal (guest folded into user) and counts idle + iowait as idle', () => {
    assert.deepEqual(probe.parseProcStatCpuTotals(stat(100, 850, 50)), { total: 1000, idle: 900 })
    assert.deepEqual(probe.parseProcStatCpuTotals('cpu 1 2 3 4\n'), { total: 10, idle: 4 })
  })

  it('malformed / missing aggregate lines fail open to null', () => {
    for (const bad of [
      '',
      undefined,
      'cpu0 1 2 3 4 5\n',
      'cpu 1 2 x 4 5\n',
      'cpu 1 2\n',
      'procs_running 3\n',
    ])
      assert.equal(probe.parseProcStatCpuTotals(bad), null, String(bad))
  })

  it('busy cores = (1 - idleDelta / totalDelta) * cores, clamped; invalid deltas -> null', () => {
    const before = { total: 1000, idle: 850 }
    assert.equal(probe.computeInstantBusyCores(before, { total: 2000, idle: 1600 }, 32), 8)
    assert.equal(probe.computeInstantBusyCores(before, { total: 2000, idle: 850 }, 16), 16)
    assert.equal(probe.computeInstantBusyCores(before, { total: 2000, idle: 1850 }, 16), 0)
    assert.equal(probe.computeInstantBusyCores(before, before, 32), null, 'zero delta')
    assert.equal(
      probe.computeInstantBusyCores(before, { total: 900, idle: 800 }, 32),
      null,
      'counter reset',
    )
    assert.equal(
      probe.computeInstantBusyCores(before, { total: 1100, idle: 1200 }, 32),
      null,
      'idle > total',
    )
    assert.equal(probe.computeInstantBusyCores(null, before, 32), null)
    assert.equal(probe.computeInstantBusyCores(before, { total: 2000, idle: 1600 }, 0), null)
  })

  it('readFastNodePressure turns a prior sample into cpuBusyRatio; no prior sample -> null', () => {
    const readFile = (p: string) => (p === '/proc/stat' ? stat(400, 1600) : '')
    const cpuBefore = probe.parseProcStatCpuTotals(stat(100, 900))
    // delta: busy 300, idle 700 -> 0.3 busy.
    assert.equal(probe.readFastNodePressure({ readFile, cpuBefore }).cpuBusyRatio, 0.3)
    assert.equal(probe.readFastNodePressure({ readFile }).cpuBusyRatio, null)
    const throwing = () => {
      throw Object.assign(new Error('absent'), { code: 'ENOENT' })
    }
    assert.equal(probe.readProcStatCpuTotals({ readFile: throwing }), null)
    assert.deepEqual(probe.readProcStatCpuTotals({ readFile }), { total: 2000, idle: 1600 })
  })
})

describe('remote fast line carries cpuBusyRatio (real sh + awk)', () => {
  it('parses the 9-token line and stays backward compatible with legacy 8-token lines', () => {
    const p = probe.parseRemoteFastPsiLine('1.00 2.00 0 0 0 0 3 0 0.4321')
    assert.equal(p.cpuBusyRatio, 0.4321)
    assert.equal(p.procsRunning, 3)
    const legacy = probe.parseRemoteFastPsiLine('1.00 2.00 0 0 0 0 3 0')
    assert.equal(legacy.cpuBusyRatio, null)
    assert.equal(legacy.procsBlocked, 0)
    assert.equal(probe.parseRemoteFastPsiLine('0 0 0 0 0 0 1 0 -1').cpuBusyRatio, null)
    assert.equal(
      probe.parseRemoteFastPsiLine('0 0 0 0 0 0 1 0 1.5').cpuBusyRatio,
      null,
      'ratio > 1',
    )
    assert.equal(probe.REMOTE_FAST_PSI_FIELDS.at(-1), 'cpuBusy')
  })

  it('samples /proc/stat around a `sleep` (PATH shim advances the counters) and prints the busy ratio', () => {
    const root = scratch()
    mkdirSync(join(root, 'pressure'))
    const statPath = join(root, 'stat')
    writeFileSync(statPath, stat(1000, 9000))
    writeFileSync(join(root, 'stat.after'), stat(1750, 9250)) // busy +750, idle +250 -> 0.75
    const bin = join(root, 'bin')
    mkdirSync(bin)
    writeFileSync(
      join(bin, 'sleep'),
      `#!/bin/sh\n[ "$1" = 0.200 ] || exit 3\ncp "${statPath}.after" "${statPath}"\n`,
    )
    chmodSync(join(bin, 'sleep'), 0o755)
    const r = spawnSync('sh', ['-c', probe.buildRemoteFastPsiProbeSnippet({ procRoot: root })], {
      encoding: 'utf8',
      timeout: 4000,
      env: { PATH: `${bin}:/usr/bin:/bin` },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout, '-1 -1 -1 -1 -1 -1 1 0 0.7500\n')
    assert.equal(probe.parseRemoteFastPsiLine(r.stdout).cpuBusyRatio, 0.75)
  })
})

describe('computeHeadroom bills measured busy cores (a)', () => {
  it('load1 = 30 with an idle cpuBusyRatio = 0.02 bills the dual-horizon load1 floor, not the 200ms lull', () => {
    const h = pool.computeHeadroom(
      headless({ load1: 30, pressure: pressure({ cpuBusyRatio: 0.02 }) }),
    )
    // usable 27.2 cores; floor = min(30, 32) * 0.65 = 19.5 busy cores -> (27.2 - 19.5) / 27.2.
    assert.equal(h.freeCpuRatio, 0.283, JSON.stringify(h))
    assert.equal(h.cpuBusyCores, 0.64)
    const stale = pool.computeHeadroom(headless({ load1: 30 }))
    assert.equal(stale.freeCpuRatio, 0, 'without the ratio the lagging load1 still bills')
  })

  it('cpuBusyRatio = 0.90 with a low load1 = 2 caps immediately', () => {
    const h = pool.computeHeadroom(
      headless({ load1: 2, pressure: pressure({ cpuBusyRatio: 0.9 }) }),
    )
    assert.equal(h.freeCpuRatio, 0)
    assert.equal(h.cpuBusyCores, 28.8)
  })

  it('without cpuBusyRatio falls back to load1 exactly as before', () => {
    // usable = 32 * 0.85 = 27.2 cores; load1 10 -> (27.2 - 10) / 27.2.
    for (const p of [undefined, pressure(), pressure({ cpuBusyRatio: Number.NaN })]) {
      const h = pool.computeHeadroom(headless({ load1: 10, ...(p ? { pressure: p } : {}) }))
      assert.equal(h.freeCpuRatio, 0.632)
      assert.equal(h.cpuBusyCores, null)
    }
  })

  it('heavy burst reserve, in-flight cores and the run queue still bind over an idle measurement', () => {
    const idle = pressure({ cpuBusyRatio: 0 })
    const heavy = pool.computeHeadroom(headless({ heavyProcs: { total: 8 }, pressure: idle }))
    assert.ok(heavy.freeCpuRatio < 1 && heavy.heavyBurstCores > 0, JSON.stringify(heavy))
    const inflight = pool.computeHeadroom(headless({ pressure: idle }), {
      cores: 13.6,
      ramGb: 0,
      jobs: 1,
    })
    assert.equal(inflight.freeCpuRatio, 0.5)
    const runnable = pool.computeHeadroom(
      headless({ pressure: pressure({ cpuBusyRatio: 0, procsRunning: 17 }) }),
    )
    assert.equal(runnable.freeCpuRatio, 0.5)
  })
})

describe('CPU PSI recovers on avg10; memory / IO keep avg60 (b)', () => {
  it('cpu avg10 = 0, avg60 = 35 -> cpuCeiling 1; mem / io avg10 = 0, avg60 = 20 still cap', () => {
    const some = (avg10: number, avg60: number) => ({ avg10, avg60, peak: Math.max(avg10, avg60) })
    const cpu = headroom.nodePressureCeiling(headless({ pressure: pressure({ cpu: some(0, 35) }) }))
    assert.equal(cpu.cpuCeiling, 1)
    assert.equal(cpu.bottleneck, null)
    const memIo = headroom.nodePressureCeiling(
      headless({ pressure: pressure({ memory: some(0, 20), io: some(0, 20) }) }),
    )
    assert.equal(memIo.memCeiling, 0.2)
    assert.equal(memIo.ioCeiling, 0.8)
    const spike = headroom.nodePressureCeiling(
      headless({ pressure: pressure({ cpu: some(60, 5) }) }),
    )
    assert.equal(spike.cpuCeiling, 0.4, 'a fresh avg10 spike still caps at once')
    const legacy = headroom.nodePressureCeiling(
      headless({ pressure: pressure({ cpu: { avg10: null, avg60: 30, peak: 30 } }) }),
    )
    assert.equal(legacy.cpuCeiling, 0.7, 'unknown avg10 falls back to peak')
  })
})

describe('probeLocal samples the busy window concurrently with the ps census', () => {
  const deps = (readFile: (p: string) => string, cpuSampleMs: number) => ({
    env: { PATH: '' },
    loadavg: () => [24, 24, 24],
    cpuCount: 8,
    readFile,
    ps: async () => '',
    disk: () => ({}),
    containers: () => ({}),
    cpuSampleMs,
  })

  it('two /proc/stat reads across the window give cpuBusyRatio; cpuSampleMs 0 skips it', async () => {
    let reads = 0
    const readFile = (p: string) => {
      if (p === '/proc/meminfo') return `MemTotal: ${16 * GB} kB\nMemAvailable: ${12 * GB} kB\n`
      if (p === '/proc/stat') return reads++ === 0 ? stat(100, 900) : stat(200, 1800)
      throw Object.assign(new Error('absent'), { code: 'ENOENT' })
    }
    const s = await pool.probeLocal(pool.DEFAULT_POOL[0], deps(readFile, 20))
    assert.equal(s.pressure.cpuBusyRatio, 0.1)
    const h = pool.computeHeadroom({ ...s, interactive: false })
    assert.equal(h.cpuBusyCores, 0.8, 'the measured busy cores are still reported')
    // load1 24 on 8 cores floors the load at min(24, 8) * 0.65 = 5.2 cores: (6.8 - 5.2) / 6.8.
    assert.equal(h.freeCpuRatio, 0.235, JSON.stringify(h))
    reads = 0
    const skipped = await pool.probeLocal(pool.DEFAULT_POOL[0], deps(readFile, 0))
    assert.equal(skipped.pressure.cpuBusyRatio, null)
    assert.equal(pool.computeHeadroom({ ...skipped, interactive: false }).freeCpuRatio, 0)
  })
})

describe('pool-scheduler status --json (real process, ssh PATH shim)', () => {
  it('ships the busy-CPU probe and reports cpuBusyRatio / cpuBusyCores per node', () => {
    const dir = scratch()
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    // argv: -o ConnectTimeout=N -o BatchMode=yes -- <host> <script>; runs the shipped probe on this host.
    // The orphan reaper is pre-stamped fresh below; refuse a reaper-wrapped script so it can never run here.
    writeFileSync(
      join(bin, 'ssh'),
      '#!/bin/sh\ncase "$7" in *KOVO_ORPHAN_KF_REAPER*) exit 97 ;; esac\nexec /bin/sh -c "$7"\n',
    )
    chmodSync(join(bin, 'ssh'), 0o755)
    writeFileSync(join(dir, 'orphan-kf-reap.json'), JSON.stringify({ 'kw-shim': Date.now() }))
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kw-shim', host: 'kw-shim' }]),
    })
    const r = spawnSync(process.execPath, [SCHEDULER, 'status', '--json'], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 15_000,
    })
    assert.equal(r.status, 0, r.stderr)
    const node = JSON.parse(r.stdout).nodes[0]
    assert.equal(node.online, true, r.stdout)
    const ratio = node.pressure.cpuBusyRatio
    if (!existsSync('/proc/stat')) return assert.equal(node.headroom.cpuBusyCores, null)
    assert.ok(typeof ratio === 'number' && ratio >= 0 && ratio <= 1, r.stdout)
    assert.ok(Math.abs(node.headroom.cpuBusyCores - ratio * node.nproc) < 0.01, r.stdout)
  })
})
