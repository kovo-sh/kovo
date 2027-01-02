/**
 * Scheduler PSI wiring (SCHEDULER-ZERO-MAGIC-NUMBERS: a): pool placement reads the fast `avg10` / IO / run-queue
 * pressure (scripts/lib/pool-psi-probe.mts) locally and over the remote probe line, failing open without
 * /proc/pressure; the burst-gate CLI admits merge gates at `gate` priority and honours KOVO_PSI_BURST_GATE=0.
 */
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { describe, it, type TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'

type AnyNode = Record<string, unknown>
const SCRIPTS = resolve(import.meta.dirname, '../scripts')
const pool = await import(pathToFileURL(join(SCRIPTS, 'pool-scheduler.mjs')).href)
const hr = await import(pathToFileURL(join(SCRIPTS, 'lib/pool-headroom.mjs')).href)
const CLI = join(SCRIPTS, 'psi-burst-gate.mts')
const GB = 1024 * 1024

const some = (avg10: number, avg60: number) => ({ avg10, avg60, peak: Math.max(avg10, avg60) })
const headless = (pressure: AnyNode | undefined): AnyNode => ({
  name: 'kw-1',
  host: 'kw-1',
  online: true,
  interactive: false,
  load1: 0,
  load5: 0,
  nproc: 32,
  memTotalKb: 96 * GB,
  memAvailKb: 90 * GB,
  ...(pressure ? { pressure } : {}),
})
const fast = (o: AnyNode = {}): AnyNode => ({
  cpu: null,
  memory: null,
  io: null,
  procsRunning: null,
  procsBlocked: null,
  unreadable: [],
  ...o,
})

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'sched-psi-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('placement headroom reads fast pressure', () => {
  it('an avg10 CPU spike caps headroom before avg60 catches up', () => {
    const calm = pool.computeHeadroom(headless(fast()))
    const spike = pool.computeHeadroom(headless(fast({ cpu: some(80, 5) })))
    assert.deepEqual([calm.psiCpuCeiling, calm.freeCpuRatio, calm.pressureBottleneck], [1, 1, null])
    assert.equal(spike.psiCpuCeiling, 0.2)
    assert.equal(spike.effectiveFreeRatio, 0.2)
    assert.equal(spike.pressureBottleneck, 'cpu')
  })

  it('IO stalls and blocked (D) queues cap the effective ratio; the run queue caps nothing', () => {
    const io = pool.computeHeadroom(headless(fast({ io: some(60, 10) })))
    assert.deepEqual([io.ioCeiling, io.effectiveFreeRatio, io.pressureBottleneck], [0.4, 0.4, 'io'])
    const blocked = pool.computeHeadroom(headless(fast({ procsBlocked: 32 })))
    assert.equal(blocked.effectiveFreeRatio, 0)
    assert.notEqual(
      pool.selectNode([headless(fast({ procsBlocked: 32 }))], 'coding-worker').node,
      'kw-1',
    )
    const runnable = pool.computeHeadroom(headless(fast({ procsRunning: 17 })))
    assert.equal(runnable.freeCpuRatio, 1, 'it counts the tasks on a core too')
  })

  it('fails open without /proc/pressure: unreadable sources are reported, never capping', async () => {
    const s = await pool.probeLocal(pool.DEFAULT_POOL[0], {
      env: { PATH: '' },
      loadavg: () => [0, 0, 0],
      cpuCount: 32,
      readFile: (p: string) => {
        if (p === '/proc/meminfo') return `MemTotal: ${96 * GB} kB\nMemAvailable: ${90 * GB} kB\n`
        throw Object.assign(new Error('absent'), { code: 'ENOENT' })
      },
      ps: async () => '',
      disk: () => ({}),
      containers: () => ({}),
    })
    assert.deepEqual(
      s.pressure.unreadable.map((u: { source: string }) => u.source),
      ['cpu', 'memory', 'io', 'stat'],
    )
    const h = pool.computeHeadroom({ ...s, interactive: false })
    assert.deepEqual(
      [h.psiCpuCeiling, h.psiMemCeiling, h.ioCeiling, h.pressureBottleneck],
      [1, 1, 1, null],
    )
    assert.equal(
      pool.computeHeadroom(headless(undefined)).ioCeiling,
      1,
      'legacy node without pressure',
    )
  })
})

describe('remote probe line carries the fast pressure fields', () => {
  it('parses the 8 fast tokens after bench and keeps codex/bench positions', () => {
    const p = pool.parseRemoteProbe(
      `0.5 0.4 32 96000000 70000000 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 1 2 3 40 0 1 70 5 9 4\n`,
    )
    assert.equal(p.benchmarkProcs, 2)
    assert.equal(p.hasCodex, undefined)
    assert.deepEqual(p.pressure.cpu, some(3, 40))
    assert.deepEqual(
      [p.pressure.io.peak, p.pressure.procsRunning, p.pressure.procsBlocked],
      [70, 9, 4],
    )
    const sampled = pool.parseRemoteProbe(
      `0.5 0.4 32 96000000 70000000 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 1 2 3 40 0 1 70 5 9 4 0.5 0.25\n`,
    )
    assert.deepEqual(
      [sampled.pressure.cpuBusyRatio, sampled.pressure.poolCpuShare, p.pressure.poolCpuShare],
      [0.5, 0.25, null],
      'the trailing kovo.slice CPU share parses; absent on older probe lines',
    )
    const legacy = pool.parseRemoteProbe('0.5 0.4 32 96000000 70000000 1 1 0 0')
    assert.equal('pressure' in legacy, false)
  })

  it('the real probe script emits a parseable line; an empty awk falls back to unknown fields', async t => {
    // `probeRemote` knows which exit code a complete probe has on this system.
    const live = await pool.probeRemote(
      { name: 'n1', host: 'n1' },
      {
        exec: async (_host: string, script: string) => {
          const env = { HOME: scratch(t), PATH: '/usr/bin:/bin' }
          const r = spawnSync('/bin/sh', ['-c', script], { encoding: 'utf8', env })
          return { code: r.status, stdout: r.stdout, error: `exit ${r.status}: ${r.stderr}` }
        },
      },
    )
    assert.ok(live.online && 'pressure' in live, JSON.stringify(live))
    if (existsSync('/proc/stat'))
      assert.ok(Number.isInteger(live.pressure.procsRunning), JSON.stringify(live))

    const shim = join(scratch(t), 'bin')
    mkdirSync(shim)
    writeFileSync(join(shim, 'awk'), '#!/bin/sh\nexit 0\n')
    chmodSync(join(shim, 'awk'), 0o755)
    const script = `${hr.REMOTE_FAST_PSI_PROBE_SH}; echo "x ${hr.REMOTE_FAST_PSI_PROBE_FIELDS} y"`
    const r = spawnSync('/bin/sh', ['-c', script], {
      encoding: 'utf8',
      env: { PATH: `${shim}:/usr/bin:/bin` },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.equal(r.stdout.trim(), `x ${Array(8).fill('-1').join(' ')} y`)
    const unknown = hr.parseRemotePressureFields(r.stdout.trim().split(' ').slice(1, 9))
    assert.deepEqual([unknown.pressure.cpu, unknown.pressure.procsRunning], [null, null])
  })
})

describe('psi-burst-gate CLI priority (real process)', () => {
  /** A live-owner FIFO head waiter (this test process): a `burst` run would queue behind it. */
  function gateWithLiveWaiter(t: TestContext): { gateDir: string; cache: string } {
    const cache = scratch(t)
    const gateDir = join(cache, 'burst-gate')
    mkdirSync(join(gateDir, 'waiters'), { recursive: true })
    writeFileSync(join(gateDir, 'waiters', `000000000000001-${process.pid}-x-aa.json`), '{}')
    return { gateDir, cache }
  }
  async function run(
    t: TestContext,
    env: Record<string, string>,
    args: string[],
  ): Promise<{ code: number | null; err: string }> {
    const cmd = [CLI, ...args, '--', process.execPath, '-e', 'process.exit(5)']
    const { child } = spawnDisposable(t, process.execPath, cmd, {
      env: { ...process.env, ...env },
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let err = ''
    child.stderr?.on('data', (d: Buffer) => (err += d.toString()))
    const [code] = (await once(child, 'exit')) as [number | null]
    return { code, err }
  }

  it('--priority gate is admitted at once past queued workers and logs gate_priority', async t => {
    const { gateDir, cache } = gateWithLiveWaiter(t)
    const started = Date.now()
    const r = await run(t, { KOVO_CACHE_DIR: cache, KOVO_PSI_BURST_GATE: '1' }, [
      '--label',
      'tsc',
      '--priority',
      'gate',
    ])
    assert.equal(r.code, 5, r.err)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'gate-priority-admit',
      ms: Date.now() - started,
      budgetMs: 4_000,
    })
    assert.match(r.err, /admitted label=tsc reason=gate_priority waited_ms=0/)
    assert.deepEqual(readdirSync(join(gateDir, 'bursts')), [])
    assert.equal(readdirSync(join(gateDir, 'waiters')).length, 1, 'the worker ticket is untouched')
  })

  it('KOVO_PSI_BURST_GATE=0 runs ungated with no gate files', async t => {
    const { gateDir, cache } = gateWithLiveWaiter(t)
    const r = await run(t, { KOVO_CACHE_DIR: cache, KOVO_PSI_BURST_GATE: '0' }, [
      '--label',
      'fast-tests',
    ])
    assert.equal(r.code, 5, r.err)
    assert.equal(existsSync(join(gateDir, 'bursts')), false)
    const bad = await run(t, { KOVO_CACHE_DIR: cache }, ['--priority', 'off'])
    assert.equal(bad.code, 2, 'off is env-only, never a CLI priority')
  })
})
