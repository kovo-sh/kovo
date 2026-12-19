/**
 * Fast pressure telemetry (scripts/lib/pool-psi-probe.mts): `avg10` + `avg60` PSI peaks and the `/proc/stat`
 * run / IO-blocked queues become headroom ceilings so the pool scheduler reacts to CPU stalls and Btrfs IO lock
 * storms in <10s. The remote snippet runs in a REAL `sh` + `awk` process against a fixture proc root.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const url = (...p: string[]) => pathToFileURL(join(REPO_ROOT, 'scripts', ...p)).href
const probe = await import(url('lib', 'pool-psi-probe.mts'))
const headroom = await import(url('lib', 'pool-headroom.mjs'))

const psi = (avg10: number, avg60: number) =>
  `some avg10=${avg10.toFixed(2)} avg60=${avg60.toFixed(2)} avg300=0.00 total=1\n` +
  `full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n`
const stat = (running: number, blocked: number) =>
  `cpu  1 2 3 4 5 6 7 0 0 0\nctxt 9\nprocs_running ${running}\nprocs_blocked ${blocked}\n`

const tmpRoots: string[] = []
after(() => tmpRoots.forEach(d => rmSync(d, { recursive: true, force: true })))

function procRoot(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'pool-psi-probe-'))
  tmpRoots.push(root)
  mkdirSync(join(root, 'pressure'))
  for (const [rel, text] of Object.entries(files)) writeFileSync(join(root, rel), text)
  return root
}

function runSnippet(root: string): string {
  const r = spawnSync('sh', ['-c', probe.buildRemoteFastPsiProbeSnippet({ procRoot: root })], {
    encoding: 'utf8',
    timeout: 4000,
  })
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

describe('pool-psi-probe parsers', () => {
  it('parsePsiSomeMax reads avg10 + avg60 of the some line; peak is the max', () => {
    assert.deepEqual(probe.parsePsiSomeMax(psi(82, 15)), { avg10: 82, avg60: 15, peak: 82 })
    assert.deepEqual(probe.parsePsiSomeMax(psi(3, 40)), { avg10: 3, avg60: 40, peak: 40 })
    assert.equal(probe.parsePsiSomeMax(''), null)
    assert.equal(probe.parsePsiSomeMax(undefined), null)
    assert.equal(probe.parsePsiSomeMax('full avg10=5.00 avg60=5.00'), null)
  })

  it('pool-headroom re-exports the same MEM_PSI_WEIGHT', () => {
    assert.equal(probe.MEM_PSI_WEIGHT, headroom.MEM_PSI_WEIGHT)
  })

  it('parseProcStatQueues reads procs_running / procs_blocked', () => {
    assert.deepEqual(probe.parseProcStatQueues(stat(5, 773)), {
      procsRunning: 5,
      procsBlocked: 773,
    })
    assert.equal(probe.parseProcStatQueues('cpu 1 2 3\n'), null)
  })
})

describe('computeFastPressureCeiling', () => {
  it('(a) avg10=82, avg60=15 uses the fast peak 82', () => {
    const p = probe.readFastNodePressure({
      readFile: (path: string) =>
        path === '/proc/stat' ? stat(1, 0) : path.endsWith('cpu') ? psi(82, 15) : psi(0, 0),
    })
    assert.equal(p.cpu.peak, 82)
    const c = probe.computeFastPressureCeiling({
      cpuPeak: p.cpu.peak,
      memPeak: p.memory.peak,
      ioPeak: p.io.peak,
      procsRunning: p.procsRunning,
      procsBlocked: p.procsBlocked,
      cores: 32,
    })
    assert.equal(c.cpuCeiling, 0.18)
    assert.equal(c.effectiveCeiling, 0.18)
    assert.equal(c.bottleneck, 'cpu')
  })

  it('(b) Btrfs IO storm (procsBlocked=773, high io10) drops ioCeiling while CPU is 37% idle', () => {
    const c = probe.computeFastPressureCeiling({
      cpuPeak: 4,
      memPeak: 0,
      ioPeak: 91,
      procsRunning: 21, // 20 other runnable threads on 32 cores: 37.5% idle
      procsBlocked: 773,
      cores: 32,
    })
    assert.equal(c.cpuCeiling, 0.375)
    assert.equal(c.ioCeiling, 0)
    assert.equal(c.effectiveCeiling, 0)
    assert.equal(c.bottleneck, 'io')
    // The D-state queue alone (no IO PSI on this kernel) still caps: 16 blocked on 32 cores.
    const queueOnly = probe.computeFastPressureCeiling({
      cpuPeak: null,
      memPeak: null,
      ioPeak: null,
      procsRunning: null,
      procsBlocked: 16,
      cores: 32,
    })
    assert.equal(queueOnly.ioCeiling, 0.5)
    assert.equal(queueOnly.bottleneck, 'io')
  })

  it('(c) a healthy idle node (0% PSI, only the probe runnable) gets the 1.0 ceiling', () => {
    const c = probe.computeFastPressureCeiling({
      cpuPeak: 0,
      memPeak: 0,
      ioPeak: 0,
      procsRunning: 1,
      procsBlocked: 0,
      cores: 16,
    })
    assert.deepEqual(c, {
      cpuCeiling: 1,
      memCeiling: 1,
      ioCeiling: 1,
      effectiveCeiling: 1,
      bottleneck: null,
    })
  })

  it('memory stalls are weighted like pool-headroom (1 - 4 * mem%)', () => {
    const c = probe.computeFastPressureCeiling({
      cpuPeak: 0,
      memPeak: 10,
      ioPeak: 0,
      procsRunning: 1,
      procsBlocked: 0,
      cores: 8,
    })
    assert.equal(c.memCeiling, 0.6)
    assert.equal(c.bottleneck, 'memory')
  })

  it('(d) missing / unreadable /proc files fail open (1.0) and are reported', () => {
    const p = probe.readFastNodePressure({
      readFile: (path: string) => {
        throw Object.assign(new Error(`ENOENT: ${path}`), { code: 'ENOENT' })
      },
    })
    assert.equal(p.cpu, null)
    assert.equal(p.memory, null)
    assert.equal(p.io, null)
    assert.equal(p.procsRunning, null)
    assert.equal(p.procsBlocked, null)
    assert.equal(p.cpuBusyRatio, null)
    assert.deepEqual(
      p.unreadable.map((u: { source: string; error: string }) => `${u.source}:${u.error}`),
      ['cpu:ENOENT', 'memory:ENOENT', 'io:ENOENT', 'stat:ENOENT'],
    )
    const c = probe.computeFastPressureCeiling({
      cpuPeak: p.cpu?.peak,
      memPeak: p.memory?.peak,
      ioPeak: p.io?.peak,
      procsRunning: p.procsRunning,
      procsBlocked: p.procsBlocked,
      cores: null,
    })
    assert.equal(c.effectiveCeiling, 1)
    assert.equal(c.bottleneck, null)
  })
})

describe('buildRemoteFastPsiProbeSnippet (real sh + awk process)', () => {
  it('prints cpu10 cpu60 mem10 mem60 io10 io60 procsR procsD cpuBusy from a Btrfs-storm proc root', () => {
    const root = procRoot({
      'pressure/cpu': psi(82, 15),
      'pressure/memory': psi(1.5, 0.5),
      'pressure/io': psi(91, 30),
      stat: stat(21, 773),
    })
    const line = runSnippet(root)
    // A static fixture's `cpu ` counters do not advance across the sample window: cpuBusy is unknown (-1).
    assert.equal(line, '82.00 15.00 1.50 0.50 91.00 30.00 21 773 -1\n')
    const p = probe.parseRemoteFastPsiLine(line)
    assert.deepEqual(p.cpu, { avg10: 82, avg60: 15, peak: 82 })
    assert.deepEqual(p.io, { avg10: 91, avg60: 30, peak: 91 })
    assert.equal(p.procsBlocked, 773)
    assert.equal(p.cpuBusyRatio, null)
    assert.equal(probe.REMOTE_FAST_PSI_FIELDS.length, line.trim().split(' ').length)
  })

  it('an unreadable proc root prints -1 for every field and parses fail-open', () => {
    const root = procRoot({})
    const line = runSnippet(root)
    assert.equal(line, '-1 -1 -1 -1 -1 -1 -1 -1 -1\n')
    const p = probe.parseRemoteFastPsiLine(line)
    assert.deepEqual(
      [p.cpu, p.memory, p.io, p.procsRunning, p.procsBlocked, p.cpuBusyRatio],
      [null, null, null, null, null, null],
    )
  })

  it('rejects a shell-unsafe procRoot', () => {
    assert.throws(
      () => probe.buildRemoteFastPsiProbeSnippet({ procRoot: "/x'; rm -rf /" }),
      /unsafe procRoot/,
    )
  })
})
