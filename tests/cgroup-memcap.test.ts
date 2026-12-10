/**
 * Cgroup-aware gate memory sizing (scripts/lib/cgroup-memcap.mts) + the 56 GiB high-RAM worker threshold
 * (scripts/lib/worker-memcap.mjs). CLI cases spawn the real script; no test allocates memory or reads a
 * host-dependent value into an exact assertion.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { totalmem } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  computeCgroupGateBudgets,
  resolveCgroupMemoryMax,
  tightestMemoryMax,
  unifiedCgroupPath,
} from '../scripts/lib/cgroup-memcap.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(REPO_ROOT, 'scripts', 'lib', 'cgroup-memcap.mts')
const G = 1024 ** 3
const TWELVE_GIB = 12 * G

interface WorkerMemcapModule {
  HIGH_RAM_HOST_BYTES: number
  resolveDefaultWorkerMemMax(totalMemBytes: number | undefined): string
}
const wm = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'worker-memcap.mjs')).href
)) as WorkerMemcapModule

function runCli(args: string[], override: string | undefined) {
  const env: NodeJS.ProcessEnv = { ...process.env }
  delete env.KOVO_CGROUP_MEMORY_MAX_BYTES
  if (override !== undefined) env.KOVO_CGROUP_MEMORY_MAX_BYTES = override
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8', env, timeout: 10_000 })
}

describe('cgroup-memcap CLI (real process)', () => {
  it('12 GiB cgroup -> tscHeapMb <= 4915 and fastTestJobs <= 3 on any host', () => {
    const r = runCli(['--json'], String(TWELVE_GIB))
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.source, 'env')
    assert.equal(out.effectiveBytes, Math.min(TWELVE_GIB, totalmem()))
    assert.ok(out.tscHeapMb <= 4915 && out.tscHeapMb >= 2048, `tscHeapMb=${out.tscHeapMb}`)
    assert.ok(out.fastTestJobs <= 3 && out.fastTestJobs >= 1, `fastTestJobs=${out.fastTestJobs}`)
  })

  it('--shell prints the one-line assignment worker-gate.sh evals', () => {
    const r = runCli(['--shell'], String(TWELVE_GIB))
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /^TSC_HEAP_MB=\d+ FAST_TEST_JOBS=\d+\n$/)
  })

  it('KOVO_CGROUP_MEMORY_MAX_BYTES=max falls back to host RAM', () => {
    const r = runCli(['--json'], 'max')
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.source, 'env:max')
    assert.equal(out.cgroupMaxBytes, null)
    assert.equal(out.effectiveBytes, totalmem())
  })

  it('invalid override and bad argv fail closed with exit 2', () => {
    const bad = runCli(['--json'], '12G-ish')
    assert.equal(bad.status, 2)
    assert.match(bad.stderr, /invalid memory\.max value/)
    assert.equal(bad.stdout, '')
    assert.equal(runCli([], String(TWELVE_GIB)).status, 2)
  })
})

describe('cgroup-memcap pure sizing', () => {
  it('12 GiB cgroup on a 91 GiB host -> 4915 MB heap, 3 jobs', () => {
    assert.deepEqual(
      computeCgroupGateBudgets({
        hostTotalBytes: 91 * G,
        cgroupMaxBytes: TWELVE_GIB,
        cpuCount: 32,
      }),
      {
        effectiveBytes: TWELVE_GIB,
        tscHeapMb: 4915,
        fastTestJobs: 3,
      },
    )
  })

  it('heap clamps to [2048, 8192] MB, jobs bounded by cpu and floored at 1', () => {
    const big = computeCgroupGateBudgets({
      hostTotalBytes: 91 * G,
      cgroupMaxBytes: null,
      cpuCount: 8,
    })
    assert.equal(big.tscHeapMb, 8192)
    assert.equal(big.fastTestJobs, 8)
    const tiny = computeCgroupGateBudgets({
      hostTotalBytes: 16 * G,
      cgroupMaxBytes: 3 * G,
      cpuCount: 16,
    })
    assert.equal(tiny.tscHeapMb, 2048)
    assert.equal(tiny.fastTestJobs, 1)
  })

  it('tightest memory.max wins across ancestors; missing files and "max" levels are skipped', () => {
    const files: Record<string, string> = {
      '/cg/a/memory.max': 'max',
      '/cg/a/b/memory.max': String(48 * G),
      '/cg/a/b/c/memory.max': String(TWELVE_GIB),
    }
    const read = (p: string) => {
      if (p in files) return files[p]
      throw Object.assign(new Error('nope'), { code: 'ENOENT' })
    }
    assert.equal(tightestMemoryMax('/a/b/c/d', read, '/cg'), TWELVE_GIB)
    assert.equal(tightestMemoryMax('/a', read, '/cg'), null)
    assert.equal(unifiedCgroupPath('12:cpu:/x\n0::/a/b/c/d\n'), '/a/b/c/d')
    assert.equal(unifiedCgroupPath('12:cpu:/x\n'), null)
    const limit = resolveCgroupMemoryMax({
      env: {},
      cgroupRoot: '/cg',
      procCgroupPath: '/proc-cg',
      readText: p => (p === '/proc-cg' ? '0::/a/b/c/d\n' : read(p)),
    })
    assert.deepEqual(limit, { cgroupMaxBytes: TWELVE_GIB, source: 'cgroup', detail: '/a/b/c/d' })
  })

  it('corrupt memory.max throws instead of reading as unlimited', () => {
    assert.throws(
      () => tightestMemoryMax('/a', () => 'garbage', '/cg'),
      /invalid memory\.max value/,
    )
  })
})

describe('worker-memcap high-RAM threshold', () => {
  it('60 GiB host resolves to 18G (>= 56 GiB), below stays 12G', () => {
    assert.equal(wm.HIGH_RAM_HOST_BYTES, 56 * G)
    assert.equal(wm.resolveDefaultWorkerMemMax(60 * G), '18G')
    assert.equal(wm.resolveDefaultWorkerMemMax(56 * G), '18G')
    assert.equal(wm.resolveDefaultWorkerMemMax(56 * G - 1), '12G')
    assert.equal(wm.resolveDefaultWorkerMemMax(undefined), '12G')
    assert.equal(wm.resolveDefaultWorkerMemMax(Number.NaN), '12G')
  })
})
