/**
 * cgroup-memcap — cgroup-aware gate memory sizing for `scripts/worker-gate.sh`. A 12G worker scope on a big
 * host made `--preflight` size an 8 GB tsc heap from `/proc/meminfo` and die with exit 137; budgets here use
 * min(host RAM, tightest cgroup v2 `memory.max` on this process's cgroup path, ancestors included).
 * Limit source: `KOVO_CGROUP_MEMORY_MAX_BYTES` (bytes | `max`; anything else = usage error, exit 2) >
 * `/proc/self/cgroup` -> `/sys/fs/cgroup/<path>/memory.max` > none (host `os.totalmem()` alone).
 *
 *   node scripts/lib/cgroup-memcap.mts --json    # {"effectiveBytes":..,"tscHeapMb":..,"fastTestJobs":..,...}
 *   node scripts/lib/cgroup-memcap.mts --shell   # TSC_HEAP_MB=4915 FAST_TEST_JOBS=3
 */
import { readFileSync, realpathSync } from 'node:fs'
import { availableParallelism, totalmem } from 'node:os'
import { posix, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const CGROUP_MEMORY_MAX_ENV = 'KOVO_CGROUP_MEMORY_MAX_BYTES'
export const CGROUP_V2_ROOT = '/sys/fs/cgroup'
export const PROC_SELF_CGROUP = '/proc/self/cgroup'
/** Fraction of the effective memory given to the gate `tsc` heap, and its clamp (MB). */
export const TSC_HEAP_FRACTION = 0.4
export const TSC_HEAP_MIN_MB = 2048
export const TSC_HEAP_MAX_MB = 8192
/** Memory reserved per parallel fast-test job after the tsc heap is carved out. */
export const BYTES_PER_TEST_JOB = 2 * 1024 ** 3

const MB = 1024 * 1024

export interface GateBudgets {
  effectiveBytes: number
  tscHeapMb: number
  fastTestJobs: number
}

export type CgroupLimitSource =
  | 'env'
  | 'env:max'
  | 'cgroup'
  | 'cgroup:unlimited'
  | 'cgroup:unavailable'

export interface CgroupLimit {
  cgroupMaxBytes: number | null
  source: CgroupLimitSource
  /** cgroup path, or the missing file when the cgroup is unavailable. */
  detail: string | null
}

export class CgroupMemcapUsageError extends Error {}

/** Pure sizing: effective = min(host, cgroup); tsc heap = 40% clamped [2048, 8192] MB; jobs = 2 GiB each after heap. */
export function computeCgroupGateBudgets({
  hostTotalBytes,
  cgroupMaxBytes,
  cpuCount,
}: {
  hostTotalBytes: number
  cgroupMaxBytes: number | null
  cpuCount: number
}): GateBudgets {
  const effectiveBytes = Math.min(hostTotalBytes, cgroupMaxBytes ?? Infinity)
  const tscHeapMb = Math.min(
    TSC_HEAP_MAX_MB,
    Math.max(TSC_HEAP_MIN_MB, Math.floor((effectiveBytes / MB) * TSC_HEAP_FRACTION)),
  )
  const jobsByMemory = Math.floor((effectiveBytes - tscHeapMb * MB) / BYTES_PER_TEST_JOB)
  const fastTestJobs = Math.max(1, Math.min(cpuCount, jobsByMemory))
  return { effectiveBytes, tscHeapMb, fastTestJobs }
}

/** `memory.max` text -> bytes; `max` -> null. Throws on anything else (a corrupt cgroup file is not "unlimited"). */
export function parseMemoryMax(text: string, origin: string): number | null {
  const v = text.trim()
  if (v === 'max') return null
  if (/^\d+$/.test(v) && Number(v) > 0) return Number(v)
  throw new CgroupMemcapUsageError(
    `${origin}: invalid memory.max value ${JSON.stringify(v.slice(0, 64))} (expected bytes or "max")`,
  )
}

/** The cgroup v2 unified path (`0::<path>`) from `/proc/self/cgroup` text; null when the process is v1-only. */
export function unifiedCgroupPath(procCgroup: string): string | null {
  for (const line of procCgroup.split('\n')) {
    if (line.startsWith('0::')) return line.slice(3).trim() || '/'
  }
  return null
}

type ReadText = (path: string) => string

function isMissing(err: unknown): boolean {
  const code = (err as NodeJS.ErrnoException | null)?.code
  return code === 'ENOENT' || code === 'ENOTDIR'
}

/** Tightest `memory.max` from `cgroupPath` up to the root (the root itself has no memory.max). */
export function tightestMemoryMax(
  cgroupPath: string,
  readText: ReadText,
  cgroupRoot = CGROUP_V2_ROOT,
): number | null {
  let tightest: number | null = null
  let dir = posix.normalize(cgroupPath)
  while (dir !== '/' && dir !== '.') {
    const file = posix.join(cgroupRoot, dir, 'memory.max')
    let text: string | null = null
    try {
      text = readText(file)
    } catch (err) {
      if (!isMissing(err)) throw err
    }
    if (text !== null) {
      const bytes = parseMemoryMax(text, file)
      if (bytes !== null) tightest = tightest === null ? bytes : Math.min(tightest, bytes)
    }
    dir = posix.dirname(dir)
  }
  return tightest
}

/** Resolve the effective cgroup memory limit (env override > cgroup v2 hierarchy > none). */
export function resolveCgroupMemoryMax({
  env = process.env,
  readText = p => readFileSync(p, 'utf8'),
  cgroupRoot = CGROUP_V2_ROOT,
  procCgroupPath = PROC_SELF_CGROUP,
}: {
  env?: NodeJS.ProcessEnv
  readText?: ReadText
  cgroupRoot?: string
  procCgroupPath?: string
} = {}): CgroupLimit {
  const override = env[CGROUP_MEMORY_MAX_ENV]?.trim()
  if (override) {
    const bytes = parseMemoryMax(override, CGROUP_MEMORY_MAX_ENV)
    return bytes === null
      ? { cgroupMaxBytes: null, source: 'env:max', detail: null }
      : { cgroupMaxBytes: bytes, source: 'env', detail: null }
  }
  let procText: string
  try {
    procText = readText(procCgroupPath)
  } catch (err) {
    if (!isMissing(err)) throw err
    return { cgroupMaxBytes: null, source: 'cgroup:unavailable', detail: procCgroupPath }
  }
  const path = unifiedCgroupPath(procText)
  if (path === null)
    return { cgroupMaxBytes: null, source: 'cgroup:unavailable', detail: 'no cgroup v2 entry' }
  const max = tightestMemoryMax(path, readText, cgroupRoot)
  return { cgroupMaxBytes: max, source: max === null ? 'cgroup:unlimited' : 'cgroup', detail: path }
}

export interface GateBudgetReport extends GateBudgets, CgroupLimit {
  hostTotalBytes: number
  cpuCount: number
}

/** Live host + cgroup budgets for the current process. */
export function resolveGateBudgets(env: NodeJS.ProcessEnv = process.env): GateBudgetReport {
  const limit = resolveCgroupMemoryMax({ env })
  const hostTotalBytes = totalmem()
  const cpuCount = availableParallelism()
  return {
    ...computeCgroupGateBudgets({ hostTotalBytes, cgroupMaxBytes: limit.cgroupMaxBytes, cpuCount }),
    ...limit,
    hostTotalBytes,
    cpuCount,
  }
}

const USAGE = 'usage: node scripts/lib/cgroup-memcap.mts --json | --shell'

function main(argv: string[]): number {
  const mode = argv[0]
  if (argv.length !== 1 || (mode !== '--json' && mode !== '--shell')) {
    process.stderr.write(`${USAGE}\n`)
    return 2
  }
  const report = resolveGateBudgets()
  process.stdout.write(
    mode === '--json'
      ? `${JSON.stringify(report)}\n`
      : `TSC_HEAP_MB=${report.tscHeapMb} FAST_TEST_JOBS=${report.fastTestJobs}\n`,
  )
  return 0
}

const entry = process.argv[1]
if (entry && realpathSync(resolve(entry)) === realpathSync(fileURLToPath(import.meta.url))) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`cgroup-memcap: ${err instanceof Error ? err.message : String(err)}\n`)
    process.exitCode = err instanceof CgroupMemcapUsageError ? 2 : 1
  }
}
