#!/usr/bin/env node
/**
 * measure-test-isolation — `$0` timing spike decomposing isolated fast-test wall time into Node boot vs ESM
 * import/harness vs test body, against the same files run file-scoped in the warm forked-process pool
 * (c89 W0-S7/W1-S5, `scripts/lib/fast-test-worker-pool.mts`).
 *
 *   node scripts/measure-test-isolation.mts [--json] [--workers N] [--file-timeout-ms MS] <test files...>
 *
 * Per file:
 *   - isolated: one `node --test` process (hermetic flags); `bodyMs` = summed top-level test durations,
 *     `bootMs` = median bare `node -e ''` start (measured once), `importMs` = wall - boot - body (ESM import + harness).
 *   - warm: the file's wall and body time inside a warm runner process (`importMs` = warm wall - warm body).
 * Exit 1 when the warm pool report is not ok (a failing file, or a red `fast_tests.warm_fallbacks` file).
 */
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { parseArgs } from 'node:util'
import {
  FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
  type FastTestFileOutcome,
  type FastTestPoolTelemetry,
  type IsolatedFastTestResult,
  runFastTestWorkerPool,
  spawnIsolatedFastTest,
} from './lib/fast-test-worker-pool.mts'
import './lib/script-beacon.mts' // [stale-watch]

const BOOT_SAMPLES = 3
const DEFAULT_FILE_TIMEOUT_MS = 60_000

interface FileTiming {
  file: string
  isolated:
    | { wallMs: number; bootMs: number; importMs: number; bodyMs: number }
    | { inconclusive: string; detail: string; timeoutMs: number }
  warm:
    | { kind: FastTestFileOutcome['kind']; wallMs: number; importMs: number; bodyMs: number }
    | { kind: FastTestFileOutcome['kind']; lost: string }
}

interface IsolationTimingReport {
  bootMs: number
  files: FileTiming[]
  totals: {
    isolatedWallMs: number
    bootMs: number
    importMs: number
    bodyMs: number
    warmWallMs: number
  }
  telemetry: FastTestPoolTelemetry
  ok: boolean
}

function measureBootMs(): number {
  const samples: number[] = []
  for (let i = 0; i < BOOT_SAMPLES; i += 1) {
    const t0 = performance.now()
    const r = spawnSync(process.execPath, ['-e', ''], { stdio: 'ignore' })
    if (r.status !== 0)
      throw new Error(`measure-test-isolation: bare node boot exited ${r.status ?? r.signal}`)
    samples.push(performance.now() - t0)
  }
  return Math.round(samples.sort((a, b) => a - b)[Math.floor(samples.length / 2)])
}

function isolatedTiming(
  r: IsolatedFastTestResult,
  bootMs: number,
  timeoutMs: number,
): FileTiming['isolated'] {
  if (r.kind === 'inconclusive') return { inconclusive: r.fault, detail: r.detail, timeoutMs }
  return {
    wallMs: r.wallMs,
    bootMs,
    importMs: Math.max(0, r.wallMs - bootMs - r.bodyMs),
    bodyMs: r.bodyMs,
  }
}

function warmTiming(o: FastTestFileOutcome): FileTiming['warm'] {
  if (o.kind === 'isolation_required')
    return {
      kind: o.kind,
      lost: `isolation required: ${o.violations.map(v => v.operation).join(', ')}`,
    }
  const { warm } = o
  if (warm.kind === 'worker_lost') return { kind: o.kind, lost: `${warm.reason}: ${warm.detail}` }
  return {
    kind: o.kind,
    wallMs: warm.wallMs,
    importMs: Math.max(0, warm.wallMs - warm.bodyMs),
    bodyMs: warm.bodyMs,
  }
}

async function measureTestIsolation(
  files: readonly string[],
  workers: number,
  fileTimeoutMs: number,
): Promise<IsolationTimingReport> {
  const bootMs = measureBootMs()
  const isolated = new Map<string, IsolatedFastTestResult>()
  for (const f of files) isolated.set(f, await spawnIsolatedFastTest(f, fileTimeoutMs))
  const pool = await runFastTestWorkerPool({
    files,
    workers,
    heapRecycleBytes: FAST_TEST_WORKER_HEAP_RECYCLE_BYTES,
    // The operator's wall budget is the only limit that can end a measured file.
    limits: { stuckMs: fileTimeoutMs, wallMs: fileTimeoutMs },
    isolate: f => spawnIsolatedFastTest(f, fileTimeoutMs),
  })
  const timings = pool.outcomes.map(o => {
    const iso = isolated.get(o.file)
    if (!iso) throw new Error(`measure-test-isolation: no isolated run for ${o.file}`)
    return {
      file: o.file,
      isolated: isolatedTiming(iso, bootMs, fileTimeoutMs),
      warm: warmTiming(o),
    }
  })
  const sum = (pick: (t: FileTiming) => number) => timings.reduce((n, t) => n + pick(t), 0)
  const iso = (k: 'wallMs' | 'bootMs' | 'importMs' | 'bodyMs') => (t: FileTiming) =>
    'wallMs' in t.isolated ? t.isolated[k] : 0
  const totals = {
    isolatedWallMs: sum(iso('wallMs')),
    bootMs: sum(iso('bootMs')),
    importMs: sum(iso('importMs')),
    bodyMs: sum(iso('bodyMs')),
    warmWallMs: sum(t => ('wallMs' in t.warm ? t.warm.wallMs : 0)),
  }
  return { bootMs, files: timings, totals, telemetry: pool.telemetry, ok: pool.ok }
}

function printHuman(r: IsolationTimingReport): void {
  const pct = (n: number) =>
    r.totals.isolatedWallMs > 0 ? `${Math.round((100 * n) / r.totals.isolatedWallMs)}%` : 'n/a'
  console.log(`measure-test-isolation: ${r.files.length} file(s), bare node boot ${r.bootMs}ms`)
  for (const t of r.files) {
    const iso =
      'wallMs' in t.isolated
        ? `isolated ${t.isolated.wallMs}ms (import ${t.isolated.importMs}ms, body ${t.isolated.bodyMs}ms)`
        : `isolated INCONCLUSIVE (${t.isolated.inconclusive}: ${t.isolated.detail})`
    const warm =
      'wallMs' in t.warm
        ? `warm ${t.warm.wallMs}ms (import ${t.warm.importMs}ms, body ${t.warm.bodyMs}ms)`
        : `warm ${t.warm.lost}`
    console.log(`  [${t.warm.kind}] ${t.file}: ${iso}; ${warm}`)
  }
  const { totals } = r
  console.log(
    `isolated total ${totals.isolatedWallMs}ms = boot ${totals.bootMs}ms (${pct(totals.bootMs)}) + import ${totals.importMs}ms ` +
      `(${pct(totals.importMs)}) + body ${totals.bodyMs}ms (${pct(totals.bodyMs)}); warm total ${totals.warmWallMs}ms`,
  )
  console.log(`telemetry ${JSON.stringify(r.telemetry)}`)
}

async function main(argv: string[]): Promise<number> {
  const { values, positionals } = parseArgs({
    args: argv,
    allowPositionals: true,
    options: {
      json: { type: 'boolean' },
      workers: { type: 'string' },
      'file-timeout-ms': { type: 'string' },
    },
  })
  if (positionals.length === 0) {
    console.error(
      'usage: node scripts/measure-test-isolation.mts [--json] [--workers N] [--file-timeout-ms MS] <test files...>',
    )
    return 2
  }
  const workers = Number(values.workers ?? 1)
  const fileTimeoutMs = Number(values['file-timeout-ms'] ?? DEFAULT_FILE_TIMEOUT_MS)
  if (!Number.isInteger(workers) || workers < 1)
    throw new Error(`measure-test-isolation: invalid --workers ${values.workers}`)
  if (!Number.isFinite(fileTimeoutMs) || fileTimeoutMs <= 0)
    throw new Error(
      `measure-test-isolation: invalid --file-timeout-ms ${values['file-timeout-ms']}`,
    )
  const report = await measureTestIsolation(
    positionals.map(f => resolve(f)),
    workers,
    fileTimeoutMs,
  )
  if (values.json) console.log(JSON.stringify(report, null, 2))
  else printHuman(report)
  return report.ok ? 0 : 1
}

if (import.meta.main) process.exitCode = await main(process.argv.slice(2))
