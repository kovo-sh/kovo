#!/usr/bin/env node
/**
 * R3-01 (`plans/claude_quality_3.md` §1) — Monotone `tsc --noEmit --extendedDiagnostics`
 * memory & wall-time budget ratchet.
 *
 * Parses `Memory used: <N>K` and `Total time: <N>s` from `tsc --noEmit --extendedDiagnostics`
 * (either by running `tsc` directly with `--max-old-space-size=6144` or from `--from-file <path>`)
 * and enforces generous monotone ceilings so CI heap OOM never sneaks back silently.
 *
 * The memory ceiling keys on program growth, not checker parallelism: the native (TS >= 7) compiler's memory grows
 * with `--checkers`, so every native verdict names the checker count of the run it judges ({@link TscCheckerRun}).
 *
 * Usage:
 *   node scripts/check-tsc-budget.ts [--from-file <path>] [--checkers <n>] [--root <dir>] [--json]
 *   `--checkers` is required when <root>'s installed TypeScript is native (>= 7) and refused for TS 5/6.
 */
import { spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export interface TscDiagnostics {
  files: number | null
  linesOfTypeScript: number | null
  instantiations: number | null
  memoryUsedKb: number | null
  programTimeSec: number | null
  bindTimeSec: number | null
  checkTimeSec: number | null
  totalTimeSec: number | null
}

export interface TscBudgetLimits {
  baselineMemoryUsedKb: number
  /** Memory ceiling at or below {@link TscBudgetLimits.referenceCheckers} (and for legacy TS 5/6 runs). */
  maxMemoryUsedKb: number
  /** Native checker count {@link TscBudgetLimits.maxMemoryUsedKb} is calibrated at. */
  referenceCheckers: number
  /** Measured memory each native checker above {@link TscBudgetLimits.referenceCheckers} adds to the ceiling. */
  memoryPerCheckerKb: number
  baselineTotalTimeSec: number
  maxTotalTimeSec: number
}

/**
 * The compiler run a verdict judges. Native (TS >= 7) memory scales with `--checkers`, so a native run must name its
 * checker count; legacy (TS 5/6) runs are single-threaded and keep the absolute ceiling.
 */
export type TscCheckerRun = { kind: 'native'; checkers: number } | { kind: 'legacy' }

export interface TscBudgetResult {
  ok: boolean
  diagnostics: TscDiagnostics
  limits: TscBudgetLimits
  run: TscCheckerRun
  /** The memory ceiling for {@link TscBudgetResult.run}; null when the run's checker count is invalid. */
  memoryCeilingKb: number | null
  violations: string[]
}

/**
 * Monotone baseline & ceilings recorded at R3-01 landing (~2.49 GB RSS / ~24s local check).
 * Ceilings leave headroom for GitHub Actions runner jitter while failing well below the 6144 MB heap cap.
 *
 * Per-checker allowance, measured 2026-12-24 (UTC) on main b389ba2c75 (32-core pool node, cold
 * `tsc --noEmit --extendedDiagnostics`, no buildinfo, TS 7.1.1-rc, median of 3); wall time stayed flat (2.1-4.1 s):
 *
 * | --checkers | Memory used |
 * |-----------:|------------:|
 * |          4 |  3,179,772K |
 * |          8 |  3,583,711K |
 * |         16 |  4,136,818K |
 * |         24 |  4,691,320K |
 * |         32 |  5,117,641K |
 *
 * The 4 -> 32 slope is ~69,200K per checker, so the 4,900,000K ceiling holds at 16 checkers (~18% headroom over
 * the 16-checker reading) and grows 69,000K per checker above that (32 checkers: 6,004,000K, ~17% headroom).
 * Below 16 checkers the ceiling never drops under 4,900,000K. Program growth at a fixed checker count still fails.
 */
export const TSC_BUDGET_BASELINE: Readonly<TscBudgetLimits> = Object.freeze({
  baselineMemoryUsedKb: 2_500_000,
  maxMemoryUsedKb: 4_900_000,
  referenceCheckers: 16,
  memoryPerCheckerKb: 69_000,
  baselineTotalTimeSec: 25,
  maxTotalTimeSec: 120,
})

function matchInt(text: string, re: RegExp): number | null {
  const m = re.exec(text)
  if (!m?.[1]) return null
  // Native TS 7 may group digits (`1,992,368K`); TS 5/6 never does.
  const n = Number.parseInt(m[1].replaceAll(',', ''), 10)
  return Number.isFinite(n) ? n : null
}

function matchFloat(text: string, re: RegExp): number | null {
  const m = re.exec(text)
  if (!m?.[1]) return null
  const n = Number.parseFloat(m[1])
  return Number.isFinite(n) ? n : null
}

/** Parse key metrics from `tsc --noEmit --extendedDiagnostics` (or `--diagnostics`, as the gate runs it) output. */
export function parseTscDiagnostics(output: string): TscDiagnostics {
  return {
    files: matchInt(output, /^\s*Files:\s*([\d,]+)\s*$/m),
    linesOfTypeScript: matchInt(output, /^\s*Lines of TypeScript:\s*([\d,]+)\s*$/m),
    instantiations: matchInt(output, /^\s*Instantiations:\s*([\d,]+)\s*$/m),
    memoryUsedKb: matchInt(output, /^\s*Memory used:\s*([\d,]+)K\s*$/m),
    programTimeSec: matchFloat(output, /^\s*Program time:\s*([0-9.]+)s\s*$/m),
    bindTimeSec: matchFloat(output, /^\s*Bind time:\s*([0-9.]+)s\s*$/m),
    checkTimeSec: matchFloat(output, /^\s*Check time:\s*([0-9.]+)s\s*$/m),
    totalTimeSec: matchFloat(output, /^\s*Total time:\s*([0-9.]+)s\s*$/m),
  }
}

function assertNever(value: never): never {
  throw new Error(`unhandled tsc checker run: ${JSON.stringify(value)}`)
}

/** Memory ceiling for one compiler run; null when a native run's checker count is not a positive integer. */
export function tscMemoryCeilingKb(run: TscCheckerRun, limits: TscBudgetLimits): number | null {
  switch (run.kind) {
    case 'legacy':
      return limits.maxMemoryUsedKb
    case 'native': {
      if (!Number.isSafeInteger(run.checkers) || run.checkers < 1) return null
      const extra = Math.max(0, run.checkers - limits.referenceCheckers)
      return limits.maxMemoryUsedKb + extra * limits.memoryPerCheckerKb
    }
    default:
      return assertNever(run)
  }
}

function describeRun(run: TscCheckerRun): string {
  switch (run.kind) {
    case 'legacy':
      return 'legacy compiler'
    case 'native':
      return `${run.checkers} checkers`
    default:
      return assertNever(run)
  }
}

/** Evaluate parsed `tsc --extendedDiagnostics` output against monotone memory and wall-time ceilings. */
export function evaluateTscBudget(
  diagnostics: TscDiagnostics,
  run: TscCheckerRun,
  overrides: Partial<TscBudgetLimits> = {},
): TscBudgetResult {
  const limits: TscBudgetLimits = {
    baselineMemoryUsedKb: overrides.baselineMemoryUsedKb ?? TSC_BUDGET_BASELINE.baselineMemoryUsedKb,
    maxMemoryUsedKb: overrides.maxMemoryUsedKb ?? TSC_BUDGET_BASELINE.maxMemoryUsedKb,
    referenceCheckers: overrides.referenceCheckers ?? TSC_BUDGET_BASELINE.referenceCheckers,
    memoryPerCheckerKb: overrides.memoryPerCheckerKb ?? TSC_BUDGET_BASELINE.memoryPerCheckerKb,
    baselineTotalTimeSec: overrides.baselineTotalTimeSec ?? TSC_BUDGET_BASELINE.baselineTotalTimeSec,
    maxTotalTimeSec: overrides.maxTotalTimeSec ?? TSC_BUDGET_BASELINE.maxTotalTimeSec,
  }
  const memoryCeilingKb = tscMemoryCeilingKb(run, limits)
  const violations: string[] = []
  if (memoryCeilingKb === null) {
    violations.push(`native tsc run has no valid checker count (${JSON.stringify(run)})`)
  }
  if (diagnostics.memoryUsedKb === null) {
    violations.push('missing "Memory used: <N>K" line in tsc --extendedDiagnostics output')
  } else if (memoryCeilingKb !== null && diagnostics.memoryUsedKb > memoryCeilingKb) {
    const used = `${diagnostics.memoryUsedKb}K (${(diagnostics.memoryUsedKb / 1024).toFixed(0)} MiB)`
    const ceiling = `${memoryCeilingKb}K (${(memoryCeilingKb / 1024).toFixed(0)} MiB @ ${describeRun(run)}`
    const rule = `${limits.maxMemoryUsedKb}K + ${limits.memoryPerCheckerKb}K/checker above ${limits.referenceCheckers}`
    violations.push(
      `tsc memoryUsedKb=${used} exceeds ceiling ${ceiling}; ${rule}; baseline ${limits.baselineMemoryUsedKb}K)`,
    )
  }
  if (diagnostics.totalTimeSec === null) {
    violations.push('missing "Total time: <N>s" line in tsc --extendedDiagnostics output')
  } else if (diagnostics.totalTimeSec > limits.maxTotalTimeSec) {
    violations.push(
      `tsc totalTimeSec=${diagnostics.totalTimeSec.toFixed(2)}s exceeds ceiling ${limits.maxTotalTimeSec}s (baseline ${limits.baselineTotalTimeSec}s)`,
    )
  }
  return { ok: violations.length === 0, diagnostics, limits, run, memoryCeilingKb, violations }
}

/**
 * The one verdict line CI's `static-and-typecheck` job and the worker gate's typecheck phase
 * (`scripts/lib/incremental-tsc.mts --gate`) both print.
 */
export function formatTscBudgetVerdict(result: TscBudgetResult): string {
  if (!result.ok) return `check-tsc-budget: FAIL — ${result.violations.join('; ')}`
  const { diagnostics, limits } = result
  const ceilingKb = result.memoryCeilingKb ?? 0
  const ceilingGib = (ceilingKb / 1024 / 1024).toFixed(1)
  const memory = `memory=${diagnostics.memoryUsedKb}K <= ceiling ${ceilingGib} GiB (${ceilingKb}K) @ ${describeRun(result.run)}`
  const time = `totalTime=${diagnostics.totalTimeSec?.toFixed(2)}s <= ${limits.maxTotalTimeSec}s`
  const size = `files=${diagnostics.files ?? '?'}, tsLines=${diagnostics.linesOfTypeScript ?? '?'}`
  return `check-tsc-budget: PASS (${memory}, ${time}, ${size})`
}

const TSC_HEAP_MB = 6144

function buildNodeOptionsWithHeap(existing: string | undefined, heapMb: number): string {
  const trimmed = (existing ?? '').trim()
  if (/--max-old-space-size=\d+/.test(trimmed)) return trimmed
  return trimmed ? `${trimmed} --max-old-space-size=${heapMb}` : `--max-old-space-size=${heapMb}`
}

/**
 * The CLI's compiler run: TS >= 7 at <root> needs `--checkers <n>` (the count the judged run used; diagnostics text
 * never records it), TS 5/6 refuses it. Fails closed (exit 2) on an unreadable compiler or a missing/invalid count.
 */
function cliCheckerRun(rootDir: string, checkersArg: string | null): TscCheckerRun {
  const fail = (why: string): never => {
    console.error(`check-tsc-budget: FAIL — ${why}`)
    process.exit(2)
  }
  const pkgPath = join(rootDir, 'node_modules/typescript/package.json')
  let version: unknown
  try {
    version = (JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown }).version
  } catch (error) {
    return fail(`cannot read the installed TypeScript version at ${pkgPath} (${String(error)})`)
  }
  const major = Number(/^(\d+)\./.exec(typeof version === 'string' ? version : '')?.[1])
  if (!Number.isSafeInteger(major)) return fail(`unparseable TypeScript version ${JSON.stringify(version)}`)
  if (major < 7) {
    if (checkersArg !== null) return fail(`--checkers is native-only; TypeScript ${String(version)} is legacy`)
    return { kind: 'legacy' }
  }
  if (checkersArg === null)
    return fail(
      `native TypeScript ${String(version)} run has no known checker count: pass --checkers <n> (the count tsc ran with)`,
    )
  const checkers = Number(checkersArg)
  if (!/^\d+$/.test(checkersArg) || !Number.isSafeInteger(checkers) || checkers < 1)
    return fail(`--checkers must be a positive integer (got ${JSON.stringify(checkersArg)})`)
  return { kind: 'native', checkers }
}

function runCli(): void {
  const args = process.argv.slice(2)
  let fromFile: string | null = null
  let checkersArg: string | null = null
  let jsonOut = false
  let rootDir = resolve(dirname(fileURLToPath(import.meta.url)), '..')

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i]
    if (arg === '--from-file') {
      fromFile = args[++i] ?? ''
    } else if (arg === '--checkers') {
      checkersArg = args[++i] ?? ''
    } else if (arg === '--root') {
      rootDir = resolve(args[++i] ?? rootDir)
    } else if (arg === '--json') {
      jsonOut = true
    } else if (arg === '-h' || arg === '--help') {
      console.log(
        'Usage: node scripts/check-tsc-budget.ts [--from-file <path>] [--checkers <n>] [--root <dir>] [--json]',
      )
      process.exit(0)
    } else {
      console.error(`check-tsc-budget: unknown option: ${arg}`)
      process.exit(2)
    }
  }

  const checkerRun = cliCheckerRun(rootDir, checkersArg)
  let output = ''
  if (fromFile !== null) {
    if (!fromFile || !existsSync(fromFile)) {
      console.error(`check-tsc-budget: FAIL — diagnostics file not found: ${fromFile}`)
      process.exit(2)
    }
    output = readFileSync(fromFile, 'utf8')
  } else {
    const localTsc = join(rootDir, 'node_modules/.bin/tsc')
    const cmd = existsSync(localTsc) ? localTsc : 'npx'
    const tscArgs = ['--noEmit', '--extendedDiagnostics']
    if (checkerRun.kind === 'native') tscArgs.push('--checkers', String(checkerRun.checkers))
    const cmdArgs = existsSync(localTsc) ? tscArgs : ['tsc', ...tscArgs]
    const res = spawnSync(cmd, cmdArgs, {
      cwd: rootDir,
      encoding: 'utf8',
      env: {
        ...process.env,
        NODE_OPTIONS: buildNodeOptionsWithHeap(process.env.NODE_OPTIONS, TSC_HEAP_MB),
      },
      maxBuffer: 16 * 1024 * 1024,
    })
    output = `${res.stdout ?? ''}\n${res.stderr ?? ''}`
    if (res.status !== 0) {
      if (!jsonOut) {
        process.stderr.write(output)
        console.error(`check-tsc-budget: FAIL — tsc exited ${res.status ?? 'signal'}`)
      } else {
        console.log(JSON.stringify({ ok: false, tscExitCode: res.status, diagnostics: parseTscDiagnostics(output), violations: [`tsc exited ${res.status ?? 'signal'}`] }))
      }
      process.exit(res.status ?? 1)
    }
  }

  const diagnostics = parseTscDiagnostics(output)
  const result = evaluateTscBudget(diagnostics, checkerRun)

  if (jsonOut) {
    console.log(JSON.stringify(result))
  } else if (result.ok) {
    console.log(formatTscBudgetVerdict(result))
  } else {
    console.error(formatTscBudgetVerdict(result))
  }
  process.exit(result.ok ? 0 : 1)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runCli()
}
