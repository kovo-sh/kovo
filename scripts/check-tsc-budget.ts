#!/usr/bin/env node
/**
 * R3-01 (`plans/claude_quality_3.md` §1) — `tsc --noEmit --diagnostics` memory & wall-time budget.
 *
 * Parses `Lines: <N>`, `Memory used: <N>K` and `Total time: <N>s` from `tsc --noEmit --diagnostics`
 * (either by running `tsc` directly with `--max-old-space-size=6144` or from `--from-file <path>`)
 * and enforces ceilings so CI heap OOM never sneaks back silently.
 *
 * The memory ceiling catches a type-checker blowup, not codebase growth: it is a budget per line of the program tsc
 * loaded, read from the same output (`Lines: <N>`), so it grows with the source and needs no periodic reset. Native
 * (TS >= 7) memory also grows with `--checkers`, so every native verdict names the checker count of the run it judges
 * ({@link TscCheckerRun}). Output without the `Lines` row fails closed.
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
  /** Every line of the loaded program (`Lines: <N>`): the size measure the memory ceiling scales with. */
  lines: number | null
  instantiations: number | null
  memoryUsedKb: number | null
  programTimeSec: number | null
  bindTimeSec: number | null
  checkTimeSec: number | null
  totalTimeSec: number | null
}

export interface TscBudgetLimits {
  /** Measured full run the per-line memory comes from: `memoryUsedKb` for `lines` of program at `checkers`. */
  reference: Readonly<{ memoryUsedKb: number; lines: number; checkers: number }>
  /** Ceiling over the measured per-line memory (1.18 = 18% headroom). */
  headroomFactor: number
  /** Measured memory each native checker above the reference count adds to the ceiling. */
  memoryPerCheckerKb: number
  baselineTotalTimeSec: number
  maxTotalTimeSec: number
}

/**
 * The compiler run a verdict judges. Native (TS >= 7) memory scales with `--checkers`, so a native run must name its
 * checker count; legacy (TS 5/6) runs are single-threaded and are judged at the reference checker count.
 */
export type TscCheckerRun = { kind: 'native'; checkers: number } | { kind: 'legacy' }

export interface TscBudgetResult {
  ok: boolean
  diagnostics: TscDiagnostics
  limits: TscBudgetLimits
  run: TscCheckerRun
  /** The memory ceiling for this run; null when its program size is missing or its checker count is invalid. */
  memoryCeilingKb: number | null
  violations: string[]
}

/**
 * Rule: ceiling = lines x (reference memory / reference lines) x 1.18 + 69,000K per checker above 16.
 *
 * Measured 2026-12-24 (UTC) on one pool node, TS 7.1.1-rc, full `tsc --noEmit --diagnostics` runs without buildinfo
 * (16 checkers: median of 3):
 *
 * | Tree              | Lines     | --checkers | Memory used | K per line |
 * |-------------------|----------:|-----------:|------------:|-----------:|
 * | 2231b3fae3 Dec 15 | 2,413,958 |         16 |  3,496,484K |      1.448 |
 * | 2231b3fae3 Dec 15 | 2,413,958 |         24 |  3,999,766K |      1.657 |
 * | main a0f5d1afc5   | 2,828,601 |         16 |  4,191,755K |      1.482 |
 * | main a0f5d1afc5   | 2,828,601 |         24 |  4,664,928K |      1.649 |
 * | main a0f5d1afc5   | 2,828,601 |         25 |  4,749,659K |      1.679 |
 *
 * 17% more lines moved the 16-checker ratio 2%. The lines added in between cost 1.68K each, 13% above the reference
 * ratio, so growth at that rate stays under the 18% headroom at any program size.
 *
 * `Lines` is the size measure because it is the same on every run of a tree. `Instantiations` moves with the checker
 * count (11.2M at 16, 14.7M at 25) and reads 0 when an incremental run has nothing to re-check.
 *
 * Checker slope, measured on main b389ba2c75 (32-core pool node, median of 3): 3,179,772K at 4 checkers, 3,583,711K
 * at 8, 4,136,818K at 16, 4,691,320K at 24, 5,117,641K at 32, or ~69,200K per checker. Below 16 checkers the ceiling
 * stays at the 16-checker value.
 */
export const TSC_BUDGET_BASELINE: Readonly<TscBudgetLimits> = Object.freeze({
  reference: Object.freeze({ memoryUsedKb: 4_191_755, lines: 2_828_601, checkers: 16 }),
  headroomFactor: 1.18,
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

/** Parse key metrics from `tsc --noEmit --diagnostics` output (native `--extendedDiagnostics` prints the same rows). */
export function parseTscDiagnostics(output: string): TscDiagnostics {
  return {
    files: matchInt(output, /^\s*Files:\s*([\d,]+)\s*$/m),
    lines: matchInt(output, /^\s*Lines:\s*([\d,]+)\s*$/m),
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

/** Checkers above the reference count; null when a native run's checker count is not a positive integer. */
function extraCheckers(run: TscCheckerRun, limits: TscBudgetLimits): number | null {
  switch (run.kind) {
    case 'legacy':
      return 0
    case 'native':
      if (!Number.isSafeInteger(run.checkers) || run.checkers < 1) return null
      return Math.max(0, run.checkers - limits.reference.checkers)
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

/** Evaluate parsed `tsc --diagnostics` output against the per-line memory and wall-time ceilings. */
export function evaluateTscBudget(
  diagnostics: TscDiagnostics,
  run: TscCheckerRun,
  overrides: Partial<TscBudgetLimits> = {},
): TscBudgetResult {
  const limits: TscBudgetLimits = { ...TSC_BUDGET_BASELINE, ...overrides }
  const { reference, headroomFactor, memoryPerCheckerKb } = limits
  const { lines, memoryUsedKb } = diagnostics
  const extra = extraCheckers(run, limits)
  const violations: string[] = []
  if (extra === null) {
    violations.push(`native tsc run has no valid checker count (${JSON.stringify(run)})`)
  }
  if (!lines) {
    violations.push('missing program size: no "Lines: <N>" line in tsc --diagnostics output, so no memory ceiling')
  }
  const memoryCeilingKb =
    extra === null || !lines
      ? null
      : Math.round((lines * reference.memoryUsedKb * headroomFactor) / reference.lines) + extra * memoryPerCheckerKb
  if (memoryUsedKb === null) {
    violations.push('missing "Memory used: <N>K" line in tsc --diagnostics output')
  } else if (memoryCeilingKb !== null && memoryUsedKb > memoryCeilingKb) {
    const perLine = (reference.memoryUsedKb / reference.lines).toFixed(3)
    violations.push(
      `tsc memoryUsedKb=${memoryUsedKb}K (${(memoryUsedKb / 1024).toFixed(0)} MiB) exceeds ceiling ` +
        `${memoryCeilingKb}K (${(memoryCeilingKb / 1024).toFixed(0)} MiB @ ${lines} lines, ${describeRun(run)}); ` +
        `${perLine}K/line x ${headroomFactor} + ${memoryPerCheckerKb}K/checker above ${reference.checkers}`,
    )
  }
  if (diagnostics.totalTimeSec === null) {
    violations.push('missing "Total time: <N>s" line in tsc --diagnostics output')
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
  const usedKb = diagnostics.memoryUsedKb ?? 0
  const ceilingKb = result.memoryCeilingKb ?? 0
  const ceilingGib = (ceilingKb / 1024 / 1024).toFixed(1)
  const margin = `margin ${(((ceilingKb - usedKb) / ceilingKb) * 100).toFixed(1)}% of ceiling`
  const memory = `memory=${usedKb}K <= ceiling ${ceilingGib} GiB (${ceilingKb}K) @ ${describeRun(result.run)}, ${margin}`
  const time = `totalTime=${diagnostics.totalTimeSec?.toFixed(2)}s <= ${limits.maxTotalTimeSec}s`
  const size = `files=${diagnostics.files ?? '?'}, lines=${diagnostics.lines ?? '?'}`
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
    const tscArgs = ['--noEmit', '--diagnostics']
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
