/**
 * check-strict-scope — scoped strict typecheck + down-only diagnostic ratchet (Council #31 Wave 0).
 *
 * Runs the native TypeScript 7 compiler (`node_modules/typescript/bin/tsc`) over `tsconfig.strict.json`
 * (`noUncheckedIndexedAccess` + `exactOptionalPropertyTypes`, scoped to the
 * protocol / kernel / proof-kernel / verify / boundary / storage trees) and enforces two invariants:
 *
 *   1. Zero leak (fail-closed): no `worker/analyzers.ts` or `worker/analyzers/**` file may appear in the program
 *      (`tsc --listFiles`). The worker analyzers are an isolated image payload; a host import edge into them drags
 *      their (unratcheted) diagnostics into the strict scope.
 *   2. Down-only ratchet: per-file error counts must not exceed `scripts/strict-scope-baseline.json`; a file with
 *      errors that is absent from the baseline fails. `--update-baseline` rewrites the baseline to the current counts
 *      but refuses (exit 1) while any file is above its baseline, so it can only lower counts (or bootstrap a
 *      missing baseline).
 *
 * Each lane is two native spawns: `--showConfig` (the expanded root files) and the check itself
 * (`--noEmit --pretty false --listFiles`). The check's output is parsed strictly: every line is
 * a diagnostic header (`file(line,col): error TSn: ...` or `error TSn: ...`), an indented continuation, or an
 * absolute listed program file; anything else, a signal, an unexpected exit status, or a non-zero exit with zero
 * parsed errors fails closed. tsc reports diagnostic paths relative to its cwd (the real path of `--root`).
 *
 * Incremental build info (verdict-neutral: tsc re-validates every file version and ignores a buildinfo from another
 * compiler version or with unreadable bytes, so a stale or foreign seed is only less warm). Auto mode (default) checks
 * incrementally iff the checkout has a `.kovo/` cache dir (worktrees; gate-strict-scope.sh seeds and republishes each
 * lane's `.kovo/<config tsBuildInfoFile basename>`), else non-incrementally writing nothing; `--tsbuildinfo-dir <d>`
 * keeps the lane build info in `<d>`; `--no-incremental` (or KOVO_NO_TSC_CACHE=1 / KOVO_TSC_INCREMENTAL=0 in auto
 * mode) forces a clean check. tsc runs on a private same-directory scratch copy (relative `fileNames` stay exact) that
 * is renamed over the lane file only after a fully parsed check, so concurrent runs never read a half-written file.
 * Any incremental failure (spawn, stderr, exit/diagnostic mismatch, unparsed line) discards the lane file and falls
 * back to the clean check, which alone decides that verdict (report `incremental.mode`: warm|cold|off|fallback).
 *
 * Lanes: with no `--config` / `--baseline`, ONE invocation runs both ratchet lanes ({@link DEFAULT_LANES}:
 * tsconfig.strict.json + the tsconfig.scripts.json checkJs lane); either flag selects the single lane it describes.
 *
 *   node scripts/check-strict-scope.ts [--json] [--update-baseline] [--root <repo>] [--config <p>] [--baseline <p>]
 *     [--tsbuildinfo-dir <d> | --no-incremental]
 */
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { basename, dirname, isAbsolute, join, parse, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { comparePooledCounts, loadLiveShimPooling, pooledGroupLabel } from './lib/path-aliases.ts'
import type { LiveShimPooling } from './lib/path-aliases.ts'
import { buildinfoDefect } from './lib/tsc-seed.mts'

const TAG = 'check-strict-scope'
const DEFAULT_CONFIG = 'tsconfig.strict.json'
const DEFAULT_BASELINE = 'scripts/strict-scope-baseline.json'
/** Lanes run by a flagless invocation. */
export const DEFAULT_LANES: ReadonlyArray<{ configPath: string; baselinePath: string }> = [
  { configPath: DEFAULT_CONFIG, baselinePath: DEFAULT_BASELINE },
  { configPath: 'tsconfig.scripts.json', baselinePath: 'scripts/scripts-scope-baseline.json' },
]
/** Diagnostics with no source file (options / global) are ratcheted under this key. */
export const GLOBAL_DIAGNOSTIC_KEY = '<global>'
const WORKER_ANALYZERS_RE = /^worker\/analyzers(?:\.ts$|\/)/
/** The checker's own checkout provides the compiler (a `--root` fixture repo has no node_modules). */
const CHECKER_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const TYPESCRIPT_DIR = join(CHECKER_ROOT, 'node_modules', 'typescript')
const FILE_DIAGNOSTIC_RE = /^(.+)\((\d+),(\d+)\): (error|warning|message) TS(\d+): /
const GLOBAL_DIAGNOSTIC_RE = /^(error|warning|message) TS(\d+): /
/** tsc ExitStatus: 0 Success, 1 DiagnosticsPresent_OutputsSkipped, 2 DiagnosticsPresent_OutputsGenerated. */
const TSC_CHECKED_EXIT_CODES: ReadonlySet<number> = new Set([0, 1, 2])

export interface StrictScopeBaseline {
  version: 1
  generator: string
  description: string
  files: Record<string, number>
}

export interface StrictScopeRegression {
  file: string
  baseline: number
  current: number
}

export interface StrictScopeEvaluation {
  ok: boolean
  leakedFiles: string[]
  regressions: StrictScopeRegression[]
  /** Baselined files whose count dropped (lower them with `--update-baseline`). */
  improved: StrictScopeRegression[]
  rootsDiags: number
  transitiveDiags: number
}

/** Where a lane keeps incremental build info: auto (`<root>/.kovo/` when present), off, or an explicit dir. */
export type StrictScopeBuildInfo = { kind: 'auto' } | { kind: 'off' } | { kind: 'dir'; dir: string }

/** How the lane's check used build info (`buildInfo` is root-relative when inside the checkout). */
export type StrictScopeIncremental =
  | { mode: 'off'; reason: 'flag' | 'env' | 'no_cache_dir' }
  | { mode: 'warm'; buildInfo: string }
  | { mode: 'cold'; buildInfo: string; reason: string }
  | { mode: 'fallback'; buildInfo: string; reason: string }

export interface StrictScopeReport extends StrictScopeEvaluation {
  /** Repo-relative config this lane checked. */
  config: string
  /** Version of the native TypeScript compiler that produced the counts. */
  tsc: string
  files: number
  roots: number
  elapsedMs: number
  incremental: StrictScopeIncremental
  counts: Record<string, number>
  wroteBaseline?: string
}

/** True for any repo-relative path inside the isolated worker analyzer payload. */
export function isWorkerAnalyzersPath(repoRelative: string): boolean {
  return WORKER_ANALYZERS_RE.test(repoRelative.replaceAll('\\', '/'))
}

/** Pure ratchet evaluation (unit-tested without running the compiler). */
export function evaluateStrictScope(input: {
  sourceFiles: readonly string[]
  rootFiles: ReadonlySet<string>
  counts: Readonly<Record<string, number>>
  baseline: Readonly<Record<string, number>>
  /** Validated live-shim groups compared as one conserved mass (absent = classic per-file rule). */
  pooling?: LiveShimPooling
}): StrictScopeEvaluation {
  const leakedFiles = input.sourceFiles.filter(isWorkerAnalyzersPath).sort()
  const regressions: StrictScopeRegression[] = []
  const improved: StrictScopeRegression[] = []
  let rootsDiags = 0
  let transitiveDiags = 0
  for (const [file, current] of Object.entries(input.counts)) {
    if (input.rootFiles.has(file)) rootsDiags += current
    else transitiveDiags += current
  }
  const pooling = input.pooling ?? { canonicalOf: new Map(), members: new Map(), refused: [] }
  for (const d of comparePooledCounts(input.counts, input.baseline, pooling)) {
    const row = { file: pooledGroupLabel(d), baseline: d.baseline, current: d.current }
    ;(d.current > d.baseline ? regressions : improved).push(row)
  }
  regressions.sort((a, b) => a.file.localeCompare(b.file))
  improved.sort((a, b) => a.file.localeCompare(b.file))
  return {
    ok: leakedFiles.length === 0 && regressions.length === 0,
    leakedFiles,
    regressions,
    improved,
    rootsDiags,
    transitiveDiags,
  }
}

/** Serialize a baseline from current counts (zero-count files omitted, keys sorted). */
export function buildStrictScopeBaseline(
  counts: Readonly<Record<string, number>>,
): StrictScopeBaseline {
  const files: Record<string, number> = {}
  for (const file of Object.keys(counts).sort()) {
    const count = counts[file] ?? 0
    if (count > 0) files[file] = count
  }
  return {
    version: 1,
    generator: `node scripts/${TAG}.ts --update-baseline`,
    description:
      'Per-file native tsc error counts for this lane config. Down-only ratchet: counts may only fall.',
    files,
  }
}

/** Parse a baseline from its exact bytes (`undefined` text = no baseline file). */
function parseBaseline(path: string, text: string | undefined): Record<string, number> | undefined {
  if (text === undefined) return undefined
  const parsed = JSON.parse(text) as Partial<StrictScopeBaseline>
  if (parsed.version !== 1 || typeof parsed.files !== 'object' || parsed.files === null) {
    throw new Error(`${path}: expected { version: 1, files: { [path]: count } }`)
  }
  for (const [file, count] of Object.entries(parsed.files)) {
    if (!Number.isInteger(count) || count < 0) throw new Error(`${path}: invalid count for ${file}`)
  }
  return parsed.files
}

/** Parsed `tsc --pretty false --listFiles` output: per-file error counts + absolute program files. */
interface TscCheckOutput {
  /** Error counts keyed by the path tsc printed (cwd-relative) or {@link GLOBAL_DIAGNOSTIC_KEY}. */
  errorCounts: Record<string, number>
  errors: number
  programFiles: string[]
}

/** Strict line parser for one native check; throws on any line that is not a diagnostic or a listed file. */
function parseTscCheckOutput(stdout: string): TscCheckOutput {
  const errorCounts: Record<string, number> = {}
  const programFiles: string[] = []
  let errors = 0
  let inDiagnostic = false
  for (const [index, line] of stdout.split('\n').entries()) {
    if (line === '') continue
    const fileDiag = FILE_DIAGNOSTIC_RE.exec(line)
    const globalDiag = fileDiag ? null : GLOBAL_DIAGNOSTIC_RE.exec(line)
    if (fileDiag || globalDiag) {
      inDiagnostic = true
      const category = fileDiag ? fileDiag[4] : globalDiag?.[1]
      if (category !== 'error') continue
      const key = fileDiag?.[1] ?? GLOBAL_DIAGNOSTIC_KEY
      errorCounts[key] = (errorCounts[key] ?? 0) + 1
      errors += 1
    } else if (/^\s/.test(line) && inDiagnostic && programFiles.length === 0) {
      continue
    } else if (isAbsolute(line)) {
      inDiagnostic = false
      programFiles.push(line)
    } else {
      throw new Error(
        `unparsed tsc output line ${index + 1}: ${JSON.stringify(line.slice(0, 200))}`,
      )
    }
  }
  return { errorCounts, errors, programFiles }
}

function nativeTsc(): { bin: string; version: string } {
  const pkgPath = join(TYPESCRIPT_DIR, 'package.json')
  const pkg = JSON.parse(readFileSync(pkgPath, 'utf8')) as { version?: unknown }
  const bin = join(TYPESCRIPT_DIR, 'bin', 'tsc')
  if (typeof pkg.version !== 'string' || !/^7\./.test(pkg.version) || !existsSync(bin)) {
    throw new Error(
      `${pkgPath}: expected the native TypeScript 7 compiler, got ${String(pkg.version)}`,
    )
  }
  return { bin, version: pkg.version }
}

function runTsc(
  bin: string,
  cwd: string,
  args: readonly string[],
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [bin, ...args], {
    cwd,
    encoding: 'utf8',
    maxBuffer: 256 * 1024 * 1024,
  })
  if (res.error) throw new Error(`tsc ${args.join(' ')}: ${res.error.message}`)
  if (res.status === null) throw new Error(`tsc ${args.join(' ')}: killed by ${res.signal}`)
  return { status: res.status, stdout: res.stdout, stderr: res.stderr }
}

/**
 * The config's expanded root files (absolute) and its lane build-info file name (the basename of `tsBuildInfoFile`,
 * else `tsc-<config stem>.tsbuildinfo`), via `tsc --showConfig`; a config error or zero roots throws.
 */
function showConfig(
  bin: string,
  cwd: string,
  configPath: string,
): { rootFiles: string[]; buildInfoName: string } {
  const shown = runTsc(bin, cwd, ['-p', configPath, '--showConfig'])
  if (shown.status !== 0) {
    throw new Error(`cannot parse ${configPath}: ${(shown.stdout + shown.stderr).trim()}`)
  }
  const config = JSON.parse(shown.stdout) as {
    files?: unknown
    compilerOptions?: { tsBuildInfoFile?: unknown }
  }
  const files = config.files
  if (!Array.isArray(files) || files.length === 0) {
    throw new Error(`${configPath}: include matched zero root files`)
  }
  const declared = config.compilerOptions?.tsBuildInfoFile
  return {
    rootFiles: files.map(f => resolve(dirname(configPath), String(f))),
    buildInfoName:
      typeof declared === 'string' && declared !== ''
        ? basename(declared)
        : `tsc-${parse(configPath).name}.tsbuildinfo`,
  }
}

/** Run one check and parse it strictly; every anomaly throws (the caller decides fallback vs fail-closed). */
function checkOnce(bin: string, cwd: string, configPath: string, extra: readonly string[]) {
  const checked = runTsc(bin, cwd, [
    '-p',
    configPath,
    '--noEmit',
    ...extra,
    '--pretty',
    'false',
    '--listFiles',
  ])
  if (!TSC_CHECKED_EXIT_CODES.has(checked.status) || checked.stderr.trim() !== '') {
    throw new Error(`tsc exited ${checked.status}: ${checked.stderr.trim().slice(0, 2000)}`)
  }
  const output = parseTscCheckOutput(checked.stdout)
  if ((checked.status === 0) !== (output.errors === 0)) {
    throw new Error(`tsc exited ${checked.status} with ${output.errors} parsed error(s)`)
  }
  if (output.programFiles.length === 0)
    throw new Error(`${configPath}: tsc listed no program files`)
  return output
}

/** The lane build-info file, or why the check runs without one. */
function laneBuildInfo(
  rootDir: string,
  buildInfoName: string,
  choice: StrictScopeBuildInfo,
  env: NodeJS.ProcessEnv,
): { file: string } | { off: Extract<StrictScopeIncremental, { mode: 'off' }>['reason'] } {
  switch (choice.kind) {
    case 'off':
      return { off: 'flag' }
    case 'dir':
      return { file: join(resolve(rootDir, choice.dir), buildInfoName) }
    case 'auto': {
      if (env.KOVO_NO_TSC_CACHE === '1' || env.KOVO_TSC_INCREMENTAL === '0') return { off: 'env' }
      const cacheDir = join(rootDir, '.kovo')
      if (!statSync(cacheDir, { throwIfNoEntry: false })?.isDirectory())
        return { off: 'no_cache_dir' }
      return { file: join(cacheDir, buildInfoName) }
    }
    default:
      return assertNever(choice)
  }
}

function assertNever(x: never): never {
  throw new Error(`${TAG}: unhandled build-info choice ${JSON.stringify(x)}`)
}

/** Why `file` cannot warm a check by `tscVersion` (null = usable). */
function buildInfoDefect(file: string, tscVersion: string): string | null {
  let raw: string
  try {
    raw = readFileSync(file, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? 'error'
    return code === 'ENOENT' ? 'missing' : `unreadable:${code}`
  }
  const defect = buildinfoDefect(raw)
  if (defect) return defect
  const { version } = JSON.parse(raw) as { version: string }
  return version === tscVersion ? null : `ts_version_mismatch:${version}`
}

/**
 * One lane check, incremental when a lane build-info file is available. tsc writes a same-directory scratch copy
 * (relative `fileNames` stay exact) that replaces the lane file only after a fully parsed check; any incremental
 * failure discards the lane file and falls back to the clean check, whose own failures throw.
 */
function checkLane(
  tsc: { bin: string; version: string },
  rootDir: string,
  configPath: string,
  target: ReturnType<typeof laneBuildInfo>,
  shown: (file: string) => string,
): { output: TscCheckOutput; incremental: StrictScopeIncremental } {
  const clean = () => checkOnce(tsc.bin, rootDir, configPath, ['--incremental', 'false'])
  if ('off' in target) return { output: clean(), incremental: { mode: 'off', reason: target.off } }
  const { file } = target
  const buildInfo = shown(file)
  const defect = buildInfoDefect(file, tsc.version)
  const scratch = `${file}.${process.pid}-${randomUUID()}.tmp`
  try {
    mkdirSync(dirname(file), { recursive: true })
    if (defect === null) copyFileSync(file, scratch)
    const output = checkOnce(tsc.bin, rootDir, configPath, [
      '--incremental',
      '--tsBuildInfoFile',
      scratch,
    ])
    renameSync(scratch, file)
    const incremental: StrictScopeIncremental =
      defect === null ? { mode: 'warm', buildInfo } : { mode: 'cold', buildInfo, reason: defect }
    return { output, incremental }
  } catch (err) {
    let reason = (err as Error).message.slice(0, 500)
    try {
      rmSync(file, { force: true })
    } catch (discardErr) {
      reason += `; lane file not discarded: ${(discardErr as Error).message}`
    }
    return { output: clean(), incremental: { mode: 'fallback', buildInfo, reason } }
  } finally {
    rmSync(scratch, { force: true })
  }
}

export function runStrictScope(
  options: {
    rootDir?: string
    configPath?: string
    baselinePath?: string
    updateBaseline?: boolean
    buildInfo?: StrictScopeBuildInfo
    env?: NodeJS.ProcessEnv
  } = {},
): StrictScopeReport {
  const started = Date.now()
  // tsc prints cwd-relative paths from the real cwd, so every repo key is taken relative to the real root.
  const rootDir = realpathSync(resolve(options.rootDir ?? CHECKER_ROOT))
  const configPath = resolve(rootDir, options.configPath ?? DEFAULT_CONFIG)
  const baselinePath = resolve(rootDir, options.baselinePath ?? DEFAULT_BASELINE)
  const toRepo = (file: string) =>
    relative(rootDir, isAbsolute(file) ? file : resolve(rootDir, file)).replaceAll('\\', '/')

  const tsc = nativeTsc()
  const baselineText = existsSync(baselinePath) ? readFileSync(baselinePath, 'utf8') : undefined
  const config = showConfig(tsc.bin, rootDir, configPath)
  const rootFiles = new Set(config.rootFiles.map(toRepo))
  const target = laneBuildInfo(
    rootDir,
    config.buildInfoName,
    options.buildInfo ?? { kind: 'auto' },
    options.env ?? process.env,
  )
  const shown = (file: string) => (toRepo(file).startsWith('../') ? file : toRepo(file))
  const { output, incremental } = checkLane(tsc, rootDir, configPath, target, shown)
  const counts: Record<string, number> = {}
  for (const [file, count] of Object.entries(output.errorCounts)) {
    const key = file === GLOBAL_DIAGNOSTIC_KEY ? file : toRepo(file)
    counts[key] = (counts[key] ?? 0) + count
  }
  const sourceFiles = output.programFiles.map(toRepo).filter(f => !f.includes('node_modules/'))

  const existingBaseline = parseBaseline(baselinePath, baselineText)
  const evaluation = evaluateStrictScope({
    sourceFiles,
    rootFiles,
    counts,
    baseline: existingBaseline ?? {},
    pooling: loadLiveShimPooling(rootDir),
  })
  const report: StrictScopeReport = {
    ...evaluation,
    config: toRepo(configPath),
    tsc: tsc.version,
    files: sourceFiles.length,
    roots: rootFiles.size,
    elapsedMs: Date.now() - started,
    incremental,
    counts,
  }
  if (options.updateBaseline && evaluation.leakedFiles.length === 0) {
    const bootstrap = existingBaseline === undefined
    if (bootstrap || evaluation.regressions.length === 0) {
      writeFileSync(baselinePath, `${JSON.stringify(buildStrictScopeBaseline(counts), null, 2)}\n`)
      report.wroteBaseline = toRepo(baselinePath)
      report.regressions = []
      report.ok = true
    }
  }
  return report
}

/** Run each lane in turn. */
export function runStrictScopeLanes(
  lanes: ReadonlyArray<{ configPath: string; baselinePath: string }>,
  options: { rootDir?: string; updateBaseline?: boolean; buildInfo?: StrictScopeBuildInfo } = {},
): StrictScopeReport[] {
  return lanes.map(lane => runStrictScope({ ...options, ...lane }))
}

function parseArgs(argv: readonly string[]): {
  json: boolean
  updateBaseline: boolean
  help: boolean
  rootDir?: string
  configPath?: string
  baselinePath?: string
  buildInfo: StrictScopeBuildInfo
} {
  const out: ReturnType<typeof parseArgs> = {
    json: false,
    updateBaseline: false,
    help: false,
    buildInfo: { kind: 'auto' },
  }
  let buildInfoFlag: string | undefined
  const setBuildInfo = (flag: string, choice: StrictScopeBuildInfo) => {
    if (buildInfoFlag !== undefined) throw new Error(`${flag} conflicts with ${buildInfoFlag}`)
    buildInfoFlag = flag
    out.buildInfo = choice
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]
    const value = () => {
      const next = argv[i + 1]
      if (next === undefined || next.startsWith('--')) throw new Error(`${arg} requires a value`)
      i += 1
      return next
    }
    if (arg === '--json') out.json = true
    else if (arg === '--update-baseline') out.updateBaseline = true
    else if (arg === '--help' || arg === '-h') out.help = true
    else if (arg === '--root') out.rootDir = value()
    else if (arg === '--config') out.configPath = value()
    else if (arg === '--baseline') out.baselinePath = value()
    else if (arg === '--tsbuildinfo-dir') setBuildInfo(arg, { kind: 'dir', dir: value() })
    else if (arg === '--no-incremental') setBuildInfo(arg, { kind: 'off' })
    else throw new Error(`unknown argument: ${arg}`)
  }
  return out
}

function printReport(r: StrictScopeReport): void {
  for (const file of r.leakedFiles)
    console.log(`FAIL [leak] ${file}: worker/analyzers/** must not enter the strict scope`)
  for (const reg of r.regressions) {
    console.log(
      `FAIL [ratchet] ${reg.file}: ${reg.current} strict diagnostic(s) > baseline ${reg.baseline}`,
    )
  }
  if (r.improved.length > 0 && !r.wroteBaseline) {
    console.log(
      `NOTE: ${r.improved.length} file(s) below baseline — lower via: node scripts/${TAG}.ts --update-baseline`,
    )
  }
  if (r.wroteBaseline) console.log(`wrote ${r.wroteBaseline}`)
  const status = r.ok ? 'PASS' : 'FAIL'
  const inc = r.incremental
  if (inc.mode === 'fallback')
    console.log(`NOTE: incremental check failed (${inc.reason}); clean check decided ${r.config}`)
  const incremental = inc.mode === 'off' ? `off:${inc.reason}` : inc.mode
  console.log(
    `strict-scope: ${status} (config=${r.config}, tsc=${r.tsc}, files=${r.files}, roots=${r.roots}, ` +
      `rootsDiags=${r.rootsDiags}, transitiveDiags=${r.transitiveDiags}, leaked=${r.leakedFiles.length}, ` +
      `regressions=${r.regressions.length}, incremental=${incremental}, elapsed=${r.elapsedMs}ms)`,
  )
}

export function main(argv: readonly string[]): number {
  let opts: ReturnType<typeof parseArgs>
  try {
    opts = parseArgs(argv)
  } catch (err) {
    console.error(`${TAG}: ${(err as Error).message}`)
    return 2
  }
  if (opts.help) {
    console.log(
      `Usage: node scripts/${TAG}.ts [--json] [--update-baseline] [--root <dir>] [--config <p>] [--baseline <p>] ` +
        '[--tsbuildinfo-dir <d> | --no-incremental]',
    )
    return 0
  }
  try {
    // Flagless: every default lane. Any lane flag: exactly the lane it describes.
    const singleLane = opts.configPath !== undefined || opts.baselinePath !== undefined
    const reports = singleLane
      ? [runStrictScope(opts)]
      : runStrictScopeLanes(DEFAULT_LANES, {
          ...(opts.rootDir === undefined ? {} : { rootDir: opts.rootDir }),
          updateBaseline: opts.updateBaseline,
          buildInfo: opts.buildInfo,
        })
    if (opts.json) console.log(JSON.stringify(singleLane ? reports[0] : reports, null, 2))
    else reports.forEach(printReport)
    return reports.every(r => r.ok) ? 0 : 1
  } catch (err) {
    console.error(`FAIL [config] ${TAG}: ${(err as Error).message}`)
    return 1
  }
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
