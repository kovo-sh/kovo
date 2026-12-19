import { spawnSync, type SpawnSyncReturns } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import {
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  type Stats,
  writeFileSync,
} from 'node:fs'
import { availableParallelism, constants, homedir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  evaluateTscBudget,
  formatTscBudgetVerdict,
  parseTscDiagnostics,
  type TscCheckerRun,
} from '../check-tsc-budget.ts'
import { assertNever, INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { runGateUnitShadowed } from './gate-unit-cache.mts'
import { hostTscSeedFiles, install, ORIGIN_SUFFIX, publish, readSeedPair } from './tsc-seed.mts'

type Env = NodeJS.ProcessEnv
type CompilerResult = SpawnSyncReturns<string>
/** A compiler result plus the checker run that produced it (an Error when the compiler identity was unreadable). */
export type IncrementalTscResult = CompilerResult & { checkerRun: TscCheckerRun | Error }
const sha256 = (data: string | Buffer) => createHash('sha256').update(data).digest('hex')
const buildInfoName = /^[a-f0-9]{64}\.tsbuildinfo$/
// Disk retention only. Eviction never gates a typecheck.
const CACHE_ENTRIES = 6
const TSC_MAX_OUTPUT_BYTES = 64 << 20
export const TSC_BIN = join('node_modules', 'typescript', 'bin', 'tsc')
export const LOCAL_BUILDINFO = join('.kovo', 'tsc.tsbuildinfo')

/** Test-only repos may lack a compiler. A managed project's compiler and base config are required. */
export function preEnqueueTscSkip(
  root: string,
  listBaseFiles: (files: string[]) => { code: number; stdout: string },
): 'skipped:no-tsconfig' | 'skipped:tsc-unavailable' | undefined {
  const hasConfig = lstatSync(join(root, 'tsconfig.json'), { throwIfNoEntry: false })
  const hasCompiler = existsSync(join(root, TSC_BIN))
  if (hasConfig && hasCompiler) return
  const manifests = ['package.json', 'package-lock.json']
  const base = listBaseFiles(['tsconfig.json', ...manifests])
  if (base.code !== 0) return
  const paths = new Set(base.stdout.split('\n'))
  if (!hasConfig && !paths.has('tsconfig.json')) return 'skipped:no-tsconfig'
  if (
    hasConfig &&
    manifests.every(
      file => !paths.has(file) && !lstatSync(join(root, file), { throwIfNoEntry: false }),
    )
  )
    return 'skipped:tsc-unavailable'
}

function git(root: string, env: Env, args: string[]): string {
  const result = spawnSync('git', args, { cwd: root, env, encoding: 'utf8' })
  if (result.error) throw result.error
  if (result.status !== 0) throw new Error(result.stderr.trim() || `git ${args[0]} failed`)
  return result.stdout.trim()
}

/** Installed compiler identity. TS 7 (native) buildinfo is incompatible with TS 5/6 buildinfo, so the major is keyed. */
export type TscCompiler = { version: string; major: number }

export function tscCompilerIdentity(root: string): TscCompiler {
  const { version } = JSON.parse(
    readFileSync(join(root, dirname(TSC_BIN), '..', 'package.json'), 'utf8'),
  )
  if (typeof version !== 'string' || !version)
    throw new Error('missing installed TypeScript version')
  const major = Number(/^(\d+)\./.exec(version)?.[1])
  if (!Number.isSafeInteger(major)) throw new Error(`unparseable TypeScript version ${version}`)
  return { version, major }
}

/** Cache key: compiler family + exact version, config, lockfile, and one tree (HEAD's, or the merge base's). */
export function tscCacheKey(parts: {
  tsconfig: string
  lockfile: string
  compiler: TscCompiler
  tree: string
}): string {
  const { tsconfig, lockfile, compiler, tree } = parts
  return sha256(JSON.stringify([`ts${compiler.major}`, tsconfig, lockfile, compiler.version, tree]))
}

/**
 * The gate cgroup's CPU allotment (cgroup v2), read once per typecheck: the hard `cpu.max` quotas on the chain from
 * the cgroup root down to the process cgroup, and the `cpu.weight` share of its nearest `.slice` unit among the
 * populated sibling cgroups (gates run in `kovo-gates.slice`, CPUWeight 400 vs `kovo-workers.slice` 100). Both are
 * contention-time guarantees, never a live free-core sample, so two concurrent gates cannot race for the same idle
 * cores. `KOVO_GATE_CGROUP` names the cgroup (relative to the v2 mount) instead of `/proc/self/cgroup`.
 */
export type GateSliceCpu =
  | { kind: 'no-cgroup-v2'; reason: string }
  | {
      kind: 'cgroup'
      cgroup: string
      /** Tightest `cpu.max` above the weighted slice (or null: unbounded). */
      aboveSliceQuotaCores: number | null
      /** Weighted `.slice` unit and its share of the parent's cores (null: no slice / no `cpu.weight`). */
      weight: { slice: string; share: number } | null
      /** Tightest `cpu.max` on the slice and below it (the whole chain when there is no slice). */
      quotaCores: number | null
    }

function readOptional(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code
    if (code === 'ENOENT' || code === 'ENOTDIR') return null
    throw error
  }
}

function cpuMaxCores(dir: string): number | null {
  const raw = readOptional(join(dir, 'cpu.max'))?.trim()
  if (raw === undefined) return null
  const [quota, period, ...rest] = raw.split(/\s+/)
  if (quota === 'max' && rest.length === 0) return null
  const q = Number(quota)
  const p = Number(period)
  if (rest.length || !Number.isSafeInteger(q) || !Number.isSafeInteger(p) || q <= 0 || p <= 0)
    throw new Error(`malformed ${join(dir, 'cpu.max')}: ${JSON.stringify(raw)}`)
  return q / p
}

function cpuWeight(dir: string): number | null {
  const raw = readOptional(join(dir, 'cpu.weight'))?.trim()
  if (raw === undefined) return null
  const weight = Number(raw)
  if (!Number.isSafeInteger(weight) || weight < 1)
    throw new Error(`malformed ${join(dir, 'cpu.weight')}: ${JSON.stringify(raw)}`)
  return weight
}

const minQuota = (a: number | null, b: number | null) =>
  a === null ? b : b === null ? a : Math.min(a, b)

export function readGateSliceCpu(
  env: Env,
  fsRoot = '/sys/fs/cgroup',
  procCgroup = '/proc/self/cgroup',
): GateSliceCpu {
  let cgroup = env.KOVO_GATE_CGROUP
  if (!cgroup) {
    const membership = readOptional(procCgroup)
    if (membership === null) return { kind: 'no-cgroup-v2', reason: `${procCgroup} absent` }
    const unified = membership.split('\n').find(line => line.startsWith('0::'))
    if (!unified) return { kind: 'no-cgroup-v2', reason: 'no unified (v2) hierarchy entry' }
    cgroup = unified.slice(3)
  }
  const segments = cgroup.split('/').filter(Boolean)
  if (segments.some(segment => segment === '.' || segment === '..'))
    throw new Error(`KOVO_GATE_CGROUP must be a cgroup path (got ${JSON.stringify(cgroup)})`)
  const dirAt = (depth: number) => join(fsRoot, ...segments.slice(0, depth))
  let sliceDepth = segments.length
  while (sliceDepth > 0 && !segments[sliceDepth - 1]!.endsWith('.slice')) sliceDepth -= 1
  let aboveSliceQuotaCores: number | null = null
  let quotaCores: number | null = null
  for (let depth = 0; depth <= segments.length; depth += 1) {
    const cores = cpuMaxCores(dirAt(depth))
    if (sliceDepth > 0 && depth < sliceDepth)
      aboveSliceQuotaCores = minQuota(aboveSliceQuotaCores, cores)
    else quotaCores = minQuota(quotaCores, cores)
  }
  let weight: { slice: string; share: number } | null = null
  const own = sliceDepth > 0 ? cpuWeight(dirAt(sliceDepth)) : null
  if (own !== null) {
    const parent = dirAt(sliceDepth - 1)
    const sliceName = segments[sliceDepth - 1]!
    let total = own
    for (const entry of readdirSync(parent, { withFileTypes: true })) {
      if (!entry.isDirectory() || entry.name === sliceName) continue
      const sibling = join(parent, entry.name)
      const siblingWeight = cpuWeight(sibling)
      const events = readOptional(join(sibling, 'cgroup.events'))
      if (siblingWeight !== null && (events === null || /^populated 1$/m.test(events)))
        total += siblingWeight
    }
    weight = { slice: segments.slice(0, sliceDepth).join('/'), share: own / total }
  }
  return { kind: 'cgroup', cgroup, aboveSliceQuotaCores, weight, quotaCores }
}

/** Checker threads the slice guarantees: floor of its quota/weight cores, at least 1, never above `parallelism`. */
export function sliceCheckerCount(cpu: GateSliceCpu, parallelism: number): number {
  if (cpu.kind === 'no-cgroup-v2') return Math.max(1, parallelism)
  let cores = Math.min(parallelism, cpu.aboveSliceQuotaCores ?? parallelism)
  if (cpu.weight) cores *= cpu.weight.share
  cores = Math.min(cores, cpu.quotaCores ?? cores)
  return Math.max(1, Math.floor(cores))
}

/**
 * The checker run for a compiler: native (>= 7) gets n checkers, derived from the gate slice
 * ({@link sliceCheckerCount}, `os.availableParallelism()` off cgroup v2); `KOVO_TSC_CHECKERS` overrides it.
 * TS 5/6 is legacy. The tsc budget's memory ceiling is judged at this same count.
 */
export function tscCheckerRun(
  compiler: TscCompiler,
  env: Env,
  slice: () => GateSliceCpu = () => readGateSliceCpu(env),
  parallelism: number = availableParallelism(),
): TscCheckerRun {
  if (compiler.major < 7) return { kind: 'legacy' }
  const raw = env.KOVO_TSC_CHECKERS
  const checkers =
    raw === undefined || raw === '' ? sliceCheckerCount(slice(), parallelism) : Number(raw)
  if (!Number.isSafeInteger(checkers) || checkers < 1)
    throw new Error(`KOVO_TSC_CHECKERS must be a positive integer (got ${JSON.stringify(raw)})`)
  return { kind: 'native', checkers }
}

/** `--checkers <n>` for a native run only; TS 5/6 argv is unchanged. */
export function tscCheckerArgs(checkerRun: TscCheckerRun): string[] {
  return checkerRun.kind === 'native' ? ['--checkers', String(checkerRun.checkers)] : []
}

/** Which tree keyed a cache snapshot: the checkout's own HEAD tree, or (fallback) its merge base with `base`. */
type CacheSlot = { seed: 'tree-cache' | 'base-cache'; tree: string; key: string }

/**
 * The snapshot keys, most exact first: HEAD's tree (a green check of this exact tree, e.g. the merge gate whose tip
 * became the new `main`), then the merge-base tree. A green run publishes under both, so advancing `main` finds the
 * last gate's snapshot through the next checkout's merge base. Equal trees collapse to one slot.
 */
function cacheSlots(root: string, env: Env, base: string, compiler: TscCompiler): CacheSlot[] {
  const commit = git(root, env, ['rev-parse', '--verify', '--end-of-options', `${base}^{commit}`])
  const fork = git(root, env, ['merge-base', '--all', commit, 'HEAD'])
  if (!/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(fork)) throw new Error('ambiguous merge base')
  const head = git(root, env, ['rev-parse', '--verify', 'HEAD^{tree}'])
  const forkTree = git(root, env, ['rev-parse', '--verify', `${fork}^{tree}`])
  const tsconfig = sha256(readFileSync(join(root, 'tsconfig.json')))
  const lockfile = sha256(readFileSync(join(root, 'package-lock.json')))
  const slot = (seed: CacheSlot['seed'], tree: string): CacheSlot => ({
    seed,
    tree,
    key: tscCacheKey({ tsconfig, lockfile, compiler, tree }),
  })
  return head === forkTree
    ? [slot('base-cache', forkTree)]
    : [slot('tree-cache', head), slot('base-cache', forkTree)]
}

function cacheDirectory(root: string, env: Env): string {
  const base = env.KOVO_TSC_CACHE_DIR || env.KOVO_STATE_DIR || join(homedir(), '.cache', 'kovo')
  const directory = resolve(root, base, 'tsc-cache')
  const check = (path: string) => {
    if (path === '/tmp' || path.startsWith('/tmp/'))
      throw new Error('tsc cache cannot live under /tmp')
  }
  check(directory)
  mkdirSync(directory, { recursive: true, mode: 0o700 })
  const real = realpathSync(directory)
  check(real)
  return real
}

function atomicWrite(file: string, write: (temp: string) => void): void {
  const temp = `${file}.${randomUUID()}.tmp`
  try {
    write(temp)
    renameSync(temp, file)
  } finally {
    rmSync(temp, { force: true })
  }
}

function discardSnapshot(cache: string, previous: Stats): void {
  const current = statSync(cache, { throwIfNoEntry: false })
  if (current?.ino === previous.ino && current.ctimeMs === previous.ctimeMs)
    rmSync(cache, { force: true })
}

// Keep the existing seed and its path anchors in one snapshot so readers see the same generation of both.
function installSnapshot(
  cache: string,
  staged: string,
  local: string,
  root: string,
): Stats | undefined {
  const previous = statSync(cache, { throwIfNoEntry: false })
  if (!previous) return undefined
  try {
    const { raw, origin } = JSON.parse(readFileSync(cache, 'utf8'))
    if (typeof raw !== 'string' || typeof origin !== 'string')
      throw new Error('invalid cache snapshot')
    writeFileSync(staged, raw)
    writeFileSync(`${staged}${ORIGIN_SUFFIX}`, origin)
    const seed = install(staged, local, root)
    if (!seed.installed) throw new Error(seed.reason)
    return previous
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT' && !existsSync(cache)) return undefined
    discardSnapshot(cache, previous)
    throw error
  }
}

function publishSnapshot(
  caches: readonly string[],
  staged: string,
  local: string,
  root: string,
): void {
  const saved = publish(root, local, staged, null)
  if (!saved.ok) throw new Error(saved.reason)
  const pair = readSeedPair(staged)
  if (!pair.ok) throw new Error(pair.reason)
  const snapshot = JSON.stringify(pair.value)
  for (const cache of caches)
    atomicWrite(cache, temp => writeFileSync(temp, snapshot, { mode: 0o600 }))
  const directory = dirname(caches[0]!)
  const entries = readdirSync(directory, { withFileTypes: true })
    .filter(entry => entry.isFile() && buildInfoName.test(entry.name))
    .map(entry => join(directory, entry.name))
    .flatMap(file => {
      const stat = statSync(file, { throwIfNoEntry: false })
      return stat ? [{ file, time: stat.mtimeMs }] : []
    })
    .sort((a, b) => b.time - a.time || a.file.localeCompare(b.file))
  for (const { file } of entries.slice(CACHE_ENTRIES)) rmSync(file, { force: true })
}

/**
 * Bootstrap misses from the seed transport already used by remote gates and worker worktrees: the warm worktree
 * buildinfo, a remote gate's shipped seed (`KOVO_GATE_TSC_CACHE`, remote-tsc-seed.mts), then the merge-promoted main seed.
 */
function bootstrap(
  root: string,
  env: Env,
  warm: string | undefined,
  staged: string,
  local: string,
  log: (s: string) => void,
) {
  const seeds = hostTscSeedFiles(env)
  for (const path of new Set([warm, env.KOVO_GATE_TSC_CACHE, seeds.main])) {
    if (!path) continue
    let seed = path
    if (
      path === warm &&
      path.endsWith(`/${LOCAL_BUILDINFO}`) &&
      !existsSync(`${path}${ORIGIN_SUFFIX}`)
    ) {
      const result = publish(dirname(dirname(path)), path, staged, null)
      if (!result.ok) {
        if (result.reason !== 'no_buildinfo')
          log(`typecheck: worktree seed rejected (${result.reason})`)
        continue
      }
      seed = staged
    }
    const result = install(seed, local, root)
    if (result.installed) return true
    if (result.reason !== 'missing') log(`typecheck: bootstrap seed rejected (${result.reason})`)
  }
  return false
}

/**
 * True when a failed incremental run is the compiler rejecting its scratch buildinfo (never user code), so a clean
 * run decides the verdict: every diagnostic names the random scratch buildinfo file, or the compiler crashed while
 * reading it -- a TS 5/6 JS stack in the builder-program reader, or a TS 7 Go panic in its incremental package.
 */
export function tscRejectedBuildInfo(result: CompilerResult, local: string): boolean {
  if (result.error || result.signal || !result.status) return false
  const output = `${result.stdout}\n${result.stderr}`
  const diagnostics = output.split('\n').filter(line => /error TS\d+:/.test(line))
  if (diagnostics.length) return diagnostics.every(line => line.includes(basename(local)))
  if (/\bat (?:createBuilderProgramUsingIncrementalBuildInfo|readBuilderProgram)\b/.test(output))
    return true
  return (
    /^goroutine \d+ \[/m.test(output) && /\/internal\/(?:execute\/)?incremental[./]/.test(output)
  )
}

export function runIncrementalTsc({
  root,
  env = process.env,
  base = env.KOVO_GATE_BASE_REF || env.KOVO_MERGE_STREAM_BASE || 'main',
  warmBuildInfo,
  gate = false,
  log = line => process.stderr.write(`${line}\n`),
  run = args =>
    spawnSync(process.execPath, [TSC_BIN, ...args], {
      cwd: root,
      env,
      encoding: 'utf8',
      maxBuffer: TSC_MAX_OUTPUT_BYTES,
    }),
}: {
  root: string
  env?: Env
  base?: string
  warmBuildInfo?: string
  gate?: boolean
  log?: (line: string) => void
  run?: (args: string[]) => CompilerResult
}): IncrementalTscResult {
  const args = ['--noEmit', '--project', 'tsconfig.json', '--pretty', 'false']
  if (gate) args.push('--diagnostics')
  // An unreadable compiler identity cannot key a cache or pick flags: the clean run below reports the real failure.
  let compiler: TscCompiler | Error
  try {
    compiler = tscCompilerIdentity(root)
  } catch (error) {
    compiler = error instanceof Error ? error : new Error(String(error))
  }
  const checkerRun = compiler instanceof Error ? compiler : tscCheckerRun(compiler, env)
  if (!(checkerRun instanceof Error)) {
    const checkers = tscCheckerArgs(checkerRun)
    if (checkers.length) log(`typecheck: checkers=${checkers[1]}`)
    args.push(...checkers)
  }
  const exec = (argv: string[]): IncrementalTscResult => ({ ...run(argv), checkerRun })
  const transport = join(root, LOCAL_BUILDINFO)
  if (gate) rmSync(`${transport}.sha`, { force: true })
  if (env.KOVO_NO_TSC_CACHE === '1' || env.KOVO_TSC_INCREMENTAL === '0') return exec(args)

  let local: string | undefined
  let scratch: string | undefined
  try {
    let caches: string[]
    let cache: string | undefined
    let hit: Stats | undefined
    try {
      if (compiler instanceof Error) throw compiler
      const slots = cacheSlots(root, env, base, compiler)
      const directory = cacheDirectory(root, env)
      caches = slots.map(s => join(directory, `${s.key}.tsbuildinfo`))
      mkdirSync(dirname(transport), { recursive: true })
      scratch = mkdtempSync(join(dirname(transport), 'tsc-seed-'))
      // Keep the compiler file at the same depth as the existing remote transport's relative paths.
      local = `${transport}.${randomUUID()}.tsbuildinfo`
      const staged = join(scratch, 'seed.tsbuildinfo')
      let slot = slots[0]!
      for (const [i, candidate] of caches.entries()) {
        hit = installSnapshot(candidate, staged, local, root)
        if (!hit) continue
        cache = candidate
        slot = slots[i]!
        break
      }
      const warm = warmBuildInfo ?? (gate ? transport : undefined)
      const seeded = hit || bootstrap(root, env, warm, staged, local, log)
      log(
        `typecheck: seed=${hit ? slot.seed : seeded ? 'bootstrap' : 'cold'} tree=${slot.tree.slice(0, 12)}`,
      )
    } catch (error) {
      if (local) rmSync(local, { force: true })
      log(`typecheck: cache unavailable (${error}); running clean tsc`)
      return exec(args)
    }

    const result = exec([...args, '--incremental', '--tsBuildInfoFile', local])
    if (tscRejectedBuildInfo(result, local)) {
      rmSync(local, { force: true })
      try {
        if (hit && cache) discardSnapshot(cache, hit)
      } catch (error) {
        log(`typecheck: could not remove rejected cache snapshot (${error})`)
      }
      log(
        `typecheck: compiler rejected its buildinfo (${result.stderr.trim() || result.stdout.trim()}); running clean tsc`,
      )
      return exec(args)
    }
    if (result.status === 0 && !result.error) {
      try {
        const compiledBuildInfo = local
        if (gate) {
          // Remote pull-back and merge-stream still consume this worktree-local transport file.
          const head = git(root, env, ['rev-parse', '--verify', 'HEAD'])
          atomicWrite(transport, temp => copyFileSync(compiledBuildInfo, temp))
          atomicWrite(`${transport}.sha`, temp => writeFileSync(temp, `${head}\n`))
        }
        publishSnapshot(caches, join(scratch, 'output.tsbuildinfo'), compiledBuildInfo, root)
      } catch (error) {
        log(`typecheck: could not publish buildinfo (${error})`)
      }
    }
    return result
  } finally {
    if (local) rmSync(local, { force: true })
    if (scratch) rmSync(scratch, { recursive: true, force: true })
  }
}

/**
 * The check-tsc-budget verdict of one clean `gate: true` (`--diagnostics`) compiler run: the gate typecheck's second
 * half, judged identically by worker-gate (this CLI) and pre-enqueue (pre-enqueue-tree-check.mts), so both record the
 * one gate typecheck memo check (gate-memo.mts GATE_TSC_MEMO).
 *
 * `unjudged` is no verdict on the tree: the compiler identity was unreadable (no known checker count), or the ONLY
 * violation is the host-load-sensitive wall-time ceiling. Callers map it to an infra fault (pre-enqueue
 * `inconclusive`, gate exit INFRA_FAULT_EXIT), never a branch refusal. `over-budget` (memory growth, missing
 * diagnostics) is a conclusive FAIL.
 */
export type GateTscBudget =
  | { readonly kind: 'pass'; readonly line: string }
  | { readonly kind: 'over-budget'; readonly line: string }
  | { readonly kind: 'unjudged'; readonly line: string }

export function gateTscBudgetVerdict(result: IncrementalTscResult): GateTscBudget {
  if (result.checkerRun instanceof Error)
    return {
      kind: 'unjudged',
      line: `check-tsc-budget: INFRA — tsc run has no known checker count (${result.checkerRun.message})`,
    }
  const diagnostics = parseTscDiagnostics(`${result.stdout}\n${result.stderr}`)
  const budget = evaluateTscBudget(diagnostics, result.checkerRun)
  const line = formatTscBudgetVerdict(budget)
  if (budget.ok) return { kind: 'pass', line }
  const untimed = evaluateTscBudget(diagnostics, result.checkerRun, {
    maxTotalTimeSec: Number.POSITIVE_INFINITY,
  })
  return untimed.ok
    ? { kind: 'unjudged', line: line.replace('check-tsc-budget: FAIL', 'check-tsc-budget: INFRA') }
    : { kind: 'over-budget', line }
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
) {
  const gate = process.argv[2] === '--gate'
  // GATE-CACHE-S1 shadow: the gate typecheck re-runs as one traced gate unit (null: cache off / already traced).
  const shadowed = gate && process.argv.length === 3 ? runGateUnitShadowed({ lane: 'tsc', inputs: [], tempRoots: [] }) : null
  if (shadowed !== null) process.exitCode = shadowed
  else if (process.argv.length !== (gate ? 3 : 2)) {
    process.stderr.write('usage: node scripts/lib/incremental-tsc.mts [--gate]\n')
    process.exitCode = 2
  } else {
    // worker-gate terminates the process group. Let the compiler exit and the outer finally clean scratch.
    process.on('SIGTERM', () => {
      process.exitCode = 143
    })
    const result = runIncrementalTsc({ root: process.cwd(), gate })
    process.stdout.write(result.stdout ?? '')
    process.stderr.write(result.stderr ?? '')
    if (result.error || result.signal)
      process.stderr.write(`typecheck: ${result.error ?? result.signal}\n`)
    process.exitCode = result.signal
      ? 128 + constants.signals[result.signal]
      : result.error
        ? 1
        : (result.status ?? 1)
    // CI's memory/time ceilings, judged on the gate's own (deciding) compiler run: no second typecheck.
    if (gate && process.exitCode === 0) {
      const budget = gateTscBudgetVerdict(result)
      process.stderr.write(`${budget.line}\n`)
      switch (budget.kind) {
        case 'pass':
          break
        case 'over-budget':
          process.exitCode = 1
          break
        case 'unjudged': // worker-gate reads 75 as INFRA (re-gate, never blame)
          process.exitCode = INFRA_FAULT_EXIT
          break
        default:
          assertNever(budget)
      }
    }
  }
}
