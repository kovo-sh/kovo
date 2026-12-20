#!/usr/bin/env node
/**
 * Single-process, single-parse static-check runner (Test-Suite v2 Phase 0c, `t2-p1-ast-and-batch`).
 *
 * `scripts/worker-gate.sh` used to fork one Node VM per static/AST check (~19 processes, each
 * re-loading `typescript` and re-parsing the same `src/server/**` / `tests/**` files: ~18s CPU).
 * This runner executes every declared check in ONE process:
 *
 *   1. Shared parse cache. A synchronous module hook (`module.registerHooks`) resolves every
 *      `import ts from 'typescript-v6'` made by a check to a shim whose `createSourceFile` is memoized
 *      by (resolved absolute path, parse options, script kind) and verified by exact source-text
 *      equality, so each file is parsed once no matter how many checks (or which label style,
 *      relative vs absolute, numeric target or TS 6 `CreateSourceFileOptions`) ask for it. A miss
 *      parses through the per-tree program cache (`scripts/lib/static-program-cache.mts`), so the
 *      ASTs of direct parses and of the checks' typed programs (`ctx.programs`) are one set. The check
 *      scripts themselves are untouched, so `node scripts/check-*.ts` keeps working standalone.
 *   2. In-process execution. A check script that exports `main` (`export function main(...)`) is
 *      imported and its `main(args, ctx)` called with `process.argv` set exactly as the CLI would see it
 *      (`ctx`: the checkout's per-tree `StaticCheckContext`, shared by every check of the run).
 *      `process.exit` is emulated faithfully: the FIRST exit code wins and all later output (e.g. a
 *      surrounding `catch` that would never have run for real) is discarded. stdout+stderr are
 *      captured per check in write order; an uncaught throw is exit 1 with its stack, like Node.
 *      `process.exitCode` set by `main` is honoured and reset between checks.
 *   3. Mandatory in-process `main` (NO-SCRIPT-BLOAT b). A registered script without an exported `main` (or whose
 *      source cannot be read) fails closed: a silent `node <script>` fork re-loads TypeScript and re-parses the tree.
 *      `--subprocess` (A/B timing) runs every check as `node <script> <args>` with identical exit/output semantics.
 *
 *   4. Hard per-check wall clock (bls-15 D-F5, `--check-timeout-ms`, default DEFAULT_CHECK_TIMEOUT_MS). A timed-out
 *      subprocess check gets SIGTERM (SIGKILL after CHECK_KILL_GRACE_MS), reports exit 124 with a diagnostic, and the
 *      run continues. An in-process check cannot be pre-empted: on timeout it reports exit 124, the run stops (the
 *      abandoned check still owns process-wide state), lists the checks that did not run, and the CLI exits hard. A
 *      CPU-bound synchronous hang never yields to the timer; `--subprocess` bounds every check unconditionally.
 *   5. Structural spawn ceiling (NO-SCRIPT-BLOAT b; never a wall-clock threshold). Every in-process check's child
 *      processes are counted (`scripts/lib/static-check-spawn-meter.mts`); more than STATIC_CHECK_SPAWN_CEILING fails
 *      the check (0 for a pure AST check, a small constant for a git-diff one, never O(commits) / O(files)). Checks
 *      that parse a shared file with diverging parse keys (`setParentNodes` / `jsDocParsingMode`) are warned.
 *
 * The authoritative check list lives in `scripts/worker-gate.sh` (`static_check "label" node
 * scripts/check-*.ts ...`); the gate writes it as TSV and passes `--specs`. Standalone runs fetch
 * the same list via `bash scripts/worker-gate.sh --print-static-checks` (`--from-gate`, default).
 *
 * Usage:
 *   node scripts/run-static-checks.ts                      # gate's list, human report, exit 0/1/75
 *   node scripts/run-static-checks.ts --specs <file.tsv> --log-dir <dir>
 *        # gate mode: writes <dir>/static-<i>.log + static-<i>.rc.t (start/end epoch seconds) + static-<i>.rc per
 *        # check, and <dir>/static-firstfail (label of the first failing check, for fail-fast; first writer wins)
 *   node scripts/run-static-checks.ts --specs <file.tsv> --log-dir <dir> --shard 2/4
 *        # one lane (merge gate: scripts/lib/gate-static.sh; pre-enqueue: scripts/lib/pre-enqueue-static-ratchets.mts):
 *        # run only the checks the longest-first partitioner (scripts/lib/static-check-lanes.mts) gives lane 2 of 4, in
 *        # registry order, on one shared parse cache; <i> stays the spec's position in <file.tsv>, so lanes share a log dir
 *   node scripts/run-static-checks.ts --specs <file.tsv> --print-lanes 4   # the lane (1..4) of each spec, one per line
 *   node scripts/run-static-checks.ts --only check-empty-catch,check-layer-boundaries [--json] [--stats]
 *   node scripts/run-static-checks.ts --subprocess         # force one process per check (A/B timing)
 *   node scripts/run-static-checks.ts --changed-only --base main  # worker run: skip file-local checks no changed
 *        # .ts/.mts file reaches (scripts/lib/changed-file-static-scope.mts; fails closed to full-repo; never in gate mode)
 *   node scripts/run-static-checks.ts --check-timeout-ms 60000  # per-check hard wall clock (exit 75 on timeout)
 *   node scripts/run-static-checks.ts --no-cache   # skip the per-file findings store (scripts/lib/static-check-file-cache.mts)
 *   node scripts/run-static-checks.ts --resolve-ci-base <sha|''> >> "$GITHUB_ENV"
 *        # CI: print `KOVO_GATE_BASE_REF=<sha>` (PR base / push `before`, else HEAD~1; exit 2 if neither
 *        # resolves) so `.github/workflows/verify.yml` runs this exact registry with an explicit base.
 *
 * Spec TSV: one check per line, `label<TAB>node<TAB>scripts/check-x.ts[<TAB>arg]...`.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript-v6'
import { shadowStaticLane, UNIT_INDICES_FLAG } from './lib/gate-unit-cache-static.mts'
import {
  INFRA_FAULT_EXIT,
  closeExit,
  exitStatus,
  gateVerdict,
  STATIC_CHECK_EXITS,
} from './lib/merge-infra-verdict.mts'
import type * as StaticProgramCache from './lib/static-program-cache.mts'
import type { StaticCheckContext } from './lib/static-program-cache.mts'
import {
  createSourceFileCache as createParseCache,
  inferScriptKind,
  installSharedTypescript,
} from './lib/static-typescript-hook.mts'
import type { CreateSourceFile, ParseCacheOptions, ParseCacheStats } from './lib/static-typescript-hook.mts'
import { createParseKeyMonitor, installSpawnMeter, spawnCeilingBreach, type SpawnMeter } from './lib/static-check-spawn-meter.mts'
import {
  GATE_SPECS_TIMEOUT_MS,
  missingRequiredChecks,
  parseStaticCheckSpecs,
  specId,
  supportsInProcess,
  type StaticCheckSpec,
} from './lib/static-check-specs.mts'
import {
  parseStaticCheckShard,
  staticCheckLanes,
  staticCheckShardIndices,
  type StaticCheckShard,
} from './lib/static-check-lanes.mts'
import { fileCacheStats, perFileFindingsCache, STATIC_CHECK_CACHE_ENV } from './lib/static-check-file-cache.mts'

export { installSharedTypescript } from './lib/static-typescript-hook.mts'
export type { ParseCacheOptions, ParseCacheStats } from './lib/static-typescript-hook.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export type StaticCheckMode = 'in-process' | 'subprocess'

export interface StaticCheckResult {
  index: number
  label: string
  script: string
  args: string[]
  mode: StaticCheckMode
  code: number
  output: string
  durationMs: number
  /** The check hit its wall clock (`code` is CHECK_TIMEOUT_EXIT_CODE). */
  timedOut: boolean
  /** Child processes the in-process check launched (`null`: subprocess mode, not metered). */
  spawns: number | null
}

/** ~16 MiB of source: all of src/server (~13.5M) shared by the server-side ratchets, ~0.5 GB heap. */
export const DEFAULT_PARSE_CACHE_MAX_CHARS = 16 * 1024 * 1024

export function createSourceFileCache(
  realCreate: CreateSourceFile = ts.createSourceFile,
  cwd: string = process.cwd(),
  options: ParseCacheOptions = {},
) {
  return createParseCache(realCreate, cwd, {
    ...options,
    maxRetainedChars: options.maxRetainedChars ?? DEFAULT_PARSE_CACHE_MAX_CHARS,
  })
}

/** Operator wall clock per static check (each finishes in seconds; check-kernel-review walks git history). */
export const DEFAULT_CHECK_TIMEOUT_MS = 10 * 60_000
/** Upper bound for `--check-timeout-ms`: one CI job's wall clock. */
export const CHECK_TIMEOUT_CEILING_MS = 6 * 60 * 60_000
/** SIGTERM -> SIGKILL escalation grace for a timed-out subprocess check. */
export const CHECK_KILL_GRACE_MS = 3_000
/** One local `git rev-parse --verify` for the CI base. */
export const GIT_VERIFY_TIMEOUT_MS = 30_000
/** `timeout(1)` convention for a check killed by its wall clock. */
export const CHECK_TIMEOUT_EXIT_CODE = 124

// ---------------------------------------------------------------------------------------------
// Shared single-parse cache
// ---------------------------------------------------------------------------------------------

/**
 * The checkout's per-tree context: one `createPerTreeProgramCache` (registered STATIC_PROGRAM_CACHE_MAX_BYTES ceiling,
 * eviction telemetry on stderr) over `rootDir`. Null when the runner's tree lacks the cache module (fixtures copying
 * this runner alone): its checks then run with standalone semantics.
 */
async function sharedTreeContext(rootDir: string): Promise<{ ctx: StaticCheckContext } | null> {
  const lib = fileURLToPath(new URL('./lib/static-program-cache.mts', import.meta.url))
  if (!existsSync(lib)) return null
  const m = (await import(pathToFileURL(lib).href)) as typeof StaticProgramCache
  const text = (rel: string): string => {
    const path = resolve(rootDir, rel)
    return existsSync(path) ? readFileSync(path, 'utf8') : ''
  }
  const programs = m.createPerTreeProgramCache({
    lockfileSha: m.gitBlobOid(text('package-lock.json')),
    maxBytes: m.STATIC_PROGRAM_CACHE_MAX_BYTES,
    onEvict: e =>
      process.stderr.write(
        `run-static-checks: static-program-cache evicted ${e.treeOid} (${e.freedBytes}B; ${e.totalBytes}/${e.maxBytes}B)\n`,
      ),
  })
  // The on-disk checkout is one tree: ASTs are content-addressed, so its label only scopes program reuse.
  const treeOid = `worktree:${m.gitBlobOid(rootDir)}`
  const tree = { root: rootDir, treeOid, checkerTreeOid: m.gitBlobOid(text('tsconfig.json')) }
  return { ctx: { tree, programs, findings: url => perFileFindingsCache(url) } }
}

/**
 * `createSourceFile` served by the per-tree cache. Like the doorkeeper, a path's first direct sighting parses outside
 * it (single-consumer scans never occupy the tree's memory); a repeat is shared with every typed program. The shared
 * tree carries the caller's label; `restore` keeps its absolute name for the runner to put back after each check. A
 * script kind its extension does not imply skips the cache.
 */
function treeParse(ctx: StaticCheckContext, stats: () => ParseCacheStats, restore: Map<ts.SourceFile, string>): CreateSourceFile {
  const seen = new Set<string>()
  type Target = ts.ScriptTarget | ts.CreateSourceFileOptions
  return ((fileName: string, text: string, target: Target, parents?: boolean, kind?: ts.ScriptKind) => {
    if (kind !== undefined && kind !== inferScriptKind(fileName, undefined)) {
      stats().bypassed += 1
      return ts.createSourceFile(fileName, text, target, parents, kind)
    }
    const path = resolve(ctx.tree.root, fileName)
    if (!seen.has(path)) {
      seen.add(path)
      return ts.createSourceFile(fileName, text, target, parents, kind)
    }
    const sf = ctx.programs.sourceFile(ctx.tree, fileName, text, target)
    if (!restore.has(sf)) restore.set(sf, sf.fileName)
    sf.fileName = fileName
    return sf
  }) as CreateSourceFile
}

// ---------------------------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------------------------

class CheckExit extends Error {
  readonly code: number
  constructor(code: number) {
    super(`process.exit(${code})`)
    this.code = code
  }
}

function normalizeExitCode(code: unknown): number {
  if (code === undefined || code === null || code === '') return 0
  const n = typeof code === 'number' ? code : Number(code)
  return Number.isInteger(n) ? n & 0xff : 1
}

type WriteFn = typeof process.stdout.write

interface CheckRun {
  code: number
  output: string
  timedOut: boolean
}

const WALL_CLOCK_EXPIRED: unique symbol = Symbol('run-static-checks.wall-clock-expired')

const timeoutNote = (spec: StaticCheckSpec, timeoutMs: number, how: string): string =>
  `\nrun-static-checks: TIMEOUT ${spec.script} exceeded ${timeoutMs}ms (${how}); raise --check-timeout-ms only if it is legitimately slow\n`

async function runInProcess(
  abs: string,
  spec: StaticCheckSpec,
  timeoutMs: number,
  ctx: StaticCheckContext | null,
): Promise<CheckRun> {
  // Import BEFORE rewriting process.argv: each check's `isMain` guard compares argv[1] at module
  // evaluation and must see the runner, never itself (else its top-level CLI would run on import).
  let mod: { main?: (argv: string[], ctx?: StaticCheckContext) => unknown }
  try {
    mod = (await import(pathToFileURL(abs).href)) as typeof mod
  } catch (err) {
    return { code: 1, output: `${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`, timedOut: false }
  }
  if (typeof mod.main !== 'function') return { code: 1, output: `${spec.script} does not export main()\n`, timedOut: false }
  const chunks: string[] = []
  let exited: number | null = null
  const capture = ((chunk: unknown, encodingOrCb?: unknown, cb?: unknown): boolean => {
    if (exited === null) {
      chunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk as Uint8Array).toString('utf8'))
    }
    const done = typeof encodingOrCb === 'function' ? encodingOrCb : cb
    if (typeof done === 'function') queueMicrotask(() => (done as () => void)())
    return true
  }) as WriteFn
  const saved = {
    argv: process.argv,
    exit: process.exit,
    exitCode: process.exitCode,
    stdout: process.stdout.write,
    stderr: process.stderr.write,
  }
  process.argv = [process.execPath, abs, ...spec.args]
  process.exitCode = undefined
  process.exit = ((code?: unknown): never => {
    if (exited === null) exited = normalizeExitCode(code ?? process.exitCode)
    throw new CheckExit(exited)
  }) as typeof process.exit
  process.stdout.write = capture
  process.stderr.write = capture
  let code: number
  let timedOut = false
  let wallTimer: NodeJS.Timeout | undefined
  const wallClock = new Promise<typeof WALL_CLOCK_EXPIRED>(resolveTimeout => {
    wallTimer = setTimeout(() => resolveTimeout(WALL_CLOCK_EXPIRED), timeoutMs)
  })
  try {
    const ret = await Promise.race([Promise.resolve(mod.main([...spec.args], ctx ?? undefined)), wallClock])
    if (ret === WALL_CLOCK_EXPIRED && exited === null) {
      timedOut = true
      code = CHECK_TIMEOUT_EXIT_CODE
    } else {
      code = exited ?? (typeof ret === 'number' ? normalizeExitCode(ret) : normalizeExitCode(process.exitCode))
    }
  } catch (err) {
    if (exited !== null) {
      code = exited
    } else {
      code = 1
      chunks.push(`${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`)
    }
  } finally {
    clearTimeout(wallTimer)
    if (timedOut) chunks.push(timeoutNote(spec, timeoutMs, 'in-process; abandoned, remaining checks not run'))
    process.argv = saved.argv
    process.exit = saved.exit
    process.exitCode = saved.exitCode
    process.stdout.write = saved.stdout
    process.stderr.write = saved.stderr
  }
  return { code, output: chunks.join(''), timedOut }
}

function runSubprocess(abs: string, spec: StaticCheckSpec, rootDir: string, timeoutMs: number): Promise<CheckRun> {
  return new Promise(resolvePromise => {
    const chunks: string[] = []
    let timedOut = false
    let settled = false
    let killTimer: NodeJS.Timeout | undefined
    const child = spawn(process.execPath, [abs, ...spec.args], { cwd: rootDir, stdio: ['ignore', 'pipe', 'pipe'] })
    const settle = (code: number): void => {
      if (settled) return
      settled = true
      clearTimeout(wallTimer)
      clearTimeout(killTimer)
      if (timedOut) chunks.push(timeoutNote(spec, timeoutMs, `subprocess; SIGTERM, SIGKILL after ${CHECK_KILL_GRACE_MS}ms`))
      resolvePromise({ code: timedOut ? CHECK_TIMEOUT_EXIT_CODE : code, output: chunks.join(''), timedOut })
    }
    const wallTimer = setTimeout(() => {
      timedOut = true
      child.kill('SIGTERM')
      // Settle at SIGKILL even if a grandchild still holds the pipes ('close' would wait for it).
      killTimer = setTimeout(() => {
        child.kill('SIGKILL')
        child.stdout.destroy()
        child.stderr.destroy()
        settle(CHECK_TIMEOUT_EXIT_CODE)
      }, CHECK_KILL_GRACE_MS)
    }, timeoutMs)
    child.stdout.setEncoding('utf8').on('data', (d: string) => chunks.push(d))
    child.stderr.setEncoding('utf8').on('data', (d: string) => chunks.push(d))
    child.on('error', err => {
      chunks.push(`${err.message}\n`)
      settle(127)
    })
    child.on('close', (status, signal) => settle(exitStatus(closeExit(status, signal, ''))))
  })
}

export interface RunStaticChecksOptions {
  rootDir?: string
  /** Force `node <script>` per check (no shared parse cache). */
  subprocess?: boolean
  /** Hard wall clock per check (default DEFAULT_CHECK_TIMEOUT_MS). */
  checkTimeoutMs?: number
  /** Registry index of each spec (a `--shard` lane runs a subset but reports registry indices). Default: position. */
  indices?: readonly number[]
  /** The checkout's shared per-tree context handed to every in-process `main` (null: standalone semantics). */
  ctx: StaticCheckContext | null
  /** Per-check child-process counter (required in-process; `null` only with `subprocess`). */
  spawnMeter: SpawnMeter | null
  onStart?: (spec: StaticCheckSpec) => void
  onResult?: (result: StaticCheckResult) => void
}

const noMain = (script: string): CheckRun => ({
  code: 1,
  output: `${script} does not export main(): every registered static check runs in-process (NO-SCRIPT-BLOAT b); ` +
    'add `export function main(argv, ctx)` instead of a top-level CLI\n',
  timedOut: false,
})

/**
 * Run every spec sequentially (one process, shared parse cache), in declaration order. Stops after an in-process
 * timeout (the abandoned check still owns process-wide state), so `results.length < specs.length` means checks did not run.
 */
export async function runStaticChecks(specs: readonly StaticCheckSpec[], options: RunStaticChecksOptions): Promise<StaticCheckResult[]> {
  const rootDir = resolve(options.rootDir ?? process.cwd())
  const timeoutMs = options.checkTimeoutMs ?? DEFAULT_CHECK_TIMEOUT_MS
  const results: StaticCheckResult[] = []
  if (options.indices && options.indices.length !== specs.length) throw new Error('runStaticChecks: one index per spec')
  for (let pos = 0; pos < specs.length; pos += 1) {
    const spec = specs[pos]!
    const index = options.indices?.[pos] ?? pos
    const abs = resolve(rootDir, spec.script)
    let source: string | null = null
    try {
      source = readFileSync(abs, 'utf8')
    } catch {
      source = null
    }
    const mode: StaticCheckMode = options.subprocess ? 'subprocess' : 'in-process'
    if (mode === 'in-process' && options.spawnMeter === null) throw new Error('in-process static checks require a spawn meter')
    options.onStart?.(spec)
    options.spawnMeter?.take()
    const t0 = performance.now()
    const run =
      mode === 'subprocess'
        ? await runSubprocess(abs, spec, rootDir, timeoutMs)
        : source !== null && supportsInProcess(source)
          ? await runInProcess(abs, spec, timeoutMs, options.ctx)
          : noMain(spec.script)
    const spawns = mode === 'in-process' ? options.spawnMeter!.take() : null
    const breach = spawns === null ? null : spawnCeilingBreach(spec.script, spawns)
    const { timedOut } = run
    const code = breach !== null && run.code === 0 ? 1 : run.code
    const output = breach === null ? run.output : run.output + breach
    const result: StaticCheckResult = {
      index,
      label: spec.label,
      script: spec.script,
      args: [...spec.args],
      mode,
      code,
      output,
      durationMs: Math.round(performance.now() - t0),
      timedOut,
      spawns,
    }
    results.push(result)
    options.onResult?.(result)
    if (timedOut && mode === 'in-process') break
  }
  return results
}

// ---------------------------------------------------------------------------------------------
// CI base resolution
// ---------------------------------------------------------------------------------------------

export interface CiBase {
  sha: string
  source: 'event' | 'first-parent'
}

/**
 * Resolve the static-check base for `.github/workflows/verify.yml`: the PR base / push `before` SHA when it
 * resolves to a commit, else the first parent (a brand-new ref push reports an all-zero `before`; a force
 * push may report a pruned one). Throws when neither resolves: a ratchet must never silently diff HEAD
 * against itself or against a local `main` that `actions/checkout` does not create on PR runs.
 */
export function resolveCiBase(eventBase: string, rootDir: string): CiBase {
  const verify = (ref: string): string => {
    const r = spawnSync('git', ['rev-parse', '--verify', '--quiet', '--end-of-options', `${ref}^{commit}`], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: GIT_VERIFY_TIMEOUT_MS,
      killSignal: 'SIGKILL',
    })
    // A hung / unspawnable git is not "ref absent": never fall through to HEAD~1 on it.
    if (r.error) throw new Error(`git rev-parse --verify ${ref} failed: ${r.error.message} (timeout ${GIT_VERIFY_TIMEOUT_MS}ms)`)
    return r.status === 0 ? r.stdout.trim() : ''
  }
  const candidate = eventBase.trim()
  if (candidate && !/^0+$/.test(candidate)) {
    const sha = verify(candidate)
    if (sha) return { sha, source: 'event' }
  }
  const parent = verify('HEAD~1')
  if (parent) return { sha: parent, source: 'first-parent' }
  throw new Error(`cannot resolve a static-check base: event base ${JSON.stringify(candidate)} and HEAD~1 are not commits`)
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

interface CliOptions {
  checkTimeoutMs: number
  parseCacheMb?: number
  /** `--require <command prefix>` (repeatable): each must match a declared check or the run fails closed. */
  require: string[]
  /** `--changed-only --base <ref>`: worker-only narrowing of file-local checks to the changed set. */
  changedOnlyBase?: string
  changedOnly: boolean
  resolveCiBase?: string
  specsPath?: string
  logDir?: string
  only?: Set<string>
  shard?: StaticCheckShard
  /** `--unit-indices i,j` (gate unit cache shadow only): the subset of a `--shard` lane one traced unit runs. */
  unitIndices?: ReadonlySet<number>
  /** `--print-lanes <n>`: print each spec's lane of n and run nothing (the gate's lane plan). */
  printLanes?: number
  json: boolean
  /** `--no-cache`: every check recomputes its pure per-file findings (`KOVO_STATIC_CHECK_CACHE=off`). */
  noCache: boolean
  stats: boolean
  subprocess: boolean
}

function parseCli(argv: readonly string[]): CliOptions {
  const opts: CliOptions = {
    checkTimeoutMs: DEFAULT_CHECK_TIMEOUT_MS, changedOnly: false, json: false, noCache: false, require: [], stats: false,
    subprocess: false,
  }
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!
    const value = (): string => {
      const v = argv[i + 1]
      if (v === undefined) throw new Error(`${arg} requires a value`)
      i += 1
      return v
    }
    if (arg === '--specs') opts.specsPath = value()
    else if (arg === '--resolve-ci-base') opts.resolveCiBase = value()
    else if (arg === '--require') opts.require.push(value().trim())
    else if (arg === '--changed-only') opts.changedOnly = true
    else if (arg === '--base') opts.changedOnlyBase = value().trim()
    else if (arg === '--parse-cache-mb') {
      const n = Number(value())
      if (!Number.isFinite(n) || n < 0) throw new Error('--parse-cache-mb must be a non-negative number')
      opts.parseCacheMb = n
    }
    else if (arg === '--check-timeout-ms') {
      const n = Number(value())
      if (!Number.isInteger(n) || n < 1 || n > CHECK_TIMEOUT_CEILING_MS) {
        throw new Error(`--check-timeout-ms must be an integer in 1..${CHECK_TIMEOUT_CEILING_MS}`)
      }
      opts.checkTimeoutMs = n
    }
    else if (arg === '--from-gate') opts.specsPath = undefined
    else if (arg === '--log-dir') opts.logDir = value()
    else if (arg === '--shard') opts.shard = parseStaticCheckShard(value())
    else if (arg === UNIT_INDICES_FLAG) opts.unitIndices = new Set(value().split(',').map(Number))
    else if (arg === '--print-lanes') opts.printLanes = parseStaticCheckShard(`1/${value()}`).n
    else if (arg === '--only') opts.only = new Set(value().split(',').map(s => s.trim()).filter(Boolean))
    else if (arg === '--json') opts.json = true
    else if (arg === '--no-cache') opts.noCache = true
    else if (arg === '--stats') opts.stats = true
    else if (arg === '--subprocess') opts.subprocess = true
    else if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'Usage: node scripts/run-static-checks.ts [--specs <tsv> | --from-gate] [--log-dir <dir>]' +
          ' [--only id,id | --shard k/n | --print-lanes n]' +
          ' [--require <cmd prefix>]... [--changed-only --base <ref>] [--parse-cache-mb N] [--check-timeout-ms N]' +
          ' [--json] [--stats] [--subprocess] [--no-cache]' +
          ' | --resolve-ci-base <sha|\'\'>\n',
      )
      process.exit(0)
    } else throw new Error(`unknown option: ${arg}`)
  }
  return opts
}

/** First failing check across every lane sharing `path`'s log dir wins (`wx`: atomic create-if-absent). */
function writeFirstFail(path: string, label: string): void {
  try {
    writeFileSync(path, label, { flag: 'wx' })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
  }
}

function loadGateSpecs(rootDir: string): string {
  const res = spawnSync('bash', [resolve(rootDir, 'scripts/worker-gate.sh'), '--print-static-checks'], {
    cwd: rootDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: GATE_SPECS_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  })
  if (res.error) {
    throw new Error(`worker-gate.sh --print-static-checks failed: ${res.error.message} (timeout ${GATE_SPECS_TIMEOUT_MS}ms)`)
  }
  if (res.status !== 0) {
    throw new Error(`worker-gate.sh --print-static-checks failed (exit ${res.status}): ${(res.stderr || '').trim()}`)
  }
  return res.stdout
}

/** `EPOCHREALTIME`-shaped wall clock (`<seconds>.<6-digit micros>`), the gate's `<rc>.t` phase-timing format. */
function epochRealtime(epochMs: number): string {
  const us = Math.round(epochMs * 1000)
  return `${Math.floor(us / 1e6)}.${String(us % 1e6).padStart(6, '0')}`
}

/** `abandoned`: an in-process check timed out and still holds the event loop, so the CLI must exit hard. */
async function main(argv: readonly string[]): Promise<{ code: number; abandoned: boolean }> {
  let opts: CliOptions
  let specs: StaticCheckSpec[]
  let indices: number[] | undefined
  let skipped: string[] = []
  try {
    opts = parseCli(argv)
    if (opts.resolveCiBase !== undefined) {
      const base = resolveCiBase(opts.resolveCiBase, process.cwd())
      process.stderr.write(`run-static-checks: static-check base ${base.sha} (${base.source})\n`)
      process.stdout.write(`KOVO_GATE_BASE_REF=${base.sha}\n`)
      return { code: 0, abandoned: false }
    }
    specs = parseStaticCheckSpecs(opts.specsPath ? readFileSync(resolve(opts.specsPath), 'utf8') : loadGateSpecs(REPO_ROOT))
    const missing = missingRequiredChecks(specs, opts.require)
    if (missing.length > 0) throw new Error(`--require: registry no longer declares: ${missing.join(' | ')}`)
    if (opts.printLanes !== undefined) {
      if (opts.only || opts.shard || opts.changedOnly) {
        throw new Error('--print-lanes plans the whole registry: never with --only / --shard / --changed-only')
      }
      process.stdout.write(staticCheckLanes(specs, opts.printLanes).map(k => `${k}\n`).join(''))
      return { code: 0, abandoned: false }
    }
    if (opts.only) {
      const known = new Set(specs.map(specId))
      const unknown = [...opts.only].filter(id => !known.has(id))
      if (unknown.length > 0) throw new Error(`--only: unknown check id(s): ${unknown.join(', ')} (known: ${[...known].join(', ')})`)
      specs = specs.filter(s => opts.only!.has(specId(s)))
    }
    if (opts.changedOnly || opts.changedOnlyBase !== undefined) {
      if (!opts.changedOnly || !opts.changedOnlyBase) throw new Error('--changed-only and --base <ref> go together')
      if (opts.shard || opts.logDir) throw new Error('--changed-only is worker-only: never with --shard / --log-dir (gate mode)')
      // Lazy: fixtures that copy this runner alone (pre-enqueue tests) never take this path.
      const { changedOnlySelection, describeChangedScopePlan } = await import('./lib/changed-file-static-scope.mts')
      const sel = changedOnlySelection(specs, specId, process.cwd(), opts.changedOnlyBase)
      process.stderr.write(describeChangedScopePlan(sel.plan, sel.skipped.length))
      specs = sel.run
      skipped = sel.skipped.map(s => s.spec.label)
      if (specs.length === 0) {
        process.stdout.write(`run-static-checks: PASS — --changed-only skipped all ${skipped.length} file-local check(s)\n`)
        return { code: 0, abandoned: false }
      }
    }
    if (opts.shard) {
      if (opts.only) throw new Error('--shard and --only are mutually exclusive (a lane reports registry indices)')
      indices = staticCheckShardIndices(specs, opts.shard).filter(i => opts.unitIndices?.has(i) ?? true)
      const all = specs
      specs = indices.map(i => all[i]!)
      // An empty lane (n > declared checks) has nothing to report: success, not "no static checks declared".
      if (specs.length === 0) {
        process.stdout.write(`run-static-checks: PASS — lane ${opts.shard.k}/${opts.shard.n} owns no checks\n`)
        return { code: 0, abandoned: false }
      }
    }
    if (opts.unitIndices && !opts.shard) throw new Error(`${UNIT_INDICES_FLAG} narrows a --shard lane: never without --shard`)
    if (specs.length === 0) throw new Error('no static checks declared')
  } catch (err) {
    process.stderr.write(`run-static-checks: FAIL [config] ${(err as Error).message}\n`)
    return { code: 2, abandoned: false }
  }

  const envMb = process.env.KOVO_STATIC_PARSE_CACHE_MB?.trim()
  const cacheMb = opts.parseCacheMb ?? (envMb ? Number(envMb) : undefined)
  if (cacheMb !== undefined && !(Number.isFinite(cacheMb) && cacheMb >= 0)) {
    process.stderr.write(`run-static-checks: FAIL [config] KOVO_STATIC_PARSE_CACHE_MB must be a non-negative number (got ${envMb})\n`)
    return { code: 2, abandoned: false }
  }
  // Set before any check module loads (its store mode is read at import) and inherited by subprocess checks.
  if (opts.noCache) process.env[STATIC_CHECK_CACHE_ENV] = 'off'
  // Loaded before the shim hook, so the per-tree cache (and every typed program) parses with the real compiler.
  const shared = opts.subprocess ? null : await sharedTreeContext(process.cwd())
  const restoreNames = new Map<ts.SourceFile, string>()
  const spawnMeter = opts.subprocess ? null : installSpawnMeter()
  const cache = createSourceFileCache(
    shared ? treeParse(shared.ctx, () => cache.stats, restoreNames) : ts.createSourceFile,
    process.cwd(),
    {
      ...(cacheMb !== undefined ? { maxRetainedChars: Math.round(cacheMb * 1024 * 1024) } : {}),
      ...(process.env.KOVO_STATIC_PARSE_CACHE_DOORKEEPER === '0' ? { admitOnRepeat: false } : {}),
    },
  )
  const parseKeys = createParseKeyMonitor(cache.createSourceFile, process.cwd())
  if (!opts.subprocess) installSharedTypescript({ createSourceFile: parseKeys.createSourceFile })

  const logDir = opts.logDir ? resolve(opts.logDir) : null
  if (logDir) mkdirSync(logDir, { recursive: true })
  const firstFailPath = logDir ? resolve(logDir, 'static-firstfail') : null
  // Sibling lanes share the gate's fresh log dir: only an unsharded run owns (and resets) the sentinel.
  if (firstFailPath && !opts.shard) rmSync(firstFailPath, { force: true })
  const t0 = performance.now()
  let failed = 0
  const inconclusive: string[] = []
  const results = await runStaticChecks(specs, {
    rootDir: process.cwd(),
    subprocess: opts.subprocess,
    checkTimeoutMs: opts.checkTimeoutMs,
    indices,
    ctx: shared?.ctx ?? null,
    spawnMeter,
    onStart: spec => parseKeys.setCheck(spec.label),
    onResult: r => {
      // A shared tree relabeled for a direct caller gets its absolute name back before the next check's programs.
      for (const [sf, name] of restoreNames) sf.fileName = name
      // A check's own contract (STATIC_CHECK_EXITS): 0 ok, 1 FAIL; 2 (usage / setup) or a fault is INCONCLUSIVE.
      const verdict = gateVerdict(r.code, r.label, STATIC_CHECK_EXITS)
      const status =
        verdict.kind === 'inconclusive' ? 'INCONCLUSIVE' : verdict.value === 'pass' ? 'ok' : 'FAIL'
      if (verdict.kind === 'inconclusive') inconclusive.push(verdict.detail)
      if (logDir) {
        writeFileSync(resolve(logDir, `static-${r.index}.log`), r.output)
        const code = verdict.kind === 'inconclusive' ? INFRA_FAULT_EXIT : r.code
        // Timing before the rc file: the gate treats a visible rc as complete, timing included (like bg_launch).
        const endMs = performance.timeOrigin + performance.now()
        writeFileSync(resolve(logDir, `static-${r.index}.rc.t`), `${epochRealtime(endMs - r.durationMs)} ${epochRealtime(endMs)}\n`)
        writeFileSync(resolve(logDir, `static-${r.index}.rc`), `${code}\n`)
      }
      if (status === 'FAIL') {
        failed += 1
        if (failed === 1 && firstFailPath) writeFirstFail(firstFailPath, r.label)
      }
      if (opts.json) return
      if (logDir) {
        const mode = r.mode === 'in-process' ? 'in-proc' : 'subproc'
        process.stdout.write(`${status} ${String(r.durationMs).padStart(5)}ms ${mode}  ${r.label}\n`)
      } else {
        process.stdout.write(`\n== ${r.label}\n${r.output}`)
        if (r.output && !r.output.endsWith('\n')) process.stdout.write('\n')
        if (verdict.kind === 'inconclusive') process.stdout.write(`INCONCLUSIVE: ${verdict.detail}\n`)
        else if (verdict.value === 'fail') process.stdout.write(`FAILED: ${r.label} (exit ${r.code})\n`)
      }
    },
  })
  const wallMs = Math.round(performance.now() - t0)
  const inProcess = results.filter(r => r.mode === 'in-process').length
  const timedOut = results.filter(r => r.timedOut).map(r => r.label)
  const notRun = specs.slice(results.length).map(s => s.label)
  const diverged = new Map<string, { check: string; files: number; sample: { file: string; first: string; now: string } }>()
  for (const { check, file, first, now } of parseKeys.divergences()) {
    const d = diverged.get(check)
    if (d) d.files += 1
    else diverged.set(check, { check, files: 1, sample: { file, first, now } })
  }
  const parseKeyDivergence = [...diverged.values()]
  for (const d of parseKeyDivergence) {
    process.stderr.write(
      `run-static-checks: WARN parse-key divergence: ${d.check} re-parsed ${d.files} shared file(s) with another ` +
        `setParentNodes / jsDocParsingMode / target than their first parse (shared-cache miss; e.g. ${d.sample.file}: ` +
        `${d.sample.first} -> ${d.sample.now})\n`,
    )
  }
  const status = inconclusive.length > 0 ? 'inconclusive' : failed > 0 ? 'fail' : 'pass'
  const summary = {
    status,
    ok: status === 'inconclusive' ? null : status === 'pass',
    inconclusive,
    checks: results.length,
    failed,
    inProcess,
    subprocess: results.length - inProcess,
    wallMs,
    timedOut,
    notRun,
    skipped,
    parse: { ...cache.stats, bypassed: cache.stats.bypassed + (shared?.ctx.programs.stats().parse.bypassed ?? 0) },
    programs: shared?.ctx.programs.stats() ?? null,
    // ASTs the per-tree cache served instead of a fresh parse (direct parses and typed programs alike).
    static_checks: { shared_program_hits: shared?.ctx.programs.stats().parse.hits ?? 0 },
    rssMb: Math.round(process.memoryUsage().rss / 1e6),
    spawns: results.reduce((sum, r) => sum + (r.spawns ?? 0), 0),
    parseKeyDivergence,
    // In-process checks only: a subprocess check's store counters live and die in its own process.
    fileCache: opts.subprocess ? null : fileCacheStats(),
  }
  if (summary.fileCache) {
    const { hits, misses, corrupt, bypassed } = summary.fileCache
    process.stderr.write(`STATIC_CHECK_CACHE hits=${hits} misses=${misses} corrupt=${corrupt} bypassed=${bypassed} elapsed_ms=${wallMs}\n`)
  }
  if (opts.json) {
    process.stdout.write(`${JSON.stringify({ ...summary, results: results.map(({ output, ...r }) => ({ ...r, outputBytes: output.length })) }, null, 2)}\n`)
  } else {
    const parseNote = opts.subprocess
      ? 'subprocess mode, no shared parse cache'
      : `parsed ${cache.stats.parses}/${cache.stats.requests} source-file requests (${cache.stats.hits} shared, ${cache.stats.retainedFiles} trees retained)`
    process.stdout.write(
      `run-static-checks: ${status.toUpperCase()} — ${results.length} checks (${inProcess} in-process) in ${wallMs}ms, ${parseNote}` +
        `${opts.stats ? `, rss=${summary.rssMb}MB` : ''}${failed > 0 ? `; ${failed} failed` : ''}` +
        `${inconclusive.length > 0 ? `; ${inconclusive.length} inconclusive` : ''}` +
        `${timedOut.length > 0 ? `; timed out (>${opts.checkTimeoutMs}ms): ${timedOut.join(' | ')}` : ''}` +
        `${notRun.length > 0 ? `; NOT RUN after in-process timeout: ${notRun.join(' | ')}` : ''}` +
        `${skipped.length > 0 ? `; skipped (--changed-only, out of scope): ${skipped.join(' | ')}` : ''}\n`,
    )
  }
  const abandoned = results.some(r => r.timedOut && r.mode === 'in-process')
  return { code: status === 'inconclusive' ? INFRA_FAULT_EXIT : failed === 0 ? 0 : 1, abandoned }
}

/** realpath: a symlinked runner (fixture repos, linked checkouts) must still run main(), never exit 0 as a no-op. */
function invokedAsCli(argv1: string | undefined): boolean {
  if (!argv1) return false
  try {
    return import.meta.url === pathToFileURL(realpathSync(resolve(argv1))).href
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return false // `node -e ... <arg>` importers
    throw err
  }
}

if (invokedAsCli(process.argv[1])) {
  const shadowed = shadowStaticLane(process.argv.slice(2), parseCli)
  if (shadowed !== null) process.exitCode = shadowed
  else {
    const { code, abandoned } = await main(process.argv.slice(2))
    process.exitCode = code
    // The abandoned in-process check still holds the event loop: flush the report, then exit hard.
    if (abandoned) process.stdout.write('', () => process.exit(code))
  }
}
