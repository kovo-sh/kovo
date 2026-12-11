#!/usr/bin/env node
/**
 * Single-process, single-parse static-check runner (Test-Suite v2 Phase 0c, `t2-p1-ast-and-batch`).
 *
 * `scripts/worker-gate.sh` used to fork one Node VM per static/AST check (~19 processes, each
 * re-loading `typescript` and re-parsing the same `src/server/**` / `tests/**` files: ~18s CPU).
 * This runner executes every declared check in ONE process:
 *
 *   1. Shared parse cache. A synchronous module hook (`module.registerHooks`) resolves every
 *      `import ts from 'typescript'` made by a check to a shim whose `createSourceFile` is memoized
 *      by (resolved absolute path, language version, script kind) and verified by exact source-text
 *      equality, so each file is parsed once no matter how many checks (or which label style,
 *      relative vs absolute) ask for it. A `setParentNodes: false` request is served from a
 *      parent-linked tree; the reverse re-parses. The check scripts themselves are untouched, so
 *      `node scripts/check-*.ts` keeps working standalone with the real `typescript` module.
 *   2. In-process execution. A check script that exports `main` (`export function main(...)`) is
 *      imported and its `main(args)` called with `process.argv` set exactly as the CLI would see it.
 *      `process.exit` is emulated faithfully: the FIRST exit code wins and all later output (e.g. a
 *      surrounding `catch` that would never have run for real) is discarded. stdout+stderr are
 *      captured per check in write order; an uncaught throw is exit 1 with its stack, like Node.
 *      `process.exitCode` set by `main` is honoured and reset between checks.
 *   3. Subprocess fallback. A script without an exported `main` (or whose source cannot be read)
 *      runs as `node <script> <args>` with identical exit-code/output semantics.
 *
 *   4. Hard per-check wall clock (bls-15 D-F5, `--check-timeout-ms`, default DEFAULT_CHECK_TIMEOUT_MS). A timed-out
 *      subprocess check gets SIGTERM (SIGKILL after CHECK_KILL_GRACE_MS), reports exit 124 with a diagnostic, and the
 *      run continues. An in-process check cannot be pre-empted: on timeout it reports exit 124, the run stops (the
 *      abandoned check still owns process-wide state), lists the checks that did not run, and the CLI exits hard. A
 *      CPU-bound synchronous hang never yields to the timer; `--subprocess` bounds every check unconditionally.
 *
 * The authoritative check list lives in `scripts/worker-gate.sh` (`static_check "label" node
 * scripts/check-*.ts ...`); the gate writes it as TSV and passes `--specs`. Standalone runs fetch
 * the same list via `bash scripts/worker-gate.sh --print-static-checks` (`--from-gate`, default).
 *
 * Usage:
 *   node scripts/run-static-checks.ts                      # gate's list, human report, exit 0/1
 *   node scripts/run-static-checks.ts --specs <file.tsv> --log-dir <dir>
 *        # gate mode: writes <dir>/static-<i>.log + static-<i>.rc per check, and
 *        # <dir>/static-firstfail (label of the first failing check, for fail-fast)
 *   node scripts/run-static-checks.ts --only check-clones,check-test-shape [--json] [--stats]
 *   node scripts/run-static-checks.ts --subprocess         # force one process per check (A/B timing)
 *   node scripts/run-static-checks.ts --check-timeout-ms 60000  # per-check hard wall clock (exit 124 on timeout)
 *   node scripts/run-static-checks.ts --resolve-ci-base <sha|''> >> "$GITHUB_ENV"
 *        # CI: print `KOVO_GATE_BASE_REF=<sha>` (PR base / push `before`, else HEAD~1; exit 2 if neither
 *        # resolves) so `.github/workflows/verify.yml` runs this exact registry with an explicit base.
 *
 * Spec TSV: one check per line, `label<TAB>node<TAB>scripts/check-x.ts[<TAB>arg]...`.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { registerHooks } from 'node:module'
import { extname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import ts from 'typescript'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))

export interface StaticCheckSpec {
  label: string
  script: string
  args: string[]
}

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
}

export interface ParseCacheStats {
  requests: number
  parses: number
  hits: number
  bypassed: number
  /** Source bytes (UTF-16 code units) whose trees are currently retained. */
  retainedChars: number
  retainedFiles: number
}

export interface ParseCacheOptions {
  /** Retained-source budget in UTF-16 code units (~bytes); 0 disables retention. Default 16M. */
  maxRetainedChars?: number
  /**
   * Doorkeeper: retain a tree only on the SECOND request for its path, so single-consumer scans
   * (e.g. test-shape over tests/**) never occupy the budget. Default true.
   */
  admitOnRepeat?: boolean
}

/** ~16 MiB of source: all of src/server (~13.5M) shared by the server-side ratchets, ~0.5 GB heap. */
export const DEFAULT_PARSE_CACHE_MAX_CHARS = 16 * 1024 * 1024

/** Operator wall clock per static check (each finishes in seconds; check-kernel-review walks git history). */
export const DEFAULT_CHECK_TIMEOUT_MS = 10 * 60_000
/** Upper bound for `--check-timeout-ms`: one CI job's wall clock. */
export const CHECK_TIMEOUT_CEILING_MS = 6 * 60 * 60_000
/** SIGTERM -> SIGKILL escalation grace for a timed-out subprocess check. */
export const CHECK_KILL_GRACE_MS = 3_000
/** `worker-gate.sh --print-static-checks` only declares the registry (no checks run). */
export const GATE_SPECS_TIMEOUT_MS = 60_000
/** One local `git rev-parse --verify` for the CI base. */
export const GIT_VERIFY_TIMEOUT_MS = 30_000
/** `timeout(1)` convention for a check killed by its wall clock. */
export const CHECK_TIMEOUT_EXIT_CODE = 124

type CreateSourceFile = typeof ts.createSourceFile

// ---------------------------------------------------------------------------------------------
// Spec parsing
// ---------------------------------------------------------------------------------------------

/** Parse the gate's static-check TSV (`label\tnode\tscript\targs...`). Throws on malformed lines. */
export function parseStaticCheckSpecs(tsv: string): StaticCheckSpec[] {
  const specs: StaticCheckSpec[] = []
  const lines = tsv.split(/\r?\n/)
  for (let n = 0; n < lines.length; n += 1) {
    const line = lines[n]!
    if (!line.trim()) continue
    const [label, cmd, script, ...args] = line.split('\t')
    if (!label || cmd !== 'node' || !script) {
      throw new Error(`static-check spec line ${n + 1} must be 'label<TAB>node<TAB>script[<TAB>arg]...': ${JSON.stringify(line)}`)
    }
    specs.push({ label, script, args })
  }
  return specs
}

/** Short id used by `--only`: the script basename without extension (`check-clones`). */
export function specId(spec: Pick<StaticCheckSpec, 'script'>): string {
  const base = spec.script.split('/').pop() ?? spec.script
  return base.replace(/\.[cm]?[jt]s$/, '')
}

/**
 * `--require` floor: the required command prefixes (`node scripts/check-x.ts --base`) that no declared spec's
 * command line (`node <script> <args...>`) equals or extends at a word boundary.
 */
export function missingRequiredChecks(specs: readonly StaticCheckSpec[], required: readonly string[]): string[] {
  const lines = specs.map(s => ['node', s.script, ...s.args].join(' '))
  return required.filter(req => !lines.some(line => line === req || line.startsWith(`${req} `)))
}

/** True when a check script can run in-process (exports a top-level `main`). */
export function supportsInProcess(source: string): boolean {
  return /^export\s+(?:async\s+)?function\s+main\s*\(/m.test(source)
}

// ---------------------------------------------------------------------------------------------
// Shared single-parse cache
// ---------------------------------------------------------------------------------------------

interface CacheEntry {
  text: string
  setParentNodes: boolean
  sf: ts.SourceFile
}

function inferScriptKind(fileName: string, kind: ts.ScriptKind | undefined): ts.ScriptKind {
  if (kind !== undefined && kind !== ts.ScriptKind.Unknown) return kind
  switch (extname(fileName).toLowerCase()) {
    case '.tsx': return ts.ScriptKind.TSX
    case '.js': case '.mjs': case '.cjs': return ts.ScriptKind.JS
    case '.jsx': return ts.ScriptKind.JSX
    case '.json': return ts.ScriptKind.JSON
    default: return ts.ScriptKind.TS
  }
}

/**
 * Memoize `ts.createSourceFile` by (resolved path, language version, script kind), verified by
 * exact text equality. On a hit the shared tree's `fileName` is set to the caller's label so every
 * caller observes exactly the label it asked for (checks run sequentially and synchronously).
 * Object-form language options (`CreateSourceFileOptions`) bypass the cache. Retention is bounded:
 * a tree is admitted only on a repeat request (doorkeeper) and while the retained-source budget
 * lasts; nothing is evicted, so a sequential re-scan of the same set never thrashes.
 */
export function createSourceFileCache(
  realCreate: CreateSourceFile = ts.createSourceFile,
  cwd: string = process.cwd(),
  options: ParseCacheOptions = {},
): { createSourceFile: CreateSourceFile; stats: ParseCacheStats; clear: () => void } {
  const maxChars = Math.max(0, options.maxRetainedChars ?? DEFAULT_PARSE_CACHE_MAX_CHARS)
  const admitOnRepeat = options.admitOnRepeat ?? true
  const entries = new Map<string, CacheEntry>()
  const seen = new Set<string>()
  const stats: ParseCacheStats = { requests: 0, parses: 0, hits: 0, bypassed: 0, retainedChars: 0, retainedFiles: 0 }
  const createSourceFile = ((
    fileName: string,
    sourceText: string,
    languageVersionOrOptions: ts.ScriptTarget | ts.CreateSourceFileOptions,
    setParentNodes?: boolean,
    scriptKind?: ts.ScriptKind,
  ): ts.SourceFile => {
    stats.requests += 1
    if (typeof languageVersionOrOptions !== 'number') {
      stats.bypassed += 1
      stats.parses += 1
      return realCreate(fileName, sourceText, languageVersionOrOptions, setParentNodes, scriptKind)
    }
    const kind = inferScriptKind(fileName, scriptKind)
    const key = `${resolve(cwd, fileName)}\0${languageVersionOrOptions}\0${kind}`
    const wantParents = setParentNodes === true
    const hit = entries.get(key)
    if (hit && hit.text === sourceText && (hit.setParentNodes || !wantParents)) {
      stats.hits += 1
      if (hit.sf.fileName !== fileName) hit.sf.fileName = fileName
      return hit.sf
    }
    stats.parses += 1
    const sf = realCreate(fileName, sourceText, languageVersionOrOptions, setParentNodes, kind)
    const firstSeen = !seen.has(key)
    seen.add(key)
    if (hit) {
      // Stale (text changed) or parent-less tree: replace in place within the same budget slot.
      stats.retainedChars += sourceText.length - hit.text.length
      entries.set(key, { text: sourceText, setParentNodes: wantParents, sf })
    } else if (!(admitOnRepeat && firstSeen) && stats.retainedChars + sourceText.length <= maxChars) {
      stats.retainedChars += sourceText.length
      stats.retainedFiles += 1
      entries.set(key, { text: sourceText, setParentNodes: wantParents, sf })
    }
    return sf
  }) as CreateSourceFile
  const clear = () => {
    entries.clear()
    seen.clear()
    stats.retainedChars = 0
    stats.retainedFiles = 0
  }
  return { createSourceFile, stats, clear }
}

const SHARED_TS_KEY = Symbol.for('kovo.run-static-checks.typescript')
const SHIM_URL = 'kovo-run-static-checks:typescript'
let hooksInstalled = false

/**
 * Route every subsequent `import ... from 'typescript'` in this process to a shim exposing the real
 * TypeScript API with the memoized `createSourceFile`. Idempotent; only the runner CLI calls this.
 */
export function installSharedTypescript(cache: { createSourceFile: CreateSourceFile }): void {
  const shared = Object.create(ts, { createSourceFile: { value: cache.createSourceFile, enumerable: true } }) as typeof ts
  ;(globalThis as Record<symbol, unknown>)[SHARED_TS_KEY] = shared
  if (hooksInstalled) return
  hooksInstalled = true
  const names = Object.keys(ts).filter(k => k !== 'default' && /^[A-Za-z_$][\w$]*$/.test(k))
  const source =
    `const t = globalThis[Symbol.for(${JSON.stringify(SHARED_TS_KEY.description)})];\n` +
    `export default t;\n` +
    `export const { ${names.join(', ')} } = t;\n`
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === 'typescript') return { url: SHIM_URL, format: 'module', shortCircuit: true }
      return nextResolve(specifier, context)
    },
    load(url, context, nextLoad) {
      if (url === SHIM_URL) return { format: 'module', source, shortCircuit: true }
      return nextLoad(url, context)
    },
  })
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

async function runInProcess(abs: string, spec: StaticCheckSpec, timeoutMs: number): Promise<CheckRun> {
  // Import BEFORE rewriting process.argv: each check's `isMain` guard compares argv[1] at module
  // evaluation and must see the runner, never itself (else its top-level CLI would run on import).
  let mod: { main?: (argv: string[]) => unknown }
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
    const ret = await Promise.race([Promise.resolve(mod.main([...spec.args])), wallClock])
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
    child.on('close', (status, signal) => settle(status ?? (signal ? 128 + 15 : 1)))
  })
}

export interface RunStaticChecksOptions {
  rootDir?: string
  /** Force `node <script>` per check (no shared parse cache). */
  subprocess?: boolean
  /** Hard wall clock per check (default DEFAULT_CHECK_TIMEOUT_MS). */
  checkTimeoutMs?: number
  onResult?: (result: StaticCheckResult) => void
}

/**
 * Run every spec sequentially (one process, shared parse cache), in declaration order. Stops after an in-process
 * timeout (the abandoned check still owns process-wide state), so `results.length < specs.length` means checks did not run.
 */
export async function runStaticChecks(specs: readonly StaticCheckSpec[], options: RunStaticChecksOptions = {}): Promise<StaticCheckResult[]> {
  const rootDir = resolve(options.rootDir ?? process.cwd())
  const timeoutMs = options.checkTimeoutMs ?? DEFAULT_CHECK_TIMEOUT_MS
  const results: StaticCheckResult[] = []
  for (let index = 0; index < specs.length; index += 1) {
    const spec = specs[index]!
    const abs = resolve(rootDir, spec.script)
    let source: string | null = null
    try {
      source = readFileSync(abs, 'utf8')
    } catch {
      source = null
    }
    const mode: StaticCheckMode = !options.subprocess && source !== null && supportsInProcess(source) ? 'in-process' : 'subprocess'
    const t0 = performance.now()
    const { code, output, timedOut } =
      mode === 'in-process' ? await runInProcess(abs, spec, timeoutMs) : await runSubprocess(abs, spec, rootDir, timeoutMs)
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
  resolveCiBase?: string
  specsPath?: string
  logDir?: string
  only?: Set<string>
  json: boolean
  stats: boolean
  subprocess: boolean
}

function parseCli(argv: readonly string[]): CliOptions {
  const opts: CliOptions = { checkTimeoutMs: DEFAULT_CHECK_TIMEOUT_MS, json: false, require: [], stats: false, subprocess: false }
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
    else if (arg === '--only') opts.only = new Set(value().split(',').map(s => s.trim()).filter(Boolean))
    else if (arg === '--json') opts.json = true
    else if (arg === '--stats') opts.stats = true
    else if (arg === '--subprocess') opts.subprocess = true
    else if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'Usage: node scripts/run-static-checks.ts [--specs <tsv> | --from-gate] [--log-dir <dir>] [--only id,id]' +
          ' [--require <cmd prefix>]... [--parse-cache-mb N] [--check-timeout-ms N] [--json] [--stats] [--subprocess]' +
          ' | --resolve-ci-base <sha|\'\'>\n',
      )
      process.exit(0)
    } else throw new Error(`unknown option: ${arg}`)
  }
  return opts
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

/** `abandoned`: an in-process check timed out and still holds the event loop, so the CLI must exit hard. */
async function main(argv: readonly string[]): Promise<{ code: number; abandoned: boolean }> {
  let opts: CliOptions
  let specs: StaticCheckSpec[]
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
    if (opts.only) {
      const known = new Set(specs.map(specId))
      const unknown = [...opts.only].filter(id => !known.has(id))
      if (unknown.length > 0) throw new Error(`--only: unknown check id(s): ${unknown.join(', ')} (known: ${[...known].join(', ')})`)
      specs = specs.filter(s => opts.only!.has(specId(s)))
    }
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
  const cache = createSourceFileCache(ts.createSourceFile, process.cwd(), {
    ...(cacheMb !== undefined ? { maxRetainedChars: Math.round(cacheMb * 1024 * 1024) } : {}),
    ...(process.env.KOVO_STATIC_PARSE_CACHE_DOORKEEPER === '0' ? { admitOnRepeat: false } : {}),
  })
  if (!opts.subprocess) installSharedTypescript(cache)

  const logDir = opts.logDir ? resolve(opts.logDir) : null
  if (logDir) mkdirSync(logDir, { recursive: true })
  const firstFailPath = logDir ? resolve(logDir, 'static-firstfail') : null
  const t0 = performance.now()
  let failed = 0
  const results = await runStaticChecks(specs, {
    rootDir: process.cwd(),
    subprocess: opts.subprocess,
    checkTimeoutMs: opts.checkTimeoutMs,
    onResult: r => {
      if (r.code !== 0) failed += 1
      if (logDir) {
        writeFileSync(resolve(logDir, `static-${r.index}.log`), r.output)
        writeFileSync(resolve(logDir, `static-${r.index}.rc`), `${r.code}\n`)
        if (r.code !== 0 && firstFailPath && !existsSync(firstFailPath)) writeFileSync(firstFailPath, r.label)
        process.stdout.write(`${r.code === 0 ? 'ok  ' : 'FAIL'} ${String(r.durationMs).padStart(5)}ms ${r.mode === 'in-process' ? 'in-proc' : 'subproc'}  ${r.label}\n`)
      } else if (!opts.json) {
        process.stdout.write(`\n== ${r.label}\n${r.output}`)
        if (r.output && !r.output.endsWith('\n')) process.stdout.write('\n')
        if (r.code !== 0) process.stdout.write(`FAILED: ${r.label} (exit ${r.code})\n`)
      }
    },
  })
  const wallMs = Math.round(performance.now() - t0)
  const inProcess = results.filter(r => r.mode === 'in-process').length
  const timedOut = results.filter(r => r.timedOut).map(r => r.label)
  const notRun = specs.slice(results.length).map(s => s.label)
  if (notRun.length > 0) failed += notRun.length
  const summary = {
    ok: failed === 0,
    checks: results.length,
    failed,
    inProcess,
    subprocess: results.length - inProcess,
    wallMs,
    timedOut,
    notRun,
    parse: { ...cache.stats },
    rssMb: Math.round(process.memoryUsage().rss / 1e6),
  }
  if (opts.json) {
    process.stdout.write(`${JSON.stringify({ ...summary, results: results.map(({ output, ...r }) => ({ ...r, outputBytes: output.length })) }, null, 2)}\n`)
  } else {
    const parseNote = opts.subprocess
      ? 'subprocess mode, no shared parse cache'
      : `parsed ${cache.stats.parses}/${cache.stats.requests} source-file requests (${cache.stats.hits} shared, ${cache.stats.retainedFiles} trees retained)`
    process.stdout.write(
      `run-static-checks: ${summary.ok ? 'PASS' : 'FAIL'} — ${results.length} checks (${inProcess} in-process) in ${wallMs}ms, ${parseNote}` +
        `${opts.stats ? `, rss=${summary.rssMb}MB` : ''}${failed > 0 ? `; ${failed} failed` : ''}` +
        `${timedOut.length > 0 ? `; timed out (>${opts.checkTimeoutMs}ms): ${timedOut.join(' | ')}` : ''}` +
        `${notRun.length > 0 ? `; NOT RUN after in-process timeout: ${notRun.join(' | ')}` : ''}\n`,
    )
  }
  return { code: failed === 0 ? 0 : 1, abandoned: notRun.length > 0 || results.some(r => r.timedOut && r.mode === 'in-process') }
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { code, abandoned } = await main(process.argv.slice(2))
  process.exitCode = code
  // The abandoned in-process check still holds the event loop: flush the report, then exit hard.
  if (abandoned) process.stdout.write('', () => process.exit(code))
}
