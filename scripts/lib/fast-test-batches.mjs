/**
 * Fast-test scheduling facts for `scripts/run-fast-tests.sh`: warm-admission source facts, affinity env profiles,
 * the ordered unit queue, shard packing, affected-first ordering, and the OS wall clock for isolated children.
 *
 * Pure Node ESM, no repo imports (the census CLI at the bottom loads its helpers lazily).
 *
 * Model (one executor, `scripts/lib/fast-test-worker-pool.mts`):
 *   - Every fast test file runs either warm (file-scoped in a persistent forked runner process, one file at a time,
 *     with its own hermetic sandbox, runtime isolation trap, and red-ratchet isolated fallback) or isolated (one
 *     hermetic `node --test` process). `warmEligibility` decides over the static facts `warmSourceFacts` reads here
 *     plus the runner's own (UI tier, kernel/critical tags, learned interference).
 *   - Explicit opt-in isolation: a `// @isolated[: reason]` line in a file's header (first lines) always isolates it,
 *     with the reason surfaced in the census (`header:@isolated`).
 *   - Folder watching: a test file that fails without the events of `fs.watch` on a folder says so in its header with
 *     `// @watches-folder: <reason>` (the reason is required). On a machine whose temp folder reports no such events,
 *     `KOVO_WATCHED_TMPDIR` names one that does, and the file gets its sandbox there (`testSandboxRoot` in
 *     `scripts/runtime-profile.ts`). The mark changes nothing else: the file runs warm or isolated as without it.
 *   - Env profiles (`warmEnvProfile`): module-scope constant env writes (`process.env.K = 'v'` at column 0) and
 *     scoped `PROFILE_ENV_FLAGS` set/restore writes (`prev = process.env.K; process.env.K = '1'; ... process.env.K =
 *     prev` / `delete process.env.K`) form a file's env profile. The runner presets the profile in the file's env and
 *     only files of the identical profile share a warm process, so every such write is a no-op and every module the
 *     process caches was loaded under the same env. Conflicting or computed values isolate the file.
 *   - Case-level quarantine: per-case `tests/QUARANTINE.json` entries never isolate a file; the warm TAP is the file's
 *     own `node --test` stream, so the case-level match is identical to an isolated run.
 */
import { accessSync, constants as fsConstants } from 'node:fs'
import { basename, delimiter, dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

/** Upper bound on files bumped to the front of the queue by affected-first ordering. */
export const DEFAULT_AFFECTED_MAX = 48

/**
 * Process-wide opt-in flags whose scoped set/restore writes join an env profile. Key → the only value a profile may
 * pin (files writing any other value, or a computed value, stay isolated).
 */
const PROFILE_ENV_FLAGS = Object.freeze({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })

/** `// @isolated` or `// @isolated: <reason>` (also `/* ... *\/` / JSDoc lines) in a file's header. */
const ISOLATED_HEADER_RE = /^[ \t]*(?:\/\/+|\/\*+|\*+)[ \t]*@isolated\b[ \t]*:?[ \t]*([^\n]*?)[ \t]*(?:\*\/)?[ \t]*$/m
/** `// @watches-folder: <reason>`, in the same places. */
const WATCHES_FOLDER_HEADER_RE = /^[ \t]*(?:\/\/+|\/\*+|\*+)[ \t]*@watches-folder\b[ \t]*:?[ \t]*([^\n]*?)[ \t]*(?:\*\/)?[ \t]*$/m
/** Only the header counts: the first lines of the file, before test bodies. */
const HEADER_SCAN_CHARS = 4096

/** The header mark `re` finds: `{ reason }` (possibly empty) when present, else null. */
function parseHeaderMark(re, source) {
  const m = re.exec(String(source ?? '').slice(0, HEADER_SCAN_CHARS))
  return m ? { reason: (m[1] || '').trim() } : null
}

/** Explicit `@isolated` header: `{ reason }` (possibly empty) when present, else null. */
export function parseIsolatedHeader(source) {
  return parseHeaderMark(ISOLATED_HEADER_RE, source)
}

/** Explicit `@watches-folder` header of `file`: `{ reason }` when present, else null. A mark without a reason throws. */
export function parseWatchesFolderHeader(source, file) {
  const mark = parseHeaderMark(WATCHES_FOLDER_HEADER_RE, source)
  if (mark?.reason === '') throw new Error(`${file}: @watches-folder needs a reason (\`// @watches-folder: <reason>\`)`)
  return mark
}

/** Directory fragments that always run process-isolated (replay sims). */
export const ISOLATE_DIR_RE = /(?:^|\/)sim\//
/**
 * File-basename fragments that always run process-isolated (UI/browser/perf/gate-heavy suites).
 * Anchored on the basename at name-segment boundaries: `ui-`/`ux-` only as the leading segment and
 * `e2e`/`perf` only as whole `-`-delimited segments, so `broker-aux-cookie-isolation`,
 * `telemetry-ui-model`, or `tenancy-visibility-ui-hidden` are judged on their source like any other file.
 */
export const ISOLATE_BASENAME_RE = /^(?:ui|ux)-|(?:^|-)(?:e2e|perf)(?=[-.])|playwright|(?:^|-)(?:r3-gate|r3-10|v4-m4|v6-auth)/

/** Matched isolation path fragment (`sim/`, `ux-`, `e2e`, ...) or null. */
export function isolatePathMatch(file) {
  const path = String(file ?? '').replace(/\\/g, '/')
  const dir = ISOLATE_DIR_RE.exec(path)
  if (dir) return dir[0]
  const m = ISOLATE_BASENAME_RE.exec(basename(path))
  return m ? m[0].replace(/^-/, '') : null
}

/**
 * Static process-global mutation detectors (`warmEligibility` admits only the classes the warm driver contains per
 * file). Deliberately over-broad: a false positive only costs one isolated process; a false negative is still caught
 * by the driver's runtime trap or the red-ratchet isolated fallback.
 */
export const GLOBAL_MUTATION_PATTERNS = Object.freeze([
  { id: 'process.env-assign', re: /process\.env\s*(?:\.\s*[\w$]+|\[[^\]]+\])\s*(?:[-+*/|&?]{0,3}=(?!=)|\+\+|--)/ },
  { id: 'process.env-replace', re: /process\.env\s*=(?!=)/ },
  { id: 'process.env-delete', re: /delete\s+process\.env/ },
  { id: 'process.env-assign-object', re: /Object\.(?:assign|defineProperty|defineProperties)\(\s*process\.env\b/ },
  { id: 'process.chdir', re: /process\.chdir\s*\(/ },
  { id: 'process.exit', re: /process\.(?:exit|abort|kill|reallyExit)\s*\(|process\.exitCode\b/ },
  {
    id: 'process.listeners',
    re: /process\.(?:on|once|off|addListener|prependListener|prependOnceListener|removeListener|removeAllListeners|setMaxListeners|setUncaughtExceptionCaptureCallback|umask)\s*\(/,
  },
  { id: 'process.property-assign', re: /process\.(?:argv|execArgv|title|emitWarning|stdout\.write|stderr\.write|stdin\.\w+|hrtime|nextTick|cwd)\s*=(?!=)/ },
  { id: 'globalThis-assign', re: /\b(?:globalThis|global)\s*(?:\.\s*[\w$]+|\[[^\]]+\])\s*(?:[-+*/|&?]{0,3}=(?!=)|\+\+|--)/ },
  { id: 'globalThis-delete', re: /delete\s+(?:globalThis|global)\b/ },
  { id: 'global-defineProperty', re: /Object\.(?:assign|defineProperty|defineProperties|setPrototypeOf)\(\s*(?:globalThis|global|process|console|Date|Math|JSON|Reflect)\b/ },
  { id: 'console-assign', re: /\bconsole\s*\.\s*[\w$]+\s*=(?!=)/ },
  { id: 'builtin-static-assign', re: /\b(?:Date|Math|JSON|Promise|Error|Reflect|Intl|Atomics|Buffer|URL|EventEmitter|Symbol)\s*\.\s*[\w$]+\s*=(?!=)/ },
  { id: 'prototype-assign', re: /\b[A-Z][\w$]*\.prototype\.[\w$]+\s*=(?!=)/ },
  // Bare `mock.*` (the process-wide tracker) isolates; test-context `t.mock.*` mocks are restored when
  // their test ends, so only `t.mock.module` (shared ESM module cache) still isolates.
  { id: 'global-mock', re: /(?<!\.\s*)\bmock\s*\.\s*(?:method|module|timers|property|getter|setter)\b|\bmock\s*\.\s*module\b/ },
  { id: 'global-dispatcher', re: /\b(?:setGlobalDispatcher|registerHooks|setDefaultResultOrder|setDefaultAutoSelectFamily|setServers)\s*\(|\bmodule\.register\s*\(|\bglobalAgent\s*=(?!=)/ },
  { id: 'test-only', re: /\b(?:test|it|describe|suite)\.only\s*\(|\bonly\s*:\s*true\b/ },
  // High-resolution micro-benchmark assertions are sensitive to the larger shared heap / GC pauses.
  { id: 'timing-sensitive', re: /\bperformance\.now\s*\(|\bprocess\.hrtime\b/ },
  { id: 'test-hook-override', re: /\b[\w$]*(?:ForTests?|ForTesting|_FOR_TESTS?)\b/ },
  // Root-level hooks: the warm driver attaches them to the file's own wrapper test.
  { id: 'root-hook', re: /^(?:(?:test|it|describe|suite|t)\s*\.\s*)?(?:before|after|beforeEach|afterEach)\s*\(/m },
])

/**
 * Module-scope constant env assignments (`process.env.KEY = 'v'` / `??= 'v'` at column 0). They run once at import,
 * before any test, so files sharing the exact same set of them see the same post-import environment.
 */
const MODULE_ENV_CONST_RE = /^process\.env\.([A-Z0-9_]+)\s*(?:\?\?=|=)\s*(['"])([^'"\n]*)\2\s*;?[ \t]*$/gm

/** The module-scope env constants (`env`), whether one key gets two values (`conflicting`), and the rest of the source. */
export function extractModuleEnvProfile(source) {
  const text = String(source ?? '')
  /** @type {Record<string, string>} */
  const env = {}
  let conflicting = false
  for (const m of text.matchAll(MODULE_ENV_CONST_RE)) {
    // The same key set to two different constants is order-dependent: not a stable profile.
    if (Object.prototype.hasOwnProperty.call(env, m[1]) && env[m[1]] !== m[3]) conflicting = true
    env[m[1]] = m[3]
  }
  return { env, conflicting, residual: text.replace(MODULE_ENV_CONST_RE, '') }
}

const escapeRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
const FLAG_KEYS_RE = Object.keys(PROFILE_ENV_FLAGS).map(escapeRe).join('|')
/**
 * Scoped profile-flag writes: `process.env.K = '<flag value>'`, a restore from a saved binding
 * (`process.env.K = prev` / `= saved.k`, never a call or computed value), and `delete process.env.K`.
 */
const SCOPED_FLAG_WRITE_RE = new RegExp(
  `process\\.env\\.(${FLAG_KEYS_RE})\\s*(?:\\?\\?=|=)(?!=)\\s*(?:(['"])([^'"\\n]*)\\2|[A-Za-z_$][\\w$]*(?:\\.[A-Za-z_$][\\w$]*)*(?![\\w$.(\\[]))`,
  'g',
)
const SCOPED_FLAG_DELETE_RE = new RegExp(`delete\\s+process\\.env\\.(${FLAG_KEYS_RE})\\b`, 'g')

/**
 * Strip scoped profile-flag writes (see `PROFILE_ENV_FLAGS`). Returns the flag keys written and the
 * residual source; `invalid` when a flag is assigned a literal other than its profile value.
 */
function extractScopedEnvFlagWrites(source) {
  const text = String(source ?? '')
  const keys = new Set()
  let invalid = false
  let residual = text.replace(SCOPED_FLAG_WRITE_RE, (_m, key, _q, literal) => {
    if (literal !== undefined && literal !== PROFILE_ENV_FLAGS[key]) invalid = true
    keys.add(key)
    return ''
  })
  residual = residual.replace(SCOPED_FLAG_DELETE_RE, (_m, key) => {
    keys.add(key)
    return ''
  })
  return { keys: [...keys].sort(), invalid, residual }
}

/**
 * Root-level temp-dir cleanup hooks: `after(() => rmSync(<binding>, { recursive: true, force: true }))` or the same
 * over `<list>.forEach(d => rmSync(d, ...))`, one whole line at column 0. They remove only the file's own directories,
 * so they are not reported as `root-hook` (every other root hook is).
 */
const RM_TREE_ARGS = String.raw`\s*,\s*\{\s*recursive:\s*true,\s*force:\s*true\s*\}\s*\)`
const ROOT_TMP_CLEANUP_RE = new RegExp(
  String.raw`^after\(\s*\(\)\s*=>\s*(?:rmSync\(\s*[A-Za-z_$][\w$]*${RM_TREE_ARGS}` +
    String.raw`|[A-Za-z_$][\w$]*\.forEach\(\s*\(?([A-Za-z_$][\w$]*)\)?\s*=>\s*rmSync\(\s*\1${RM_TREE_ARGS}\s*\))\s*\)\s*;?[ \t]*$`,
  'gm',
)

/** Return the ids of every process-global mutation pattern found in `source` (temp-dir root cleanups excepted). */
export function scanGlobalMutation(source) {
  const text = String(source ?? '').replace(ROOT_TMP_CLEANUP_RE, '')
  const hits = []
  for (const { id, re } of GLOBAL_MUTATION_PATTERNS) {
    if (re.test(text)) hits.push(id)
  }
  return hits
}

/**
 * A file's env profile (`WarmEnvFact`, `fast-test-worker-pool.mts`): its module-scope env constants plus its scoped
 * profile-flag writes pinned to their flag value, and the mutation ids of the source without those writes.
 * `conflicting` when one key gets two values or a flag is written with a non-profile literal.
 * @param {string | null | undefined} source
 */
function warmEnvProfile(source) {
  if (source === null || source === undefined) return { kind: /** @type {const} */ ('unreadable') }
  const conflicting = reason => ({ kind: /** @type {const} */ ('conflicting'), reason })
  const mod = extractModuleEnvProfile(source)
  if (mod.conflicting) return conflicting('env-profile-conflict')
  const scoped = extractScopedEnvFlagWrites(mod.residual)
  if (scoped.invalid) return conflicting('env-flag-value')
  const env = { ...mod.env }
  for (const key of scoped.keys) {
    if (Object.prototype.hasOwnProperty.call(env, key) && env[key] !== PROFILE_ENV_FLAGS[key])
      return conflicting('env-profile-conflict')
    env[key] = PROFILE_ENV_FLAGS[key]
  }
  return { kind: /** @type {const} */ ('profile'), env, mutations: scanGlobalMutation(scoped.residual) }
}

/** Scoped env overrides or test-context mocks of shared state: such a repo guard keeps its own program. */
const GUARD_SHARED_STATE_RE = /\bwithEnv\b|helpers\/with-env\b|\.\s*mock\s*\.\s*(?:method|property|getter|setter|timers)\b/

/**
 * The source-derived `WarmAdmissionFacts` of one file (`warmEligibility` in `fast-test-worker-pool.mts`); the runner
 * adds the UI tier, kernel/critical, and learned-interference facts. `repoGuard` holds only for a `fastTestRepoGuards`
 * member with no env profile, no process-global mutation, no scoped env override, and no test-context mock.
 * @param {{ file: string, source: string | null, repoGuardMember: boolean }} input
 */
export function warmSourceFacts({ file, source, repoGuardMember }) {
  const env = warmEnvProfile(source)
  const pure = env.kind === 'profile' && Object.keys(env.env).length === 0 && env.mutations.length === 0
  return {
    file,
    isolatedHeader: source !== null && parseIsolatedHeader(source) !== null,
    isolatePath: isolatePathMatch(file),
    env,
    repoGuard: repoGuardMember && pure && !GUARD_SHARED_STATE_RE.test(String(source)),
  }
}

/**
 * Build the ordered execution queue: one unit per file (`classOf(file)` fields plus `files`, `expectedMs`,
 * `affected`), affected units first (fail fast), then longest-expected-first (LPT); stable tie-break by path.
 * @template {{ kind: string }} C
 * @param {{
 *   files: string[],
 *   classOf: (file: string) => C,
 *   expectedMs: (file: string) => number,
 *   affected?: Iterable<string>,
 * }} input
 * @returns {Array<C & { files: string[], expectedMs: number, affected: boolean }>}
 */
export function planFastTestUnits({ files, classOf, expectedMs, affected = [] }) {
  const affectedSet = new Set(affected)
  return files
    .map(f => ({ ...classOf(f), files: [f], expectedMs: expectedMs(f), affected: affectedSet.has(f) }))
    .sort(
      (a, b) =>
        Number(b.affected) - Number(a.affected) ||
        b.expectedMs - a.expectedMs ||
        a.files[0].localeCompare(b.files[0]),
    )
}

/**
 * Seed-only expected duration for shard packing. Every CI shard computes its own partition on a
 * different host, so only the checked-in seed (never host timing history) may feed it; files the seed
 * does not know yet are estimated at the seed median (100ms granularity), or 1s with no seed at all.
 * @param {Map<string, number>} seed
 */
export function seedExpectedMs(seed) {
  const values = [...seed.values()].filter(ms => Number.isFinite(ms) && ms >= 0).sort((a, b) => a - b)
  const fallback = values.length > 0 ? values[Math.floor((values.length - 1) / 2)] : 1000
  return file => {
    const ms = seed.get(file)
    return typeof ms === 'number' && Number.isFinite(ms) && ms >= 0 ? ms : fallback
  }
}

/**
 * Cardinality slot rule for spreading `total` items over `bins` bins so that every bin ends with
 * floor(total/bins) or ceil(total/bins) items: a bin below the floor may always take one more, and a
 * bin at the floor may take one more only while fewer than `total % bins` bins already hold the ceil.
 */
function slotRule(total, bins) {
  const floor = Math.floor(total / bins)
  const extra = total % bins
  return (count, atCeil) => count < floor || (extra > 0 && count === floor && atCeil < extra)
}

/**
 * Deterministic greedy longest-first (LPT) shard packing for `run-fast-tests.sh --shard k/N`.
 * Files are placed slowest-first onto the shard with the least expected work so far, so heavy suites
 * spread across shards instead of clustering by name. Constraints (both hard): every shard holds
 * floor(n/N) or ceil(n/N) files, and each `stratumOf` class (packed in ascending stratum order) is
 * spread the same way, so e.g. the UI-class suites stay evenly split. Ties break on fewer files, then
 * lower shard index; inputs are de-duplicated and sorted first, so the partition depends only on the
 * file set and `expectedMs`, never on discovery order: every shard computes the identical partition.
 * Shards are returned heaviest-first, so the LAST shard is always the lightest (CI pins extra
 * one-shard steps, e.g. e2e-ui build-artifact contracts, to shard N).
 * @param {{ files: string[], shardTotal: number, expectedMs: (file: string) => number, stratumOf?: (file: string) => number }} input
 * @returns {Array<{ files: string[], expectedMs: number }>} one entry per shard (index k-1), files sorted
 */
export function packShards({ files, shardTotal, expectedMs, stratumOf = () => 0 }) {
  const total = Math.floor(Number(shardTotal))
  if (!Number.isInteger(total) || total < 1) throw new Error(`packShards: invalid shardTotal ${shardTotal}`)
  const unique = [...new Set(files)].sort()
  const msOf = new Map(unique.map(f => [f, Math.max(0, Number(expectedMs(f)) || 0)]))
  const shards = Array.from({ length: total }, () => ({ files: /** @type {string[]} */ ([]), expectedMs: 0 }))
  const globalOk = slotRule(unique.length, total)
  const strata = new Map()
  for (const f of unique) {
    const key = Number(stratumOf(f)) || 0
    if (!strata.has(key)) strata.set(key, [])
    strata.get(key).push(f)
  }
  for (const key of [...strata.keys()].sort((a, b) => a - b)) {
    const items = strata.get(key).sort((a, b) => (msOf.get(b) ?? 0) - (msOf.get(a) ?? 0) || a.localeCompare(b))
    const stratumOk = slotRule(items.length, total)
    const inStratum = new Array(total).fill(0)
    for (const f of items) {
      const atCeilGlobal = shards.filter(s => s.files.length > Math.floor(unique.length / total)).length
      const atCeilStratum = inStratum.filter(c => c > Math.floor(items.length / total)).length
      const open = shards.map((_, k) => k).filter(k => globalOk(shards[k].files.length, atCeilGlobal))
      const both = open.filter(k => stratumOk(inStratum[k], atCeilStratum))
      let best = -1
      for (const k of both.length > 0 ? both : open) {
        if (best < 0) best = k
        else {
          const a = shards[k]
          const b = shards[best]
          if (a.expectedMs < b.expectedMs || (a.expectedMs === b.expectedMs && a.files.length < b.files.length)) best = k
        }
      }
      shards[best].files.push(f)
      shards[best].expectedMs += msOf.get(f) ?? 0
      inStratum[best] += 1
    }
  }
  for (const s of shards) s.files.sort()
  const firstFile = s => s.files[0] ?? ''
  return shards.sort(
    (a, b) => b.expectedMs - a.expectedMs || b.files.length - a.files.length || firstFile(a).localeCompare(firstFile(b)),
  )
}

const GENERIC_SEGMENTS = new Set([
  'src', 'server', 'scripts', 'script', 'tests', 'test', 'lib', 'libs', 'components', 'component', 'routes',
  'app', 'apps', 'worker', 'workers', 'docs', 'plans', 'benchmarks', 'bench', 'index', 'types', 'utils',
  'util', 'main', 'config', 'readme', 'shared', 'common', 'core', 'local-lab', 'fixtures', 'corpus', 'results',
  'package', 'package-lock', 'tsconfig', 'agents', 'skills', 'public', 'static', 'assets', 'styles', 'kovo',
])

function stemOf(path) {
  return basename(path)
    .replace(/\.(?:test|spec)\.[cm]?[jt]sx?$/i, '')
    .replace(/\.[cm]?[jt]sx?$|\.(?:json|md|sh|css|html|ya?ml)$/i, '')
    .toLowerCase()
}

function usefulToken(token) {
  return token.length >= 4 && !GENERIC_SEGMENTS.has(token)
}

/**
 * Map changed repo paths to the fast test files they most likely affect, best match first:
 *   0. the changed path IS a selected test file;
 *   1. a test file basename contains the changed file's stem (e.g. `src/server/foo-bar.ts` → `*foo-bar*.test.ts`);
 *   2. a test file basename contains the changed file's parent directory name.
 * Generic stems/dirs (`index`, `src`, `server`, ...) are ignored; the result is capped at `max`.
 */
export function detectAffectedTestFiles(changedPaths, testFiles, { max = DEFAULT_AFFECTED_MAX } = {}) {
  const testSet = new Set(testFiles)
  const stems = testFiles.map(f => [f, stemOf(f)])
  const ranked = new Map()
  const bump = (file, rank) => {
    const prev = ranked.get(file)
    if (prev === undefined || rank < prev) ranked.set(file, rank)
  }
  for (const raw of changedPaths) {
    const p = String(raw || '').trim().replace(/\\/g, '/').replace(/^\.\//, '')
    if (!p) continue
    if (testSet.has(p)) {
      bump(p, 0)
      continue
    }
    const stem = stemOf(p)
    if (usefulToken(stem)) {
      for (const [f, s] of stems) if (s.includes(stem)) bump(f, 1)
    }
    const dir = basename(dirname(p)).toLowerCase()
    if (dir && dir !== '.' && usefulToken(dir)) {
      for (const [f, s] of stems) if (s.includes(dir)) bump(f, 2)
    }
  }
  return [...ranked.entries()]
    .sort((a, b) => a[1] - b[1] || a[0].localeCompare(b[0]))
    .slice(0, Math.max(0, max))
    .map(([f]) => f)
}

/** SIGTERM → SIGKILL grace of the OS wall clock (`timeout --kill-after`). */
export const OS_TIMEOUT_KILL_AFTER_MS = 5000
/** `timeout(1)` exit status when the wall clock fired and the child then exited. */
export const OS_TIMEOUT_EXIT_CODE = 124

const isExecutableFile = p => {
  try {
    accessSync(p, fsConstants.X_OK)
    return true
  } catch {
    return false // absent / not executable: this PATH entry does not provide `timeout`
  }
}

/** coreutils `timeout` on PATH, else null. */
export function resolveOsTimeoutBin(env = process.env, exec = isExecutableFile) {
  const dirs = String(env.PATH ?? '').split(delimiter)
  return dirs.map(d => (d ? join(d, 'timeout') : '')).find(p => p && exec(p)) ?? null
}

/**
 * Hard OS wall clock for one isolated `node --test` child (FIX-LOCAL-CODEX-INNER-CPU c). Under
 * `--test-isolation=none` tests run inside the runner process, whose SIGTERM handler is JS: a synchronous hang never
 * yields, so both `--test-timeout` and execFile's `timeout` SIGTERM are ignored and the child spins forever. `timeout
 * --signal=TERM --kill-after` (own process group) escalates to SIGKILL. `wallMs` is the caller's per-file budget;
 * the execFile `timeoutMs` stays as a backstop after the OS kill. Without
 * `timeout` on PATH the command is returned unwrapped (`wrapped: false`, the caller warns).
 */
export function osWallClockCommand(file, args, wallMs, opts = {}) {
  const { timeoutBin = resolveOsTimeoutBin(), killAfterMs = OS_TIMEOUT_KILL_AFTER_MS } = opts
  if (!timeoutBin) return { file, args, timeoutMs: wallMs, wrapped: false }
  const secs = ms => `${Math.max(1, Math.ceil(ms)) / 1000}s`
  const guard = ['--signal=TERM', `--kill-after=${secs(killAfterMs)}`, secs(wallMs)]
  return { file: timeoutBin, args: [...guard, file, ...args], timeoutMs: wallMs + 2 * killAfterMs, wrapped: true }
}

/**
 * True when an execFile error is a wall-clock kill: the execFile backstop, or (wrapped) `timeout` exit 124 / its
 * SIGKILL escalation of its own process group (an OOM-killed child surfaces as `timeout` exit 137, not a signal).
 */
export function isWallClockTimeout(err, wrapped) {
  if (!err) return false
  if (err.killed === true) return true
  return wrapped === true && (err.code === OS_TIMEOUT_EXIT_CODE || err.signal === 'SIGKILL')
}

const REPO_GUARD_PRELOAD = 'scripts/lib/fast-test-shared-program-hook.mts'

/** `--import` specifier of the shared TypeScript program hook a `repo-guard` warm process preloads. */
export const repoGuardPreloadHref = repoRoot => pathToFileURL(join(repoRoot, REPO_GUARD_PRELOAD)).href

/** Use the same derived guard universe as pre-enqueue. Partial runner fixtures may lack the analyzer or preload. */
export async function fastTestRepoGuards(root) {
  const { existsSync } = await import('node:fs')
  const analyzer = join(root, 'scripts/lib/test-impact-repo-guards.mts')
  if (!existsSync(analyzer) || !existsSync(join(root, REPO_GUARD_PRELOAD))) return new Set()
  // Literal specifier: the analyzer is a pure function of `root`, and the import graph resolves this edge statically.
  const { repoGuardTests } = await import('./test-impact-repo-guards.mts')
  return new Set(repoGuardTests(root).tests)
}

/**
 * Static scheduling census (`node scripts/lib/fast-test-batches.mjs [--json] [--list]`): admit every fast-discovered
 * test file exactly as `run-fast-tests.sh` does from checked-in inputs (EXCLUDE_SPECS, test tiers/tags, repo guards)
 * and print warm/isolated counts by reason and warm affinity. Host-side learned interference isolation is
 * intentionally ignored (it is per-host and expires).
 */
async function runCensusCli(argv) {
  const { readFileSync, readdirSync } = await import('node:fs')
  const { warmEligibility } = await import('./fast-test-worker-pool.mts')
  const { isKernelOrCriticalTestFile, readTestFileTags } = await import('../test-tiers.ts')
  const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
  const read = rel => readFileSync(join(repoRoot, rel), 'utf8')
  const excluded = new Set([...read('scripts/run-fast-tests.sh').matchAll(/^\s*"[\w-]+\|(tests\/[^|"]+)\|/gm)].map(m => m[1]))
  const files = []
  for (const dir of ['tests', 'tests/sim', 'tests/kernel-prop', 'tests/chaos', 'tests/coding-prove']) {
    let names = []
    try { names = readdirSync(join(repoRoot, dir)) } catch { continue }
    for (const n of names) if (n.endsWith('.test.ts') && !excluded.has(`${dir}/${n}`)) files.push(`${dir}/${n}`)
  }
  files.sort()
  const repoGuards = await fastTestRepoGuards(repoRoot)
  const byReason = new Map()
  const byAffinity = new Map()
  const isolatedFiles = []
  for (const file of files) {
    /** @type {string | null} */
    let source = null
    try { source = read(file) } catch { /* unreadable: warmEligibility isolates it */ }
    const w = warmEligibility({
      ...warmSourceFacts({ file, source, repoGuardMember: repoGuards.has(file) }),
      uiTier: false,
      kernelOrCritical: isKernelOrCriticalTestFile(file) || readTestFileTags(join(repoRoot, file), repoRoot).kernel,
      learnedIsolate: false,
    })
    if (w.kind === 'warm') {
      byAffinity.set(w.affinity.kind, (byAffinity.get(w.affinity.kind) || 0) + 1)
      continue
    }
    const bucket = w.reason.replace(/^(path):.*/, '$1').replace(/^(header:@isolated):.*/, '$1')
    byReason.set(bucket, (byReason.get(bucket) || 0) + 1)
    isolatedFiles.push({ file, reason: w.reason })
  }
  const sortedCounts = m => Object.fromEntries([...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])))
  const summary = {
    fastFiles: files.length,
    isolated: isolatedFiles.length,
    warm: files.length - isolatedFiles.length,
    warmByAffinity: sortedCounts(byAffinity),
    byReason: sortedCounts(byReason),
  }
  if (argv.includes('--json')) {
    console.log(JSON.stringify(argv.includes('--list') ? { ...summary, isolatedFiles } : summary, null, 2))
    return
  }
  const pct = files.length ? Math.round((100 * isolatedFiles.length) / files.length) : 0
  const affinities = Object.entries(summary.warmByAffinity).map(([k, n]) => `${n} ${k}`).join(', ')
  console.log(
    `fast-test census: ${files.length} fast files, ${isolatedFiles.length} isolated (${pct}%), ${summary.warm} warm (${affinities})`,
  )
  for (const [reason, n] of Object.entries(summary.byReason)) console.log(`  ${String(n).padStart(4)}  ${reason}`)
  if (argv.includes('--list')) for (const { file, reason } of isolatedFiles) console.log(`${reason}\t${file}`)
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  await runCensusCli(process.argv.slice(2))
}
