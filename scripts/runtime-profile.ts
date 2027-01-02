/**
 * Canonical production Node runtime profile & hermetic fast-test environment builder
 * (`R2-02`, `plans/claude_quality_2.md` §2).
 *
 * Single source of truth for:
 *   - `PRODUCTION_NODE_FLAGS`: matches `package.json` (`start`/`scan`) and `scripts/cli.ts`.
 *   - `buildHermeticTestEnv(tmpDir)`: allowlisted child process environment with isolated
 *     per-file `KOVO_DATA_DIR`, `TMPDIR`, every `kovo-paths.ts` dir (`KOVO_STATE_DIR` / `KOVO_CACHE_DIR` /
 *     `KOVO_LAB_STATE_DIR`), and XDG data/config/state dirs, stripping ambient
 *     `KOVO_*`, `OPENROUTER_*`, proxy vars, and other host leaks unless explicitly allowlisted.
 *     `KOVO_TMPDIR` is the one exception: it is pinned to the disk-backed Kovo scratch root
 *     (ambient `$KOVO_TMPDIR`, else `$HOME/.cache/kovo/tmp`), never the per-file sandbox, because the
 *     sandbox is shortened onto the `/tmp` tmpfs for socket paths and the scratch contract forbids `/tmp`.
 *   - `testSandboxRoot(file)`: the temp root a test file's sandbox is made in.
 */
import { existsSync, mkdirSync, readFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { envLayoutPath } from './lib/kovo-paths.mts'
import { suiteStateEnv } from './lib/pool-registry.mts'
import { isContainerSuite, parseWatchesFolderHeader } from './lib/test-file-header.mts'
import { createRunSandbox, type TestSandboxPrefix, watchedTmpRoot } from './lib/test-run-dir.mts'

export const PRODUCTION_NODE_FLAGS: readonly string[] = Object.freeze([
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
])

export const DEFAULT_TEST_NODE_OPTIONS = '--max-old-space-size=2048'

const HERMETIC_ENV_ALLOWLIST: readonly string[] = Object.freeze([
  'PATH',
  'HOME',
  'USER',
  'LOGNAME',
  'SHELL',
  'LANG',
  'LC_ALL',
  'LC_CTYPE',
  'TERM',
  'TZ',
  'CI',
  'XDG_CACHE_HOME',
  // The runner's resolved V8 compile cache (run-fast-tests.sh; unset when opted out): warm bytecode, never test state.
  'NODE_COMPILE_CACHE',
  'PLAYWRIGHT_BROWSERS_PATH',
  // A test that runs test files itself (session-tests-planted.mts) makes their sandboxes: it needs the machine's root.
  'KOVO_WATCHED_TMPDIR',
  'SYSTEMROOT',
  'COMSPEC',
  'PATHEXT',
  'WINDIR',
])

export interface HermeticTestEnvOptions {
  /** Ambient source environment (defaults to `process.env`). */
  baseEnv?: NodeJS.ProcessEnv
  /** Explicit key/value overrides injected after isolation (undefined deletes). */
  extraEnv?: Record<string, string | undefined>
  /** Override NODE_OPTIONS for the child process (defaults to `--max-old-space-size=2048`). */
  nodeOptions?: string
}

export function buildHermeticTestEnv(
  tmpDir: string,
  options: HermeticTestEnvOptions = {},
): NodeJS.ProcessEnv {
  const resolvedTmp = resolve(tmpDir)
  const baseEnv = options.baseEnv ?? process.env
  const env: NodeJS.ProcessEnv = {}
  for (const key of HERMETIC_ENV_ALLOWLIST) {
    const val = baseEnv[key]
    if (val !== undefined) {
      env[key] = val
    }
  }

  // Short subdirectory names ('d' / 't') keep child TMPDIR paths well below the
  // Linux 108-byte Unix domain socket sun_path limit.
  const childTmp = join(resolvedTmp, 't')
  env.KOVO_DATA_DIR = join(resolvedTmp, 'd')
  env.KOVO_LEDGER_ROOT = join(resolvedTmp, 'ledger')
  env.TMPDIR = childTmp
  env.TMP = childTmp
  env.TEMP = childTmp
  // Disk-backed scratch root resolved for the CHILD's HOME: the sandbox may sit on /tmp (see
  // resolveShortHermeticTmpRoot), and Kovo scratch must never land on the /tmp tmpfs.
  env.KOVO_TMPDIR = envLayoutPath('tmp', { KOVO_TMPDIR: baseEnv.KOVO_TMPDIR, HOME: env.HOME })
  // The state root AND every state override env (an inherited override would outrank the root): a suite
  // child must never append to the operator's merge-train ledgers (dispatch-rejections.jsonl, main-red.lock).
  Object.assign(env, suiteStateEnv(join(resolvedTmp, 's')))
  env.KOVO_CACHE_DIR = join(resolvedTmp, 'c')
  // The runner's own cache dir, by name only: nothing reads it unless a suite opts in (tests/test-impact-precision-routing).
  const home = env.HOME?.trim() || homedir()
  env.KOVO_HOST_CACHE_DIR = resolve(baseEnv.KOVO_CACHE_DIR?.trim() || join(home, '.cache', 'kovo'))
  env.XDG_DATA_HOME = join(resolvedTmp, 'xdg-d')
  env.XDG_CONFIG_HOME = join(resolvedTmp, 'xdg-c')
  env.XDG_STATE_HOME = join(resolvedTmp, 'xdg-s')
  // A traced parent's tracer preload rides along (its children must answer their handshakes); nothing else leaks in.
  env.NODE_OPTIONS = [options.nodeOptions ?? DEFAULT_TEST_NODE_OPTIONS, ...tracerImports(baseEnv.NODE_OPTIONS)].join(' ')
  // Hermetic suites never pace on (or join) the host-wide PSI burst gate (scripts/psi-burst-gate.mts).
  env.KOVO_PSI_BURST_GATE = '0'
  // No background `git maintenance` after a commit: it renames folders under `.git` while a test copies the repository,
  // and the copy then fails with ENOENT (seen on macOS).
  env.GIT_CONFIG_COUNT = '1'
  env.GIT_CONFIG_KEY_0 = 'maintenance.auto'
  env.GIT_CONFIG_VALUE_0 = 'false'
  // Operator-selected leak-detector mode reaches the child's `--import` preload.
  if (baseEnv.KOVO_LEAK_DETECT !== undefined) env.KOVO_LEAK_DETECT = baseEnv.KOVO_LEAK_DETECT

  if (options.extraEnv) {
    for (const [key, val] of Object.entries(options.extraEnv)) {
      if (val === undefined) {
        delete env[key]
      } else {
        env[key] = val
      }
    }
  }

  return env
}

/** The trace preload (`scripts/lib/test-import-trace.mts`, any query): the one `--import` hermetic children keep. */
const TRACE_PRELOAD_PATH = join(dirname(fileURLToPath(import.meta.url)), 'lib', 'test-import-trace.mts')

/** `--import` entries of `execArgv` / a `NODE_OPTIONS` string that load the trace preload, as `--import=<spec>`. */
export function tracerImports(args: string | readonly string[] | undefined): string[] {
  const words = typeof args === 'string' ? args.split(/\s+/).filter(Boolean) : [...(args ?? [])]
  const specs = words.flatMap((w, i) =>
    w === '--import' ? [words[i + 1] ?? ''] : w.startsWith('--import=') ? [w.slice(9)] : [],
  )
  return specs
    .filter(spec => {
      const bare = spec.replace(/[?#].*$/, '')
      return (bare.startsWith('file:') ? fileURLToPath(bare) : resolve(bare)) === TRACE_PRELOAD_PATH
    })
    .map(spec => `--import=${spec}`)
}

/** The longest temp root that leaves room for a Unix socket path inside a sandbox. */
const SHORT_TMP_ROOT_BYTES = 24

/**
 * Resolve a short writable temp root for per-file hermetic test sandboxes.
 * Linux Unix domain sockets (`sun_path` max 108 bytes) fail with `EINVAL` when `TMPDIR`
 * is nested deeply, so when the requested root exceeds 24 bytes we prefer `/tmp` if available.
 */
function resolveShortHermeticTmpRoot(preferredRoot: string = tmpdir()): string {
  const resolved = resolve(preferredRoot)
  if (resolved.length <= SHORT_TMP_ROOT_BYTES) return resolved
  if (process.platform !== 'win32' && existsSync('/tmp')) return '/tmp'
  return resolved
}

/**
 * The temp root for the sandbox of the test file at `path`: `KOVO_WATCHED_TMPDIR` when it is set and the file's header
 * has the `@watches-folder` mark (`lib/fast-test-batches.mjs`), else `usualRoot`. A mark without a reason throws on every
 * machine. So does a watched root too long for socket paths: `prepareHermeticTestDir` would silently use `/tmp` instead.
 */
export function testSandboxRoot(path: string, usualRoot: string = tmpdir()): string {
  // A missing file has no mark; its run reports that it is missing.
  if (!existsSync(path) || parseWatchesFolderHeader(readFileSync(path, 'utf8'), path) === null) return usualRoot
  const watched = watchedTmpRoot()
  if (watched === null) return usualRoot
  if (watched.length > SHORT_TMP_ROOT_BYTES)
    throw new Error(`KOVO_WATCHED_TMPDIR=${watched} is longer than ${SHORT_TMP_ROOT_BYTES} bytes: no room for socket paths`)
  return watched
}

/** `DOCKER_HOST` of an engine that is not there. */
const NO_ENGINE_HOST = 'unix:///nonexistent/kovo-container-suites-run-in-the-container-phase.sock'

/**
 * What the ordinary test run adds to the environment of the test file at `path`. A container suite gets no Docker engine, so
 * its engine cases skip: the container phase (`docker-suite-pick.mts`, `merge-docker-suite.mts`) runs them, and here they
 * would compete with it for the same engine.
 */
export function engineEnvOf(path: string): { DOCKER_HOST?: string } {
  // A missing file is no suite; its run reports that it is missing.
  return existsSync(path) && isContainerSuite(readFileSync(path, 'utf8')) ? { DOCKER_HOST: NO_ENGINE_HOST } : {}
}

/**
 * One per-file sandbox, `<short root>/kr-XXXXXX/<prefix><n>`: inside this process's run dir, which names its owner so a
 * later runner removes what a killed one left (`lib/test-run-dir.mts`).
 */
export function prepareHermeticTestDir(rootTmpDir: string = tmpdir(), prefix: TestSandboxPrefix = 'kf-'): string {
  const effectiveRoot = resolveShortHermeticTmpRoot(rootTmpDir)
  mkdirSync(effectiveRoot, { recursive: true })
  const dir = createRunSandbox(effectiveRoot, prefix)
  mkdirSync(join(dir, 'd'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'ledger'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 't'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'xdg-d'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'xdg-c'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'xdg-s'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 's', 'lab-state'), { recursive: true, mode: 0o700 })
  mkdirSync(join(dir, 'c'), { recursive: true, mode: 0o700 })
  return dir
}

/** Handle-leak detector preload (`KOVO_LEAK_DETECT=enforce|report|off`, default `report`). */
export const LEAK_DETECTOR_PRELOAD_PATH = join(dirname(fileURLToPath(import.meta.url)), 'lib', 'leak-detector-preload.ts')

/** node:test's TAP reporter that also names every case a SIGTERM interrupted, not only the first. */
const TAP_REPORTER_PATH = join(dirname(fileURLToPath(import.meta.url)), 'lib', 'fast-test-tap-reporter.mts')

/**
 * Preload args for the leak detector: only when the preload ships in this checkout (gate fixture
 * repos copy `runtime-profile.ts` alone) and the operator has not opted out.
 */
function leakDetectorImportArgs(env: NodeJS.ProcessEnv): string[] {
  // The preload also hosts the gate unit tracer: a shadow unit cache keeps it loaded under KOVO_LEAK_DETECT=off.
  const unitCache = env.KOVO_GATE_UNIT_CACHE !== undefined && !['', 'off'].includes(env.KOVO_GATE_UNIT_CACHE)
  if ((env.KOVO_LEAK_DETECT === 'off' && !unitCache) || !existsSync(LEAK_DETECTOR_PRELOAD_PATH)) return []
  return ['--import', LEAK_DETECTOR_PRELOAD_PATH]
}

export function buildHermeticNodeTestArgs(
  testFile: string,
  extraTestArgs: readonly string[] = [],
): string[] {
  return [
    ...PRODUCTION_NODE_FLAGS,
    ...leakDetectorImportArgs(process.env),
    '--test',
    '--test-isolation=none',
    `--test-reporter=${existsSync(TAP_REPORTER_PATH) ? TAP_REPORTER_PATH : 'tap'}`,
    ...extraTestArgs,
    testFile,
  ]
}

export interface ParsedTapCase {
  name: string
  status: 'pass' | 'fail' | 'skipped' | 'todo'
  /** `suite`: a `describe` block recorded itself, because it was skipped whole or failed outside its cases. */
  type: 'test' | 'suite'
  failureType: string
  location: string
  error: string
  /** What a skipped or `todo` case gives as its reason; empty when it gives none, and for every other case. */
  skipReason: string
}

export interface ParsedTapSummary {
  tests: number
  suites: number
  pass: number
  fail: number
  cancelled: number
  skipped: number
  todo: number
}

export interface ParsedTapResult {
  cases: ParsedTapCase[]
  summary: ParsedTapSummary
}

/**
 * The skipped (not `todo`) cases of one file as `test: <full name>` or `describe: <full name>`, the same on every system.
 * One that shares its full name with another case, or with a block or parent test that ran, is left out: its name
 * does not say which of them was skipped.
 */
export function skippedCaseNames(cases: readonly Pick<ParsedTapCase, 'name' | 'status' | 'type'>[]): string[] {
  return cases
    .filter(c => c.status === 'skipped')
    .filter(c => !cases.some(o => o !== c && (o.name === c.name || o.name.startsWith(`${c.name} > `))))
    .map(c => `${c.type === 'suite' ? 'describe' : 'test'}: ${c.name}`)
}

/**
 * Parse Node `--test-reporter=tap` output into canonical leaf test cases.
 *
 * Nested `describe()` / `t.test()` hierarchies are joined with ` > ` (matching TAP
 * 4-space indentation depth). Container rollups (`type: 'suite'` or parent tests whose
 * only failure is `failureType: 'subtestsFailed'`) are omitted so each failure maps
 * 1:1 to its actual failing leaf case. A skipped `describe` block is no rollup: node prints it as a childless suite
 * with a SKIP directive and never names its cases, so it counts as one `skipped` case. (A `todo` block runs its cases.)
 */
export function parseTapOutput(tapText: string, repoRoot?: string): ParsedTapResult {
  const lines = tapText.split(/\r?\n/)
  const stack: Array<{ depth: number; name: string; hadChildren: boolean }> = []
  const cases: ParsedTapCase[] = []
  const summary: ParsedTapSummary = {
    tests: 0,
    suites: 0,
    pass: 0,
    fail: 0,
    cancelled: 0,
    skipped: 0,
    todo: 0,
  }
  const normRoot = repoRoot ? resolve(repoRoot).replace(/\\/g, '/').replace(/\/$/, '') : ''

  let i = 0
  while (i < lines.length) {
    const line = lines[i]!
    const sumM = /^# (tests|suites|pass|fail|cancelled|skipped|todo) (\d+)$/.exec(line)
    if (sumM) {
      summary[sumM[1] as keyof ParsedTapSummary] = Number(sumM[2])
      i += 1
      continue
    }

    const subM = /^((?:    )*)# Subtest: (.*)$/.exec(line)
    if (subM) {
      const depth = subM[1]!.length / 4
      while (stack.length > depth) stack.pop()
      if (stack.length > 0) stack[stack.length - 1]!.hadChildren = true
      stack.push({ depth, name: subM[2]!.replace(/\\#/g, '#'), hadChildren: false })
      i += 1
      continue
    }

    const resM = /^((?:    )*)(ok|not ok) (\d+)(?: - (.*))?$/.exec(line)
    if (resM) {
      const depth = resM[1]!.length / 4
      const ok = resM[2] === 'ok'
      let rawDesc = resM[4] ?? ''
      let directive: 'SKIP' | 'TODO' | null = null
      let skipReason = ''
      const dirM = /^(.*?)\s+#\s*(SKIP|TODO)(?:\s+(.*))?$/i.exec(rawDesc)
      if (dirM) {
        rawDesc = dirM[1]!
        directive = dirM[2]!.toUpperCase() as 'SKIP' | 'TODO'
        skipReason = (dirM[3] ?? '').replace(/\\#/g, '#').trim()
      }
      while (stack.length > depth + 1) stack.pop()
      const top = stack.length === depth + 1 ? stack.pop()! : null
      const leafName = top ? top.name : rawDesc.replace(/\\#/g, '#')
      const fullName = [...stack.map(s => s.name), leafName].join(' > ')
      const hadChildren = top ? top.hadChildren : false

      let type = 'test'
      let failureType = ''
      let location = ''
      let error = ''
      if (i + 1 < lines.length && /^(\s+)---$/.test(lines[i + 1]!)) {
        const yamlIndent = /^(\s+)---$/.exec(lines[i + 1]!)![1]!
        i += 2
        while (i < lines.length && lines[i] !== `${yamlIndent}...`) {
          const yLine = lines[i]!
          if (yLine.startsWith(yamlIndent)) {
            const trimmed = yLine.slice(yamlIndent.length)
            const tm = /^type:\s*'?([^']+)'?$/.exec(trimmed)
            if (tm) type = tm[1]!.trim()
            const fm = /^failureType:\s*'?([^']+)'?$/.exec(trimmed)
            if (fm) failureType = fm[1]!.trim()
            const lm = /^location:\s*'?([^']+)'?$/.exec(trimmed)
            if (lm) {
              const rawLoc = lm[1]!.trim().replace(/\\/g, '/')
              location = normRoot && rawLoc.startsWith(`${normRoot}/`)
                ? rawLoc.slice(normRoot.length + 1)
                : rawLoc
            }
            const em = /^error:\s*(.+)$/.exec(trimmed)
            if (em && !error && em[1] !== '|-' && em[1] !== '|') {
              error = em[1]!.replace(/^['"]|['"]$/g, '').trim()
            }
          } else if (!error && yLine.trim() && yLine.startsWith(`${yamlIndent}  `)) {
            error = yLine.trim()
          }
          i += 1
        }
      }

      const isSkippedBlock = type === 'suite' && directive === 'SKIP' && !hadChildren
      const isContainerRollup = (type === 'suite' || hadChildren) && (ok || failureType === 'subtestsFailed')
      if (isSkippedBlock || !isContainerRollup) {
        const status: ParsedTapCase['status'] =
          directive === 'SKIP' ? 'skipped' : directive === 'TODO' ? 'todo' : ok ? 'pass' : 'fail'
        cases.push({ name: fullName, status, type: type === 'suite' ? 'suite' : 'test', failureType, location, error, skipReason })
      }
      i += 1
      continue
    }

    i += 1
  }

  return { cases, summary }
}
