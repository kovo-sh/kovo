/**
 * Warm fast-test pool of persistent forked runner processes with file-scoped execution and a runtime isolation
 * trap (c89 W0-S7 model; c89 W1-S5 moved it from shared-process `worker_threads` to `child_process.fork`).
 *
 * Model:
 *   - One persistent process per slot (`fast-test-runner-driver.mts`), ONE file at a time: process-wide state
 *     (`process.cpuUsage()`, `process.memoryUsage()`, `process.env`, `process.cwd()`, `child_process` children,
 *     the pid) is never shared with a concurrently running sibling file, while V8/TS/module warmth is reused across
 *     the slot's sequential files.
 *   - File-scoped batching: every test file runs as ONE top-level subtest `test(file, () => import(file))` inside
 *     the driver's `run({ isolation: 'none' })`, so a file's top-level hooks attach to its own file test and
 *     per-file leaf counts equal an isolated `node --test <file>` summary. The driver hands back the file's TAP
 *     (wrapper removed), `cpuMs`, leaked handles, and trap violations.
 *   - Hermetic per file: `createWarmRunnerPool().run` creates a fresh `prepareHermeticTestDir` sandbox per file, sends
 *     its `buildHermeticTestEnv` (`KOVO_DATA_DIR` / `TMPDIR` / state dirs) for the driver to install, and removes the
 *     sandbox in `finally`.
 *   - Runtime isolation trap (in the driver): process-global mutations that would leak into the slot's NEXT file
 *     throw a typed `IsolationRequired` error, and `process.env` / `process.exitCode` leaks are flagged and restored.
 *     Such files are routed to isolated execution, whose result is authoritative (`fast_tests.isolation_required`).
 *   - Red ratchet: a file that fails warm (case failure, timeout, or lost process) is re-run isolated; the isolated
 *     run is authoritative, and a warm failure the isolated run passes is a `warm_fallback`
 *     (`fast_tests.warm_fallbacks`, a WARM_FALLBACK_RED line) — never a silent retry to green.
 *   - Recycling: after every file the driver reports its heap; above `heapRecycleBytes`, or when the file left a
 *     handle referenced, the process (and its process group) is killed and the next file starts on a fresh one
 *     (`fast_tests.worker_recycles`).
 *   - Admission (`warmEligibility`; the runner's ONE default executor, `run-fast-tests.sh`): every file whose static
 *     process-global mutations are all contained per file by the driver (`WARM_CONTAINED_MUTATIONS`) runs warm;
 *     `@isolated` headers, isolate paths (`sim/`, UI, perf), learned interference, conflicting env profiles, every
 *     other mutation class, and kernel/critical suites (R3-05: `kernel-*`, tiers-classified, `@kernel`-tagged) with
 *     any static mutation at all stay on the isolated path.
 *   - Affinity (`WarmAffinity`): a process only ever runs files of one affinity. Env-profile files (module-scope
 *     constant env writes, scoped `KOVO_ALLOW_LOCAL_*` flag writes) get the profile preset in their file env, so the
 *     modules the process caches were all loaded under the same env; read-only repo guards share a process whose
 *     driver preloads the shared TypeScript program hook. A run needing a fresh process retires the oldest idle
 *     process of another affinity first, so live processes never exceed the peak number of concurrent runs.
 */
import { type ChildProcess, fork, spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  buildHermeticNodeTestArgs,
  buildHermeticTestEnv,
  parseTapOutput,
  prepareHermeticTestDir,
  PRODUCTION_NODE_FLAGS,
  tracerImports,
} from '../runtime-profile.ts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { WARM_TEST_DRIVER_ARGV_MARKER } from './velocity-watchdog-hung.mts'
import { removeTestSandboxDir } from './fast-test-sandbox-cleanup.mts'
import {
  beginWarmUnit,
  freshUnitHistory,
  warmBoot,
  warmTraceKey,
  type WarmGateUnit,
  type WarmUnitHistory,
  type WarmUnitRun,
} from './fast-test-warm-units.mts'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  foldInfraVerdict,
  type InfraFault,
} from './merge-infra-verdict.mts'

/** Default runner-process heap above which a warm process is recycled after its current file. */
export const FAST_TEST_WORKER_HEAP_RECYCLE_BYTES = 512 * 1024 * 1024

const DRIVER_URL = new URL('./fast-test-runner-driver.mts', import.meta.url)

export type IsolationTrapOperation =
  | 'process.chdir'
  | 'process.umask'
  | 'process.kill'
  | 'process.signal-listener'
  | 'process.exit'
  | 'process.abort'
  | 'mock.timers'
  | 'process.env-leak'
  | 'process.exitCode'
  | 'handle-leak'

export interface IsolationViolation {
  operation: IsolationTrapOperation
  detail: string
}

export interface FastTestCounts {
  tests: number
  pass: number
  fail: number
  cancelled: number
  skipped: number
  todo: number
}

/** One file's warm execution, as reported by the runner process. */
export type WarmFileResult =
  | {
      kind: 'completed'
      ok: boolean
      counts: FastTestCounts
      bodyMs: number
      wallMs: number
      /** Own `process.cpuUsage()` delta + reaped-descendant CPU over this file; null when `/proc` is unavailable. */
      cpuMs: number | null
      heapUsedBytes: number
      violations: IsolationViolation[]
      /** Failing cases (`name: cause`), each attributed in `tap`. */
      failures: string[]
      /**
       * File-level failures no TAP case carries: the file's import / wrapper test failing outside its subtests, and
       * late async errors after its last result. Non-empty means the TAP alone cannot judge the file.
       */
      fileErrors: string[]
      /** Handles still referenced after the leak settle (the process is retired). */
      leakedHandles: string[]
      /** The file's TAP, shaped like an isolated `node --test --test-reporter=tap <file>` run. */
      tap: string
    }
  | { kind: 'worker_lost'; reason: 'timeout' | 'exit' | 'error'; detail: string; wallMs: number }

export type IsolatedFastTestResult =
  | {
      kind: 'completed'
      ok: boolean
      exitCode: number
      counts: FastTestCounts
      bodyMs: number
      wallMs: number
    }
  /** Crash, spawn failure, timeout, or an exit without a complete TAP verdict: never a pass or a fail. */
  | { kind: 'inconclusive'; fault: InfraFault; detail: string; wallMs: number }

export type FastTestFileOutcome =
  | {
      kind: 'warm_pass'
      file: string
      workerId: number
      warm: Extract<WarmFileResult, { kind: 'completed' }>
    }
  | {
      kind: 'isolation_required'
      file: string
      workerId: number
      violations: IsolationViolation[]
      warm: Extract<WarmFileResult, { kind: 'completed' }>
      isolated: IsolatedFastTestResult
    }
  | {
      kind: 'warm_fallback'
      file: string
      workerId: number
      warm: WarmFileResult
      isolated: IsolatedFastTestResult
    }
  | {
      kind: 'fail'
      file: string
      workerId: number
      warm: WarmFileResult
      isolated: IsolatedFastTestResult
    }

export interface FastTestPoolTelemetry {
  'fast_tests.warm_process_executions': number
  'fast_tests.warm_fallbacks': number
  'fast_tests.isolation_required': number
  'fast_tests.worker_recycles': number
  /** Idle processes retired so a run of another affinity could start a fresh one. */
  'fast_tests.affinity_evictions': number
}

export interface FastTestWorkerPoolOptions {
  /** Absolute test file paths. */
  files: readonly string[]
  workers: number
  heapRecycleBytes: number
  /**
   * Operator wall-clock budget per warm file; a file over it loses its worker (`worker_lost: timeout`). It starts once
   * the process is ready, so a fresh process's boot is never charged to the file it then runs.
   */
  fileTimeoutMs: number
  /** Operator wall-clock budget for a fresh runner process to report ready (`createWarmRunnerPool`). */
  bootTimeoutMs: number
  /** Authoritative isolated re-run for isolation-required and warm-failed files. */
  isolate: (file: string) => Promise<IsolatedFastTestResult>
}

export interface FastTestWorkerPoolReport {
  ok: boolean
  /** Input order. */
  outcomes: FastTestFileOutcome[]
  telemetry: FastTestPoolTelemetry
}

/**
 * Env for pool children: without `NODE_TEST_CONTEXT` a nested `node --test` (or the driver's `run()`) reports
 * its own TAP/events instead of the parent runner's v8-serialized child protocol.
 */
function poolEnv(): NodeJS.ProcessEnv {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  return env
}

const isolatedOk = (r: IsolatedFastTestResult): boolean => r.kind === 'completed' && r.ok

/** A pool outcome passes when it is green warm, or routed by the trap to an isolated run that passed. */
export function fastTestOutcomeOk(o: FastTestFileOutcome): boolean {
  switch (o.kind) {
    case 'warm_pass':
      return true
    case 'isolation_required':
      return isolatedOk(o.isolated)
    case 'warm_fallback':
    case 'fail':
      return false
    default:
      return assertNever(o)
  }
}

function assertNever(x: never): never {
  throw new Error(`fast-test-worker-pool: unhandled variant ${JSON.stringify(x)}`)
}

/**
 * How a warm result routes: `attributed` (completed untrapped, and every failure, if any, is a TAP case: the caller
 * judges the cases, e.g. against case-level quarantine), trap-routed to an authoritative isolated run, or a red warm
 * failure (lost process or a file-level error).
 */
export type WarmVerdict =
  | { kind: 'attributed'; warm: Extract<WarmFileResult, { kind: 'completed' }> }
  | { kind: 'isolation_required'; violations: IsolationViolation[] }
  | { kind: 'warm_failed'; why: string }

export function warmVerdict(warm: WarmFileResult): WarmVerdict {
  if (warm.kind === 'worker_lost')
    return { kind: 'warm_failed', why: `${warm.reason}: ${warm.detail}` }
  if (warm.violations.length > 0) return { kind: 'isolation_required', violations: warm.violations }
  if (warm.fileErrors.length > 0)
    return { kind: 'warm_failed', why: `file errors: ${warm.fileErrors.join('; ')}` }
  return { kind: 'attributed', warm }
}

export const formatIsolationRequired = (file: string, violations: readonly IsolationViolation[]) =>
  `[fast-test-pool] ISOLATION_REQUIRED ${file}: ${[...new Set(violations.map(v => v.operation))].join(', ')}; routed to isolated execution`
export const formatWarmFallback = (file: string, why: string) =>
  `[fast-test-pool] WARM_FALLBACK_RED ${file}: warm failed (${why}) but isolated passed; isolated verdict is authoritative`

// --- Warm admission ---

/**
 * Static process-global mutation classes (`fast-test-batches.mjs` GLOBAL_MUTATION_PATTERNS ids) the warm driver
 * contains per file: root hooks attach to the file's own wrapper test; `process.exit`/`abort`/self-`kill` and
 * `chdir` trip the runtime trap; env writes and `exitCode` are diffed, flagged and restored; one file at a time per
 * process keeps timing-sensitive cases as alone as an isolated run. Every other class (global/prototype patches,
 * global mocks and dispatchers, process listeners, `*ForTests` module hooks, env object replacement) mutates state
 * the driver cannot restore and stays isolated.
 */
const WARM_CONTAINED_MUTATIONS: ReadonlySet<string> = new Set([
  'root-hook',
  'process.exit',
  'process.chdir',
  'timing-sensitive',
  'process.env-assign',
  'process.env-delete',
  'process.env-assign-object',
])

/** A file's static env facts (`fast-test-batches.mjs` `warmEnvProfile`). */
export type WarmEnvFact =
  | { kind: 'unreadable' }
  /** Order-dependent or non-flag-value env constants: no stable profile to preset. */
  | { kind: 'conflicting'; reason: string }
  /** Env the file's constant writes pin (empty: none); `mutations` are scanned over the source without them. */
  | { kind: 'profile'; env: Readonly<Record<string, string>>; mutations: readonly string[] }

/** Which warm processes may run a file: only files of one affinity ever share a process. */
export type WarmAffinity =
  | { kind: 'plain' }
  /** Preset in the file env, so the module-scope / scoped constant writes are no-ops and cached modules agree. */
  | { kind: 'env-profile'; env: Readonly<Record<string, string>> }
  /** Read-only repo guard: its process preloads the shared TypeScript program hook (`repoGuardImports`). */
  | { kind: 'repo-guard' }

function affinityKey(a: WarmAffinity): string {
  switch (a.kind) {
    case 'plain':
    case 'repo-guard':
      return a.kind
    case 'env-profile':
      return `env:${JSON.stringify(Object.entries(a.env).sort(([x], [y]) => x.localeCompare(y)))}`
    default:
      return assertNever(a)
  }
}

/** The static facts `warmEligibility` decides on (the runner reads them through `fast-test-batches.mjs`). */
export interface WarmAdmissionFacts {
  /** Repo-relative test path. */
  readonly file: string
  /** tests/ui Chromium suites. */
  readonly uiTier: boolean
  /** `// @isolated` header present. */
  readonly isolatedHeader: boolean
  /** `isolatePathMatch` hit (`sim/`, `ui-`, `e2e`, `perf`, ...), else null. */
  readonly isolatePath: string | null
  /** `isKernelOrCriticalTestFile` or a `@kernel` header tag: kernel / core-gate / schema-authority suites. */
  readonly kernelOrCritical: boolean
  /** Failed warm but passed isolated within the learned-isolate TTL. */
  readonly learnedIsolate: boolean
  readonly env: WarmEnvFact
  /** A read-only repo guard (`fastTestRepoGuards` member, no scoped env / test-context mocks) of the shared program. */
  readonly repoGuard: boolean
}

export type WarmEligibility =
  | { kind: 'warm'; affinity: WarmAffinity }
  | { kind: 'isolated'; reason: string }

export function warmEligibility(f: WarmAdmissionFacts): WarmEligibility {
  const isolated = (reason: string): WarmEligibility => ({ kind: 'isolated', reason })
  if (f.uiTier) return isolated('ui-tier')
  if (f.isolatedHeader) return isolated('header:@isolated')
  if (f.isolatePath !== null) return isolated(`path:${f.isolatePath}`)
  if (f.learnedIsolate) return isolated('learned-interference')
  if (f.env.kind === 'unreadable') return isolated('unreadable')
  if (f.env.kind === 'conflicting') return isolated(`global:${f.env.reason}`)
  const { env, mutations } = f.env
  // R3-05: kernel verification suites (`kernel-*`, tiers-classified or tagged) run warm only when statically pure
  // (no process-global mutation at all, contained or not); every other kernel suite keeps the isolated path.
  if (mutations.length > 0 && (f.kernelOrCritical || basename(f.file).startsWith('kernel-')))
    return isolated('kernel-or-critical')
  const uncontained = mutations.find(m => !WARM_CONTAINED_MUTATIONS.has(m))
  if (uncontained !== undefined) return isolated(`global:${uncontained}`)
  if (Object.keys(env).length > 0) return { kind: 'warm', affinity: { kind: 'env-profile', env } }
  return { kind: 'warm', affinity: f.repoGuard ? { kind: 'repo-guard' } : { kind: 'plain' } }
}

// --- Parent side ---

interface WorkerSlot {
  id: number
  /** `affinityKey` of the only files this process runs. */
  key: string
  child: ChildProcess
  /** Set by the slot's permanent listeners once the process died (possibly while idle, from a stray async error). */
  dead: string | null
  exited: Promise<void>
  /** Resolves on the driver's one `ready` message (its IPC loop and isolation trap are installed). */
  ready: Promise<void>
  /** The driver's command line (exec flags, driver, args): a warm gate unit's argv key. */
  readonly argv: readonly string[]
  readonly history: WarmUnitHistory
}

type WorkerMessage =
  /** `bootTainted`: the traced boot already holds a gate unit cache taint (`UnitSegmentApi.tainted`). */
  | { type: 'ready'; bootTainted: boolean }
  | {
      type: 'result'
      taskId: number
      result: Extract<WarmFileResult, { kind: 'completed' }>
    }

export interface WarmRunnerPoolOptions {
  heapRecycleBytes: number
  /** Wall budget for a fresh process's driver to report `ready`; over it the process is SIGKILLed (`worker_lost`). */
  bootTimeoutMs: number
  /** Parent dir for per-file hermetic sandboxes (`prepareHermeticTestDir`). */
  sandboxRoot: string
  /** `--import` specifiers a `repo-guard` affinity process preloads (the shared TypeScript program hook). */
  repoGuardImports: readonly string[]
}

export interface WarmRunRequest {
  /** Absolute test file path. */
  file: string
  /** Extra env on top of the file's hermetic env (`buildHermeticTestEnv` `extraEnv`). */
  extraEnv: NodeJS.ProcessEnv
  /** Wall budget for the file, from the process being ready; over it the process is SIGKILLed (`worker_lost: timeout`). */
  timeoutMs: number
  /** Only processes of this affinity run the file (`warmEligibility`). */
  affinity: WarmAffinity
  /** The file's shadow gate unit (`fast-test-warm-units.mts`), or untraced when the cache is off. */
  gate: WarmGateUnit
}

/** One warm `run`: the file ran on process `workerId`, or its gate unit was an enforced cache hit (never sent). */
export type WarmRun =
  | { readonly kind: 'ran'; readonly workerId: number; readonly warm: WarmFileResult }
  | { readonly kind: 'unit_cache_hit'; readonly entry: string }

export interface WarmRunnerPool {
  /** Run one file on an idle warm process (a new one when none is idle). */
  run(req: WarmRunRequest): Promise<WarmRun>
  /** Kill every process and remove the pool scratch dir (idempotent). */
  close(): Promise<void>
  readonly telemetry: FastTestPoolTelemetry
}

/**
 * A demand-sized set of warm runner processes: one per concurrent `run`, idle ones of the run's affinity reused (LIFO,
 * warmest first). A run with no idle process of its affinity retires the oldest idle process of another affinity
 * before starting a fresh one, so live processes never exceed the peak number of concurrent runs.
 */
export function createWarmRunnerPool(opts: WarmRunnerPoolOptions): WarmRunnerPool {
  const scratchDir = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-ftp-'))
  const telemetry: FastTestPoolTelemetry = {
    'fast_tests.warm_process_executions': 0,
    'fast_tests.warm_fallbacks': 0,
    'fast_tests.isolation_required': 0,
    'fast_tests.worker_recycles': 0,
    'fast_tests.affinity_evictions': 0,
  }
  const idle: WorkerSlot[] = []
  const all = new Set<WorkerSlot>()
  let nextWorkerId = 0
  let nextTaskId = 0
  let closed = false
  const retire = async (slot: WorkerSlot) => {
    all.delete(slot)
    await terminateWorker(slot)
  }
  return {
    telemetry,
    async run(req) {
      if (closed) throw new Error('warm runner pool is closed')
      const key = affinityKey(req.affinity) + warmTraceKey(req.gate)
      const reuse = idle.findLastIndex(s => s.key === key)
      let slot: WorkerSlot
      if (reuse >= 0) [slot] = idle.splice(reuse, 1)
      else {
        const stale = idle.shift()
        if (stale !== undefined) {
          telemetry['fast_tests.affinity_evictions'] += 1
          await retire(stale)
        }
        const imports = req.affinity.kind === 'repo-guard' ? opts.repoGuardImports : []
        slot = startWorker(scratchDir, (nextWorkerId += 1), key, imports, req.gate)
      }
      all.add(slot)
      const sandbox = prepareHermeticTestDir(opts.sandboxRoot, 'kw-')
      let warm: WarmFileResult
      let residue = false
      try {
        const profileEnv = req.affinity.kind === 'env-profile' ? req.affinity.env : {}
        const env = buildHermeticTestEnv(sandbox, { extraEnv: { ...req.extraEnv, ...profileEnv } })
        const unit = beginWarmUnit(req.gate, slot, req.file, env, [sandbox, scratchDir])
        if (unit.kind === 'skip') {
          // The process ran nothing: it goes back idle (a fresh one finishes booting there).
          if (closed) await retire(slot)
          else idle.push(slot)
          return { kind: 'unit_cache_hit', entry: unit.entry }
        }
        telemetry['fast_tests.warm_process_executions'] += 1
        const bootLost = await awaitWorkerReady(slot, opts.bootTimeoutMs)
        warm =
          bootLost ?? (await runWarmFile(slot, req.file, unit, (nextTaskId += 1), req.timeoutMs))
        residue = unit.finish(warm)
      } finally {
        removeTestSandboxDir(sandbox)
      }
      if (warm.kind === 'worker_lost') await retire(slot)
      else if (
        warm.heapUsedBytes > opts.heapRecycleBytes ||
        warm.leakedHandles.length > 0 ||
        residue
      ) {
        telemetry['fast_tests.worker_recycles'] += 1
        await retire(slot)
      } else if (closed) await retire(slot)
      else idle.push(slot)
      return { kind: 'ran', workerId: slot.id, warm }
    },
    async close() {
      closed = true
      idle.length = 0
      await Promise.all([...all].map(retire))
      rmSync(scratchDir, { recursive: true, force: true })
    },
  }
}

/** An isolated child's `node --test` exec flags (`buildHermeticNodeTestArgs` minus the file): the driver's identity. */
const isolatedTestExecArgv = (): string[] => buildHermeticNodeTestArgs('').slice(0, -1)

function startWorker(
  scratchDir: string,
  id: number,
  key: string,
  imports: readonly string[],
  gate: WarmGateUnit,
): WorkerSlot {
  const baseEnv = {
    ...poolEnv(),
    KOVO_FAST_TEST_DRIVER_SCRATCH: scratchDir,
    KOVO_FAST_TEST_DRIVER_ID: String(id),
    KOVO_FAST_TEST_DRIVER_EXEC_ARGV: JSON.stringify(isolatedTestExecArgv()),
  }
  const boot = warmBoot(gate, scratchDir, id, baseEnv)
  // Production flags (+ the affinity's preloads + a traced runner's trace preload, so the driver answers its
  // handshakes, + a shadow unit cache's own traced boot) only: no other inherited `--test`/`--import`.
  const execArgv = [
    ...PRODUCTION_NODE_FLAGS,
    ...imports.map(spec => `--import=${spec}`),
    ...tracerImports(process.execArgv),
    ...boot.execArgv,
  ]
  // `--test` after the script: the driver's /proc cmdline marks it a test runner for helpers it spawns (see the driver).
  // The marker tells the velocity watchdog this long-lived driver is not a hung `node --test` runner.
  const args = ['--test', WARM_TEST_DRIVER_ARGV_MARKER]
  const child = fork(DRIVER_URL, args, {
    execArgv,
    env: { ...baseEnv, ...boot.env },
    // Own process group: retiring a slot also reaps any children a test file leaked.
    detached: true,
    serialization: 'advanced',
    // Test output goes to stderr so a `--json` caller's stdout stays machine-readable.
    stdio: ['ignore', 2, 2, 'ipc'],
  })
  let markExited = (): void => {}
  let markReady = (): void => {}
  const slot: WorkerSlot = {
    id,
    key,
    child,
    dead: null,
    exited: new Promise<void>(r => (markExited = r)),
    ready: new Promise<void>(r => (markReady = r)),
    argv: [...execArgv, fileURLToPath(DRIVER_URL), ...args],
    history: freshUnitHistory(),
  }
  child.on('message', (msg: WorkerMessage) => {
    if (msg.type !== 'ready') return
    // A boot-tainted process gains nothing from a recycle (a fresh one boots the same taint); a clean one does.
    slot.history.clean = !msg.bootTainted
    markReady()
  })
  child.on('error', (err: Error) => {
    slot.dead ??= `runner process error: ${err.stack ?? err.message}`
    if (child.pid === undefined) markExited()
  })
  child.on('exit', (code, signal) => {
    slot.dead ??= `runner process exited with ${signal ?? `code ${code}`}`
    markExited()
  })
  return slot
}

/** SIGKILL the slot's process group and wait for the exit (idempotent). */
async function terminateWorker(slot: WorkerSlot): Promise<void> {
  const pid = slot.child.pid
  if (pid !== undefined && slot.child.exitCode === null && slot.child.signalCode === null) {
    try {
      process.kill(-pid, 'SIGKILL')
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') throw err
    }
  }
  await slot.exited
}

/**
 * Wait (at most `timeoutMs`) for a fresh slot's driver to report `ready`, so a cold boot under host load never eats
 * the file's own budget. Null once ready (immediately for a reused slot); `worker_lost` when it died or hung booting.
 */
function awaitWorkerReady(
  slot: WorkerSlot,
  timeoutMs: number,
): Promise<Extract<WarmFileResult, { kind: 'worker_lost' }> | null> {
  const started = performance.now()
  return new Promise(resolve => {
    let settled = false
    const settle = (lost: Extract<WarmFileResult, { kind: 'worker_lost' }> | null): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(lost)
    }
    const wallMs = (): number => Math.round(performance.now() - started)
    const timer = setTimeout(() => {
      const detail = `runner process not ready within ${timeoutMs}ms`
      settle({ kind: 'worker_lost', reason: 'timeout', detail, wallMs: wallMs() })
      void terminateWorker(slot)
    }, timeoutMs)
    void slot.ready.then(() => settle(null))
    void slot.exited.then(() => {
      const detail = `died before ready: ${slot.dead ?? 'runner process exited'}`
      settle({ kind: 'worker_lost', reason: 'exit', detail, wallMs: wallMs() })
    })
  })
}

/** Run one file on `slot`; on timeout/exit/error the slot's process is gone and the caller must replace it. */
function runWarmFile(
  slot: WorkerSlot,
  file: string,
  unit: WarmUnitRun,
  taskId: number,
  timeoutMs: number,
): Promise<WarmFileResult> {
  const started = performance.now()
  if (slot.dead !== null) {
    // A process that died while idle (a stray async error after its previous file) fails this file loudly as well.
    return Promise.resolve({
      kind: 'worker_lost',
      reason: 'exit',
      detail: `died before this file started: ${slot.dead}`,
      wallMs: 0,
    })
  }
  return new Promise(resolve => {
    const lost = (reason: 'timeout' | 'exit' | 'error', detail: string): void => {
      cleanup()
      resolve({
        kind: 'worker_lost',
        reason,
        detail,
        wallMs: Math.round(performance.now() - started),
      })
    }
    const onMessage = (msg: WorkerMessage): void => {
      if (msg.type !== 'result' || msg.taskId !== taskId) return
      cleanup()
      resolve(msg.result)
    }
    const onError = (err: Error): void => lost('error', err.stack ?? err.message)
    const onExit = (code: number | null, signal: NodeJS.Signals | null): void =>
      lost('exit', `runner process exited with ${signal ?? `code ${code}`}`)
    const timer = setTimeout(() => {
      lost('timeout', `no result within ${timeoutMs}ms`)
      void terminateWorker(slot)
    }, timeoutMs)
    const cleanup = (): void => {
      clearTimeout(timer)
      slot.child.off('message', onMessage)
      slot.child.off('error', onError)
      slot.child.off('exit', onExit)
    }
    slot.child.on('message', onMessage)
    slot.child.on('error', onError)
    slot.child.on('exit', onExit)
    slot.child.send({ type: 'run', taskId, file, env: unit.env, segment: unit.segment })
  })
}

const warmFailureWhy = (v: WarmVerdict): string =>
  v.kind === 'attributed'
    ? `case failures: ${v.warm.failures.join('; ')}`
    : v.kind === 'warm_failed'
      ? v.why
      : v.kind

async function settleFile(
  opts: FastTestWorkerPoolOptions,
  telemetry: FastTestPoolTelemetry,
  file: string,
  workerId: number,
  warm: WarmFileResult,
): Promise<FastTestFileOutcome> {
  const verdict = warmVerdict(warm)
  if (verdict.kind === 'attributed' && verdict.warm.ok)
    return { kind: 'warm_pass', file, workerId, warm: verdict.warm }
  if (verdict.kind === 'isolation_required' && warm.kind === 'completed') {
    telemetry['fast_tests.isolation_required'] += 1
    console.error(formatIsolationRequired(file, verdict.violations))
    const isolated = await opts.isolate(file)
    return {
      kind: 'isolation_required',
      file,
      workerId,
      violations: verdict.violations,
      warm,
      isolated,
    }
  }
  const isolated = await opts.isolate(file)
  if (!isolatedOk(isolated)) return { kind: 'fail', file, workerId, warm, isolated }
  telemetry['fast_tests.warm_fallbacks'] += 1
  console.error(formatWarmFallback(file, warmFailureWhy(verdict)))
  return { kind: 'warm_fallback', file, workerId, warm, isolated }
}

/**
 * Run `files` across `workers` warm runner processes (`createWarmRunnerPool`). Each file executes file-scoped in a
 * warm process; trap hits are re-run isolated (authoritative) and warm failures are re-run isolated only to classify
 * them (`fail` vs RED `warm_fallback`). `ok` is false on any failing file or any warm fallback.
 */
export async function runFastTestWorkerPool(
  opts: FastTestWorkerPoolOptions,
): Promise<FastTestWorkerPoolReport> {
  if (!Number.isInteger(opts.workers) || opts.workers < 1)
    throw new Error(`runFastTestWorkerPool: invalid workers ${opts.workers}`)
  const warmPool = createWarmRunnerPool({
    heapRecycleBytes: opts.heapRecycleBytes,
    bootTimeoutMs: opts.bootTimeoutMs,
    sandboxRoot: tmpdir(),
    repoGuardImports: [],
  })
  const queue = [...opts.files]
  const out = new Map<string, FastTestFileOutcome>()
  const drain = async () => {
    for (let file = queue.shift(); file !== undefined; file = queue.shift()) {
      const r = await warmPool.run({
        file,
        extraEnv: {},
        timeoutMs: opts.fileTimeoutMs,
        affinity: { kind: 'plain' },
        gate: { kind: 'untraced' },
      })
      // An untraced gate unit never consults the cache, so it is never skipped.
      if (r.kind !== 'ran') throw new Error(`runFastTestWorkerPool: untraced ${file} was skipped`)
      out.set(file, await settleFile(opts, warmPool.telemetry, file, r.workerId, r.warm))
    }
  }
  try {
    const slots = Math.min(opts.workers, Math.max(1, queue.length))
    await Promise.all(Array.from({ length: slots }, drain))
  } finally {
    await warmPool.close()
  }
  const outcomes = opts.files.map(f => {
    const o = out.get(f)
    if (!o) throw new Error(`runFastTestWorkerPool: no outcome for ${f}`)
    return o
  })
  return { ok: outcomes.every(fastTestOutcomeOk), outcomes, telemetry: warmPool.telemetry }
}

// --- Isolated execution (authoritative re-run + timing spike) ---

/** Sum of top-level (depth-0) `duration_ms` YAML entries in a `node --test` TAP stream. */
function topLevelBodyMs(tap: string): number {
  let ms = 0
  for (const m of tap.matchAll(/^ {2}duration_ms: ([\d.]+)$/gm)) ms += Number(m[1])
  return Math.round(ms)
}

/**
 * One file in its own `node --test` process (hermetic flags, TAP), SIGKILLed after `timeoutMs` (a sync hang under
 * `--test-isolation=none` ignores SIGTERM). The exit maps through merge-infra-verdict: only an exit 0 with no
 * failures, or an exit 1 whose TAP names failing cases, is `completed`; anything else is `inconclusive`.
 */
export function spawnIsolatedFastTest(
  file: string,
  timeoutMs: number,
): Promise<IsolatedFastTestResult> {
  const started = performance.now()
  return new Promise(resolve => {
    const child = spawn(process.execPath, buildHermeticNodeTestArgs(file), {
      env: poolEnv(),
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    const chunks: Buffer[] = []
    let timedOut = ''
    let settled = false
    const timer = setTimeout(() => {
      timedOut = `no exit within ${timeoutMs}ms; SIGKILL`
      child.kill('SIGKILL')
    }, timeoutMs)
    const settle = (exit: ChildExit): void => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      resolve(isolatedResult(exit, file, Buffer.concat(chunks).toString('utf8'), started))
    }
    child.stdout.on('data', (c: Buffer) => chunks.push(c))
    child.on('error', err => settle({ kind: 'spawn_error', message: err.message }))
    child.on('close', (code, signal) => settle(closeExit(code, signal, timedOut)))
  })
}

function isolatedResult(
  exit: ChildExit,
  file: string,
  tap: string,
  started: number,
): IsolatedFastTestResult {
  const wallMs = Math.round(performance.now() - started)
  const { summary } = parseTapOutput(tap)
  const counts: FastTestCounts = {
    tests: summary.tests,
    pass: summary.pass,
    fail: summary.fail,
    cancelled: summary.cancelled,
    skipped: summary.skipped,
    todo: summary.todo,
  }
  const failed = counts.fail + counts.cancelled
  const verdict = childVerdict(exit, `isolated ${file}`, exitCode => {
    if (exitCode !== 0 && !(exitCode === 1 && failed > 0)) return null
    const ok = exitCode === 0 && failed === 0
    const bodyMs = topLevelBodyMs(tap)
    return { kind: 'completed' as const, ok, exitCode, counts, bodyMs, wallMs }
  })
  return foldInfraVerdict<IsolatedFastTestResult, IsolatedFastTestResult>(verdict, {
    conclusive: r => r,
    inconclusive: (fault, detail) => ({ kind: 'inconclusive', fault, detail, wallMs }),
  })
}
