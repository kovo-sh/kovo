/**
 * Warm fast-test runner driver: the persistent child process `fast-test-worker-pool.mts` forks (c89 W1-S5).
 *
 * One forked process per pool slot runs ONE test file at a time (file-scoped `run({ isolation: 'none' })`), so
 * `process.cpuUsage()`, `process.memoryUsage()`, `process.env`, `process.cwd()`, and `child_process` children are
 * this file's alone — never summed with sibling files the way a shared-process `worker_threads` pool leaks them —
 * while the process stays warm (V8 compile cache, TS strip, loaded node_modules) across its sequential files.
 *
 * Test-runner identity: production code tells a test process from a real one by `process.execArgv` (`--test`, e.g.
 * `pool-leases.mjs underTestRunner`) and by its parent's `/proc/<ppid>/cmdline` (spawned helper CLIs), so the driver
 * presents an isolated child's: `process.execArgv` is the isolated `node --test` flag set the parent sends
 * (`KOVO_FAST_TEST_DRIVER_EXEC_ARGV`, inherited by `fork()`s as in an isolated run), its cmdline carries `--test`,
 * and `process.argv[1]` is the running file.
 *
 * Per file (the isolated `node --test` contract, reproduced in-process):
 *   - Hermetic env: the parent sends the file's own `buildHermeticTestEnv` (fresh `KOVO_DATA_DIR` / `TMPDIR` /
 *     state sandbox); `process.env` is swapped to exactly that env before the import and back afterwards.
 *   - TAP: the file's events (the wrapper test removed, nesting shifted up one level) go through the stock
 *     `node:test/reporters` TAP reporter plus the summary diagnostics, so `parseTapOutput` sees the same stream an
 *     isolated run prints (per-case attribution and quarantine matching unchanged).
 *   - `cpuMs` = `process.cpuUsage()` delta over the file plus the CPU of descendants reaped meanwhile
 *     (`/proc/self/stat` cutime + cstime delta), the isolated `fast-test-cpu-preload.mts` accounting; null when
 *     `/proc` or `getconf CLK_TCK` is unavailable (reported once). `wallMs` covers import + tests + settle.
 *   - Leak settle: handles the file left referenced (`process.getActiveResourcesInfo()` delta, polled up to
 *     LEAK_SETTLE_MAX_MS like the leak-detector preload) are reported (`KOVO_LEAK_DETECT=report`, the default),
 *     trip `handle-leak` (`enforce`: the isolated re-run, whose preload enforces the baseline, is authoritative), and
 *     always make the parent retire this process so a leaked handle never reaches the next file.
 *   - File-level errors (`fileErrors`): the file's import / wrapper test failing outside its subtests, and late errors
 *     (`uncaughtException` / `unhandledRejection` after the file's last result, during the settle) fail the file, as
 *     they fail an isolated run's exit code; no TAP case carries them, so the parent never judges such a file by its
 *     TAP alone. Case failures (`failures`) are each attributed in the TAP.
 *
 * Sequential files still share this process, so the runtime isolation trap stays: process-global mutations
 * (`process.chdir`, `process.umask(mask)`, `process.kill(self)`, signal listeners, global `mock.timers.enable`,
 * `process.exit`/`abort`) throw a typed `IsolationRequired` error; a file that leaves `process.env` changed is flagged
 * `process.env-leak` and one that sets `process.exitCode` is flagged `process.exitCode` (both restored before the
 * next file). The parent routes such files to an isolated run whose result is authoritative.
 *
 * Protocol (IPC, advanced serialization): child -> `{ type: 'ready', bootTainted }` once at boot (the parent's
 * per-file timeout starts after it; `bootTainted`: a shadow-traced boot already holds a unit-cache taint); parent -> `{ type: 'run', taskId, file, env }`; child -> `{ type: 'result', taskId, result }`.
 * The child exits when the IPC channel disconnects (parent gone or slot retired).
 */
import { unlinkSync, writeFileSync } from 'node:fs'
import { constants as osConstants } from 'node:os'
import { join } from 'node:path'
import { mock, run } from 'node:test'
import { tap } from 'node:test/reporters'
import { pathToFileURL } from 'node:url'
import { getHeapStatistics } from 'node:v8'
import { liveHandles } from './fast-test-hang-classifier.mts'
import { metrology } from './gate-unit-metrology.mts'
import type {
  FastTestCounts,
  IsolationTrapOperation,
  IsolationViolation,
  WarmFileResult,
} from './fast-test-worker-pool.mts'
import type { WarmSegment } from './fast-test-warm-units.mts'
import { UNIT_SEGMENT_API, type UnitSegmentApi } from './test-import-trace.mts'

const ARM_KEY = Symbol.for('kovo.fast-test-runner-driver.arm')
/** Events `run()` subscribes per call; removed again once the run's file completes. */
const RUN_PROCESS_EVENTS = ['uncaughtException', 'unhandledRejection', 'beforeExit'] as const
/** The leak-detector preload's settle window (`scripts/lib/leak-detector-preload.ts` SETTLE_*). */
const LEAK_SETTLE_POLL_MS = 25
const LEAK_SETTLE_MAX_MS = 300
/** Wrapper-test events dropped from the file's TAP (the wrapper is the driver's, not the file's). */
const WRAPPER_EVENTS = new Set([
  'test:enqueue',
  'test:dequeue',
  'test:start',
  'test:plan',
  'test:pass',
  'test:fail',
  'test:complete',
])

class IsolationRequiredError extends Error {
  readonly code = 'ERR_FAST_TEST_ISOLATION_REQUIRED'
  readonly violation: IsolationViolation
  constructor(violation: IsolationViolation) {
    super(
      `IsolationRequired: ${violation.operation} (${violation.detail}) mutates process-global state; run this file isolated`,
    )
    this.name = 'IsolationRequired'
    this.violation = violation
  }
}

interface FileFrame {
  readonly file: string
  /** The file's hermetic env, installed by `armTrap`. */
  readonly fileEnv: NodeJS.ProcessEnv
  argvBefore: string[]
  baseEnv: NodeJS.ProcessEnv
  exitCodeBefore: typeof process.exitCode
  resourcesBefore: string[]
  cpuBefore: NodeJS.CpuUsage
  /** Reaped-descendant CPU ticks at arm time (null: `/proc/self/stat` unavailable). */
  childTicksBefore: number | null
}

interface TrapState {
  violations: IsolationViolation[]
  frame: FileFrame | null
}

const SIGNAL_NAMES = new Set(Object.keys(osConstants.signals))
/** Unpatched `process.on` / `process.exit` (captured before the trap installs). */
const rawOn = process.on.bind(process)
const rawExit = process.exit.bind(process)

/** Install the runtime trap on this process and global `mock.timers`. */
function installIsolationTrap(state: TrapState): void {
  const trip = (operation: IsolationTrapOperation, detail: string): never => {
    const violation = { operation, detail }
    state.violations.push(violation)
    throw new IsolationRequiredError(violation)
  }
  const umask = process.umask.bind(process)
  const kill = process.kill.bind(process)
  const patch = (name: string, fn: (...args: never[]) => unknown): void =>
    void Reflect.set(process, name, fn)
  patch('chdir', (dir: string) => trip('process.chdir', dir))
  patch('umask', (mask?: string | number) =>
    mask === undefined ? umask() : trip('process.umask', String(mask)),
  )
  patch('kill', (pid: number, signal?: string | number) => {
    // Signal 0 is a liveness probe that delivers nothing, so it never mutates this process.
    const self = pid === process.pid || pid === -process.pid || pid === 0 || pid === -1
    return self && signal !== 0 ? trip('process.kill', `pid ${pid}`) : kill(pid, signal)
  })
  patch('exit', (code?: string | number | null) => trip('process.exit', String(code ?? '')))
  patch('abort', () => trip('process.abort', ''))
  for (const method of [
    'on',
    'once',
    'addListener',
    'prependListener',
    'prependOnceListener',
  ] as const) {
    const original: unknown = Reflect.get(process, method)
    if (typeof original !== 'function')
      throw new Error(`fast-test-runner-driver: process.${method} is not a function`)
    patch(method, (event: string | symbol, fn: (...a: unknown[]) => void) =>
      typeof event === 'string' && SIGNAL_NAMES.has(event)
        ? trip('process.signal-listener', event)
        : Reflect.apply(original, process, [event, fn]),
    )
  }
  mock.timers.enable = () => trip('mock.timers', 'global mock.timers.enable()')
}

/** Make `process.env` hold exactly `next` (the live env object is kept: child spawns read it). */
function replaceEnv(next: NodeJS.ProcessEnv): void {
  for (const k of Object.keys(process.env)) if (!(k in next)) delete process.env[k]
  for (const [k, v] of Object.entries(next)) if (v !== undefined) process.env[k] = v
}

const PROC_SELF_STAT = '/proc/self/stat'
// Runner metrology (`/proc/self/stat`, `getconf CLK_TCK`) reads through `gate-unit-metrology.mts`: the driver's own
// bookkeeping is never a unit input or taint.
/** A shadow-traced driver's per-file unit segments (`fast-test-warm-units.mts`; absent when untraced). */
const segments = Reflect.get(globalThis, Symbol.for(UNIT_SEGMENT_API)) as UnitSegmentApi | undefined
/** The traced root's env API: re-key its env reads after the per-file in-place swap (absent when untraced). */
const tracedEnv = Reflect.get(globalThis, Symbol.for('kovo.gate-unit-trace.env')) as
  | { rebase(): void }
  | undefined
const cpuWarned = new Set<string>()
function cpuUnavailable(reason: string): null {
  if (!cpuWarned.has(reason)) {
    cpuWarned.add(reason)
    process.stderr.write(`fast-test-runner-driver: CPU time unavailable: ${reason}\n`)
  }
  return null
}

/** cutime + cstime (fields 16, 17) of `/proc/self/stat`: CPU of every descendant this process reaped. */
function reapedChildCpuTicks(): number | null {
  const raw = metrology()
  if (!raw.existsSync(PROC_SELF_STAT)) return cpuUnavailable(`${PROC_SELF_STAT} missing`)
  const stat = raw.readFileSync(PROC_SELF_STAT, 'utf8')
  const fields = stat.slice(stat.lastIndexOf(')') + 2).split(' ')
  const ticks = Number(fields[13]) + Number(fields[14])
  return Number.isFinite(ticks)
    ? ticks
    : cpuUnavailable(`${PROC_SELF_STAT}: unparseable cutime/cstime`)
}

let clockTicksPerSec: number | null | undefined
function clkTck(): number | null {
  if (clockTicksPerSec !== undefined) return clockTicksPerSec
  try {
    const n = Number(
      metrology().execFileSync('getconf', ['CLK_TCK'], { encoding: 'utf8', timeout: 5_000 }).trim(),
    )
    clockTicksPerSec =
      Number.isFinite(n) && n > 0 ? n : cpuUnavailable(`getconf CLK_TCK returned ${n}`)
  } catch (err) {
    clockTicksPerSec = cpuUnavailable(`getconf CLK_TCK: ${(err as Error).message.split('\n')[0]}`)
  }
  return clockTicksPerSec
}

/** Own CPU delta plus reaped-descendant CPU over one file (the isolated preload's own + descendants total). */
function fileCpuMs(
  own: NodeJS.CpuUsage,
  ticksBefore: number | null,
  ticksAfter: number | null,
): number | null {
  if (ticksBefore === null || ticksAfter === null) return null
  const tck = clkTck()
  if (tck === null) return null
  return Math.round((own.user + own.system) / 1000 + ((ticksAfter - ticksBefore) * 1000) / tck)
}

/** Arm right before the file imports: install its hermetic env, snapshot exitCode, resources and CPU. */
function armTrap(state: TrapState): void {
  const frame = state.frame
  if (!frame) throw new Error('fast-test-runner-driver: armed without a file frame')
  state.violations = []
  frame.baseEnv = { ...process.env }
  replaceEnv(frame.fileEnv)
  tracedEnv?.rebase()
  frame.argvBefore = process.argv.splice(1, process.argv.length - 1, frame.file)
  frame.exitCodeBefore = process.exitCode
  frame.resourcesBefore = process.getActiveResourcesInfo()
  frame.cpuBefore = process.cpuUsage()
  frame.childTicksBefore = reapedChildCpuTicks()
}

/**
 * Disarm after the file completes: an env change is a leak (keys only, never values) and an `exitCode` write would
 * fail an isolated run; both are flagged and undone, then the driver's own env is restored.
 */
function disarmTrap(state: TrapState, frame: FileFrame): IsolationViolation[] {
  const changed = new Set<string>()
  for (const [k, v] of Object.entries(process.env)) if (frame.fileEnv[k] !== v) changed.add(k)
  for (const k of Object.keys(frame.fileEnv)) if (!(k in process.env)) changed.add(k)
  if (changed.size > 0)
    state.violations.push({ operation: 'process.env-leak', detail: [...changed].sort().join(',') })
  if (process.exitCode !== frame.exitCodeBefore) {
    state.violations.push({ operation: 'process.exitCode', detail: String(process.exitCode) })
    process.exitCode = frame.exitCodeBefore
  }
  replaceEnv(frame.baseEnv)
  process.argv.splice(1, process.argv.length - 1, ...frame.argvBefore)
  return state.violations
}

/** Resource names present now but not in `before` (multiset difference). */
function resourceDelta(before: readonly string[], now: readonly string[]): string[] {
  const remaining = [...before]
  const delta: string[] = []
  for (const name of now) {
    const idx = remaining.indexOf(name)
    if (idx >= 0) remaining.splice(idx, 1)
    else delta.push(name)
  }
  return delta
}

/** Handles the file still holds after its last result, polled up to LEAK_SETTLE_MAX_MS for in-flight closes. */
async function settleLeakedHandles(before: readonly string[]): Promise<string[]> {
  const deadline = performance.now() + LEAK_SETTLE_MAX_MS
  for (;;) {
    await new Promise<void>(res => setImmediate(res))
    const leaked = liveHandles(
      resourceDelta(before, process.getActiveResourcesInfo()).filter(r => r !== 'Immediate'),
    )
    if (leaked.length === 0 || performance.now() >= deadline) return leaked
    await new Promise<void>(res => setTimeout(res, LEAK_SETTLE_POLL_MS))
  }
}

interface FileTally {
  counts: FastTestCounts
  suites: number
  failures: string[]
}

type TestEventData = {
  name: string
  nesting: number
  skip?: unknown
  todo?: unknown
  details: {
    type?: string
    duration_ms?: number
    error?: { failureType?: string; cause?: unknown; message?: string }
  }
}
type TestEvent = { type: string; data: TestEventData }
/** The stock TAP reporter's input: node's own `run()` event union. */
type ReporterEvent = Parameters<typeof tap>[0] extends AsyncIterable<infer E> ? E : never

/** Mirror `node --test` summary counting (non-suite tests at every depth below the file test). */
function tallyLeaf(tally: FileTally, passed: boolean, data: TestEventData): void {
  if (data.details.type === 'suite') {
    tally.suites += 1
    return
  }
  const c = tally.counts
  c.tests += 1
  // node:test's own precedence: a skipped or todo test counts as such even when its body failed (a failing `todo`
  // emits `test:fail` but never fails an isolated run).
  if (data.skip) c.skipped += 1
  else if (data.todo) c.todo += 1
  else if (passed) c.pass += 1
  if (data.skip || data.todo || passed) return
  if (data.details.error?.failureType === 'cancelledByParent') c.cancelled += 1
  else c.fail += 1
  const cause = data.details.error?.cause
  tally.failures.push(
    `${data.name}: ${cause instanceof Error ? cause.message : String(cause ?? data.details.error?.message ?? '')}`,
  )
}

/** The file's TAP as an isolated `node --test --test-reporter=tap <file>` run prints it (summary included). */
async function fileTap(events: readonly TestEvent[], tally: FileTally, wallMs: number) {
  let out = ''
  for await (const chunk of tap(
    (async function* () {
      // `events` are node's own run() events (nesting shifted on copies), read here through a narrower local type.
      yield* events as readonly unknown[] as readonly ReporterEvent[]
    })(),
  ))
    out += String(chunk)
  const c = tally.counts
  const summary: [string, number][] = [
    ['tests', c.tests],
    ['suites', tally.suites],
    ['pass', c.pass],
    ['fail', c.fail],
    ['cancelled', c.cancelled],
    ['skipped', c.skipped],
    ['todo', c.todo],
    ['duration_ms', wallMs],
  ]
  return out + summary.map(([k, n]) => `# ${k} ${n}\n`).join('')
}

type ProcessListeners = ReturnType<typeof process.listeners>

function removeRunListeners(before: Map<string, ProcessListeners>): void {
  for (const [event, kept] of before) {
    for (const fn of process.listeners(event as 'beforeExit')) {
      if (!kept.includes(fn)) process.removeListener(event as 'beforeExit', fn as () => void)
    }
  }
}

async function runFile(
  scratchDir: string,
  workerId: number,
  taskId: number,
  file: string,
  fileEnv: NodeJS.ProcessEnv,
  segment: WarmSegment | null,
  trap: TrapState,
): Promise<Extract<WarmFileResult, { kind: 'completed' }>> {
  const started = performance.now()
  // The file's own gate unit segment opens before its wrapper exists: everything this task reads is its unit's. A
  // segment asked of an untraced driver opens nothing, and its unit fails closed (`no_root_record`).
  if (segment !== null) segments?.open(segment)
  const wrapper = join(scratchDir, `w${workerId}-t${taskId}.mjs`)
  // A fresh wrapper + query-keyed import per task: the ESM cache is keyed by URL.
  const href = `${pathToFileURL(file).href}?kovo-fast-test-task=${taskId}`
  const arm = JSON.stringify(ARM_KEY.description)
  writeFileSync(
    wrapper,
    `import { test } from 'node:test'\n` +
      `test(${JSON.stringify(file)}, () => { globalThis[Symbol.for(${arm})](); return import(${JSON.stringify(href)}) })\n`,
  )
  const frame: FileFrame = {
    file,
    fileEnv,
    argvBefore: [],
    baseEnv: {},
    exitCodeBefore: undefined,
    resourcesBefore: [],
    cpuBefore: process.cpuUsage(),
    childTicksBefore: reapedChildCpuTicks(),
  }
  trap.frame = frame
  ;(globalThis as Record<symbol, unknown>)[ARM_KEY] = () => armTrap(trap)
  const listenersBefore = new Map<string, ProcessListeners>(
    RUN_PROCESS_EVENTS.map(e => [e, process.listeners(e)]),
  )
  const tally: FileTally = {
    counts: { tests: 0, pass: 0, fail: 0, cancelled: 0, skipped: 0, todo: 0 },
    suites: 0,
    failures: [],
  }
  const events: TestEvent[] = []
  const fileErrors: string[] = []
  let bodyMs = 0
  // A `run()` root in a long-lived process only ends on `beforeExit`: the file is done at its nesting-0 result.
  const fileOk = await new Promise<boolean>(resolve => {
    run({ files: [wrapper], isolation: 'none' }).on('data', (ev: TestEvent) => {
      const nesting = typeof ev.data?.nesting === 'number' ? ev.data.nesting : null
      if (nesting === null || nesting > 0 || !WRAPPER_EVENTS.has(ev.type))
        events.push(
          nesting === null
            ? ev
            : { ...ev, data: { ...ev.data, nesting: Math.max(0, nesting - 1) } },
        )
      if (ev.type !== 'test:pass' && ev.type !== 'test:fail') return
      if (ev.data.nesting > 0) {
        tallyLeaf(tally, ev.type === 'test:pass', ev.data)
        if (ev.data.nesting === 1) bodyMs += Number(ev.data.details.duration_ms) || 0
        return
      }
      const err = ev.data.details.error
      if (ev.type === 'test:fail' && err?.failureType !== 'subtestsFailed')
        fileErrors.push(`${file}: ${String(err?.cause ?? err?.message)}`)
      resolve(ev.type === 'test:pass')
    })
  })
  // Settle: late async errors fail the file (an isolated run exits non-zero on them); leaked handles are counted.
  const lateErrors: string[] = []
  const onLate = (err: unknown): void => void lateErrors.push(String((err as Error)?.stack ?? err))
  rawOn('uncaughtException', onLate)
  rawOn('unhandledRejection', onLate)
  const leakedHandles = await settleLeakedHandles(frame.resourcesBefore)
  process.removeListener('uncaughtException', onLate)
  process.removeListener('unhandledRejection', onLate)
  removeRunListeners(listenersBefore)
  unlinkSync(wrapper)
  const cpu = process.cpuUsage(frame.cpuBefore)
  const childTicksAfter = reapedChildCpuTicks()
  const violations = disarmTrap(trap, frame)
  trap.frame = null
  const leakMode = fileEnv.KOVO_LEAK_DETECT ?? 'report'
  if (leakedHandles.length > 0 && leakMode === 'enforce')
    violations.push({ operation: 'handle-leak', detail: leakedHandles.join(',') })
  else if (leakedHandles.length > 0 && leakMode !== 'off')
    process.stderr.write(
      `[leak-detector] report: ${file}: ${leakedHandles.length} leaked handle(s) still referenced after the file ` +
        `(${leakedHandles.join(', ')}); warm runner process retired\n`,
    )
  for (const e of lateErrors) fileErrors.push(`${file}: late error after the last test: ${e}`)
  const wallMs = Math.round(performance.now() - started)
  // Own CPU only: the file's traced node children report their own in the unit's records.
  if (segment !== null) segments?.close(Math.round((cpu.user + cpu.system) / 1000))
  const ok =
    fileOk && tally.counts.fail === 0 && tally.counts.cancelled === 0 && fileErrors.length === 0
  return {
    kind: 'completed',
    ok,
    counts: tally.counts,
    bodyMs: Math.round(bodyMs),
    wallMs,
    cpuMs: fileCpuMs(cpu, frame.childTicksBefore, childTicksAfter),
    heapUsedBytes: getHeapStatistics().used_heap_size,
    violations,
    failures: tally.failures,
    fileErrors,
    leakedHandles,
    tap: await fileTap(events, tally, wallMs),
  }
}

type RunMessage = {
  type: 'run'
  taskId: number
  file: string
  env: NodeJS.ProcessEnv
  segment: WarmSegment | null
}

function startDriverLoop(): void {
  const send = process.send?.bind(process)
  if (!send) throw new Error('fast-test-runner-driver: started without an IPC channel (fork it)')
  const scratchDir = process.env.KOVO_FAST_TEST_DRIVER_SCRATCH
  const workerId = Number(process.env.KOVO_FAST_TEST_DRIVER_ID)
  const execArgv: unknown = JSON.parse(process.env.KOVO_FAST_TEST_DRIVER_EXEC_ARGV ?? 'null')
  if (!scratchDir || !Number.isInteger(workerId) || !Array.isArray(execArgv))
    throw new Error('fast-test-runner-driver: missing KOVO_FAST_TEST_DRIVER_SCRATCH/_ID/_EXEC_ARGV')
  process.execArgv.splice(0, process.execArgv.length, ...execArgv.map(String))
  const trap: TrapState = { violations: [], frame: null }
  // Registered before the trap patches `process.on`; the parent's disconnect (slot retired) ends this process.
  rawOn('disconnect', () => rawExit(0))
  rawOn('message', (msg: RunMessage) => {
    void runFile(scratchDir, workerId, msg.taskId, msg.file, msg.env, msg.segment, trap).then(
      result => send({ type: 'result', taskId: msg.taskId, result }),
    )
  })
  installIsolationTrap(trap)
  send({ type: 'ready', bootTainted: segments?.tainted() ?? false })
}

startDriverLoop()
