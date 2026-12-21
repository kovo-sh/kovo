/**
 * psi-burst-gate — a host-local admission gate for heavy CPU/IO bursts (`tsc`, `node --test`, ...). It uses
 * Linux kernel telemetry and has no worker-count cap. Any number of agent sessions can think in parallel;
 * only their bursts are paced.
 *
 * Admission (`shouldAdmitBurst`):
 *   - `activeBursts === 0` always admits (`first_burst`). The gate can never deadlock, even if other apps
 *     keep the host busy.
 *   - otherwise a burst waits while any real saturation signal fires: run queue >= nproc (`runqueue_full`),
 *     `/proc/pressure/cpu` some avg10 >= 10% (`cpu_psi_hot`), or `/proc/pressure/io` some avg10 >= 25%
 *     (`io_psi_hot`). Hosts without `/proc/pressure` fail open (null signals never fire).
 *
 * Crash safety (`runWithPsiBurstGate`): state is plain files under `${KOVO_CACHE_DIR:-~/.cache/kovo}/burst-gate/`.
 * The owner pid and its `/proc/<pid>/stat` start time are encoded in each file NAME, and the body carries its full
 * boot identity (`owner`, scripts/lib/boot-safe-lock.mts), so a torn write or a SIGKILL never leaves an unreapable
 * entry. Entries whose owner is dead (or whose pid was reused, or which name another boot) are reaped on every
 * poll (`ownerAlive`).
 *   bursts/<pid>-<start>-<rand>.json      one per admitted burst (counts toward activeBursts)
 *   waiters/<ms>-<pid>-<start>-<rand>.json FIFO tickets; only the oldest live ticket may be admitted
 * A waiter that exceeds `maxWaitMs` is admitted anyway (`wait_ceiling_fail_open`) and logs telemetry.
 *
 * Priority (`BurstPriority`): `gate` (merge gates) never queues behind worker pressure: it takes its burst lock at once
 * (`gate_priority`, logged) so worker bursts still pace around it. `off` (`KOVO_PSI_BURST_GATE=0`, hermetic tests)
 * runs the command with no gate files at all (`opted_out`).
 */
import type { SpawnOptions } from 'node:child_process'
import { spawn } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { availableParallelism, constants as osConstants, homedir, hostname } from 'node:os'
import { join } from 'node:path'
import {
  type BootIdentity,
  bootIdentity,
  ownerAlive,
  parseBootIdentity,
} from './boot-safe-lock.mts'

/** `/proc/pressure/cpu` `some avg10` (percent of wall time stalled) at which a second burst must wait. */
export const CPU_PSI_HOT_AVG10_PERCENT = 10
/** `/proc/pressure/io` `some avg10` (percent of wall time stalled) at which a second burst must wait. */
export const IO_PSI_HOT_AVG10_PERCENT = 25
/** Fail-open wall-clock ceiling for one waiter; past it the burst runs regardless of pressure. */
export const BURST_GATE_MAX_WAIT_MS = 180_000
export const BURST_GATE_POLL_MS = 2_000

export const PROC_STAT_PATH = '/proc/stat'
export const PROC_PRESSURE_CPU_PATH = '/proc/pressure/cpu'
export const PROC_PRESSURE_IO_PATH = '/proc/pressure/io'

export interface BurstSignals {
  procsRunning: number | null
  procsBlocked: number | null
  cpuPsiAvg10: number | null
  ioPsiAvg10: number | null
  /** Sources that could not be read or parsed (`<path>: <code|reason>`); empty when every source was read. */
  unavailable: string[]
}

export type BurstAdmission =
  | { admit: true; reason: 'first_burst' | 'headroom_open' }
  | { admit: false; reason: 'runqueue_full' | 'cpu_psi_hot' | 'io_psi_hot' }

export type BurstAdmissionReason =
  | BurstAdmission['reason']
  | 'wait_ceiling_fail_open'
  | 'gate_priority'
  | 'opted_out'

export type BurstPriority = 'burst' | 'gate' | 'off'
export const BURST_PRIORITIES: readonly BurstPriority[] = ['burst', 'gate', 'off']

/** `KOVO_PSI_BURST_GATE=0` opts out (hermetic tests); otherwise the requested priority applies. */
export function resolveBurstPriority(
  requested: BurstPriority,
  env: Record<string, string | undefined> = process.env,
): BurstPriority {
  return env.KOVO_PSI_BURST_GATE?.trim() === '0' ? 'off' : requested
}

type ReadFileFn = (path: string) => string

function errorCode(err: unknown): string {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string')
    return err.code
  return err instanceof Error ? err.message : String(err)
}

function parseProcStatField(text: string, key: string): number | null {
  for (const line of text.split('\n')) {
    const [name, value] = line.trim().split(/\s+/)
    if (name === key && value !== undefined && /^\d+$/.test(value)) return Number(value)
  }
  return null
}

function parsePsiSomeAvg10(text: string): number | null {
  const m = /^some\s.*\bavg10=(\d+(?:\.\d+)?)/m.exec(text)
  return m?.[1] === undefined ? null : Number(m[1])
}

/**
 * Snapshot the host's burst signals. A missing/unreadable source yields `null` fields and an `unavailable`
 * entry instead of throwing (kernels without PSI, containers that mask `/proc/pressure`).
 */
export function readLocalBurstSignals({
  readFile,
  nproc,
}: {
  readFile: ReadFileFn
  nproc: number
}): BurstSignals & { nproc: number } {
  const unavailable: string[] = []
  const read = (path: string): string | null => {
    try {
      return readFile(path)
    } catch (err) {
      unavailable.push(`${path}: ${errorCode(err)}`)
      return null
    }
  }
  const parsed = <T,>(
    path: string,
    text: string | null,
    parse: (t: string) => T | null,
  ): T | null => {
    if (text === null) return null
    const value = parse(text)
    if (value === null) unavailable.push(`${path}: unparseable`)
    return value
  }
  const stat = read(PROC_STAT_PATH)
  const procsRunning = parsed(PROC_STAT_PATH, stat, t => parseProcStatField(t, 'procs_running'))
  const procsBlocked = stat === null ? null : parseProcStatField(stat, 'procs_blocked')
  const cpuPsiAvg10 = parsed(
    PROC_PRESSURE_CPU_PATH,
    read(PROC_PRESSURE_CPU_PATH),
    parsePsiSomeAvg10,
  )
  const ioPsiAvg10 = parsed(PROC_PRESSURE_IO_PATH, read(PROC_PRESSURE_IO_PATH), parsePsiSomeAvg10)
  return { procsRunning, procsBlocked, cpuPsiAvg10, ioPsiAvg10, unavailable, nproc }
}

/** Pure admission decision; see the module header. */
export function shouldAdmitBurst({
  signals,
  activeBursts,
  nproc,
}: {
  signals: BurstSignals
  activeBursts: number
  nproc: number
}): BurstAdmission {
  if (activeBursts === 0) return { admit: true, reason: 'first_burst' }
  if (signals.procsRunning !== null && signals.procsRunning >= nproc)
    return { admit: false, reason: 'runqueue_full' }
  if (signals.cpuPsiAvg10 !== null && signals.cpuPsiAvg10 >= CPU_PSI_HOT_AVG10_PERCENT)
    return { admit: false, reason: 'cpu_psi_hot' }
  if (signals.ioPsiAvg10 !== null && signals.ioPsiAvg10 >= IO_PSI_HOT_AVG10_PERCENT)
    return { admit: false, reason: 'io_psi_hot' }
  return { admit: true, reason: 'headroom_open' }
}

/** Gate state dir: `${KOVO_CACHE_DIR:-~/.cache/kovo}/burst-gate`. */
export function resolveBurstGateDir(env: Record<string, string | undefined> = process.env): string {
  const cache = env.KOVO_CACHE_DIR?.trim() || join(env.HOME?.trim() || homedir(), '.cache', 'kovo')
  return join(cache, 'burst-gate')
}

export function defaultBurstSignalsReader(
  nproc: number = availableParallelism(),
): () => BurstSignals {
  return () => readLocalBurstSignals({ readFile: p => readFileSync(p, 'utf8'), nproc })
}

// ---------------------------------------------------------------------------------------------------------
// Crash-safe gate files
// ---------------------------------------------------------------------------------------------------------

const BURSTS = 'bursts'
const WAITERS = 'waiters'
const ENTRY_NAME = /^(?:(\d+)-)?(\d+)-(\d+|x)-[0-9a-f]+\.json$/

/**
 * The identity an entry's owner is judged by: the body's `owner` (boot-safe-lock.mts), else (a torn body) the start
 * time encoded in the file name, else (`x`: start time unreadable at creation) none: the PID probe alone.
 */
function entryOwner(doc: { owner?: unknown } | null, nameStart: string): BootIdentity | null {
  const owner = parseBootIdentity(doc?.owner)
  if (owner !== null || nameStart === 'x') return owner
  return { host: hostname(), bootId: null, pidStart: nameStart }
}

export interface GateEntry {
  file: string
  pid: number
  label: string | null
  createdAtMs: number | null
}

/** An entry file's JSON body (untrusted: a torn write or a foreign writer). */
type GateEntryBody = { label?: unknown; createdAtMs?: unknown; owner?: unknown }

/** Live entries in `<gateDir>/<kind>`, oldest first; dead-owner entries are unlinked when `reap` is set. */
function listEntries(
  gateDir: string,
  kind: string,
  reap: boolean,
  log: (line: string) => void,
): GateEntry[] {
  const dir = join(gateDir, kind)
  let names: string[]
  try {
    names = readdirSync(dir).sort()
  } catch (err) {
    if (errorCode(err) === 'ENOENT') return []
    throw err
  }
  const live: GateEntry[] = []
  for (const name of names) {
    const m = ENTRY_NAME.exec(name)
    if (!m) continue // foreign file: neither counted nor deleted
    const pid = Number(m[2])
    const file = join(dir, name)
    let doc: GateEntryBody | null = null
    let unreadable: string | null = null
    try {
      doc = JSON.parse(readFileSync(file, 'utf8')) as GateEntryBody | null
    } catch (err) {
      // Torn/partial content or a concurrent unlink: the name still carries pid + start time, so only metadata is lost.
      unreadable = errorCode(err)
    }
    if (!ownerAlive(pid, entryOwner(doc, m[3] ?? 'x'))) {
      if (reap) {
        rmSync(file, { force: true })
        log(`[psi-burst-gate] reaped dead-owner ${kind} entry pid=${pid} file=${name}`)
      }
      continue
    }
    if (unreadable !== null)
      log(`[psi-burst-gate] unreadable ${kind} metadata file=${name}: ${unreadable}`)
    const label = typeof doc?.label === 'string' ? doc.label : null
    const createdAtMs = typeof doc?.createdAtMs === 'number' ? doc.createdAtMs : null
    live.push({ file, pid, label, createdAtMs })
  }
  return live
}

function createEntry(
  gateDir: string,
  kind: string,
  prefix: string,
  label: string,
  nowMs: number,
): string {
  const dir = join(gateDir, kind)
  mkdirSync(dir, { recursive: true })
  const owner = bootIdentity(process.pid)
  const name = `${prefix}${process.pid}-${owner.pidStart ?? 'x'}-${randomBytes(6).toString('hex')}.json`
  const file = join(dir, name)
  const body = { pid: process.pid, owner, label, createdAtMs: nowMs }
  writeFileSync(file, JSON.stringify(body) + '\n', { flag: 'wx' })
  return file
}

export interface BurstGateStatus {
  gateDir: string
  nproc: number
  signals: BurstSignals
  activeBursts: GateEntry[]
  waiters: GateEntry[]
  /** What a new burst arriving now would be told (ignoring FIFO position). */
  nextAdmission: BurstAdmission
}

/** Read-only live view (dead-owner entries are skipped, not deleted). */
export function readBurstGateStatus({
  gateDir = resolveBurstGateDir(),
  nproc = availableParallelism(),
  signalsReader = defaultBurstSignalsReader(nproc),
}: {
  gateDir?: string
  nproc?: number
  signalsReader?: () => BurstSignals
} = {}): BurstGateStatus {
  const quiet = (): void => {}
  const activeBursts = listEntries(gateDir, BURSTS, false, quiet)
  const waiters = listEntries(gateDir, WAITERS, false, quiet)
  const signals = signalsReader()
  const nextAdmission = shouldAdmitBurst({ signals, activeBursts: activeBursts.length, nproc })
  return { gateDir, nproc, signals, activeBursts, waiters, nextAdmission }
}

// ---------------------------------------------------------------------------------------------------------
// Gated execution
// ---------------------------------------------------------------------------------------------------------

/** The subset of `ChildProcess` the gate drives; `child_process.spawn` satisfies it. */
export interface BurstChild {
  once(
    event: 'exit',
    listener: (code: number | null, signal: NodeJS.Signals | null) => void,
  ): unknown
  once(event: 'error', listener: (err: Error) => void): unknown
  kill(signal?: NodeJS.Signals): boolean
}
export type BurstSpawnFn = (
  command: string,
  args: readonly string[],
  options: SpawnOptions,
) => BurstChild

export interface PsiBurstGateOptions {
  command: string
  args?: readonly string[]
  label?: string
  /** Default `burst` (FIFO + pressure admission); see the module header. */
  priority?: BurstPriority
  gateDir?: string
  maxWaitMs?: number
  pollMs?: number
  nproc?: number
  signalsReader?: () => BurstSignals
  spawnFn?: BurstSpawnFn
  log?: (line: string) => void
}

export interface PsiBurstGateResult {
  /** Child exit code; `128 + signo` when the child or the gate was signalled; 127 when spawn failed. */
  exitCode: number
  admission: BurstAdmissionReason | 'aborted_by_signal'
  waitedMs: number
}

const FORWARDED_SIGNALS: readonly NodeJS.Signals[] = ['SIGINT', 'SIGTERM']

function signalExitCode(signal: NodeJS.Signals): number {
  return 128 + (osConstants.signals[signal] ?? 0)
}

/**
 * Queue FIFO for admission, run `command` with inherited stdio, and always remove this process's ticket and
 * lock (normal exit, spawn error, SIGINT/SIGTERM, or process `exit`).
 */
export async function runWithPsiBurstGate(opts: PsiBurstGateOptions): Promise<PsiBurstGateResult> {
  const gateDir = opts.gateDir ?? resolveBurstGateDir()
  const maxWaitMs = opts.maxWaitMs ?? BURST_GATE_MAX_WAIT_MS
  const pollMs = opts.pollMs ?? BURST_GATE_POLL_MS
  const nproc = opts.nproc ?? availableParallelism()
  const signalsReader = opts.signalsReader ?? defaultBurstSignalsReader(nproc)
  const spawnFn: BurstSpawnFn = opts.spawnFn ?? ((c, a, o) => spawn(c, [...a], o))
  const log = opts.log ?? ((line: string) => process.stderr.write(line + '\n'))
  const label = opts.label ?? opts.command

  let ticket: string | null = null
  let lock: string | null = null
  let child: BurstChild | null = null
  let caughtSignal: NodeJS.Signals | null = null
  let wake: (() => void) | null = null

  const cleanup = (): void => {
    for (const f of [ticket, lock]) if (f) rmSync(f, { force: true })
    ticket = null
    lock = null
  }
  const onSignal = (signal: NodeJS.Signals): void => {
    caughtSignal ??= signal
    cleanup()
    if (child) child.kill(signal)
    wake?.()
  }
  const handlers = FORWARDED_SIGNALS.map(sig => [sig, () => onSignal(sig)] as const)
  for (const [sig, fn] of handlers) process.on(sig, fn)
  process.on('exit', cleanup)

  const runChild = (): Promise<number> => {
    const spawned = spawnFn(opts.command, opts.args ?? [], { stdio: 'inherit' })
    child = spawned
    return new Promise<number>(resolve => {
      spawned.once('error', (err: Error) => {
        log(`[psi-burst-gate] spawn failed command=${opts.command}: ${errorCode(err)}`)
        resolve(127)
      })
      spawned.once('exit', (code: number | null, signal: NodeJS.Signals | null) => {
        resolve(code ?? signalExitCode(signal ?? caughtSignal ?? 'SIGTERM'))
      })
    })
  }

  const startedMs = Date.now()
  const priority = opts.priority ?? 'burst'
  try {
    const now = startedMs
    if (priority !== 'burst') {
      const admission = priority === 'gate' ? 'gate_priority' : 'opted_out'
      if (priority === 'gate') {
        lock = createEntry(gateDir, BURSTS, '', label, now)
        log(`[psi-burst-gate] admitted label=${label} reason=${admission} waited_ms=0`)
      }
      const exitCode = await runChild()
      return { exitCode, admission, waitedMs: 0 }
    }
    ticket = createEntry(gateDir, WAITERS, `${String(now).padStart(15, '0')}-`, label, now)
    let admission: BurstAdmissionReason | null = null
    let loggedBlocked: string | null = null
    while (caughtSignal === null) {
      const bursts = listEntries(gateDir, BURSTS, true, log)
      const waiters = listEntries(gateDir, WAITERS, true, log)
      const waitedMs = Date.now() - startedMs
      if (waitedMs >= maxWaitMs) {
        admission = 'wait_ceiling_fail_open'
        log(
          `[psi-burst-gate] wait ceiling reached label=${label} waited_ms=${waitedMs} ` +
            `max_wait_ms=${maxWaitMs} active_bursts=${bursts.length}; admitting (fail-open)`,
        )
        break
      }
      const head = waiters[0]
      let blocked: string
      if (head?.file === ticket) {
        const decision = shouldAdmitBurst({
          signals: signalsReader(),
          activeBursts: bursts.length,
          nproc,
        })
        if (decision.admit) {
          admission = decision.reason
          break
        }
        blocked = decision.reason
      } else {
        blocked = `fifo_queued_behind_pid_${head?.pid ?? 'unknown'}`
      }
      if (blocked !== loggedBlocked) {
        log(
          `[psi-burst-gate] waiting label=${label} reason=${blocked} active_bursts=${bursts.length}`,
        )
        loggedBlocked = blocked
      }
      await new Promise<void>(resolve => {
        const timer = setTimeout(resolve, pollMs)
        wake = () => {
          clearTimeout(timer)
          resolve()
        }
      })
      wake = null
    }
    const waitedMs = Date.now() - startedMs
    if (caughtSignal !== null || admission === null) {
      return {
        exitCode: signalExitCode(caughtSignal ?? 'SIGTERM'),
        admission: 'aborted_by_signal',
        waitedMs,
      }
    }
    // Lock before dropping the ticket: the next waiter must already count this burst as active.
    lock = createEntry(gateDir, BURSTS, '', label, Date.now())
    rmSync(ticket, { force: true })
    ticket = null
    if (loggedBlocked !== null)
      log(`[psi-burst-gate] admitted label=${label} reason=${admission} waited_ms=${waitedMs}`)

    const exitCode = await runChild()
    return { exitCode, admission, waitedMs }
  } finally {
    cleanup()
    for (const [sig, fn] of handlers) process.off(sig, fn)
    process.off('exit', cleanup)
  }
}
