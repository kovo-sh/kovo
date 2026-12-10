/**
 * Standing queued-only merge-train consumer for `merge-queue-daemon.mjs --daemon`, plus the abortable
 * process-group spawner shared with the daemon's legacy `--once` merge command runner.
 *
 * The consumer never discovers or enqueues branches: tickets come only from `enqueueBranch` producers.
 * It wakes on a queue-file change (fs.watch on the queue directory, because writes land via tmp + rename),
 * with an interval poll as fallback; each wake runs one rolling train (`drainRollingTrain`, which takes the
 * shared consumer flock non-blocking) when anything is claimable. `main-red.lock` -> idle. The first
 * SIGINT/SIGTERM finishes the current cycle and exits 0; a second one kills the in-flight merge-batch
 * process group (SIGTERM, then SIGKILL after a grace period).
 */
import { spawn } from 'node:child_process'
import { existsSync, mkdirSync, watch } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseMergeBatchResultV1 } from './harness-contracts.mts'
import { CONSUMER_CODE_STALE_EXIT } from './merge-train-code-freshness.mts'

type Cycle = { code: number; error?: string; dequeued?: number; [k: string]: unknown }
type DrainResult = { status: string; error?: string; cycles: unknown[] }
interface DrainDeps {
  file: string
  lockPath: string
  redLock: string
  stopped: () => boolean
  coalesce: () => Promise<unknown>
  runCycle: (opts: ConsumerOpts) => Promise<Cycle>
}
interface QueueLib {
  claimableCount(file: string): number
  coalesceSingleTicket(o: {
    file: string
    windowMs: number
    stopped: () => boolean
  }): Promise<unknown>
  coalesceWindowMs(): number
  drainRollingTrain(opts: ConsumerOpts, deps: DrainDeps): Promise<DrainResult>
  queuePath(): string
  trainPush(opts: ConsumerOpts): boolean
}
// merge-train-queue.mjs ships only a partial .d.mts: load the consumer surface through a typed dynamic import.
const QUEUE_LIB = new URL('./merge-train-queue.mjs', import.meta.url).href
const queueLib = (await import(QUEUE_LIB)) as QueueLib

export interface ConsumerOpts {
  repo: string
  base: string
  remoteGate: string
  push: boolean | null
  json: boolean
  interval: number
  coalesceMs: number | null
  abortSignal?: AbortSignal
}
export interface DaemonDeps {
  lockPath: string
  redLock: string
  log: (msg: string) => void
}

const KILL_GRACE_MS = 1000
const WAKE_DEBOUNCE_MS = 100
const SELF_DIR = dirname(fileURLToPath(import.meta.url))

function signalGroup(pid: number, signal: NodeJS.Signals | 0) {
  try {
    process.kill(-pid, signal)
    return true
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ESRCH') return false
    throw err
  }
}

export interface GroupResult {
  code: number
  signal: NodeJS.Signals | null
  output: string
}

/**
 * Spawn `cmd args` capturing stdout (stderr inherited). With an `abort` signal the child leads its own
 * process group and an abort SIGTERMs the whole group, escalating to SIGKILL after KILL_GRACE_MS.
 */
export function spawnGroup(
  cmd: string,
  args: string[],
  o: { cwd: string; env?: NodeJS.ProcessEnv; abort?: AbortSignal },
): Promise<GroupResult> {
  const { abort } = o
  return new Promise(resolveP => {
    if (abort?.aborted) return resolveP({ code: 128, signal: 'SIGTERM', output: '' })
    const child = spawn(cmd, args, {
      cwd: o.cwd,
      env: o.env ?? process.env,
      stdio: ['ignore', 'pipe', 'inherit'],
      detached: Boolean(abort), // Keep one-shot merges in the invoking terminal's process group.
    })
    const chunks: Buffer[] = []
    let escalation: NodeJS.Timeout | undefined
    let result: GroupResult | undefined
    const finish = () => {
      if (!result || escalation) return
      abort?.removeEventListener('abort', terminate)
      resolveP(result)
    }
    const terminate = () => {
      if (!child.pid || !signalGroup(child.pid, 'SIGTERM')) return
      escalation = setTimeout(() => {
        signalGroup(child.pid!, 'SIGKILL')
        escalation = undefined
        finish()
      }, KILL_GRACE_MS)
    }
    abort?.addEventListener('abort', terminate, { once: true })
    child.stdout.on('data', (c: Buffer) => chunks.push(c))
    child.on('error', err =>
      chunks.push(Buffer.from(`\nmerge-queue: spawn error: ${err.message}\n`)),
    )
    child.on('close', (code, signal) => {
      result = {
        code: code ?? (signal ? 128 : 1),
        signal,
        output: Buffer.concat(chunks).toString('utf8'),
      }
      // The leader can close its pipes while a descendant in the group is still alive.
      if (escalation && child.pid && !signalGroup(child.pid, 0)) {
        clearTimeout(escalation)
        escalation = undefined
      }
      finish()
    })
  })
}

/** Watch the queue file's directory (writes land via tmp + rename, which replaces the file's inode). */
function watchQueueFile(file: string, onChange: () => void, log: (m: string) => void) {
  mkdirSync(dirname(file), { recursive: true })
  try {
    const w = watch(dirname(file), (_event, name) => {
      if (name === null || name === basename(file)) onChange()
    })
    return () => w.close()
  } catch (err) {
    log(
      `notice — queue watch unavailable for ${file} (${(err as Error).message}); interval polling only`,
    )
    return () => {}
  }
}

/** One merge-batch consume cycle in its own process group (a second daemon signal kills it). */
async function runAbortableCycle(opts: ConsumerOpts): Promise<Cycle> {
  const args = [join(SELF_DIR, 'merge-train-queue.mjs'), 'consume', '--base', opts.base]
  args.push(
    '--remote-gate',
    opts.remoteGate === 'local' ? 'off' : 'auto',
    ...(opts.push ? ['--push'] : []),
  )
  const r = await spawnGroup(process.execPath, args, { cwd: opts.repo, abort: opts.abortSignal })
  if (r.signal) return { code: r.code, error: `merge-batch cycle terminated by ${r.signal}` }
  const parsed = parseMergeBatchResultV1(r.output)
  if (!parsed.ok || !parsed.value.queue || !parsed.value.merged) {
    const field = parsed.ok ? 'queue or merged' : parsed.reason
    return { code: r.code, error: `invalid merge-batch summary (rc=${r.code}): ${field}` }
  }
  const { merged, results, queue, gateCalls, landings } = parsed.value
  return { code: r.code, dequeued: queue.dequeued, merged, results, queue, gateCalls, landings }
}

/**
 * Run the standing queued-only consumer until SIGINT/SIGTERM (exit 0), or until a cycle boundary finds the
 * merge-train code changed since load (CODE_STALE: exit 75 so systemd restarts it on fresh code).
 */
export async function runQueuedDaemon(opts: ConsumerOpts, deps: DaemonDeps): Promise<number> {
  const { log } = deps
  const file = queueLib.queuePath()
  let stopping = false
  let exitCode = 0
  const abort = new AbortController()
  let wake: (() => void) | null = null
  let timer: NodeJS.Timeout | null = null
  let debounce: NodeJS.Timeout | null = null
  const sleep = (ms: number) =>
    new Promise<void>(r => {
      wake = r
      timer = setTimeout(r, ms)
    })
  const wakeNow = () => {
    if (timer) clearTimeout(timer)
    wake?.()
  }
  const onSignal = (sig: NodeJS.Signals) => {
    if (stopping) {
      log(`${sig} again — terminating in-flight merge-batch cycle`)
      abort.abort()
      return
    }
    stopping = true
    log(`${sig} — finishing the current cycle, then exiting (send again to abort it)`)
    wakeNow()
  }
  process.on('SIGINT', onSignal)
  process.on('SIGTERM', onSignal)
  const onChange = () => {
    debounce ??= setTimeout(() => {
      debounce = null
      wakeNow()
    }, WAKE_DEBOUNCE_MS)
  }
  const unwatch = watchQueueFile(file, onChange, log)
  const stopped = () => stopping
  const trainOpts = { ...opts, push: queueLib.trainPush(opts), abortSignal: abort.signal }
  const windowMs = opts.coalesceMs ?? queueLib.coalesceWindowMs()
  const drainDeps: DrainDeps = {
    file,
    lockPath: deps.lockPath,
    redLock: deps.redLock,
    stopped,
    coalesce: () => queueLib.coalesceSingleTicket({ file, windowMs, stopped }),
    runCycle: runAbortableCycle,
  }
  log(
    `daemon started (queued-only, base=${opts.base}, interval=${opts.interval}s, push=${trainOpts.push})`,
  )
  try {
    while (!stopping) {
      try {
        if (existsSync(deps.redLock)) log(`idle — ${deps.redLock} present; no merges attempted`)
        else if (queueLib.claimableCount(file) > 0) {
          const r = await queueLib.drainRollingTrain(trainOpts, drainDeps)
          const line = opts.json
            ? JSON.stringify(r)
            : `merge-train: ${r.status} cycles=${r.cycles.length}`
          process.stdout.write(`${line}\n`)
          if (r.error) log(`cycle error: ${r.error}`)
          if (r.status === 'CODE_STALE') {
            log('merge-train code changed since start — exiting for a restart on fresh code')
            exitCode = CONSUMER_CODE_STALE_EXIT
            stopping = true
          }
        }
      } catch (err) {
        log(`cycle error: ${(err as Error).stack || (err as Error).message}`)
      }
      if (!stopping) await sleep(opts.interval * 1000)
    }
  } finally {
    if (debounce) clearTimeout(debounce)
    if (timer) clearTimeout(timer)
    unwatch()
    process.off('SIGINT', onSignal)
    process.off('SIGTERM', onSignal)
  }
  log('daemon stopped')
  return exitCode
}
