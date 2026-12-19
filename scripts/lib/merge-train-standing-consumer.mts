/**
 * Standing merge-train consumer liveness (`merge-queue-daemon.mjs --daemon`, merge-queue-consumer.mts).
 *
 * The standing consumer registers `{ pid, host, at }` in `<queue state dir>/merge-queue-standing-consumer.json`
 * (merge-train-queue.mjs queueStandingConsumerPath: beside the queue file it drains, not the gate dir)
 * for its whole lifetime and removes it on exit. Ticket waiters (merge-train-dag-wait.mts via
 * createDagMergeTrain: kovo-dispatch DAG waits and merge-train-land) read it: while a consumer is live it wakes
 * on every queue-file change and drains claimable tickets, so a waiter only re-reads its ticket and never kicks a
 * redundant one-shot sweep (each one costs a node process only to report LOCK_BUSY). `--status` reports it too.
 *
 * Live <=> the record parses, names this host, its pid is alive, and (where /proc is readable) that pid still
 * runs `merge-queue-daemon.mjs --daemon` (pid reuse). Anything else is "no live consumer": waiters fall back to
 * kicking sweeps, which is always safe.
 */
import { spawn } from 'node:child_process'
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import { readProcCmdline } from './merge-train-stall.mts'

export const STANDING_CONSUMER_FILE = 'merge-queue-standing-consumer.json'

export interface StandingConsumerRecord {
  readonly pid: number
  readonly host: string
  readonly at: string
}

export interface StandingProbe {
  readonly host: string
  readonly pidAlive: (pid: number) => boolean
  /** `/proc/<pid>/cmdline` argv, null when unreadable (no procfs / another user). */
  readonly cmdline: (pid: number) => string[] | null
}

/** Record path inside a queue state dir (production callers: merge-train-queue.mjs queueStandingConsumerPath). */
export function standingConsumerPath(stateDir: string): string {
  return join(stateDir, STANDING_CONSUMER_FILE)
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

const DEFAULT_PROBE: StandingProbe = { host: hostname(), pidAlive, cmdline: readProcCmdline }

function readRecord(file: string): StandingConsumerRecord | null {
  let raw: { pid?: unknown; host?: unknown; at?: unknown }
  try {
    raw = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    // absent = no consumer; torn = treat as absent (waiters then kick, the pre-registry behavior)
    if (err instanceof SyntaxError || (err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
  const { pid, host, at } = raw ?? {}
  if (!Number.isSafeInteger(pid) || (pid as number) <= 0 || typeof host !== 'string') return null
  return { pid: pid as number, host, at: typeof at === 'string' ? at : '' }
}

function runsStandingDaemon(argv: readonly string[]): boolean {
  return argv.some(a => a.endsWith('merge-queue-daemon.mjs')) && argv.includes('--daemon')
}

/** The live standing consumer's record, else null. */
export function liveStandingConsumer(
  file: string,
  probe: StandingProbe = DEFAULT_PROBE,
): StandingConsumerRecord | null {
  const rec = readRecord(file)
  if (!rec || rec.host !== probe.host || !probe.pidAlive(rec.pid)) return null
  const argv = probe.cmdline(rec.pid)
  return argv === null || runsStandingDaemon(argv) ? rec : null
}

/** One-line description of the live standing consumer (waiter progress lines), else null. */
export function describeStandingConsumer(file: string, probe?: StandingProbe): string | null {
  const rec = liveStandingConsumer(file, probe)
  return rec ? `standing consumer pid=${rec.pid} since ${rec.at || 'unknown'}` : null
}

/** Register this process as the standing consumer; the returned release removes the record if still ours. */
export function registerStandingConsumer(file: string, pid = process.pid): () => void {
  const rec: StandingConsumerRecord = { pid, host: hostname(), at: new Date().toISOString() }
  mkdirSync(dirname(file), { recursive: true })
  const tmp = `${file}.${pid}.tmp`
  writeFileSync(tmp, `${JSON.stringify(rec)}\n`)
  renameSync(tmp, file)
  return () => {
    if (readRecord(file)?.pid === pid) rmSync(file, { force: true })
  }
}

const QUEUED_RECHECK_SCRIPT = join(
  dirname(fileURLToPath(import.meta.url)),
  'merge-train-queued-recheck.mts',
)

/**
 * Post-landing hook of the standing consumer: after a consume cycle that landed (`landings > 0`), recheck every
 * still-queued ticket against the new <base> tip (merge-train-queued-recheck.mts) in a background child, so the
 * next gate never waits on it. Single-flight: a landing during a running recheck schedules exactly one more run
 * (on the newest tip). Child output and exit status go to `log`; a failure never touches the train.
 */
export function createPostLandingRecheck(o: {
  readonly repo: string
  readonly base: string
  readonly file: string
  readonly log: (msg: string) => void
}) {
  let running: Promise<void> | null = null
  let again = false
  const runOnce = () =>
    new Promise<void>(done => {
      const args = [QUEUED_RECHECK_SCRIPT, '--repo', o.repo, '--base', o.base, '--queue', o.file]
      const child = spawn(process.execPath, args, {
        cwd: o.repo,
        env: ensureKovoTmpEnv(process.env),
        stdio: ['ignore', 'pipe', 'pipe'],
      })
      const out: Buffer[] = []
      child.stdout.on('data', (c: Buffer) => out.push(c))
      child.stderr.on('data', (c: Buffer) => out.push(c))
      child.on('error', err => o.log(`QUEUED_RECHECK_FAILED spawn: ${err.message}`))
      child.on('close', (code, signal) => {
        for (const line of Buffer.concat(out).toString('utf8').split('\n')) if (line) o.log(line)
        // The child's exit goes through the shared fault union: a crash / signal / non-zero exit only logs.
        const exit = closeExit(code, signal, '')
        foldInfraVerdict(
          childVerdict(exit, 'queued recheck', c => (c === 0 ? c : null)),
          {
            conclusive: () => {},
            inconclusive: (fault, detail) =>
              o.log(
                `QUEUED_RECHECK_FAILED fault=${fault} ${detail} (queued tickets left for the gate)`,
              ),
          },
        )
        done()
      })
    })
  const start = (): Promise<void> =>
    (running = runOnce().then(() => {
      running = null
      if (!again) return
      again = false
      return start()
    }))
  return {
    /** Feed one consume cycle's result; starts (or schedules) a recheck when it landed anything. */
    afterCycle(r: { readonly [k: string]: unknown }): void {
      if (!(Number(r.landings) > 0)) return
      if (running) again = true
      else void start()
    },
    /** Resolves once no recheck is running or scheduled (daemon shutdown). */
    idle: (): Promise<void> => running ?? Promise.resolve(),
  }
}
