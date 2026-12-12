/**
 * Standing merge-train consumer liveness (`merge-queue-daemon.mjs --daemon`, merge-queue-consumer.mts).
 *
 * The standing consumer registers `{ pid, host, at }` in `<gate state dir>/merge-queue-standing-consumer.json`
 * for its whole lifetime and removes it on exit. Ticket waiters (merge-train-dag-wait.mts via
 * createDagMergeTrain: kovo-dispatch DAG waits and merge-train-land) read it: while a consumer is live it wakes
 * on every queue-file change and drains claimable tickets, so a waiter only re-reads its ticket and never kicks a
 * redundant one-shot sweep (each one costs a node process only to report LOCK_BUSY). `--status` reports it too.
 *
 * Live <=> the record parses, names this host, its pid is alive, and (where /proc is readable) that pid still
 * runs `merge-queue-daemon.mjs --daemon` (pid reuse). Anything else is "no live consumer": waiters fall back to
 * kicking sweeps, which is always safe.
 */
import { mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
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

/** Record path inside the gate state dir (`resolveKovoStatePath('gate', env)`). */
export function standingConsumerPath(gateDir: string): string {
  return join(gateDir, STANDING_CONSUMER_FILE)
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
