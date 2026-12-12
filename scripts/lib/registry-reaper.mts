/**
 * Fail-closed dead-worker reaper for `worker-registry.json` (`PREFLIGHT-AND-TELEMETRY-AUTOMATIONS: c`).
 *
 * A crashed / orphaned dispatch leaves a `running` row behind that ghost-blocks its stream across rooms.
 * `planStaleLeaseReap` classifies every row against one attested signal and reaps it ONLY when provably dead:
 *   - local row (integer PID, no foreign `host`): reaped iff the PID is gone (`ESRCH`); an alive PID always wins.
 *   - remote / PID-less row: reaped iff its status is terminal, or its newest timestamp (`heartbeatAt` /
 *     `updatedAt` / `finishedAt` / `startedAt`) is older than `remoteStaleMs`. A row with no parseable timestamp
 *     cannot be judged and is kept (`unverifiable_heartbeat`).
 * Malformed rows are kept untouched; a registry that is not `{ workers: { … } }` throws (never rewritten).
 * `reapStaleLeases({ apply: true })` re-plans under the writers' own `<registry>.lock` and atomically rewrites
 * the file (`tmp + rename`, mode 0600), preserving every kept row and every top-level field byte-for-byte.
 */
import { randomBytes } from 'node:crypto'
import { chmodSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { hostname } from 'node:os'
import { dirname, join } from 'node:path'
import { withFileLockSync } from './file-lock.mts'

/** Operator-specified default: a remote row silent for 2 hours is dead. */
export const DEFAULT_REMOTE_STALE_MS = 2 * 60 * 60 * 1000

/** Statuses a worker only reaches after its process exited (`registryExitStatus` + merge bookkeeping). */
const TERMINAL_STATUSES: ReadonlySet<string> = new Set([
  'done',
  'failed',
  'exited',
  'merged',
  'oom',
  'handoff',
])

/** `<registry>.lock` wait policy; the lock path (not these options) is what serializes against writers. */
const REAPER_LOCK = Object.freeze({
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'registry-reaper',
  busyCode: 'EREGISTRYLOCKBUSY',
})

export type ReapReason = 'local_pid_dead' | 'terminal_status' | 'remote_heartbeat_stale'
export type KeepReason =
  | 'local_pid_alive'
  | 'remote_heartbeat_fresh'
  | 'unverifiable_heartbeat'
  | 'malformed_entry'

export type ReapDecision =
  | {
      readonly action: 'reap'
      readonly key: string
      readonly reason: ReapReason
      readonly pid: number | null
      readonly status: string | null
    }
  | {
      readonly action: 'keep'
      readonly key: string
      readonly reason: KeepReason
      readonly pid: number | null
      readonly status: string | null
    }

export interface RegistryDocument {
  readonly workers: Readonly<Record<string, unknown>>
  readonly [field: string]: unknown
}

export interface ReapPlan {
  readonly decisions: readonly ReapDecision[]
  readonly reaped: readonly string[]
  readonly kept: readonly string[]
  /** The registry with reaped rows removed; every other field and kept row is the original value. */
  readonly next: RegistryDocument
}

export interface PlanStaleLeaseReapOptions {
  readonly registry: unknown
  readonly isLocalPidAlive: (pid: number) => boolean
  readonly nowMs: number
  readonly remoteStaleMs: number
  /** Rows whose `host` differs from this are remote (heartbeat-judged). */
  readonly localHost: string
}

export interface ReapStaleLeasesOptions {
  readonly registryPath: string
  readonly apply: boolean
  readonly isLocalPidAlive?: (pid: number) => boolean
  readonly nowMs?: number
  readonly remoteStaleMs?: number
  readonly localHost?: string
}

export interface ReapResult {
  readonly registryPath: string
  /** True only when the registry file was rewritten (`apply` requested AND >= 1 row reaped). */
  readonly applied: boolean
  /** False when the registry file does not exist (nothing to reap, nothing written). */
  readonly registryFound: boolean
  readonly decisions: readonly ReapDecision[]
  readonly reaped: readonly string[]
  readonly kept: readonly string[]
}

const errCode = (err: unknown): string | undefined => (err as NodeJS.ErrnoException)?.code

/** Alive unless the kernel reports `ESRCH`; EPERM / any other error is treated as alive (fail closed). */
export function defaultIsLocalPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return errCode(err) !== 'ESRCH'
  }
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v)
}

function assertRegistryDocument(raw: unknown): RegistryDocument {
  if (!isRecord(raw) || !isRecord(raw.workers)) {
    throw Object.assign(
      new Error('registry-reaper: registry is not an object with a `workers` map'),
      {
        code: 'EREGISTRYSHAPE',
      },
    )
  }
  return raw as RegistryDocument
}

function newestTimestampMs(entry: Record<string, unknown>): number | null {
  let newest: number | null = null
  for (const field of ['heartbeatAt', 'updatedAt', 'finishedAt', 'startedAt']) {
    const v = entry[field]
    if (typeof v !== 'string') continue
    const ms = Date.parse(v)
    if (Number.isFinite(ms) && (newest === null || ms > newest)) newest = ms
  }
  return newest
}

function decide(key: string, entry: unknown, opts: PlanStaleLeaseReapOptions): ReapDecision {
  if (!isRecord(entry)) {
    return { action: 'keep', key, reason: 'malformed_entry', pid: null, status: null }
  }
  const pid =
    Number.isInteger(entry.pid) && (entry.pid as number) > 0 ? (entry.pid as number) : null
  const status = typeof entry.status === 'string' ? entry.status : null
  const host = typeof entry.host === 'string' && entry.host !== '' ? entry.host : null
  const base = { key, pid, status }
  if (pid !== null && (host === null || host === opts.localHost)) {
    return opts.isLocalPidAlive(pid)
      ? { action: 'keep', reason: 'local_pid_alive', ...base }
      : { action: 'reap', reason: 'local_pid_dead', ...base }
  }
  // `exited (stale pid)` is the reconciled form of `exited`.
  const terminal = status !== null && TERMINAL_STATUSES.has(status.split(' ')[0] ?? '')
  if (terminal) return { action: 'reap', reason: 'terminal_status', ...base }
  const newest = newestTimestampMs(entry)
  if (newest === null) return { action: 'keep', reason: 'unverifiable_heartbeat', ...base }
  return opts.nowMs - newest > opts.remoteStaleMs
    ? { action: 'reap', reason: 'remote_heartbeat_stale', ...base }
    : { action: 'keep', reason: 'remote_heartbeat_fresh', ...base }
}

/** Pure: classify every registry row. Throws `EREGISTRYSHAPE` on a registry without a `workers` map. */
export function planStaleLeaseReap(opts: PlanStaleLeaseReapOptions): ReapPlan {
  const registry = assertRegistryDocument(opts.registry)
  const decisions: ReapDecision[] = []
  const workers: Record<string, unknown> = {}
  for (const [key, entry] of Object.entries(registry.workers)) {
    const d = decide(key, entry, opts)
    decisions.push(d)
    if (d.action === 'keep') workers[key] = entry
  }
  return {
    decisions,
    reaped: decisions.filter(d => d.action === 'reap').map(d => d.key),
    kept: decisions.filter(d => d.action === 'keep').map(d => d.key),
    next: { ...registry, workers },
  }
}

/** Read + parse the registry; `null` only when the file does not exist (every other error propagates). */
function readRegistry(path: string): unknown {
  let text: string
  try {
    text = readFileSync(path, 'utf8')
  } catch (err) {
    if (errCode(err) === 'ENOENT') return null
    throw err
  }
  try {
    return JSON.parse(text) as unknown
  } catch (err) {
    throw Object.assign(new Error(`registry-reaper: ${path} is not valid JSON: ${String(err)}`), {
      code: 'EREGISTRYJSON',
    })
  }
}

/** `tmp` (mode 0600, same directory) then `rename`, so readers never observe a partial registry. */
function writeRegistryAtomic(path: string, doc: RegistryDocument): void {
  const tmp = join(dirname(path), `.${randomBytes(6).toString('hex')}.registry-reaper.tmp`)
  try {
    writeFileSync(tmp, `${JSON.stringify(doc, null, 2)}\n`, { mode: 0o600, flag: 'wx' })
    chmodSync(tmp, 0o600)
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    throw err
  }
}

/** Plan (dry run) or apply the reap. With `apply`, the read-plan-write runs under `<registry>.lock`. */
export function reapStaleLeases(opts: ReapStaleLeasesOptions): ReapResult {
  const planOpts = {
    isLocalPidAlive: opts.isLocalPidAlive ?? defaultIsLocalPidAlive,
    nowMs: opts.nowMs ?? Date.now(),
    remoteStaleMs: opts.remoteStaleMs ?? DEFAULT_REMOTE_STALE_MS,
    localHost: opts.localHost ?? hostname(),
  }
  const run = (): ReapResult => {
    const raw = readRegistry(opts.registryPath)
    if (raw === null) {
      const empty = { decisions: [], reaped: [], kept: [] }
      return { registryPath: opts.registryPath, applied: false, registryFound: false, ...empty }
    }
    const plan = planStaleLeaseReap({ registry: raw, ...planOpts })
    const write = opts.apply && plan.reaped.length > 0
    if (write) writeRegistryAtomic(opts.registryPath, plan.next)
    return {
      registryPath: opts.registryPath,
      applied: write,
      registryFound: true,
      decisions: plan.decisions,
      reaped: plan.reaped,
      kept: plan.kept,
    }
  }
  return opts.apply ? withFileLockSync(opts.registryPath, run, REAPER_LOCK) : run()
}
