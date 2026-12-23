/**
 * agy-node-registry-auto-refresh: kovo-dispatch re-probes a stale agy-nodes.json before Gemini placement, so a
 * registry left untouched for days never keeps routing every Gemini seat to a node that has since drained its quota.
 *
 *  - Age = the registry's top-level `updatedAt` (written by `refresh`), else the file mtime. A registry younger than
 *    `KOVO_AGY_REGISTRY_STALE_MS` (default 45 min, floored at the 15 min cooldown) is used as is: zero probes.
 *  - A missing registry is never auto-created (no refresh yet = the pre-registry local path stays explicit).
 *  - Single flight: one `agy-nodes.refresh.lock` (O_EXCL) per state dir; a concurrent dispatch reads the cache.
 *    A lock older than twice the refresh bound is a crashed holder and is reclaimed.
 *  - Gentle: every attempt (success or failure) stamps `agy-nodes.refresh-attempt.json`; no new attempt starts within
 *    AGY_REFRESH_COOLDOWN_MS of the last one, so probes never run per-minute even while refreshes keep failing.
 *  - Best effort: a failed or timed-out refresh reports AGY_REGISTRY_AUTO_REFRESH status=failed and placement reads
 *    the cached registry unchanged. The timeout aborts the refresh (an aborted refresh never writes, so its late
 *    finish cannot overwrite a newer refresh), and the lock stays held until the timed-out refresh settles.
 *  - Offline trigger (`refreshOfflineAgyNodes`, agy-session-start): a job-start live probe found a node the registry
 *    placed on offline. The registry is then factually wrong, so the refresh runs at once: no staleness threshold and
 *    no cooldown (single flight still holds). Self-limiting: once refreshed, the registry no longer places there.
 *
 * CLI (operator / real-process tests): `node scripts/lib/agy-node-registry-auto-refresh.mts [--json]`.
 */
import { randomUUID } from 'node:crypto'
import { linkSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { AGY_NODES_FILE, AGY_PROBE_TIMEOUT_MS, refreshAgyNodes } from './agy-node-registry.mts'
import { envLayoutPath } from './pool-registry.mts'
import type { ExecCmd } from './pool-remote-run.mts'

type Env = Record<string, string | undefined>

export const AGY_REGISTRY_STALE_ENV = 'KOVO_AGY_REGISTRY_STALE_MS'
export const AGY_REGISTRY_STALE_AFTER_MS = 45 * 60_000
export const AGY_REFRESH_COOLDOWN_MS = 15 * 60_000
/** Wall-clock bound of one auto refresh (every node probes in parallel under AGY_PROBE_TIMEOUT_MS). */
export const AGY_AUTO_REFRESH_TIMEOUT_MS = AGY_PROBE_TIMEOUT_MS + 5_000
export const AGY_REFRESH_LOCK_FILE = 'agy-nodes.refresh.lock'
export const AGY_REFRESH_ATTEMPT_FILE = 'agy-nodes.refresh-attempt.json'

export type AgyAutoRefreshOutcome =
  | Readonly<{ status: 'no-registry' }>
  | Readonly<{ status: 'fresh' | 'cooldown' | 'in-flight'; ageMs: number }>
  | Readonly<{ status: 'refreshed'; ageMs: number; nodes: number }>
  | Readonly<{ status: 'failed'; ageMs: number; error: string }>

/** Why a refresh is considered: the registry's age (`stale`) or a live probe that found a placed node offline. */
export type AgyRefreshTrigger = 'stale' | 'offline'

export type AgyAutoRefreshDeps = Readonly<{
  env: Env
  trigger: AgyRefreshTrigger
  now: () => Date
  execCmd: ExecCmd | null
  timeoutMs: number
}>

/** Staleness threshold from `KOVO_AGY_REGISTRY_STALE_MS` (invalid -> 45 min), never below the 15 min cooldown. */
export function agyRegistryStaleAfterMs(env: Env): number {
  const raw = Number(env[AGY_REGISTRY_STALE_ENV] ?? '')
  const ms =
    env[AGY_REGISTRY_STALE_ENV]?.trim() && Number.isFinite(raw) ? raw : AGY_REGISTRY_STALE_AFTER_MS
  return Math.max(ms, AGY_REFRESH_COOLDOWN_MS)
}

function readAt(path: string, field: string): number | null {
  try {
    const doc: unknown = JSON.parse(readFileSync(path, 'utf8'))
    const v = doc && typeof doc === 'object' ? (doc as Record<string, unknown>)[field] : null
    const at = typeof v === 'string' ? Date.parse(v) : NaN
    return Number.isFinite(at) ? at : null
  } catch {
    return null // unreadable / corrupt: the caller falls back to the file mtime
  }
}

/** Registry age in ms (top-level `updatedAt`, else mtime), or null when no registry exists. */
export function agyRegistryAgeMs(stateDir: string, nowMs: number): number | null {
  const path = join(stateDir, AGY_NODES_FILE)
  const mtime = statSync(path, { throwIfNoEntry: false })?.mtimeMs
  return mtime === undefined ? null : nowMs - (readAt(path, 'updatedAt') ?? mtime)
}

const lockMtime = (path: string) => statSync(path, { throwIfNoEntry: false })?.mtimeMs ?? null

/** The lock body written on acquire (unique per holder), or null when a live holder keeps it. */
function acquireLock(path: string, nowMs: number, staleMs: number): string | null {
  const body = `${JSON.stringify({ pid: process.pid, at: new Date(nowMs).toISOString(), token: randomUUID() })}\n`
  for (const attempt of [0, 1]) {
    try {
      writeFileSync(path, body, { flag: 'wx', mode: 0o600 })
      return body
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST' || attempt === 1) return null
      try {
        const seen = readBody(path)
        if (seen === null) continue // released between our write and read: retry the exclusive create
        const at = readAt(path, 'at') ?? lockMtime(path) ?? nowMs // a just-released lock reads as live
        if (nowMs - at < staleMs) return null // a live dispatch holds it: read the cache
        if (!reclaimStale(path, seen)) return null // a racer re-took it first: its lock is live
      } catch (reclaimErr) {
        process.stderr.write(
          `[agy-node-registry] refresh lock reclaim failed: ${(reclaimErr as Error).message}\n`,
        )
        return null // fail closed: read the cache rather than race an unknown holder
      }
    }
  }
  return null
}

function readBody(path: string): string | null {
  try {
    return readFileSync(path, 'utf8')
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw err
  }
}

/**
 * Reclaim a crashed holder's lock without a read-then-unlink race: atomically move the lock aside and keep it
 * removed only when the moved file is still the stale body judged; a racer's fresh lock moved by mistake is
 * restored (`link` never overwrites a third holder's lock). True when the stale lock is gone.
 */
function reclaimStale(path: string, staleBody: string): boolean {
  const aside = `${path}.${randomUUID()}.reclaim`
  try {
    renameSync(path, aside)
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return true // another reclaimer moved it: retry create
    throw err
  }
  try {
    if (readFileSync(aside, 'utf8') === staleBody) return true
    try {
      linkSync(aside, path) // a racer's fresh lock: put it back
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    }
    return false
  } finally {
    rmSync(aside, { force: true })
  }
}

/**
 * Release only our own lock: a holder whose lock was reclaimed as stale never deletes the reclaimer's lock.
 * Runs detached from the caller, so an fs error is reported on stderr (the stale-lock reclaim still recovers it).
 */
function releaseLock(path: string, body: string): void {
  try {
    if (readFileSync(path, 'utf8') === body) rmSync(path, { force: true })
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return
    process.stderr.write(
      `[agy-node-registry] refresh lock release failed: ${(err as Error).message}\n`,
    )
  }
}

/** Race `p` against `ms`; on expiry abort `ctl` (the refresh then skips its write) and reject with the timeout. */
function withTimeout<T>(p: Promise<T>, ms: number, ctl: AbortController): Promise<T> {
  let timer: NodeJS.Timeout | undefined
  const expired = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`timed out after ${ms}ms`)
      ctl.abort(err)
      reject(err)
    }, ms)
    timer.unref()
  })
  return Promise.race([p, expired]).finally(() => clearTimeout(timer))
}

/** Refresh agy-nodes.json when stale (single flight + cooldown); never throws: failure keeps the cached registry. */
export async function autoRefreshStaleAgyNodes(
  d: AgyAutoRefreshDeps,
): Promise<AgyAutoRefreshOutcome> {
  const stateDir = envLayoutPath('state', d.env)
  const nowMs = d.now().getTime()
  const ageMs = agyRegistryAgeMs(stateDir, nowMs)
  if (ageMs === null) return { status: 'no-registry' }
  if (d.trigger === 'stale' && ageMs < agyRegistryStaleAfterMs(d.env))
    return { status: 'fresh', ageMs }
  const lockPath = join(stateDir, AGY_REFRESH_LOCK_FILE)
  const lock = acquireLock(lockPath, nowMs, 2 * d.timeoutMs)
  if (lock === null) return { status: 'in-flight', ageMs }
  // The lock is released when the refresh itself settles, not when the caller stops waiting on a timeout.
  let settled: Promise<unknown> = Promise.resolve()
  try {
    const attemptPath = join(stateDir, AGY_REFRESH_ATTEMPT_FILE)
    const last = readAt(attemptPath, 'attemptedAt')
    const cooling = last !== null && last <= nowMs && nowMs - last < AGY_REFRESH_COOLDOWN_MS
    if (d.trigger === 'stale' && cooling) return { status: 'cooldown', ageMs }
    writeFileSync(
      attemptPath,
      `${JSON.stringify({ attemptedAt: new Date(nowMs).toISOString() })}\n`,
      {
        mode: 0o600,
      },
    )
    const ctl = new AbortController()
    const deps = {
      env: d.env,
      now: d.now,
      signal: ctl.signal,
      ...(d.execCmd ? { execCmd: d.execCmd } : {}),
    }
    const refresh = refreshAgyNodes(deps)
    settled = refresh
    const records = await withTimeout(refresh, d.timeoutMs, ctl)
    return { status: 'refreshed', ageMs, nodes: records.length }
  } catch (err) {
    return { status: 'failed', ageMs, error: (err as Error)?.message ?? String(err) }
  } finally {
    void settled.then(
      () => releaseLock(lockPath, lock),
      () => releaseLock(lockPath, lock), // the refresh's own error was already reported (or superseded by the timeout)
    )
  }
}

/** One quiet log line for an outcome that did (or tried to do) work; null for fresh / no-registry. */
export function agyAutoRefreshLine(
  o: AgyAutoRefreshOutcome,
  trigger: AgyRefreshTrigger,
): string | null {
  if (o.status === 'fresh' || o.status === 'no-registry') return null
  const age = `age_min=${Math.round(o.ageMs / 60_000)}`
  const tail =
    o.status === 'refreshed'
      ? ` nodes=${o.nodes}`
      : o.status === 'failed'
        ? ` fallback=cached error=${JSON.stringify(o.error)}`
        : ' fallback=cached'
  const why = trigger === 'offline' ? ' trigger=offline' : ''
  return `[kovo-dispatch] AGY_REGISTRY_AUTO_REFRESH status=${o.status}${why} ${age}${tail}`
}

/**
 * kovo-dispatch hook, before any agy placement: refresh a stale registry when the dispatch places a Gemini job.
 * Hermetic like selectKernelReviewer: a test runner without its own KOVO_STATE_DIR never probes host nodes.
 */
export async function refreshStaleAgyNodesForDispatch(o: {
  env: Env
  placesAgy: boolean
  say: (line: string) => void
}): Promise<AgyAutoRefreshOutcome | null> {
  const hermetic = Boolean(
    (o.env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !o.env.KOVO_STATE_DIR,
  )
  if (!o.placesAgy || hermetic) return null
  const outcome = await autoRefreshStaleAgyNodes({
    env: o.env,
    trigger: 'stale',
    now: () => new Date(),
    execCmd: null,
    timeoutMs: AGY_AUTO_REFRESH_TIMEOUT_MS,
  })
  const line = agyAutoRefreshLine(outcome, 'stale')
  if (line) o.say(line)
  return outcome
}

/**
 * agy-session-start / agy-node-lost-retry hook: a live probe (or a lost ssh session) found the placed agy `nodes`
 * offline, so the registry is refreshed at once (offline trigger). Hermetic like the dispatch hook; never throws.
 */
export async function refreshOfflineAgyNodes(o: {
  env: Env
  nodes: readonly string[]
  say: (line: string) => void
}): Promise<AgyAutoRefreshOutcome | null> {
  const hermetic = Boolean(
    (o.env.NODE_TEST_CONTEXT || process.env.NODE_TEST_CONTEXT) && !o.env.KOVO_STATE_DIR,
  )
  if (hermetic) return null
  const outcome = await autoRefreshStaleAgyNodes({
    env: o.env,
    trigger: 'offline',
    now: () => new Date(),
    execCmd: null,
    timeoutMs: AGY_AUTO_REFRESH_TIMEOUT_MS,
  })
  const line = agyAutoRefreshLine(outcome, 'offline')
  if (line) o.say(`${line} offline_nodes=${o.nodes.join(',')}`)
  return outcome
}

if (import.meta.main) {
  const outcome = await refreshStaleAgyNodesForDispatch({
    env: process.env,
    placesAgy: true,
    say: l => process.stderr.write(`${l}\n`),
  })
  process.stdout.write(
    process.argv.includes('--json')
      ? `${JSON.stringify(outcome)}\n`
      : `status=${outcome?.status ?? 'hermetic'}\n`,
  )
}
