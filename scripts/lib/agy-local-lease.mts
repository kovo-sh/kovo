/**
 * AGY-LOCAL-LEASE: a local agy process (research / review / ops / implement) runs only under a real `local`
 * pool-leases.mjs lease of the shared local-CLI job kind (`codex-worker`), so AgY and Codex share ONE local
 * headroom guard instead of agy seats spawning uncapped on top of Codex.
 *
 * - Covered: a run-batch job (kovo-dispatch run-job) already holds its placement lease and runs with
 *   `KOVO_POOL_NODE` set; it is never leased twice (`AGY_LOCAL_LEASE_COVERED`).
 * - Off: a disabled file ledger (`KOVO_POOL_LEASES_OFF=1`, or the `node --test` runner without
 *   `KOVO_POOL_LEASES_PATH`) has no cross-process accounting to join (`AGY_LOCAL_LEASE_OFF`).
 * - Otherwise: probe `local` (pool-scheduler probePool) + pickWithLeases restricted to `local`; a `wait` decision
 *   (`pool_saturated`, gate priority, ledger busy...) re-probes after a jittered exponential backoff
 *   (`AGY_LOCAL_LEASE_WAIT`) until placed (`AGY_LOCAL_LEASE_ADMIT`) or the job's signal aborts. The lease is renewed
 *   by the shared startLeaseHeartbeat while agy runs and released in `finally` by the caller
 *   (`AGY_LOCAL_LEASE_RELEASE`; a ledger error there is logged, never thrown over the run's result).
 *
 * Remote preference stays at plan time: localCliPlacement / placeAgyJob place an agy job on a qualified remote agy
 * node ahead of `local` whenever `--pool` is not `local`; this module only bounds what still runs locally.
 */
import { existsSync, readFileSync } from 'node:fs'
import { endJobWait, type JobWait, newJobWait } from './pool-critical-waiter.mts'
import { leasesDisabled, underTestRunner } from './pool-leases.mjs'

type Env = Record<string, string | undefined>

/** pool-scheduler job kind shared by every local CLI worker (kovo-dispatch: codex / agy run-job). */
export const AGY_LOCAL_LEASE_JOB_KIND = 'codex-worker'
export const AGY_LOCAL_LEASE_BACKOFF_BASE_MS = 2_000
export const AGY_LOCAL_LEASE_BACKOFF_CEILING_MS = 30_000

export type AgyLocalDecision =
  | { action: 'place'; node: string }
  | { action: 'wait'; reason: string; bestNode?: string | null; bestHeadroom?: number | null }
export type AgyLocalPick = {
  decision: AgyLocalDecision
  lease: { id: string; ttlMs: number } | null
}

/** The pool-scheduler + pool-leases seam (production: defaultAgyLocalLeasePort; tests inject a mock). */
export type AgyLocalLeasePort = {
  readonly pickLocal: (wait: JobWait) => Promise<AgyLocalPick>
  readonly renew: (id: string) => boolean
  readonly release: (id: string) => boolean
  readonly sleep: (ms: number, signal: AbortSignal | undefined) => Promise<void>
  readonly random: () => number
  readonly now: () => number
}

export type AgyLocalAdmission =
  | { readonly admitted: true; readonly leaseId: string | null; release(): void }
  | { readonly admitted: false; release(): void }

type SchedulerLib = {
  probePool(o: { nodes: object[] }): Promise<{ nodes: object[] }>
  pickWithLeases(
    state: { nodes: object[] },
    o: { job: string; nodeName: string; leasePid: number; wait: JobWait },
    leaseOpts: { env: Env },
  ): AgyLocalPick
  loadPoolConfig(o: { env: Env }): Array<{ name: string; local?: boolean }>
  DEFAULT_POOL: ReadonlyArray<{ name: string; local?: boolean }>
}
type LeasesLib = {
  renewPlacementLease(id: string, o: { env: Env }): unknown
  releasePlacementLease(id: string, o: { env: Env }): boolean
}

function abortableSleep(ms: number, signal: AbortSignal | undefined): Promise<void> {
  return new Promise(done => {
    if (signal?.aborted) return done()
    const finish = () => {
      clearTimeout(t)
      signal?.removeEventListener('abort', finish)
      done()
    }
    const t = setTimeout(finish, ms)
    signal?.addEventListener('abort', finish, { once: true })
  })
}

/** Linux: the spawning process is a `node --test` runner (its /proc cmdline carries `--test[=...]`). */
function parentIsTestRunner(): boolean {
  const path = `/proc/${process.ppid}/cmdline`
  if (!existsSync(path)) return false
  const argv = readFileSync(path, 'utf8').split('\0')
  return argv.some(a => a === '--test' || a.startsWith('--test='))
}

/**
 * Production port over the file ledger, or null when the ledger is disabled (no cross-process accounting).
 * `env` is usually a worker-env copy, so leasesDisabled(env) cannot see this process's own `--test` execArgv
 * (`--test-isolation=none` batches set no NODE_TEST_CONTEXT); an in-process test caller without an explicit
 * KOVO_POOL_LEASES_PATH is off too, never probing the host's real load or ledger. So is a script (the review CLI)
 * spawned straight from such a batch: it inherits no test marker, but its parent's argv carries `--test`.
 */
export async function defaultAgyLocalLeasePort(env: Env): Promise<AgyLocalLeasePort | null> {
  if (leasesDisabled(env)) return null
  if (!env.KOVO_POOL_LEASES_PATH && (underTestRunner() || parentIsTestRunner())) return null
  const scheduler = (await import(
    new URL('../pool-scheduler.mjs', import.meta.url).href
  )) as SchedulerLib
  const leases = (await import(new URL('./pool-leases.mjs', import.meta.url).href)) as LeasesLib
  const localNode =
    scheduler.loadPoolConfig({ env }).find(n => n.local) ??
    scheduler.DEFAULT_POOL.find(n => n.local)!
  return {
    pickLocal: async wait => {
      const state = await scheduler.probePool({ nodes: [{ ...localNode }] })
      const opts = {
        job: AGY_LOCAL_LEASE_JOB_KIND,
        nodeName: localNode.name,
        leasePid: process.pid,
        wait,
      }
      return scheduler.pickWithLeases(state, opts, { env })
    },
    renew: id => leases.renewPlacementLease(id, { env }) !== null,
    release: id => leases.releasePlacementLease(id, { env }),
    sleep: abortableSleep,
    random: Math.random,
    now: Date.now,
  }
}

/** Jittered exponential backoff of wait `attempt` (1-based): [50%, 100%] of min(base * 2^(n-1), ceiling). */
export function agyLocalLeaseBackoffMs(attempt: number, random: () => number): number {
  const exp = AGY_LOCAL_LEASE_BACKOFF_BASE_MS * 2 ** Math.max(attempt - 1, 0)
  const capped = Math.min(exp, AGY_LOCAL_LEASE_BACKOFF_CEILING_MS)
  return Math.round(capped * (0.5 + 0.5 * random()))
}

/**
 * Admit one local agy process. `port` undefined = the production port (null when the ledger is off). Resolves
 * `admitted: false` only when `signal` aborts while waiting; ledger / probe bugs propagate (fail fast).
 */
export async function admitAgyLocal(o: {
  stream: string
  mode: string
  env: Env
  signal: AbortSignal | undefined
  port: AgyLocalLeasePort | null | undefined
  say: (line: string) => void
}): Promise<AgyLocalAdmission> {
  const tag = `[dispatch-agy] %s job=${o.stream} mode=${o.mode} node=local`
  const line = (code: string, rest: string) => o.say(`${tag.replace('%s', code)} ${rest}`.trimEnd())
  const noop = () => {}
  if (o.env.KOVO_POOL_NODE) {
    line('AGY_LOCAL_LEASE_COVERED', `pool_node=${o.env.KOVO_POOL_NODE}`)
    return { admitted: true, leaseId: null, release: noop }
  }
  const port = o.port === undefined ? await defaultAgyLocalLeasePort(o.env) : o.port
  if (!port) {
    line('AGY_LOCAL_LEASE_OFF', 'reason=ledger-disabled')
    return { admitted: true, leaseId: null, release: noop }
  }
  const wait = newJobWait(AGY_LOCAL_LEASE_JOB_KIND, true)
  try {
    return await admitWaiting(port, wait, { signal: o.signal, say: o.say, line, tag })
  } finally {
    endJobWait(wait, { env: o.env })
  }
}

/** Pick until `local` admits the process, or its caller aborts. */
async function admitWaiting(
  port: AgyLocalLeasePort,
  wait: JobWait,
  o: {
    signal: AbortSignal | undefined
    say: (line: string) => void
    line: (code: string, rest: string) => void
    tag: string
  },
): Promise<AgyLocalAdmission> {
  const { line, tag } = o
  const startedAt = port.now()
  for (let attempt = 1; ; attempt++) {
    if (o.signal?.aborted) {
      line('AGY_LOCAL_LEASE_ABORTED', `attempts=${attempt - 1} waited_ms=${port.now() - startedAt}`)
      return { admitted: false, release: () => {} }
    }
    const { decision, lease } = await port.pickLocal(wait)
    if (decision.action === 'place' && lease) {
      line(
        'AGY_LOCAL_LEASE_ADMIT',
        `lease=${lease.id} attempts=${attempt} waited_ms=${port.now() - startedAt}`,
      )
      const release = await holdLease(port, lease, line, o.say, tag)
      return { admitted: true, leaseId: lease.id, release }
    }
    const reason = decision.action === 'wait' ? decision.reason : 'placed-without-lease'
    const best =
      decision.action === 'wait' && decision.bestNode
        ? ` best=${decision.bestNode}:${decision.bestHeadroom ?? '-'}`
        : ''
    const retryMs = agyLocalLeaseBackoffMs(attempt, port.random)
    line('AGY_LOCAL_LEASE_WAIT', `reason=${reason}${best} attempt=${attempt} retry_ms=${retryMs}`)
    await port.sleep(retryMs, o.signal)
  }
}

/** merge-gate-placement.mjs (untyped .mjs; typed dynamic import as in merge-gate-local-lease.mts). */
type HeartbeatLib = {
  startLeaseHeartbeat(
    id: string,
    o: {
      renew: (id: string) => unknown
      tag: string
      log: (m: string) => void
      intervalMs: number
    },
  ): () => void
}

/**
 * Hold the lease on the shared startLeaseHeartbeat (renew every ttl/3; a lock-busy / IO renew error is logged and
 * retried, a lost lease is logged once). The returned release is idempotent and never throws: it runs in the
 * caller's `finally`, so a ledger failure must not replace the finished agy run's result (the lease then expires
 * with its TTL), as in merge-gate-local-lease.mts.
 */
async function holdLease(
  port: AgyLocalLeasePort,
  lease: { id: string; ttlMs: number },
  line: (code: string, rest: string) => void,
  say: (line: string) => void,
  tag: string,
): Promise<() => void> {
  const lib = (await import(
    new URL('./merge-gate-placement.mjs', import.meta.url).href
  )) as HeartbeatLib
  const stop = lib.startLeaseHeartbeat(lease.id, {
    renew: id => (port.renew(id) ? lease : null),
    tag: tag.replace('%s', 'AGY_LOCAL_LEASE_HEARTBEAT'),
    log: say,
    intervalMs: lease.ttlMs / 3,
  })
  let released = false
  return () => {
    if (released) return
    released = true
    stop()
    try {
      line('AGY_LOCAL_LEASE_RELEASE', `lease=${lease.id} dropped=${port.release(lease.id) ? 1 : 0}`)
    } catch (err) {
      const msg = String((err as Error)?.message ?? err).split('\n')[0]
      line('AGY_LOCAL_LEASE_RELEASE_FAILED', `lease=${lease.id} (${msg}); it expires with its TTL`)
    }
  }
}

/** Run `run` under a local admission (stderr telemetry); null when the job's signal aborted the lease wait. */
export async function withAgyLocalLease<T>(
  o: Omit<Parameters<typeof admitAgyLocal>[0], 'say'>,
  run: () => Promise<T>,
): Promise<T | null> {
  const admission = await admitAgyLocal({ ...o, say: l => process.stderr.write(`${l}\n`) })
  try {
    return admission.admitted ? await run() : null
  } finally {
    admission.release()
  }
}
