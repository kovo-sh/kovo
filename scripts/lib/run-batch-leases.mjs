/**
 * run-batch-leases: run-batch's handle on THE canonical placement ledger (scripts/lib/pool-leases.mjs).
 *
 * Every pool-mode launch is ONE pool-leases transaction: select over the probed nodes with every live
 * lease of every process folded in (inflight cost, pending container reservations, least-recently-placed
 * tie-break) and record the job's lease atomically, so concurrent run-batch / kovo-dispatch / pick /
 * pool-daemon callers never double-book a slot and no job is ever placed lease-less.
 *
 * Global POOL_FLOOR: when every eligible node is saturated, the progress-floor token is granted only if
 * NO live lease (of any process) holds one of the job's eligible nodes, decided inside the same locked
 * transaction, so N concurrent batches on an idle-but-saturated pool start exactly one job between them.
 *
 * Leases: owner = this process (`pid`), bound after spawn to the job's detached process group (`pgid`)
 * so a job outliving run-batch keeps its reservation; renewed every ttl/3 while the
 * job runs (`renewPlacementLease`), released the moment it ends. A job past its kind's hang ceiling with zero
 * log growth (scripts/lib/lease-hang-policy.mts) stops heartbeating and is never re-recorded: its lease lapses.
 * A transient ledger failure (lock busy) in place / renew / re-record / bind / release is logged and retried (a failed
 * place is a `ledger_error` wait re-probed on the poll interval; the rest by the next heartbeat, or lapse by TTL),
 * never thrown into a running DAG; a permanent place fault (pool-leases isLedgerUnavailable false) fails that job.
 * A handle shares in-process release wake-ups between the batches that use it (other processes re-probe on their
 * poll interval). With the file ledger disabled (KOVO_POOL_LEASES_OFF / node --test) a handle uses a pool-leases memory store.
 *
 * Zero dependencies.
 */

import {
  createMemoryLeaseStore,
  isLedgerUnavailable,
  journalWait,
  leasesDisabled,
  releasePlacementLease,
  renewPlacementLease,
  transactPlacement,
  withContainerReservations,
} from './pool-leases.mjs'
import { newJobWait } from './pool-critical-waiter.mts'
import { leaseTtlMs } from './pool-profiles.mjs'
import { placeOnBestNode } from './pool-cpu-floor.mts'
import { formatHang, jobHangVerdict } from './lease-hang-policy.mts'
import { CAPACITY_WAIT_REASONS, resolveProfile, selectNode } from '../pool-scheduler.mjs'

/** `place` decision reason when the ledger was unavailable (pool-leases isLedgerUnavailable): a transient wait. */
export const LEDGER_ERROR_REASON = 'ledger_error'
/** `place` decision reason for a permanent ledger fault (an uncoded throw): not a wait, so the job fails unplaceable. */
export const LEDGER_FAULT_REASON = 'ledger_fault'

/**
 * THE guarded write for run-batch's shared pool state (this ledger and the admission board beside it). A throw is
 * logged as `[run-batch] <tag> <what> failed job=<job> (<message>)` and classified by pool-leases isLedgerUnavailable
 * (coded -> transient LEDGER_ERROR_REASON, re-probed; uncoded -> permanent LEDGER_FAULT_REASON), never propagated:
 * these writes run from the scheduler, timers and job-exit handlers, where a throw ends every job of the batch.
 * Returns `{ ok: true, value }` | `{ ok: false, reason }`.
 */
export function guardedPoolWrite(stderr, tag, what, job, fn) {
  try {
    return { ok: true, value: fn() }
  } catch (err) {
    stderr.write(`[run-batch] ${tag} ${what} failed job=${job} (${err?.message ?? err})\n`)
    return {
      ok: false,
      reason: isLedgerUnavailable(err) ? LEDGER_ERROR_REASON : LEDGER_FAULT_REASON,
    }
  }
}

/** The wait of a run-batch job, which has no machine, across its picks (its board file is the admission board's own). */
export const jobWaitOf = job => (job.wait ??= newJobWait(job.kind, false, 'first'))

/**
 * Floor decision: `selectNode`'s capacity wait (CAPACITY_WAIT_REASONS) turned into a place on its best node. A
 * `local` best node the registry parks (`localDisabled`) is never floored onto: the job keeps its capacity wait.
 */
function floorDecision(decision, nodes, localDisabled) {
  const node = nodes.find(n => n.name === decision.bestNode)
  if (!node || (node.local && localDisabled)) return decision
  return { ...placeOnBestNode(decision, node, decision.bestHeadroom), floor: true }
}

/** Decision forced onto one node (REMOTE_FALLBACK_LOCAL / lost-lease re-record). */
function forcedDecision(node) {
  return {
    action: 'place',
    node: node.name,
    local: !!node.local,
    ...(node.host ? { host: node.host } : {}),
    forced: true,
  }
}

/**
 * Create a ledger handle. Concurrent `runBatch` calls sharing one handle (kovo-dispatch --dag) also share
 * release wake-ups. deps: { env, store, path, stderr, now, localDisabled }. `localDisabled()`: whether the registry
 * parks `local` (run-batch's pool planner answers it); absent, the placer's offered nodes are authoritative.
 */
export function createInflightLedger(deps = {}) {
  const env = deps.env ?? process.env
  const now = deps.now ?? (() => Date.now())
  // This process writes the ledger, so its own `--test` execArgv counts even for a copied env
  // (`--test-isolation=none` batches set no NODE_TEST_CONTEXT; never touch the operator ledger).
  const ledger = deps.store
    ? { store: deps.store }
    : deps.path
      ? { path: deps.path, env }
      : leasesDisabled(env, process.execArgv)
        ? { store: createMemoryLeaseStore() }
        : { env }
  /** job -> { leaseId, node, pgid, tickMs, timer } for this handle's live leases. */
  const held = new Map()
  const waiters = new Set()

  const record = (job, { nodes = [], force }) => {
    const prof = resolveProfile(job.kind)
    const t = now()
    const res = transactPlacement({
      ...ledger,
      now: t,
      jobKind: job.kind,
      wait: jobWaitOf(job),
      select: ({ inflightByNode, lastPlacedAt, leases, gateDemand }) => {
        if (force) return forcedDecision(force)
        const view = withContainerReservations(nodes, leases, t)
        const d = selectNode(view, job.kind, inflightByNode, {
          lastPlacedAt,
          requiredCap: job.requiredCap,
          gateDemand,
          lightweight: !!job.lightweight,
          cpuFloor: !!job.cpuFloor, // a resumed session on its pinned node: never waits for CPU headroom alone
          priority: job.priority ?? 'normal', // a critical job takes the P0 preemption path
        })
        if (d.action === 'place' || !CAPACITY_WAIT_REASONS.includes(d.reason)) return d
        const eligible = new Set(nodes.map(n => n.name))
        if (leases.some(l => eligible.has(l.node))) return d
        return floorDecision(d, nodes, deps.localDisabled?.() === true)
      },
      lease: () => ({
        jobKind: job.kind,
        pid: process.pid,
        caller: `run-batch:${job.name}`,
        ttlMs: leaseTtlMs(job.kind),
        cores: prof.cores,
        ramGb: prof.ramGb,
        containers: prof.containers,
      }),
    })
    if (res.lease) track(job, res.lease)
    return res
  }

  const track = (job, lease) => {
    const prev = held.get(job)
    if (prev) clearInterval(prev.timer)
    const node = {
      name: lease.node,
      local: lease.local,
      ...(lease.host ? { host: lease.host } : {}),
    }
    const tickMs = Math.max(1000, Math.floor(lease.ttlMs / 3))
    const entry = { leaseId: lease.id, node, pgid: prev?.pgid ?? null, tickMs, timer: null }
    entry.timer = setInterval(() => heartbeat(job, entry), tickMs)
    entry.timer.unref?.()
    held.set(job, entry)
  }

  /**
   * Ledger write on a job's behalf (place / renew / re-record / bind / release) through guardedPoolWrite: a throw
   * (lock busy, IO) is logged and returned as a failed outcome. The heartbeat retries every ttl/3; an unreleased
   * lease lapses by TTL.
   */
  const ledgerOp = (what, job, fn) =>
    guardedPoolWrite(deps.stderr ?? process.stderr, 'POOL_LEASE', what, job.name, fn)

  const heartbeat = (job, entry) => {
    if (held.get(job) !== entry || entry.hung) return
    // Past its kind's hang ceiling with zero log growth: stop renewing (and never re-record) so the lease lapses.
    const hang = ledgerOp('hang-check', job, () => jobHangVerdict(job, now()))
    if (hang.ok && hang.value.hung) {
      entry.hung = true
      clearInterval(entry.timer)
      ;(deps.stderr ?? process.stderr).write(
        `[run-batch] POOL_LEASE hang-ceiling job=${job.name} kind=${job.kind} ${formatHang(hang.value)}; heartbeat stopped\n`,
      )
      return
    }
    const renewed = ledgerOp('renew', job, () =>
      renewPlacementLease(entry.leaseId, { ...ledger, now: now(), pgid: entry.pgid ?? undefined }),
    )
    if (!renewed.ok || renewed.value) return
    // Pruned under us (TTL lapsed while the event loop was blocked): re-record on the same node. A failed
    // re-record keeps this entry (and its timer), so the next tick retries it.
    ;(deps.stderr ?? process.stderr).write(
      `[run-batch] POOL_LEASE lost job=${job.name} node=${entry.node.name}; re-recording\n`,
    )
    if (!ledgerOp('re-record', job, () => record(job, { force: entry.node })).ok) return
    if (entry.pgid) bind(job, entry.pgid)
  }

  const bind = (job, pgid) => {
    const entry = held.get(job)
    if (!entry || entry.hung || !(Number.isInteger(pgid) && pgid > 1)) return
    // Set first: a failed bind is retried by the heartbeat, which always renews with entry.pgid.
    entry.pgid = pgid
    ledgerOp('bind', job, () => renewPlacementLease(entry.leaseId, { ...ledger, now: now(), pgid }))
  }

  return {
    /**
     * Select + lease one job in one transaction. `nodes`: the job's probed eligible nodes; `force`: a
     * registry node to lease unconditionally. Returns { decision, lease, activeLeases } (decision.floor marks the global progress-floor token).
     * A ledger write failure (lock busy, IO) is logged and comes back as a LEDGER_ERROR_REASON wait (re-probed on
     * the poll interval, nothing recorded), never a throw that would end every job of the batch as POOL-ERROR; a
     * permanent fault (an uncoded throw) is LEDGER_FAULT_REASON, which run-batch fails as this one job's refusal.
     */
    place(job, { nodes = [], force } = {}) {
      const placed = ledgerOp('place', job, () => record(job, { nodes, force }))
      if (placed.ok) return placed.value
      if (placed.reason === LEDGER_ERROR_REASON)
        journalWait({ jobKind: job.kind, wait: jobWaitOf(job), now: now(), env })
      return {
        decision: { action: 'wait', reason: placed.reason },
        lease: null,
        activeLeases: held.size,
      }
    },
    /** Bind the spawned job's detached process group to its lease (liveness beyond run-batch's PID). */
    bind,
    /** Release the job's lease (idempotent) and wake every batch waiting on this handle. */
    remove(job) {
      const entry = held.get(job)
      if (!entry) return
      held.delete(job)
      clearInterval(entry.timer)
      // A failed release (lock busy, IO) is retried on the heartbeat cadence until the ledger drops the lease (or
      // reports it already gone, e.g. lapsed by TTL), so a busy ledger never leaks the lease.
      const release = () =>
        ledgerOp('release', job, () =>
          releasePlacementLease(entry.leaseId, { ...ledger, now: now() }),
        ).ok
      if (!release()) {
        const retry = setInterval(() => void (release() && clearInterval(retry)), entry.tickMs)
        retry.unref?.()
      }
      for (const w of [...waiters]) w()
    },
    entries() {
      return [...held.keys()]
    },
    get size() {
      return held.size
    },
    onRelease(fn) {
      waiters.add(fn)
      return () => waiters.delete(fn)
    },
  }
}
