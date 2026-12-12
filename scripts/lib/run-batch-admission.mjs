/**
 * run-batch-admission: one pool admission attempt for run-batch's head-of-line pending job, plus the
 * operator-visible wait-streak status lines (extracted from scripts/run-batch.mjs).
 *
 *  - `admitPending(ledger, job, view)`: ONE pool-leases transaction through `ledger.place` (selectNode + the
 *    global POOL_FLOOR token). A `lightweight` job (a thin driver such as kovo-dispatch `--mode ops`: billed
 *    I/O-bound, no local CPU work of its own, and the diagnostic tool operators reach for exactly when the
 *    pool IS saturated) is never parked behind a transient capacity wait (`CAPACITY_WAIT_REASONS`): it is
 *    leased on that wait decision's best node via `ledger.place(job, { force })`, so its cost stays visible to
 *    every other placer. Capability refusals (`no_eligible_node`) still fail it like any other job.
 *  - `createWaitReporter`: a wait streak prints POOL_WAIT once, then POOL_REPROBE on re-probes 1, 2, 4, 8, ...
 *    (never silent, yet log volume grows only with log2 of the wait), and POOL_ADMIT the moment the waiting
 *    job starts. POOL_FLOOR / POOL_LIGHT lines say `admitted`: the job starts in the same tick.
 *  - Fleet priority lanes (FLEET-PRIORITY-LANES): a job's `priority` (critical|high|normal|low, or p0..p3; default
 *    normal) orders admission. `createAdmissionBoard` orders a batch's pending jobs by EFFECTIVE lane (one lane up
 *    per KOVO_PRIORITY_AGE_BOOST_SEC waited, default 20m, never above P0; FIFO within a lane) and keeps a shared
 *    waiting board: every capacity-blocked job posts `{ lane, since, eligible nodes }` there, and a job yields
 *    (`priority_yield`) every node a strictly more urgent waiter of ANOTHER batch is waiting on, so on a saturated
 *    pool freed capacity goes P0 > P1 > P2 > P3 across concurrent runs / rooms. The board lives beside the
 *    pool-leases ledger (one file per waiter under `<ledger dir>/pool-admission-waiters/`, written and removed only
 *    by its owner; dead-PID files are pruned by readers) and is process-local whenever the ledger is.
 */

import { randomBytes } from 'node:crypto'
import {
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { CAPACITY_WAIT_REASONS } from '../pool-scheduler.mjs'
import { leasesDisabled } from './pool-leases.mjs'
import { resolveKovoStateDir } from './kovo-state-dir.mts'
import {
  TICKET_PRIORITIES,
  effectiveRank,
  normalizeTicketPriority,
  priorityAgeBoostMs,
} from './merge-train-priority.mts'

/** A job yielding every eligible node to a more urgent waiter of another batch (never a terminal refusal). */
export const PRIORITY_YIELD_REASON = 'priority_yield'
/** Decision reasons that park a job (re-probed) instead of failing it. */
export const ADMISSION_WAIT_REASONS = Object.freeze([
  ...CAPACITY_WAIT_REASONS,
  PRIORITY_YIELD_REASON,
])
const WAITERS_DIR = 'pool-admission-waiters'

/** run-batch job `priority` field: absent -> `{}`; a lane or p0..p3 alias -> `{ priority: <lane> }`; else throws. */
export function jobPriorityField(job, UsageError) {
  if (job.priority === undefined) return {}
  const priority = normalizeTicketPriority(job.priority)
  if (TICKET_PRIORITIES.includes(priority)) return { priority }
  throw new UsageError(
    `job "${job.name}" has an invalid priority ${JSON.stringify(job.priority)} (${TICKET_PRIORITIES.join('|')}|p0..p3)`,
  )
}

const laneOf = job => job.priority ?? 'normal'

/** Stable sort of `jobs` by effective lane (age-boosted from `pendingSince`); FIFO within a lane. */
export function orderByPriority(jobs, { nowMs, boostMs }) {
  const rankOf = j => effectiveRank(laneOf(j), nowMs - (j.pendingSince ?? nowMs), boostMs)
  return jobs
    .map((job, i) => ({ job, i, r: rankOf(job) }))
    .sort((a, b) => a.r - b.r || a.i - b.i)
    .map(x => x.job)
}

/** `process.kill(pid, 0)` succeeds or reports EPERM (alive, owned by someone else). */
function pidAlive(pid) {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return err?.code !== 'ESRCH'
  }
}

/** Process-local waiting board shared by every batch of this process whose ledger is process-local too. */
const MEMORY_WAITERS = new Map()

function memoryWaiters() {
  return {
    put: (key, entry) => MEMORY_WAITERS.set(key, entry),
    drop: key => MEMORY_WAITERS.delete(key),
    list: () => [...MEMORY_WAITERS.values()],
  }
}

function fileWaiters(dir, stderr) {
  const pathOf = key => join(dir, `${key}.json`)
  const unlinkQuiet = path => {
    try {
      unlinkSync(path)
    } catch (err) {
      if (err?.code !== 'ENOENT') throw err
    }
  }
  return {
    put(key, entry) {
      mkdirSync(dir, { recursive: true, mode: 0o700 })
      const tmp = `${pathOf(key)}.${process.pid}.tmp`
      writeFileSync(tmp, JSON.stringify(entry), { mode: 0o600 })
      renameSync(tmp, pathOf(key)) // readers never see a torn entry
    },
    drop: key => unlinkQuiet(pathOf(key)),
    list() {
      let names
      try {
        names = readdirSync(dir)
      } catch (err) {
        if (err?.code === 'ENOENT') return []
        throw err
      }
      const out = []
      for (const name of names.filter(n => n.endsWith('.json'))) {
        let entry
        try {
          entry = JSON.parse(readFileSync(join(dir, name), 'utf8'))
        } catch (err) {
          if (err?.code === 'ENOENT') continue // its owner admitted / finished meanwhile
          stderr.write(
            `[run-batch] POOL_PRIORITY ignoring unreadable waiter ${name} (${err?.message ?? err})\n`,
          )
          continue
        }
        if (Number.isInteger(entry?.pid) && !pidAlive(entry.pid)) unlinkQuiet(join(dir, name))
        else out.push(entry)
      }
      return out
    },
  }
}

/** Waiting-board location: beside the pool-leases ledger; `null` (process-local) when the ledger is too. */
export function admissionBoardDir(env = process.env) {
  if (leasesDisabled(env, process.execArgv)) return null
  const root = env.KOVO_POOL_LEASES_PATH
    ? dirname(env.KOVO_POOL_LEASES_PATH)
    : resolveKovoStateDir(env)
  return join(root, WAITERS_DIR)
}

/**
 * One batch's handle on the waiting board. deps: { env, now, stderr, dir (null = process-local; default
 * admissionBoardDir(env)), boostMs (default priorityAgeBoostMs(env)) }.
 */
export function createAdmissionBoard(deps = {}) {
  const env = deps.env ?? process.env
  const now = deps.now ?? Date.now
  const stderr = deps.stderr ?? process.stderr
  const boostMs = deps.boostMs ?? priorityAgeBoostMs(env)
  const dir = deps.dir === undefined ? admissionBoardDir(env) : deps.dir
  const store = dir === null ? memoryWaiters() : fileWaiters(dir, stderr)
  const owner = `${process.pid}.${randomBytes(4).toString('hex')}`
  const mine = new Set()
  const keyOf = job => `${owner}.${job.name}`
  const rankOf = (lane, since) => effectiveRank(lane, now() - since, boostMs)
  return {
    owner,
    boostMs,
    /** `jobs` ordered by effective lane (FIFO within a lane). */
    order: jobs => orderByPriority(jobs, { nowMs: now(), boostMs }),
    /** Nodes of `view` a strictly more urgent waiter of another batch waits on (`by`: that waiter), or null. */
    contested(job, view) {
      const mineRank = rankOf(laneOf(job), job.pendingSince ?? now())
      const names = new Set(view.map(n => n.name))
      const nodes = new Set()
      let by = null
      for (const e of store.list()) {
        if (e.owner === owner || !TICKET_PRIORITIES.includes(e.priority)) continue
        const r = rankOf(e.priority, e.since)
        if (r >= mineRank) continue
        const hit = (e.nodes ?? []).filter(n => names.has(n))
        for (const n of hit) nodes.add(n)
        if (hit.length && (!by || r < by.rank)) by = { ...e, rank: r }
      }
      return by ? { nodes, by } : null
    },
    /** Post / refresh `job` as waiting on `nodes` (its eligible view). */
    wait(job, nodes) {
      const entry = {
        owner,
        pid: process.pid,
        job: job.name,
        priority: laneOf(job),
        since: job.pendingSince ?? now(),
        nodes: nodes.map(n => n.name),
      }
      store.put(keyOf(job), entry)
      mine.add(keyOf(job))
    },
    /** `job` was admitted (or finished): take it off the board. */
    drop(job) {
      if (mine.delete(keyOf(job))) store.drop(keyOf(job))
    },
    /** Batch end: remove every waiter this handle posted. */
    close() {
      for (const key of mine) store.drop(key)
      mine.clear()
    },
  }
}

const pct = ratio => `${Math.round((Number(ratio) || 0) * 100)}%`
const isPowerOfTwo = n => n > 0 && (n & (n - 1)) === 0

/**
 * Select + lease `job` over its probed eligible nodes `view`, minus the nodes a more urgent waiter of another
 * batch holds on `board` (every node contested -> a `priority_yield` wait; lightweight jobs never yield). Returns
 * `ledger.place`'s `{ decision, lease, activeLeases }`; a lightweight job's bypassed capacity wait comes back as a
 * forced place carrying `lightweight: true` and the wait's `bestHeadroom` / `waitReason`. A capacity / priority wait
 * posts the job on `board`; a placement takes it off.
 */
export function admitPending(ledger, job, view, board) {
  const yieldTo = job.lightweight ? null : board.contested(job, view)
  const open = yieldTo ? view.filter(n => !yieldTo.nodes.has(n.name)) : view
  if (yieldTo && open.length === 0) {
    board.wait(job, view)
    const behind = `${yieldTo.by.job}:${yieldTo.by.priority}`
    return {
      decision: { action: 'wait', reason: PRIORITY_YIELD_REASON, behind },
      lease: null,
      activeLeases: ledger.size,
    }
  }
  const res = placeOn(ledger, job, open)
  if (res.decision.action === 'place') board.drop(job)
  else if (CAPACITY_WAIT_REASONS.includes(res.decision.reason)) board.wait(job, view)
  return res
}

function placeOn(ledger, job, view) {
  const res = ledger.place(job, { nodes: view })
  const d = res.decision
  if (!job.lightweight || d.action === 'place' || !CAPACITY_WAIT_REASONS.includes(d.reason))
    return res
  const force = view.find(n => n.name === d.bestNode)
  if (!force) return res
  const forced = ledger.place(job, { nodes: view, force })
  const decision = {
    ...forced.decision,
    lightweight: true,
    bestHeadroom: d.bestHeadroom,
    waitReason: d.reason,
  }
  return { ...forced, decision }
}

/** Batch-level wait streak reporter (the head-of-line pending job blocks the batch). deps: { stderr, now }. */
export function createWaitReporter({ stderr, now = Date.now }) {
  let streak = null
  const line = s => stderr.write(`[run-batch] ${s}\n`)
  return {
    get waiting() {
      return streak !== null
    },
    /** One capacity-wait outcome for `job` (the first opens the streak; later ones are re-probes). */
    wait(job, decision, { activeLeases, pending, pollMs }) {
      const best =
        (decision.bestNode ? ` best=${decision.bestNode}:${pct(decision.bestHeadroom)}` : '') +
        (decision.behind ? ` behind=${decision.behind}` : '')
      if (!streak) {
        streak = { since: now(), probes: 0 }
        line(
          `POOL_WAIT reason=${decision.reason}${best} running=${activeLeases} pending=${pending} retry=${pollMs / 1000}s`,
        )
        return
      }
      streak.probes++
      if (!isPowerOfTwo(streak.probes)) return
      const waited = Math.round((now() - streak.since) / 1000)
      line(
        `POOL_REPROBE job=${job.name} probes=${streak.probes} waited=${waited}s reason=${decision.reason}${best} running=${activeLeases}`,
      )
    },
    /** `job` was placed on `decision.node` (it starts now): explain floor / lightweight admission, close the streak. */
    admit(job, decision) {
      const at = `job=${job.name} node=${decision.node}`
      if (decision.lightweight) {
        const why = `lightweight job: ${decision.waitReason} wait bypassed; lease recorded`
        line(`POOL_LIGHT ${at} headroom=${pct(decision.bestHeadroom)} admitted (${why})`)
      } else if (decision.floor) {
        line(
          `POOL_FLOOR ${at} headroom=${pct(decision.bestHeadroom)} admitted (pool saturated; no live lease on eligible nodes)`,
        )
      }
      if (!streak) return
      const waited = Math.round((now() - streak.since) / 1000)
      const headroom = decision.effectiveFreeRatio ?? decision.bestHeadroom
      line(`POOL_ADMIT ${at} headroom=${pct(headroom)} waited=${waited}s probes=${streak.probes}`)
      streak = null
    },
  }
}
