/**
 * Merge-gate pool placement for merge-batch.mjs and merge-stream.sh. The shell keeps its pinned
 * `pick --lease-pid "$$"` call and reads the parsed decision through `pick-fields`:
 *
 *   - Bounded placement wait: a transient capacity wait from `pool-scheduler.mjs pick --job merge-gate`
 *     (pool-headroom.mjs CAPACITY_WAIT_REASONS, the one list every pool caller shares), or a speculative gate's
 *     `priority_yield` to a landing's waiting Docker suite, re-polls every
 *     KOVO_MERGE_GATE_PLACE_POLL_SEC (default 15) until KOVO_MERGE_GATE_PLACE_WAIT_SEC (default 120);
 *     a non-transient wait (`no_eligible_node`, unparsable pick output) gives up at once. The caller
 *     then falls back to its local gate. A remote-only gate has no fallback (`fallback: 'none'`): every wait
 *     re-polls to the bound, which also paces its uncharged re-queues. One stderr line per wait decision.
 *   - One wait per gate: every pick of a placement carries the gate's wait (pool-critical-waiter.mts `JobWait`), so its
 *     first refusal reaches the pick that places it. merge-batch keeps it in its process; the shell passes `--wait-id`
 *     and the `waitSince` a refusal answered (the last `pick-fields` field), and ends a wait it gives up (`end-wait`).
 *   - Lease heartbeat: while a remote gate runs, renew its merge-gate placement lease every
 *     KOVO_MERGE_GATE_LEASE_RENEW_SEC (default 60). The lease TTL is 5 min but a remote merged-tree
 *     gate runs 10-20 min, so an unrenewed lease expires mid-gate and the node gets double-booked.
 *     A lease that is gone (expired / pruned / released) is logged once and the heartbeat stops; the
 *     gate itself is never failed by the heartbeat.
 *
 *   - Configured gate capacity (`gate-capacity` subcommand, re-exported from ./pool-gate-capacity.mts): the gate
 *     nodes / solo slots / cores the pool holds when idle, so merge-train batch sizing never shrinks with momentary
 *     CPU saturation. Prints one JSON line.
 *
 * These are tunables, not pipeline feature flags. Dependencies: ./pool-leases.mjs, ./pool-headroom.mjs,
 * ./pool-gate-capacity.mts.
 */
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { CAPACITY_WAIT_REASONS } from './pool-headroom.mjs'
import { renewPlacementLease } from './pool-leases.mjs'
import { probeConfiguredGatePoolCapacity } from './pool-gate-capacity.mts'
import { PRIORITY_YIELD_REASON } from './pool-scheduler-priority.mts'

export {
  computeConfiguredGatePoolCapacity,
  probeConfiguredGatePoolCapacity,
} from './pool-gate-capacity.mts'

const LEASE_ID_RE = /^[\w.-]{1,80}$/
const HOST_RE = /^[^\s\x1f]{1,255}$/
const REASON_RE = /^[\w.:-]{1,64}$/
const NODE_RE = /^[\w.-]{1,64}$/

const field = (value, pattern) => (typeof value === 'string' && pattern.test(value) ? value : '')
/** Per-node coordinator-reserve scores `{ node, free, reserve }` (malformed entries dropped). */
const scoresOf = raw =>
  Array.isArray(raw)
    ? raw
        .filter(s => s && typeof s === 'object' && field(s.node, NODE_RE))
        .filter(s => Number.isFinite(s.free) && Number.isFinite(s.reserve))
        .map(({ node, free, reserve }) => ({ node, free, reserve }))
    : []

/**
 * Pure: parse `pool-scheduler.mjs pick --json` stdout (last line) into
 * `{ action: 'place'|'wait', host, leaseId, node, reason, bestNode, bestHeadroom, scores }`. `host` is '' unless a
 * remote (headless) node was placed. `scores` are the pick's per-node coordinator-reserve scores (the gate log
 * GATE_PLACEMENT header; [] when absent). `waitSince`: a refused pick's first refusal, when it carried a wait. Unparsable output is a non-transient wait (`unparsable_pick_output`).
 */
export function parsePickDecision(stdout) {
  const line =
    String(stdout ?? '')
      .trim()
      .split('\n')
      .pop() || ''
  let d = null
  try {
    d = JSON.parse(line)
  } catch (err) {
    d = { action: 'wait', reason: `unparsable_pick_output:${err?.name || 'Error'}` }
  }
  if (!d || typeof d !== 'object') d = { action: 'wait', reason: 'unparsable_pick_output' }
  const placed = d.action === 'place'
  return {
    action: placed ? 'place' : 'wait',
    host: placed && d.local === false ? field(d.host, HOST_RE) : '',
    leaseId: field(d.leaseId, LEASE_ID_RE),
    node: field(d.node, NODE_RE),
    reason: field(d.reason, REASON_RE),
    bestNode: field(d.bestNode, NODE_RE),
    bestHeadroom: Number.isFinite(d.bestHeadroom) ? d.bestHeadroom : null,
    scores: scoresOf(d.scores),
    ...(Number.isSafeInteger(d.waitSince) ? { waitSince: d.waitSince } : {}),
  }
}

/** Pure: is this pick decision a transient wait (capacity, or a yield to a critical waiter) worth re-polling? */
export const isTransientWait = d =>
  d?.action === 'wait' &&
  (CAPACITY_WAIT_REASONS.includes(d.reason) || d.reason === PRIORITY_YIELD_REASON)

/** Pure: placement tunables in seconds (missing / invalid values -> defaults; poll and renew >= 1). */
export function placementTunables(env = process.env) {
  const num = (v, dflt, min) => {
    const n = Number(v)
    return v !== undefined && v !== '' && Number.isFinite(n) && n >= min ? n : dflt
  }
  return {
    maxSec: num(env.KOVO_MERGE_GATE_PLACE_WAIT_SEC, 120, 0),
    pollSec: num(env.KOVO_MERGE_GATE_PLACE_POLL_SEC, 15, 1),
    renewSec: num(env.KOVO_MERGE_GATE_LEASE_RENEW_SEC, 60, 1),
  }
}

/** Pure: `<tag>: gate placement wait reason=<r> best=<node>:<pct> (<elapsed>s/<max>s)`. */
function bestPlacement(d) {
  const pct = d.bestHeadroom == null ? '-' : `${Math.round(d.bestHeadroom * 100)}%`
  return `${d.bestNode || '-'}:${pct}`
}

export function formatPlacementWait(tag, d, elapsedSec, maxSec) {
  return `${tag}: gate placement wait reason=${d.reason || 'unknown'} best=${bestPlacement(d)} (${elapsedSec}s/${maxSec}s)`
}

/**
 * Bounded placement wait. `pickOnce()` (sync or async) returns a parsePickDecision() decision; transient
 * waits re-poll every `pollSec` while `elapsed + pollSec <= maxSec`. Resolves the final decision: a
 * placement, or the wait the caller falls back from (`fallback: 'none'`: it has nothing to fall back to, so any wait
 * re-polls). An aborted `dropped` signal ends the wait at once with the last decision. `sleep(ms)` / `now()` are
 * injectable for tests.
 */
export async function pickWithBoundedWait(pickOnce, opts = {}) {
  const t = placementTunables()
  const maxSec = opts.maxSec ?? t.maxSec
  const pollSec = opts.pollSec ?? t.pollSec
  const now = opts.now || Date.now
  const { dropped } = opts
  const wait = ms =>
    delay(ms, undefined, { signal: dropped ?? undefined }).catch(err => {
      if (!dropped?.aborted) throw err
    })
  const sleep = opts.sleep || wait
  const log = opts.log || (m => process.stderr.write(`${m}\n`))
  const tag = opts.tag || 'merge-gate'
  const canWait = opts.fallback === 'none' ? () => true : isTransientWait
  const t0 = now()
  for (;;) {
    const d = await pickOnce()
    if (d.action === 'place') return d
    const elapsed = Math.round((now() - t0) / 1000)
    const retry = canWait(d) && elapsed + pollSec <= maxSec
    const next = retry ? `re-polling in ${pollSec}s` : 'no remote placement'
    log(`${formatPlacementWait(tag, d, elapsed, maxSec)}; ${next}`)
    if (!retry) return d
    await sleep(pollSec * 1000)
    if (dropped?.aborted) return d
  }
}

/**
 * Renew `leaseId` every `intervalMs` (default: placementTunables().renewSec) while a remote gate runs.
 * Returns an idempotent stop(). `renew(id)` (default pool-leases renewPlacementLease) returning null means
 * the lease is gone: logged once, heartbeat stops. A renew error (lock / IO) is logged and retried next
 * tick. The timer is unref'd, so it never keeps the process alive.
 */
export function startLeaseHeartbeat(leaseId, opts = {}) {
  if (!leaseId) return () => {}
  const renew = opts.renew || renewPlacementLease
  const log = opts.log || (m => process.stderr.write(`${m}\n`))
  const tag = opts.tag || 'merge-gate'
  const intervalMs = opts.intervalMs || placementTunables().renewSec * 1000
  const timer = setInterval(() => {
    let lease = null
    try {
      lease = renew(leaseId)
    } catch (err) {
      const msg = String(err?.message ?? err)
        .split('\n')[0]
        .slice(0, 160)
      log(
        `${tag}: lease heartbeat renew failed lease=${leaseId} (${err?.name || 'Error'}: ${msg}); retrying`,
      )
      return
    }
    if (lease) return
    log(
      `${tag}: lease heartbeat stopped: lease ${leaseId} not_found (expired or pruned); gate continues`,
    )
    clearInterval(timer)
  }, intervalMs)
  timer.unref?.()
  return () => clearInterval(timer)
}

const USAGE =
  'usage: node scripts/lib/merge-gate-placement.mjs pick-fields < pick-output\n' +
  '       node scripts/lib/merge-gate-placement.mjs end-wait <wait id> <pid>\n' +
  '       node scripts/lib/merge-gate-placement.mjs gate-capacity\n'

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  const cmd = process.argv[2]
  if (cmd === 'pick-fields') {
    const d = parsePickDecision(readFileSync(0, 'utf8'))
    process.stdout.write(
      [
        ...[d.action, d.leaseId, d.host, d.reason || 'unknown', bestPlacement(d)],
        ...(d.waitSince === undefined ? [] : [d.waitSince]),
      ].join('\x1f'),
    )
  } else if (cmd === 'end-wait') {
    const { endJobWait, receivedJobWait } = await import('./pool-critical-waiter.mts')
    const [id, pid] = process.argv.slice(3)
    endJobWait(
      receivedJobWait({ id, since: null, job: 'merge-gate', pid: Number(pid), stands: true }),
    )
  } else if (cmd === 'gate-capacity') {
    process.stdout.write(`${JSON.stringify(await probeConfiguredGatePoolCapacity())}\n`)
  } else {
    process.stderr.write(USAGE)
    process.exitCode = 2
  }
}
