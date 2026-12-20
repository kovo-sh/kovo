/**
 * kovo-dispatch dependency-DAG runner (`--dag <dag.json>`) + hot-resume merge repair (`--auto-repair <N>`).
 *
 * DAG: a JSON array of `--batch` jobs plus `id?` (default: stream), `dependsOn?: string[]`, `leaseWait?: string[]`
 * (alias `softDependsOn`, kovo-dispatch-dag-order.mts), `hold?` /
 * `autoMerge?` (per-job override of the auto-merge default; kovo-dispatch-auto-merge.mts) and `cmd?` (a local post-dependency shell command instead of a
 * worker). Validated up front (missing reference / cycle fail fast). `runDag()` launches every ready
 * node the moment its upstreams succeed (no wave barriers); a failure skips only its transitive
 * dependents (`skipped-upstream-failed`) while independent branches finish, unless the failed node's branch already
 * landed on the mainline (DAG_UPSTREAM_LANDED, kovo-dispatch-dag-landed.mts): its code is there, dependents run.
 * `leaseWait` is a pure file-lease mutex: the node starts once every listed upstream TERMINATED (ok, failed or
 * skipped) and is never skipped for their failure.
 *
 * Prerequisites: a job may declare `requires` (file / export / member rules, dispatch-requires-preflight.mts), checked
 * against the node's resolved `baseSha` right before launch: a missing one fails the node (PREFLIGHT_MISSING_PREREQ).
 *
 * Leases: a job may declare `lease: string[]` (repo-relative file globs), a SOFT HINT (kovo-dispatch-optimistic-lease.mts):
 * concurrent overlapping leases launch at once (SOFT_LEASE_OVERLAP_HINT) unless a side sets `"exclusive": true`, which
 * chains the pair by a `leaseWait` edge and takes a per-node cross-process claim released when the node terminates.
 * After a green implement node, `auditNodeLease` fails the node (dependents skipped) only for a kernel-boundary or
 * train-owned generated file; other out-of-hint files log SOFT_LEASE_WIDENED. Files a landing gate of the run
 * admitted are judged by that verdict: an admitted, landed node never becomes a failed row.
 *
 * Red main: a node whose worker exited 0 but whose merge hit `blocked-red-main` waits (bounded by
 * `--red-lock-wait-sec`, `DAG_WAIT_RED_MAIN`) for `main-red.lock` to clear, then re-merges, instead of
 * failing and skipping every dependent. `cmd` nodes honor `--timeout-sec`; SIGINT/SIGTERM aborts the DAG
 * (running cmds killed, unstarted nodes `skipped-aborted`).
 *
 * Auto-repair: a mechanical merge bounce (see `classifyMergeFailure`) rebases `agents/<stream>` onto
 * `main`, then either re-merges (clean rebase of a conflict / moved base) or re-dispatches a focused
 * repair worker on the same local worktree, up to N attempts. Red main and R3-05 kernel-review blocks
 * are never repaired. A BLOCKED_OPUS_REVIEW bounce is re-dispatched at most ONCE per row, and only with
 * structured P0 `opusFindings` attached (else AUTO_REPAIR_STOP). An unclassified (`unknown`) bounce gets at most ONE
 * bounded Opus round when its gate log names 1..2 failing test files (kovo-dispatch-gate-repair.mts), else
 * AUTO_REPAIR_STOP reason=<classifier reason>.
 *
 * Early failure: a failed node with dependents / after-branch waiters emits DAG_NODE_FAIL_EARLY the moment it fails and
 * gets ONE bounded salvage landing for a soft / transient bounce (dag-runner.mts), before unrelated siblings finish.
 *
 * Timeout auto-resume: an implement node that timed out (124) after keeping >= 1 worker commit gets ONE
 * verify-and-finish continuation pass (kovo-dispatch-timeout-rescue.mjs); opt out per node: `"autoResumeTimeout": false`.
 */

import { spawn as nodeSpawn, spawnSync as nodeSpawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { join } from 'node:path'
import { signalDrainerWake } from './drainer-wake.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { targetBranchProblem } from './kovo-dispatch-helpers.mjs'
import {
  DAG_TARGET_KEYS,
  dagNodeTargetProblem,
  effectiveNodeTarget,
  hasOwnNodeTarget,
  parseDagNodeTarget,
} from './kovo-dispatch-dag-targets.mts'
import { STREAM_BRANCH_PREFIX } from './merge-train-stream-key.mts'
import {
  ABORT_EXIT_CODE,
  BLOCKED_RED_MAIN,
  KovoDispatchUsageError,
  MERGE_FAILED,
  MERGE_LOCK_POLL_MS,
  MERGE_LOCK_TIMEOUT_MS,
  classifyMergeResult,
  defaultGit,
  extractMergeErrorSummary,
  finalExitCode,
  formatSummary,
  mergeFailureDetail,
  parseJobLog,
  mergeStreamOutcome,
  mergeStreamSpawnArgs,
  preEnqueueMerge,
  runPreGateOxfmtAll,
} from './kovo-dispatch-results.mjs'
import { withMergeLockReleased } from './kovo-dispatch-merge-lock.mjs'
import { classifyMergeRecord } from './merge-train-terminal-state.mts'
import { runRepairMerge, spawnCollect } from './kovo-dispatch-merge-spawn.mts'
import { FORMAT_REASON, KERNEL_REVIEW, formatGatePhaseTails } from './merge-gate-phases.mts'
import * as kernelFlake from './kernel-branch-flake-retry.mts'
import { TIMEOUT_EXIT_CODE } from '../run-batch.mjs'
import {
  MAX_OPUS_REVIEW_REPAIRS,
  OPUS_REVIEW_REASON,
  buildOpusReviewRepairPrompt,
} from './kovo-dispatch-velocity.mjs'
import { defaultSalvageGit, opusFindingsOf, p0Findings } from './kovo-dispatch-velocity.mjs'
import { leaseGlobsOverlap } from './kovo-dispatch-greening.mjs'
import {
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
  parseAfterBranches,
  withNodeExclusiveGate,
} from './kovo-dispatch-lease-queue.mts'
import { EXCLUSIVE_KEY, parseExclusive } from './kovo-dispatch-optimistic-lease.mts'
import {
  auditNodeLease,
  branchTouchedFiles,
  DAG_LEASE_DEFAULT_TARGET,
  orderingEdges,
} from './kovo-dispatch-dag-lease.mjs'
import { SOFT_DEPENDS_ON_KEY, nodeReadiness, parseOrderEdges } from './kovo-dispatch-dag-order.mts'
import { branchLandedOnMainline, retryStreamLandedOnMainline } from './kovo-dispatch-dag-landed.mts'
import { defaultTargetRequeueDeps, requeueTargetHeadsSafely } from './kovo-dispatch-dag-requeue.mts'
import { onDagNodeFailed } from './dag-runner.mts'
import { runHostDeliverableGate } from './host-deliverable-gate.mts'
import { jobDoneHeavyRunner } from './job-done-offload.mts'
import { HANDOFF_OVERRIDE_DETAIL } from './gate-override.mts'
import { spawnGitRun } from './landed-on-main.mts'
import {
  BOUNDED_REPAIR_MODEL,
  repairNamedStaleDeletions,
  unclassifiedBounceRepair,
} from './kovo-dispatch-gate-repair.mts'
import { deriveBranchLease } from './merge-train-orphan-derived-lease.mts'
import {
  orderConcurrentLeases,
  landWithLeaseGate,
  landingOverrun,
  widenedNodeTicket,
} from './kovo-dispatch-dag-lease.mjs'
import { branchKernelScope } from './kovo-dispatch-kernel-guard.mjs'
import {
  MAX_UNRELATED_FLAKE_REMERGES,
  UNRELATED_GATE_FLAKE,
  branchFilesFrom,
  remergeUnrelatedFlake,
} from './kovo-dispatch-unrelated-flake.mts'
import { isLocalCliModel } from './dispatch-agy.mts'
import * as escalate from './kovo-dispatch-repair-brief.mts'
import { resolveDagNodeAutoMerge } from './kovo-dispatch-auto-merge.mts'
import { preflightIndexLock } from './kovo-dispatch-stale-index-lock.mts'
import { preEnqueueWarmBuildInfo } from './pre-enqueue-check.mts'
import { sharedMainHealth } from './main-health-verdict.mts'
import {
  deferAutoRepairOnRedMain,
  recordHostDepsMissing,
  redMainHold,
  wholeTreePreEnqueueReason,
} from './kovo-dispatch-red-main.mts'
import { recheckDeferredBranch } from './kovo-dispatch-red-main-recheck.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'
import {
  REPAIR_BASE_REF,
  autoRepairBrief,
  buildRepairPrompt,
} from './kovo-dispatch-repair-brief.mts'
import { REPAIR_OWNED_DETAIL, awaitRepairOwnedLanding } from './kovo-dispatch-repair-claim.mts'
import { OPS_MODE } from './dispatch-ops-mode.mjs'
import { parseLeaseOrigin } from './merge-train-lease-source.mts'
import {
  parseRequires,
  requiresRefusalResult,
  withRequiresPreflight,
} from './dispatch-requires-preflight.mts'
import {
  AUTO_RESUME_TIMEOUT_KEY,
  runWithTimeoutAutoResume,
} from './kovo-dispatch-timeout-rescue.mjs'
import {
  LABEL_KEYS,
  labelLogFields,
  normalizeLabels,
  waveTitleLogField,
} from './dispatch-title-why.mjs'
export {
  DAG_LEASE_LEDGER_FILES,
  orderConcurrentLeases,
  orderingAncestors,
  orderingEdges,
  auditLeaseFiles,
  auditNodeLease,
  branchTouchedFiles,
} from './kovo-dispatch-dag-lease.mjs'

export const DAG_SKIPPED = 'skipped-upstream-failed'
export const DAG_ABORTED = 'skipped-aborted'
/** A node whose job settled `handoff_override` (gate-override.mts): exit 0, preserved for review, never landed. */
const DAG_HANDOFF_OVERRIDE = 'handoff_override'
/** runAutoRepair deferred on a red main: no attempt started; the node waits for green, never fails its dependents. */
const REPAIR_DEFERRED_RED_MAIN = 'repair-deferred-red-main'
/** Row details whose node waits (bounded) for main-red.lock to clear and re-merges instead of failing. */
const RED_MAIN_WAIT_DETAILS = new Set([BLOCKED_RED_MAIN, REPAIR_DEFERRED_RED_MAIN])
/** A deferred row whose post-green pre-enqueue recheck produced no verdict: never enqueued (fail closed). */
const RED_MAIN_RECHECK_UNSETTLED = 'red-main-recheck-unsettled'
/** Default bound on how long a DAG node waits for `main-red.lock` to clear before re-merging. */
export const DEFAULT_RED_LOCK_WAIT_SEC = 900
export const MAX_RED_LOCK_WAIT_SEC = 24 * 3600
export const RED_LOCK_POLL_MS = 15_000
/** Period of the live-DAG re-check for a landed retry of a failed `dependsOn` upstream (one local `git log` each). */
const DAG_RETRY_POLL_MS = 30_000
const CMD_KILL_GRACE_MS = 3000
export const DEFAULT_AUTO_REPAIR = 2
export const MAX_AUTO_REPAIR = 10
export { REPAIR_BASE_REF, buildRepairPrompt }
const DAG_KEYS = new Set([
  'id',
  'dependsOn',
  'leaseWait',
  SOFT_DEPENDS_ON_KEY,
  'autoMerge',
  'hold',
  'cmd',
  'lease',
  'allowLedgers',
  'leaseOrigin',
  'requires',
])
DAG_KEYS.add(AUTO_RESUME_TIMEOUT_KEY).add('afterBranches').add(EXCLUSIVE_KEY)
for (const k of DAG_TARGET_KEYS) DAG_KEYS.add(k) // per-node integration branch (kovo-dispatch-dag-targets.mts)
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/
/** Reasons a clean rebase alone resolves (re-merge without a worker). */
const REBASE_ONLY = new Set(['conflict', 'base-moved'])
/** classifyMergeFailure's verdict for a bounce no mechanical signal names (gate-repair classifier decides). */
const UNCLASSIFIED_BOUNCE = 'unknown'
/** Pre-enqueue STALE_REVERT bounce: a named-deletion one gets a $0 `Revert-of:` commit (repairNamedStaleDeletions). */
const STALE_REVERT_REASON = 'stale-revert'
const NAMED_DELETION_REPAIR_UNWIRED = () => ({
  kind: 'stop',
  detail: 'named-deletion repair not wired',
})

const LEASE_BAD_RE = /[[\]!\\]|^\/|(^|\/)\.\.(\/|$)/

/** Validate a job `lease` (repo-relative globs, see kovo-dispatch-greening.mjs) -> trimmed unique globs. */
export function parseLease(lease, where, UsageError = Error) {
  const bad = g => typeof g !== 'string' || !g.trim() || LEASE_BAD_RE.test(g.trim())
  if (!Array.isArray(lease) || lease.length === 0 || lease.some(bad)) {
    throw new UsageError(
      `${where}: lease must be a non-empty array of repo-relative globs (no [], !, .., /x)`,
    )
  }
  for (const g of lease) {
    try {
      leaseGlobsOverlap(g, g) // compiles every brace alternative
    } catch (err) {
      throw new UsageError(`${where}: ${err.message}`)
    }
  }
  return [...new Set(lease.map(g => g.trim()))]
}

export function parseDagEntry(raw, where, { baseDir, normalizeJob, UsageError }) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw))
    throw new UsageError(`${where} must be an object`)
  const jobFields = Object.fromEntries(Object.entries(raw).filter(([k]) => !DAG_KEYS.has(k)))
  const { dependsOn, leaseWait } = parseOrderEdges(raw, where, UsageError) // softDependsOn -> leaseWait
  const edges = { dependsOn, ...(leaseWait.length ? { leaseWait } : {}) }
  if (raw.afterBranches !== undefined)
    // external-branch queue edge (kovo-dispatch-lease-queue.mts)
    edges.afterBranches = parseAfterBranches(
      raw.afterBranches,
      `${where} afterBranches`,
      UsageError,
    )
  const autoMerge = resolveDagNodeAutoMerge(raw, where, UsageError)
  for (const k of ['allowLedgers', AUTO_RESUME_TIMEOUT_KEY])
    if (raw[k] !== undefined && typeof raw[k] !== 'boolean')
      throw new UsageError(`${where}: ${k} must be a boolean`)
  if (raw.cmd !== undefined) {
    parseDagNodeTarget(raw, where, { UsageError, targetBranchProblem, isCmd: true, mode: null })
    parseExclusive(raw, { where, isCmd: true, lease: undefined }, UsageError)
    if (typeof raw.cmd !== 'string' || !raw.cmd.trim())
      throw new UsageError(`${where}: cmd must be a non-empty string`)
    if (typeof raw.id !== 'string' || !ID_RE.test(raw.id)) {
      throw new UsageError(`${where}: a cmd job needs an id ([A-Za-z0-9._-], max 64)`)
    }
    if (
      Object.keys(jobFields).some(k => !LABEL_KEYS.includes(k)) ||
      autoMerge !== undefined ||
      raw.lease !== undefined ||
      raw.allowLedgers !== undefined ||
      raw.leaseOrigin !== undefined ||
      raw.requires !== undefined ||
      raw[AUTO_RESUME_TIMEOUT_KEY] !== undefined
    ) {
      throw new UsageError(
        `${where} (${raw.id}): a cmd job takes only id, dependsOn, cmd, title and why (and leaseWait, afterBranches)`,
      )
    }
    const labels = normalizeLabels(raw, `${where} (${raw.id})`, UsageError)
    return { id: raw.id, kind: 'cmd', cmd: raw.cmd, ...edges, ...labels }
  }
  const job = normalizeJob(jobFields, { baseDir, where })
  const id = raw.id ?? job.stream
  if (typeof id !== 'string' || !ID_RE.test(id))
    throw new UsageError(`${where}: invalid id ${JSON.stringify(id)}`)
  if (job.mode === OPS_MODE && raw.autoMerge)
    throw new UsageError(
      `${where} (${id}): autoMerge does not apply to mode ops (no commits, never merges)`,
    )
  const lease =
    raw.lease === undefined ? undefined : parseLease(raw.lease, `${where} (${id})`, UsageError)
  if (raw.leaseOrigin !== undefined && !lease)
    throw new UsageError(`${where} (${id}): leaseOrigin needs a lease`)
  // Who the lease belongs to (merge-train-lease-source.mts): absent = owner; an orphan repair's scope = derived.
  const leaseOrigin = lease
    ? parseLeaseOrigin(raw.leaseOrigin, `${where} (${id})`, UsageError)
    : null
  const targetDeps = { UsageError, targetBranchProblem, isCmd: false, mode: job.mode }
  const requires =
    raw.requires === undefined ? null : parseRequires(raw.requires, `${where} (${id})`, UsageError)
  return {
    id,
    kind: 'job',
    job,
    autoMerge,
    ...edges,
    ...parseDagNodeTarget(raw, `${where} (${id})`, targetDeps),
    ...(lease ? { lease, leaseOrigin } : {}),
    ...parseExclusive(raw, { where: `${where} (${id})`, isCmd: false, lease }, UsageError),
    ...(raw.allowLedgers === false ? { allowLedgers: false } : {}),
    ...(requires ? { requires } : {}),
    ...(raw[AUTO_RESUME_TIMEOUT_KEY] === false ? { [AUTO_RESUME_TIMEOUT_KEY]: false } : {}),
  }
}

/** Fail fast on a missing `dependsOn` / `leaseWait` reference or a cycle over both (reported as `a -> b -> a`). */
export function validateDag(nodes, UsageError = Error) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  for (const n of nodes) {
    for (const [k, ids] of [
      ['dependsOn', n.dependsOn],
      ['leaseWait', n.leaseWait ?? []],
    ]) {
      for (const d of ids) {
        if (!byId.has(d))
          throw new UsageError(`--dag: job ${n.id} ${k} unknown job ${JSON.stringify(d)}`)
        if (d === n.id) throw new UsageError(`--dag: job ${n.id} depends on itself`)
      }
    }
  }
  const color = new Map()
  const stack = []
  const visit = id => {
    color.set(id, 1)
    stack.push(id)
    for (const d of orderingEdges(byId.get(id))) {
      if (color.get(d) === 1) {
        const cycle = [...stack.slice(stack.indexOf(d)), d].join(' -> ')
        throw new UsageError(`--dag: dependency cycle ${cycle}`)
      }
      if (!color.has(d)) visit(d)
    }
    stack.pop()
    color.set(id, 2)
  }
  for (const n of nodes) if (!color.has(n.id)) visit(n.id)
  return nodes
}

/** Parse + validate a `--dag` manifest (already JSON-decoded). `normalizeJob` validates job fields. */
export function parseDagManifest(list, { baseDir, normalizeJob, UsageError = Error }) {
  if (!Array.isArray(list) || list.length === 0)
    throw new UsageError('--dag must be a non-empty JSON array of jobs')
  const nodes = list.map((raw, i) =>
    parseDagEntry(raw, `--dag[${i}]`, { baseDir, normalizeJob, UsageError }),
  )
  const ids = new Set()
  const streams = new Set()
  for (const n of nodes) {
    if (ids.has(n.id)) throw new UsageError(`--dag: duplicate id ${JSON.stringify(n.id)}`)
    ids.add(n.id)
    if (n.job && streams.has(n.job.stream)) {
      throw new UsageError(`--dag: duplicate stream ${JSON.stringify(n.job.stream)}`)
    }
    if (n.job) streams.add(n.job.stream)
  }
  return orderConcurrentLeases(validateDag(nodes, UsageError), UsageError)
}

/** Topological waves (display only; the runner never waits on a wave barrier). */
export function dagWaves(nodes) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const depth = new Map()
  const level = id => {
    if (!depth.has(id)) depth.set(id, 1 + Math.max(0, ...orderingEdges(byId.get(id)).map(level)))
    return depth.get(id)
  }
  const waves = []
  for (const n of nodes) (waves[level(n.id) - 1] ??= []).push(n.id)
  return waves
}

function describeNode(n, autoMerge) {
  const [first, ...more] = n.kind === 'cmd' ? n.cmd.split('\n') : []
  if (n.kind === 'cmd')
    return `${n.id} [cmd] ${first}${more.length ? ` (+${more.length} lines)` : ''}${labelLogFields(n)}`
  const merge = (n.autoMerge ?? autoMerge) && n.job.mode === 'implement' ? ' auto-merge' : ''
  const lease = n.lease ? ` lease=${n.lease.join(',')}` : ''
  const noResume = n[AUTO_RESUME_TIMEOUT_KEY] === false ? ' no-auto-resume-timeout' : ''
  const promote = n.promoteMain ? ' promote-main' : ''
  const target = n.targetBranch ? ` target=${n.targetBranch}` : ''
  return `${n.id} [${n.job.mode}/${n.job.model}${merge}${noResume}${promote}]${target}${lease}${labelLogFields(n.job)}`
}

/** ` <- a, b (lease-wait)` upstream suffix: `dependsOn` ids, then `leaseWait` ids tagged `(lease-wait)`. */
export function formatUpstreams(n) {
  const ups = [...n.dependsOn, ...(n.leaseWait ?? []).map(d => `${d} (lease-wait)`)]
  return ups.length ? ` <- ${ups.join(', ')}` : ''
}

/** `--dag --dry-run --json` edge table: every node's `dependsOn` (code prerequisite) and `leaseWait` (lease mutex). */
export const dagPlanEdges = nodes =>
  nodes.map(n => ({ id: n.id, kind: n.kind, dependsOn: n.dependsOn, leaseWait: n.leaseWait ?? [] }))

/** Human `--dag --dry-run` plan: one line per wave, then each job's dependencies. */
export function formatDagPlan(nodes, { autoMerge = false, waveTitle = '' } = {}) {
  const byId = new Map(nodes.map(n => [n.id, n]))
  const waves = dagWaves(nodes)
  const lines = [
    `[kovo-dispatch] DAG dry-run jobs=${nodes.length} waves=${waves.length} (eager launch; no wave barriers)` +
      waveTitleLogField(waveTitle),
  ]
  waves.forEach((ids, i) => {
    lines.push(`wave ${i + 1}: ${ids.join(', ')}`)
    for (const id of ids) {
      const n = byId.get(id)
      lines.push(`  ${describeNode(n, autoMerge)}${formatUpstreams(n)}`)
    }
  })
  return `${lines.join('\n')}\n`
}

/**
 * Eager DAG execution. `runNode(node)` resolves `{ exit, ... }` (exit 0 = success, i.e. merged when
 * auto-merge applies). A node starts once its `dependsOn` are ok and its `leaseWait` upstreams terminated; only
 * a failed `dependsOn` upstream skips it. Resolves `Map<id, { status: ok|failed|skipped-upstream-failed, exit, ... }>`.
 */
export function runDag(nodes, options) {
  const { runNode, say = () => {}, isAborted = () => false, live = null, env } = options
  const { retryLanded = () => null, retryPollMs = DAG_RETRY_POLL_MS } = options
  const results = new Map()
  const started = new Set()
  const skipLogged = new Set()
  let running = 0
  let retryTimer = null
  return new Promise(resolveAll => {
    const pump = () => {
      if (!isAborted()) reviveRetriedUpstreams(nodes, results, retryLanded, say)
      if (isAborted()) {
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          results.set(n.id, { status: DAG_ABORTED, exit: null, detail: 'aborted' })
          say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=aborted`)
        }
      }
      for (let changed = true; changed;) {
        changed = false
        for (const n of nodes) {
          if (started.has(n.id) || results.has(n.id)) continue
          const order = nodeReadiness(n, results)
          if (order.kind !== 'skip') continue
          const bad = order.upstream
          results.set(n.id, {
            status: DAG_SKIPPED,
            exit: null,
            detail: `upstream ${bad}`,
            upstream: bad,
          })
          if (!skipLogged.has(`${n.id}\0${bad}`))
            say(`[kovo-dispatch] DAG_SKIP id=${n.id} reason=upstream-failed upstream=${bad}`)
          skipLogged.add(`${n.id}\0${bad}`)
          changed = true
        }
      }
      for (const n of nodes) {
        if (started.has(n.id) || results.has(n.id)) continue
        if (nodeReadiness(n, results).kind !== 'ready') continue
        const leaseWait = n.leaseWait ?? [] // file-lease mutex: any terminal upstream status releases it
        started.add(n.id)
        running++
        const after = n.dependsOn.length ? ` after=${n.dependsOn.join(',')}` : ''
        const waited = leaseWait.length
          ? ` lease_wait=${leaseWait.map(d => `${d}:${results.get(d).status}`).join(',')}`
          : ''
        say(`[kovo-dispatch] DAG_START id=${n.id}${after}${waited}`)
        Promise.resolve()
          .then(() => runNode(n))
          .catch(err => ({
            exit: 1,
            detail: `error: ${String(err?.message ?? err).slice(0, 200)}`,
          }))
          .then(r => {
            running--
            const exit = Number.isInteger(r?.exit) ? r.exit : 1
            // handoff_override never landed: strict `dependsOn` dependents skip, `leaseWait` ones are released.
            const status =
              exit !== 0
                ? 'failed'
                : r?.detail === HANDOFF_OVERRIDE_DETAIL
                  ? DAG_HANDOFF_OVERRIDE
                  : 'ok'
            results.set(n.id, { ...r, exit, status })
            say(`[kovo-dispatch] DAG_DONE id=${n.id} exit=${exit}`)
            pump() // publishes the terminal state before the drainer re-reads it
            signalDrainerWake({ reason: `dag-node-done:${n.id}`, env })
          })
      }
      live?.sync() // --append inbox (kovo-dispatch-dag-inbox.mts): meta.json mirrors node states
      // While the DAG is alive, re-check skipped dependents periodically: a retry of their failed upstream may land.
      if (running > 0 && retryTimer === null && retryableUpstreams(results).size)
        retryTimer = setInterval(pump, retryPollMs)
      if (running > 0) return
      if (retryTimer !== null) clearInterval(retryTimer)
      retryTimer = null
      if (live?.settle()) return pump() // final inbox drain closes the last-millisecond append race
      for (const n of nodes) {
        if (!results.has(n.id))
          results.set(n.id, {
            status: isAborted() ? DAG_ABORTED : DAG_SKIPPED,
            exit: null,
            detail: isAborted() ? 'aborted' : 'unreachable',
          })
      }
      resolveAll(results)
    }
    live?.start({ nodes, started, results, pump, isAborted })
    pump()
  })
}

/** Failed upstreams that skipped >= 1 dependent and are not yet satisfied: the retry-landing re-check's targets. */
function retryableUpstreams(results) {
  const ids = new Set()
  for (const r of results.values()) {
    if (r.status !== DAG_SKIPPED || r.upstream === undefined) continue
    const up = results.get(r.upstream)
    if (up?.status === 'failed' && up.satisfiedByRetry === undefined) ids.add(r.upstream)
  }
  return ids
}

/**
 * Auto-unskip: a failed upstream whose stream (or a numbered retry `<stream>-r<N>`) landed on the mainline since the
 * DAG started satisfies its `dependsOn` edges (DAG_PREREQ_SATISFIED_BY_RETRY). Every upstream-skipped result is then
 * dropped so the pump re-derives readiness (transitive dependents unblock; still-blocked ones re-skip, logged once).
 */
function reviveRetriedUpstreams(nodes, results, retryLanded, say) {
  let revived = false
  for (const id of retryableUpstreams(results)) {
    const node = nodes.find(n => n.id === id)
    const branch = node ? retryLanded(node) : null
    if (!branch) continue
    results.set(id, { ...results.get(id), satisfiedByRetry: branch })
    say(`[kovo-dispatch] DAG_PREREQ_SATISFIED_BY_RETRY id=${id} branch=${branch}`)
    revived = true
  }
  if (!revived) return
  for (const [id, r] of [...results])
    if (r.status === DAG_SKIPPED && r.upstream !== undefined) results.delete(id)
}

export function formatDagSummary(nodes, results, exitCode) {
  const rows = nodes.map(n => ({ n, r: results.get(n.id) ?? { status: DAG_SKIPPED, exit: null } }))
  const count = s => rows.filter(x => x.r.status === s).length
  const lines = [
    `[kovo-dispatch] DAG_DONE exit=${exitCode} jobs=${nodes.length} ok=${count('ok')} ` +
      `handoff_override=${count(DAG_HANDOFF_OVERRIDE)} failed=${count('failed')} ` +
      `skipped=${count(DAG_SKIPPED) + count(DAG_ABORTED)}`,
    'ID | KIND | STATUS | EXIT | REPAIRED | DETAIL',
  ]
  for (const { n, r } of rows) {
    const detail = String(r.detail ?? '-').slice(0, 200)
    lines.push(
      `${n.id} | ${n.kind} | ${r.status} | ${r.exit ?? '-'} | ${r.repaired ?? 0} | ${detail}`,
    )
  }
  return `${lines.join('\n')}\n`
}

/** Rebase `branch` (checked out at `worktree`, re-created via wt-new.sh if missing) onto main. */
export function rebaseStreamOntoMain({
  repoRoot,
  branch,
  worktree,
  baseSha,
  env,
  git,
  say,
  spawnSync = nodeSpawnSync,
}) {
  if (!existsSync(worktree)) {
    const args = ['scripts/wt-new.sh', '--reuse', branch, worktree, baseSha]
    const r = spawnSync('bash', args, {
      cwd: repoRoot,
      env: ensureKovoTmpEnv(env),
      encoding: 'utf8',
    })
    if (r.status !== 0)
      return { ok: false, conflict: false, note: 'local worktree re-create failed' }
  }
  // head: the pre-repair tip, so an escalated attempt can cite the previous attempt's diff summary.
  const headOf = () => {
    const r = git(worktree, ['rev-parse', '--verify', '-q', 'HEAD'])
    return r.code === 0 ? String(r.stdout).trim() : null
  }
  // A stale index.lock (crashed git) fails the rebase; clear it only when provably dead, else stop loudly.
  const lock = preflightIndexLock({ worktree, git, say })
  if (!lock.ok) return { ok: false, conflict: false, note: `rebase not attempted: ${lock.reason}` }
  const rebased = git(worktree, ['rebase', REPAIR_BASE_REF])
  if (rebased.code === 0) {
    return { ok: true, conflict: false, note: `rebased onto ${REPAIR_BASE_REF}`, head: headOf() }
  }
  const unmerged = git(worktree, ['diff', '--name-only', '--diff-filter=U']).stdout
  git(worktree, ['rebase', '--abort'])
  const files = unmerged.split('\n').filter(Boolean).slice(0, 20)
  return files.length
    ? {
        head: headOf(),
        ok: false,
        conflict: true,
        note: `rebase onto ${REPAIR_BASE_REF} conflicts in: ${files.join(', ')}`,
      }
    : {
        ok: false,
        conflict: false,
        note: `rebase onto ${REPAIR_BASE_REF} failed; aborted: ${String(rebased.stderr ?? '').slice(0, 300)}`,
      }
}

/**
 * Hot-resume loop for one merge-failed implement row. Deps: `rebase(row)` -> rebase verdict,
 * `remerge(row, { flakeRetry })` / `redispatch(row, prompt, attempt)` -> `{ exit, detail, merge }`, `reformat(row)` ->
 * `runPreGateOxfmtAll` verdict, `deriveLease()` -> an unleased bounded round's `deriveBranchLease` verdict.
 * A formatting-only bounce (FORMAT_REASON) that rebases cleanly is fixed by
 * `reformat` and re-merged for $0 (AUTO_REPAIR_OXFMT); only an unfixable one falls through to a worker.
 * A pre-enqueue `stale-revert` bounce first tries `revertNamedDeletions()` once (kovo-dispatch-gate-repair.mts
 * `repairNamedStaleDeletions`): a `revert_of` verdict re-merges for $0; a `stop` falls through unchanged.
 * `mainRedLocked(current)` (the bounce about to be repaired) is re-read before every attempt: while main is red
 * (`'lock'` / `'probe'`, the trigger the deferral names; `true` = the lock) nothing starts and the row is returned
 * as REPAIR_DEFERRED_RED_MAIN (never merge-failed), so its DAG node waits for main to go green and re-merges instead
 * of failing every dependent. A host fault (`HOST_DEPS_REASON`: main alone fails the host-dependency preflight, so no
 * check on main ever ran) is never an LLM repair either: the loop stops (AUTO_REPAIR_STOP reason=host-deps) and the
 * row is returned still merge-failed. A main-alone probe `fault` is transient, never a verdict: it is re-probed at once
 * (main-health-verdict.mts never caches a fault); only a fault the re-probe repeats defers (`trigger=fault`, unknown =
 * red), and the deferred row's red-main wait keeps re-probing every poll. `mainRedLocked` may return a Promise.
 */
export async function runAutoRepair(
  row,
  {
    attempts,
    rebase,
    remerge,
    redispatch,
    reformat,
    kernelScope,
    branchFiles,
    deriveLease,
    mainRedLocked,
    kernelFlakeRetry = kernelFlake.KERNEL_FLAKE_RETRY_UNWIRED,
    revertNamedDeletions = NAMED_DELETION_REPAIR_UNWIRED,
    lease = null,
    say = () => {},
  },
) {
  const agentDocsOnly = escalate.agentDocsOnlyLease(lease) // Neon-authored: never escalates off Gemini
  let current = row
  let repaired = 0
  let flakeRemerges = 0 // $0 unrelated-flake re-merges (<= MAX_UNRELATED_FLAKE_REMERGES)
  let kernelFlakeRetried = false // kernel-branch-flake-retry.mts: one same-head re-enqueue per row
  let revertOfTried = false // one $0 named-deletion Revert-of commit per row
  let opusRepairs = 0
  let boundedRounds = 0 // kovo-dispatch-gate-repair.mts rounds spent on unclassified (`unknown`) bounces
  // Repeated identical bounce -> next attempt one tier up (kovo-dispatch-repair-escalation.mts).
  let tier = { model: row.model ?? null, effort: row.effort ?? null }
  let escalation = null
  let fingerprint = escalate.repairFailureFingerprint(row)
  for (let k = 1; k <= attempts; k++) {
    let hold = await mainRedLocked(current)
    if (hold === 'fault') {
      say(
        `[kovo-dispatch] AUTO_REPAIR_MAIN_PROBE_FAULT job=${row.stream} attempt=${k} ` +
          '(a transient probe fault is never a verdict: re-probing main alone)',
      )
      hold = await mainRedLocked(current)
    }
    if (hold === HOST_DEPS_REASON) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${HOST_DEPS_REASON} ` +
          '(a host fault: install the host dependencies; never an LLM repair)',
      )
      break
    }
    if (deferAutoRepairOnRedMain(row.stream, k, () => hold, say))
      return { ...current, detail: REPAIR_DEFERRED_RED_MAIN, repaired }
    const text = current.merge?.summary || current.merge?.line || ''
    const verdict = classifyMergeResult(current.merge, kernelScope, branchFiles)
    if (verdict.reason === UNRELATED_GATE_FLAKE) {
      const again = flakeRemerges >= MAX_UNRELATED_FLAKE_REMERGES
      const next = await remergeUnrelatedFlake(row, verdict, { again, remerge, say })
      flakeRemerges += 1
      current = { ...current, ...next, opusFindings: opusFindingsOf(next) }
      if (!next || current.exit === 0 || current.detail !== 'merge-failed') break
      k -= 1 // the $0 re-merge spends no repair attempt; flakeRemerges bounds it
      continue
    }
    if (current.merge?.preEnqueueReason === STALE_REVERT_REASON && !revertOfTried) {
      revertOfTried = true
      const fix = revertNamedDeletions()
      if (fix.kind === 'revert_of') {
        const next = await remerge(row, { flakeRetry: false })
        current = { ...current, ...next, opusFindings: opusFindingsOf(next) }
        if (current.exit === 0 || current.detail !== 'merge-failed') break
        k -= 1 // the $0 trailer commit spends no repair attempt; revertOfTried bounds it to once
        continue
      }
      say(`[kovo-dispatch] AUTO_REPAIR_REVERT_OF_SKIPPED job=${row.stream} (${fix.detail})`)
    }
    const p0 = verdict.reason === OPUS_REVIEW_REASON ? p0Findings(opusFindingsOf(current)) : []
    const opus = p0.length > 0 && opusRepairs < Math.min(attempts, MAX_OPUS_REVIEW_REPAIRS)
    const bounded =
      verdict.reason === UNCLASSIFIED_BOUNCE && !opus
        ? unclassifiedBounceRepair({
            stream: row.stream,
            branch: row.branch,
            lease,
            deriveLease, // unleased: the one shared branch-lease rule (REPAIR_LEASE_DERIVED)
            say,
            merge: current.merge ?? null,
            isRedLock: Boolean(hold),
            touchesKernel: kernelScope?.touchesKernel !== false, // unknown scope: R3-05 stays armed
            priorRepairRounds: boundedRounds,
          })
        : null
    if (bounded?.kind === 'escalate') {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${bounded.reason} (${bounded.detail})`,
      )
      break
    }
    const flake =
      !verdict.repairable && !opus && !bounded && verdict.reason === KERNEL_REVIEW
        ? kernelFlakeRetry(current)
        : null
    if (flake?.kind === 'retry') {
      const reenqueue = r => remerge(r, { flakeRetry: true })
      const next = await kernelFlake.retryKernelBranchFlake(row, flake, {
        again: kernelFlakeRetried,
        reenqueue,
        say,
      })
      kernelFlakeRetried = true
      current = { ...current, ...next, opusFindings: opusFindingsOf(next) }
      if (!next || current.exit === 0 || current.detail !== 'merge-failed') break
      k -= 1 // the $0 re-enqueue spends no repair attempt; kernelFlakeRetried bounds it to once
      continue
    }
    if (!verdict.repairable && !opus && !bounded) {
      const why =
        verdict.reason !== OPUS_REVIEW_REASON
          ? `not mechanically repairable${flake ? `; kernel flake retry: ${flake.reason}` : ''}`
          : p0.length
            ? `opus-review repair budget ${MAX_OPUS_REVIEW_REPAIRS} spent`
            : 'no structured opusFindings'
      say(`[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${verdict.reason} (${why})`)
      break
    }
    const skipped = escalate.outOfLeaseRepairSkip(current, {
      stream: row.stream,
      lease,
      branchFiles,
      say,
    })
    if (skipped) return { ...skipped, repaired }
    say(
      `[kovo-dispatch] AUTO_REPAIR job=${row.stream} attempt=${k}/${attempts} reason=${bounded?.decision.reason ?? verdict.reason}${opus ? ` p0=${p0.length}` : ''}`,
    )
    repaired = k
    if (opus) opusRepairs += 1
    if (bounded) boundedRounds += 1
    const rb = await rebase(row)
    if (!rb.ok && !rb.conflict) {
      // Never repair, re-merge or re-gate on the pre-rebase tree: a non-conflict rebase failure is a hard stop.
      say(`[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=rebase-failed (${rb.note})`)
      break
    }
    const fmt = verdict.reason === FORMAT_REASON && rb.ok ? await reformat(row) : null
    if (fmt) {
      const why = fmt.reason ? ` reason=${fmt.reason}` : ''
      say(`[kovo-dispatch] AUTO_REPAIR_OXFMT job=${row.stream} fixed=${fmt.fixed ? 1 : 0}${why}`)
    }
    const summary = extractMergeErrorSummary(text)
    const phaseTails = formatGatePhaseTails(text)
    const prompt = bounded
      ? bounded.brief
      : opus
        ? buildOpusReviewRepairPrompt(row.branch, p0, { stream: row.stream, rebaseNote: rb.note })
        : buildRepairPrompt({
            ...row,
            ...verdict,
            summary,
            phaseTails,
            rebase: rb,
            attempt: k,
            attempts,
            touchesKernel: kernelScope?.touchesKernel !== false, // unknown scope: Parity-case rule stays armed
          })
    const brief = escalation ? `${prompt}\n\n${escalate.buildEscalationBrief(escalation)}` : prompt
    const next =
      fmt?.fixed || (REBASE_ONLY.has(verdict.reason) && rb.ok)
        ? await remerge(row, { flakeRetry: false })
        : await redispatch(
            row,
            brief,
            k,
            bounded ? { ...tier, model: BOUNDED_REPAIR_MODEL } : { opus, ...tier },
          )
    current = { ...current, ...next, opusFindings: opusFindingsOf(next) } // never reuse stale findings
    if (current.exit === 0 || current.detail !== 'merge-failed') break
    const previous = fingerprint
    fingerprint = escalate.repairFailureFingerprint(current)
    const attemptDiff = next.attemptDiff ?? null
    const step = escalate.nextRepairTier({
      stream: row.stream,
      tier,
      previous,
      current: fingerprint,
      attemptDiff,
      isCodexModel: isLocalCliModel, // codex / agy repairs escalate to Opus
      agentDocsOnly,
    })
    if (step.log) say(step.log)
    ;({ tier, escalation } = step)
  }
  return { ...current, repaired }
}

/**
 * Pool for an auto-repair re-dispatch: `auto` (freest headless worker; dispatch resumes a clean
 * agents/<stream> from its tip) unless the run is local-only (`--pool local` / KOVO_POOL_OFF=1) or the
 * local rebase left the worktree in an unknown/dirty state (neither clean nor an aborted conflict).
 */
export function repairPoolFor({ rebase, pool, env = {} }) {
  if (env.KOVO_POOL_OFF === '1' || pool === 'local') return 'local'
  if (!rebase || (!rebase.ok && !rebase.conflict)) return 'local'
  return 'auto' // never 'remote': a resume pinned by a late dirty edit must still fall back local
}

/**
 * `--auto-repair` for one merge-failed implement row of an executed plan. `dispatchRepair(opts)` runs a
 * single-job implement plan (auto-merge on, auto-repair off; pool from repairPoolFor) and resolves `{ rows }`.
 * opus-review repairs dispatch with auto-merge OFF, require the branch tip to advance, then land via
 * merge-batch.mjs (`requireBatch`) so the repaired tip re-runs the full Opus seam gate + worker-gate + R3-05.
 * The repo-wide merge lock is never held while the repair worker runs (`withMergeLockReleased`). Every repair
 * landing runs inside `landWithLeaseGate` (`landingGate`: the plan's `{ touchedFiles, overrun }`).
 */
export async function repairMergeFailedRow(row, deps) {
  const {
    plan,
    attempts,
    env,
    say,
    git,
    rebaseStream = rebaseStreamOntoMain,
    mainHealth = null,
    mergeDeps,
    mergeTrain = null,
    dispatchRepair,
  } = deps
  const job = plan.jobs.find(j => j.stream === row.stream)
  const tmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-dispatch-repair-'))
  const { repoRoot, baseSha } = plan
  let lastRebase = null
  const rebase = async () => {
    lastRebase = await rebaseStream({
      repoRoot,
      branch: row.branch,
      worktree: job.local.worktree,
      baseSha,
      env,
      git,
      say,
    })
    return lastRebase
  }
  // Every repair landing (tip-keyed train re-merge, opus-review merge-batch.mjs) passes the one lease gate.
  const gate = { say, ...deps.landingGate }
  // `flakeRetry` is required (never defaulted): a dropped flag would silently turn a flake re-arm into a refused no-op.
  const remerge = (_row, { requireBatch = false, flakeRetry }) => {
    if (typeof flakeRetry !== 'boolean')
      throw new TypeError(`remerge(${row.stream}): flakeRetry must be an explicit boolean`)
    return landWithLeaseGate(row, job, plan, gate, async ({ widened }) => {
      // A rebased tip lands through the train it was first enqueued on (tip-keyed, never the stale pin).
      const mergeOpts = { repoRoot, lockDir: plan.mergeLock, env, say, ...mergeDeps, requireBatch }
      const node = widenedNodeTicket(job, widened)
      const train = mergeTrain && !requireBatch
      const m = !train
        ? await runRepairMerge(row.branch, mergeOpts)
        : flakeRetry // the head's one flake re-arm (kernel-branch-flake-retry.mts)
          ? await mergeTrain.flakeRetry(row.branch, node)
          : await mergeTrain.remerge(row.branch, node)
      return { exit: m.exit, merge: m, detail: m.exit === 0 ? null : mergeFailureDetail(m) }
    })
  }
  const tipOf = () => {
    const r = git(repoRoot, ['rev-parse', '--verify', '-q', `refs/heads/${row.branch}^{commit}`])
    return r?.code === 0 && r.stdout ? String(r.stdout).trim() : null
  }
  const redispatch = async (
    _row,
    prompt,
    k,
    { opus = false, model = row.model, effort = null } = {},
  ) => {
    // A cutover-shaped stream's repair brief must carry its Deliverable Check (the brief lint never waives it).
    let dispatched
    try {
      dispatched = autoRepairBrief(prompt, {
        stream: row.stream,
        branch: row.branch,
        originalPromptFile: job?.promptFile ?? null,
        repo: repoRoot,
        say,
      })
    } catch (err) {
      dispatched = {
        kind: 'escalate',
        reason: 'deliverable_check_unbuildable',
        detail: String(err?.message ?? err),
      }
    }
    if (dispatched.kind === 'escalate') {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${dispatched.reason} (${dispatched.detail})`,
      )
      return { exit: 1, detail: 'repair-deliverable-unbuildable', merge: null }
    }
    const promptFile = join(tmp, `repair-${k}.md`)
    writeFileSync(promptFile, dispatched.text, { mode: 0o600 })
    // Keep the parent job's kernel opt-in: the repaired branch still carries its original kernel diff.
    const allowKernel = Boolean(job?.allowKernel || job?.kernelReview)
    const jobs = [
      // serviceTier: a codex (scripts/lib/dispatch-codex.mjs) job repairs on the same tier it ran with;
      // an escalated (REPAIR_ESCALATE) attempt runs the tier's model/effort with the same kernel flags.
      {
        stream: row.stream,
        promptFile,
        model,
        mode: 'implement',
        allowKernel,
        ...(job?.kernelReview ? { kernelReview: true } : {}),
        ...(effort && !isLocalCliModel(model) ? { effort } : {}),
        ...(job?.allowGeminiImplement && model === row.model ? { allowGeminiImplement: true } : {}),
        ...(job?.serviceTier && model === row.model ? { serviceTier: job.serviceTier } : {}),
      },
    ]
    const timeoutSec = plan.timeoutSec ?? undefined
    // opus-review: the worker only commits; landing goes through merge-batch.mjs (8-Rule seam gate), never
    // the single-job merge-stream.sh path, and only when the branch provably advanced past the blocked tip.
    const blockedSha = opus ? tipOf() : null
    if (opus && !blockedSha) return { exit: 1, detail: 'repair-tip-unreadable', merge: null }
    // Never hold the repo-wide merge lock across the LLM repair worker: release it for the spawn and
    // re-acquire it only for the merge gate that follows (the worker's own merge-stream.sh locks to land).
    const pool = repairPoolFor({ rebase: lastRebase, pool: deps.pool ?? plan.pool, env })
    const spawnRepair = () =>
      dispatchRepair({ jobs, pool, autoMerge: !opus, autoRepair: 0, timeoutSec })
    const lockDeps = { ...mergeDeps?.lockDeps, say }
    const { rows } = await withMergeLockReleased(plan.mergeLock, spawnRepair, lockDeps)
    const head = lastRebase?.head
    const diff = head
      ? git(repoRoot, ['diff', '--stat', `${head}..refs/heads/${row.branch}`])
      : null
    if (!opus) return { ...rows[0], attemptDiff: diff ? `${diff.stdout ?? ''}`.trim() : null }
    const worker = rows[0] ?? { exit: 1, detail: 'no-result' }
    if (worker.exit !== 0) return { ...worker, merge: null }
    const newTip = tipOf()
    if (!newTip || newTip === blockedSha) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_NO_ADVANCE job=${row.stream} tip=${String(blockedSha).slice(0, 8)}`,
      )
      return { exit: 1, detail: 'repair-no-advance', merge: null }
    }
    return remerge(row, { requireBatch: true, flakeRetry: false })
  }
  // $0 deterministic oxfmt on the rebased local worktree (the same PRE_GATE_OXFMT as job-done; no LLM).
  const reformat = async () =>
    runPreGateOxfmtAll(
      {
        stream: row.stream,
        mode: 'implement',
        branch: row.branch,
        localWorktree: job.local.worktree,
      },
      { env, say, git, base: REPAIR_BASE_REF },
    )
  // A host-dependency gap (pre-enqueue-host-deps.mts) is a host fault: ledgered once, never a red-main deferral,
  // and never an LLM repair (runAutoRepair stops on HOST_DEPS_REASON: the probe never checked main).
  let hostDepsLedgered = false
  const hostDepsFault = detail => {
    if (!hostDepsLedgered) recordHostDepsMissing(row.stream, detail, { env, say })
    hostDepsLedgered = true
    return HOST_DEPS_REASON
  }
  // The one main-health primitive (main-health-verdict.mts): async, off the event loop, one probe per main sha shared
  // with every DAG red-main wait of this dispatcher. `deps.mainHealth` replaces it (a stubbed verdict).
  const probeAbort = { children: new Set() }
  const health =
    mainHealth ??
    (() => {
      const localWorktree = job?.local?.worktree ?? null
      const warmBuildInfo = preEnqueueWarmBuildInfo({ localWorktree }, repoRoot)
      return sharedMainHealth({ repoRoot, env, warmBuildInfo, say, abort: probeAbort })
    })
  // No main-red.lock yet (CI / the next batch writes it): a whole-tree pre-enqueue bounce probes main alone first.
  const mainRedOnItsOwn = async cur => {
    const reason = cur?.merge?.preEnqueueReason
    if (reason === HOST_DEPS_REASON)
      return hostDepsFault(String(cur.merge.summary || cur.merge.line || ''))
    if (!wholeTreePreEnqueueReason(reason)) return false // tsc / static / unwired: kovo-dispatch-red-main.mts
    const p = await health()
    if (p.kind === 'green') return false
    if (p.kind === 'fault' && !p.transient) return hostDepsFault(p.why)
    // `red`, or a transient probe `fault` (unknown base state = red for this ask; runAutoRepair re-probes it)
    say(
      `[kovo-dispatch] AUTO_REPAIR_MAIN_RED_PROBE job=${row.stream} reason=${reason} main=${p.main.slice(0, 8) || '-'}` +
        ` (main ${p.kind === 'red' ? 'fails' : 'probe fault on'} the whole-tree pre-enqueue check on its own: ${p.why})`,
    )
    return p.kind === 'red' ? 'probe' : 'fault'
  }
  try {
    const start = { ...row, effort: row.effort ?? job?.effort ?? null }
    const kernelScope = branchKernelScope({ repoRoot, branch: row.branch, baseSha, say })
    const touched = () => branchTouchedFiles({ repoRoot, baseSha, branch: row.branch })
    return await runAutoRepair(start, {
      attempts,
      rebase,
      remerge,
      redispatch,
      reformat,
      kernelScope,
      branchFiles: () => branchFilesFrom(touched()),
      deriveLease: () => deriveBranchLease(repoRoot, DAG_LEASE_DEFAULT_TARGET, row.branch),
      // A held lock defers only a bounce main can have caused; a branch-local one repairs while main heals.
      mainRedLocked: cur =>
        redMainHold(cur?.merge, {
          stream: row.stream,
          lockFile: redLockPath(env),
          branchFiles: touched,
          mainAlone: () => mainRedOnItsOwn(cur),
          say,
        }),
      kernelFlakeRetry: cur =>
        kernelFlake.kernelBranchFlakeRetry(
          cur?.merge,
          kernelFlake.kernelFlakeRetryIo(job.local.worktree),
        ),
      revertNamedDeletions: () =>
        repairNamedStaleDeletions({
          repo: repoRoot,
          target: DAG_LEASE_DEFAULT_TARGET,
          branch: row.branch,
          say,
        }),
      lease: job?.lease ?? null,
      say,
    })
  } finally {
    for (const c of probeAbort.children) killCmdGroup(c, 'SIGTERM') // a probe child never outlives its repair
    rmSync(tmp, { recursive: true, force: true })
  }
}

function killCmdGroup(child, signal) {
  try {
    if (child.pid) process.kill(-child.pid, signal)
    else child.kill?.(signal)
  } catch {
    try {
      child.kill?.(signal)
    } catch {
      // already gone
    }
  }
}

/**
 * One `cmd` DAG node: `bash -c <cmd>` at the repo root (own process group); output forwarded to stderr.
 * `timeoutSec` kills the group (SIGTERM, SIGKILL after a grace) -> exit 124 `cmd-timeout`; `abort`
 * ({ aborted, children }) refuses to start after an abort and lets the DAG kill a running cmd.
 */
export function runDagCmd(node, deps) {
  const { repoRoot, env, stderr, spawnImpl = nodeSpawn, timeoutSec, abort } = deps
  const killGraceMs = deps.killGraceMs ?? CMD_KILL_GRACE_MS
  if (abort?.aborted) return Promise.resolve({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
  return new Promise(resolveExit => {
    const stdio = ['ignore', 'pipe', 'pipe']
    const labels = labelLogFields(node)
    if (labels) stderr.write(`[kovo-dispatch] DAG_CMD_START id=${node.id}${labels}\n`)
    const child = spawnImpl('bash', ['-c', node.cmd], { cwd: repoRoot, env, stdio, detached: true })
    abort?.children.add(child)
    let timedOut = false
    let timer
    let killTimer
    if (timeoutSec) {
      timer = setTimeout(() => {
        timedOut = true
        stderr.write(`[kovo-dispatch] DAG_CMD_TIMEOUT id=${node.id} after=${timeoutSec}s\n`)
        killCmdGroup(child, 'SIGTERM')
        killTimer = setTimeout(() => killCmdGroup(child, 'SIGKILL'), killGraceMs)
        killTimer.unref?.()
      }, timeoutSec * 1000)
      timer.unref?.()
    }
    const settle = r => {
      clearTimeout(timer)
      clearTimeout(killTimer)
      abort?.children.delete(child)
      resolveExit(r)
    }
    child.stdout?.on('data', c => stderr.write(c))
    child.stderr?.on('data', c => stderr.write(c))
    child.on('error', () => settle({ exit: 1, detail: 'cmd-spawn-failed' }))
    child.on('close', code => {
      if (timedOut) settle({ exit: TIMEOUT_EXIT_CODE, detail: 'cmd-timeout' })
      else if (abort?.aborted && code !== 0) settle({ exit: ABORT_EXIT_CODE, detail: 'aborted' })
      else settle({ exit: code ?? 1, detail: code === 0 ? null : 'cmd-failed' })
    })
  })
}

/** `main-red.lock` path shared with merge-stream.sh / merge-batch.mjs / ci-auto-heal.mjs (lib/kovo-state-dir.mts `gate`). */
export function redLockPath(env = process.env) {
  return join(resolveKovoStatePath('gate', env), 'main-red.lock')
}

const defaultSleep = ms => new Promise(r => setTimeout(r, ms))
const ABORTED = Symbol('aborted')
const NEVER_ABORTED = new AbortController().signal

/** `pending`'s value, or ABORTED the moment `signal` aborts (the race still observes `pending`). */
function unlessAborted(pending, signal) {
  let onAbort
  const stop = new Promise(r => (onAbort = () => r(ABORTED)))
  signal.addEventListener('abort', onAbort, { once: true })
  if (signal.aborted) onAbort()
  return Promise.race([pending, stop]).finally(() => signal.removeEventListener('abort', onAbort))
}

/**
 * `recheck(row)` only on a green main (QA 53303ca53): a held lock is waited out first, and a `main-red` verdict (a
 * lock-less probe deferral: main ALONE still fails) waits one poll and asks again, never settling the row on a red
 * main. Returns the first non-`main-red` verdict, ABORTED on an abort, or a `main-red` verdict at the deadline.
 */
async function recheckOnGreenMain(
  row,
  { recheck, lockFile, exists, now, deadline, pause, signal },
) {
  for (;;) {
    while (exists(lockFile) && now() < deadline && !signal.aborted) await pause()
    if (signal.aborted) return ABORTED
    if (exists(lockFile)) return { kind: 'main-red', main: '', why: 'main-red.lock still held' }
    const v = await unlessAborted(recheck(row), signal)
    if (v === ABORTED || v.kind !== 'main-red') return v
    if (now() >= deadline) return v
    if (!(await pause())) return ABORTED
  }
}

/**
 * BH7-01: an implement node whose merge hit `blocked-red-main`, or whose auto-repair was deferred on a red main,
 * waits (bounded) for `main-red.lock` to clear and re-merges, instead of failing and DAG_SKIP-ing every dependent.
 * A red verdict with NO lock never re-merges back to back: each further pass first waits one poll interval.
 * Every wait and the pending re-merge race `signal`: an abort returns the row at once (the DAG kills the
 * re-merge child). A transient re-merge (merge-train-terminal-state.mts) is re-checked one poll apart until a terminal
 * verdict or the deadline, then stays non-landed (`still-queued` / `blocked-red-main` / `merge-unsettled`).
 * A deferred repair's branch FAILED its pre-enqueue check: once main is green it re-runs that check
 * (`recheckOnGreenMain` -> RecheckVerdict, kovo-dispatch-red-main-recheck.mts): only `pass` re-merges; `fail` settles
 * the node on the fresh merge-failed record, `unsettled` on RED_MAIN_RECHECK_UNSETTLED, `host-deps` (main alone hits a
 * host-dependency gap, ledgered HOST_DEPS_MISSING) on HOST_DEPS_REASON, never enqueued; a main still
 * red at the deadline returns the row unchanged (DAG_WAIT_RED_MAIN_TIMEOUT).
 * deps: { lockFile, waitSec, remerge(branch), recheck(row), exists, sleep, now, pollMs, signal, say }.
 */
export async function waitRedMainThenRemerge(row, deps) {
  const { lockFile, waitSec = DEFAULT_RED_LOCK_WAIT_SEC, remerge, say = () => {} } = deps
  const { exists = existsSync, sleep = defaultSleep, now = Date.now } = deps
  const { pollMs = RED_LOCK_POLL_MS, signal = NEVER_ABORTED } = deps
  const deadline = now() + waitSec * 1000
  const pause = async () => (await unlessAborted(sleep(pollMs), signal)) !== ABORTED
  let current = row
  // After the first re-merge only the shared classifier decides: a transient outcome is never the verdict (QA 5f6f7f95e).
  const state = r => classifyMergeRecord(r.merge)
  const waiting = (r, pass) =>
    pass === 0 ? RED_MAIN_WAIT_DETAILS.has(r?.detail) : state(r).kind === 'transient'
  for (let pass = 0; waiting(current, pass) && current.branch; pass += 1) {
    if (signal.aborted) break
    if (pass > 0 && !exists(lockFile) && !(await pause())) break
    if (pass > 0 && now() >= deadline) break
    const s = pass > 0 ? state(current) : null
    if (s?.kind === 'transient' && s.cause !== 'red_lock') {
      const tag = s.cause === 'train_owned' ? 'DAG_WAIT_STILL_QUEUED' : 'DAG_WAIT_TRANSIENT'
      say(
        `[kovo-dispatch] ${tag} job=${current.stream} status=${s.status}; re-checking ${current.branch}`,
      )
    }
    const why = (() => {
      try {
        return readFileSync(lockFile, 'utf8').trim().split('\n')[0].slice(0, 120)
      } catch {
        return '-'
      }
    })()
    say(
      `[kovo-dispatch] DAG_WAIT_RED_MAIN job=${current.stream} lock=${lockFile} max=${waitSec}s ` +
        `reason=${JSON.stringify(why)}`,
    )
    while (exists(lockFile) && now() < deadline && !signal.aborted) await pause()
    if (signal.aborted) break
    if (exists(lockFile)) {
      say(`[kovo-dispatch] DAG_WAIT_RED_MAIN_TIMEOUT job=${current.stream} after=${waitSec}s`)
      return current
    }
    say(`[kovo-dispatch] DAG_RED_MAIN_CLEARED job=${current.stream}; re-merging ${current.branch}`)
    if (current.detail === REPAIR_DEFERRED_RED_MAIN) {
      const ctx = { recheck: deps.recheck, lockFile, exists, now, deadline, pause, signal }
      const v = await recheckOnGreenMain(current, ctx) // never enqueue a known-red branch
      if (v === ABORTED) break
      if (v.kind === 'main-red') {
        say(
          `[kovo-dispatch] DAG_WAIT_RED_MAIN_TIMEOUT job=${current.stream} after=${waitSec}s ` +
            `(main alone still red: ${v.why})`,
        )
        return current
      }
      if (v.kind === 'fail')
        return {
          ...current,
          exit: 1,
          detail: MERGE_FAILED,
          merge: preEnqueueMerge(current.stream, v.failure),
        }
      if (v.kind === 'unsettled') return { ...current, exit: 1, detail: RED_MAIN_RECHECK_UNSETTLED }
      // A host-dependency gap (ledgered HOST_DEPS_MISSING by the recheck): a host fault, never a green-main re-merge.
      if (v.kind === 'host-deps') return { ...current, exit: 1, detail: HOST_DEPS_REASON }
    }
    const m = await unlessAborted(remerge(current.branch), signal)
    if (m === ABORTED) break
    say(`[kovo-dispatch] MERGE_DONE job=${current.stream} exit=${m.exit} ${m.line ?? ''}`)
    current = {
      ...current,
      merge: m,
      exit: m.exit,
      detail: m.exit === 0 ? null : mergeFailureDetail(m),
    }
    if (now() >= deadline) break
  }
  if (signal.aborted) say(`[kovo-dispatch] DAG_WAIT_RED_MAIN_ABORTED job=${current?.stream}`)
  return current
}

/**
 * One `merge-stream.sh <branch>` re-merge (the `--target-branch` lander) as an ASYNC child in its own process
 * group: the dispatcher's event loop (pool-lease heartbeats, SIGTERM) keeps running for the whole gate, and the
 * child joins `abort.children` so a DAG abort kills its group. The finished result is parsed by the ONE
 * merge-stream outcome path (`mergeStreamOutcome`, fed by the shared async collector `spawnCollect`).
 * The child contends for the merge lock like any peer: it never receives a lease (sibling DAG chains share this pid).
 */
export async function runMergeStreamOffLoop(branch, { repoRoot, env, say, abort }) {
  const [file, args, opts] = mergeStreamSpawnArgs(branch, { repoRoot, env, say })
  let child = null
  const onChild = c => abort.children.add((child = c))
  const r = await spawnCollect(file, args, { ...opts, detached: true, onChild })
  abort.children.delete(child)
  return mergeStreamOutcome(branch, r, { env, say })
}

/** A failed node whose branch already landed on the mainline still satisfies its `dependsOn` dependents. */
function markMainlineLanding(r, node, plan, row, say) {
  if (r.exit === 0) return r
  const branch = row?.branch ?? plan?.jobs?.[0]?.branch
  const where = { repoRoot: plan?.repoRoot, branch, baseSha: plan?.baseSha }
  const landing = branchLandedOnMainline(where)
  if (landing.kind !== 'landed') return r
  const tip = landing.tip.slice(0, 12)
  say(
    `[kovo-dispatch] DAG_UPSTREAM_LANDED id=${node.id} exit=${r.exit} branch=${branch} ref=${landing.ref} tip=${tip}`,
  )
  return { ...r, landedOnMainline: true }
}

/**
 * Effective (node over CLI) target refusal of ONE node, re-checked at its launch: `--append` nodes never pass the
 * CLI-startup `validateTargetOpts`, so every entry path fails closed here. Only `node` keeps its own target keys; the
 * other live nodes contribute just their own branches (the "not a job's branch" rule).
 */
function nodeTargetRefusal(opts, node) {
  const branchesOnly = opts.dag.map(n => (n === node ? n : { id: n.id, kind: n.kind, job: n.job }))
  return dagNodeTargetProblem(opts, branchesOnly, STREAM_BRANCH_PREFIX)
}

/**
 * `--dag` CLI body. Host callbacks: `planFor(opts)` -> dispatch plan at the CURRENT HEAD (so downstream
 * jobs start from the merged upstream), `executePlan(plan, opts, { signalTarget, overrun })`, `poolOk()`.
 * `onPlan(plan)` optionally reports the validated plan before dispatch.
 */
export async function runDagDispatch(opts, host) {
  const { planFor, executePlan, poolOk, env, stdout, stderr, cmdSpawn, remerge } = host
  const signalTarget = host.signalTarget ?? process
  if (opts.dryRun) {
    stdout.write(formatDagPlan(opts.dag, { autoMerge: opts.autoMerge, waveTitle: opts.waveTitle }))
    return 0
  }
  let plan
  try {
    plan = planFor(opts) // fail fast: repo + every prompt readable and within limits
  } catch (err) {
    if (!(err instanceof KovoDispatchUsageError)) throw err
    stderr.write(`[kovo-dispatch] error: ${err.message}\n`)
    return 2
  }
  if (opts.jobs.length && !poolOk()) return 2
  host.onPlan?.(plan)
  const live = host.openLiveRun?.(plan) ?? null // `--append` inbox; appended nodes join opts.dag (one summary)
  const overrun = landingOverrun(opts)
  const { repoRoot } = plan
  const external = plan.external === true // external repos always hold: no target-head requeue
  const say = l => stderr.write(`${l}\n`)
  const abort = { aborted: false, children: new Set() }
  const abortCtl = new AbortController() // wakes red-main waits / a pending re-merge the moment a signal lands
  // ONE SIGTERM/SIGINT pair on `signalTarget`; each concurrently running node's run-batch subscribes to this
  // run-scoped fan-out instead of `process` (>= 10 parallel nodes used to trip MaxListenersExceededWarning).
  const nodeSignals = new EventEmitter()
  nodeSignals.setMaxListeners(Math.max(EventEmitter.defaultMaxListeners, opts.dag.length))
  const onSignal = sig => {
    if (abort.aborted) return
    abort.aborted = true
    say(`[kovo-dispatch] DAG_ABORT signal=${sig}; no new nodes start`)
    for (const c of abort.children) killCmdGroup(c, 'SIGTERM')
    abortCtl.abort()
    nodeSignals.emit(sig)
  }
  const onSigterm = () => onSignal('SIGTERM')
  const onSigint = () => onSignal('SIGINT')
  signalTarget.on?.('SIGTERM', onSigterm)
  signalTarget.on?.('SIGINT', onSigint)
  const redWait = {
    lockFile: host.redLockFile ?? redLockPath(env),
    waitSec: opts.redLockWaitSec ?? DEFAULT_RED_LOCK_WAIT_SEC,
    exists: host.exists,
    sleep: host.sleep,
    now: host.now,
    pollMs: host.redLockPollMs,
    signal: abortCtl.signal,
    say,
  }
  const runNode = async node => {
    nodeSignals.setMaxListeners(Math.max(nodeSignals.getMaxListeners(), opts.dag.length))
    if (node.afterBranches?.length) {
      if (!host.queueWait) return { exit: 1, detail: 'queue-wait-unwired' } // fail closed: never skip the edge
      const q = await host.queueWait(node.afterBranches, { id: node.id, signal: abortCtl.signal })
      const exit = q.reason === 'aborted' ? ABORT_EXIT_CODE : QUEUE_WAIT_TIMEOUT_EXIT_CODE
      if (!q.ok) return { exit, detail: `queue-wait-${q.reason}` }
    }
    // OPTIMISTIC-GIT-CONCURRENCY: an exclusive node holds its per-node claim exactly until it terminates.
    const gate = { wait: host.exclusiveWait, signal: abortCtl.signal, abortExit: ABORT_EXIT_CODE }
    const { early, ...r } = await withNodeExclusiveGate(node, gate, () => runNodeBody(node))
    if (r.exit === 0 || r.exit === ABORT_EXIT_CODE || abort.aborted) return r
    // RECALL-GT-TURBO C: alert + one bounded salvage the moment a node with waiters fails (dag-runner.mts).
    const f = {
      branch: null,
      baseSha: null,
      landedOnMainline: false,
      verdict: null,
      land: null,
      recheckDeliverable: null,
      ...early,
    }
    const failure = {
      ...f,
      exit: r.exit,
      detail: r.detail ?? null,
      landedOnMainline: r.landedOnMainline === true,
    }
    const deps = {
      nodes: opts.dag,
      runId: () => live?.runId ?? null,
      git: spawnGitRun(repoRoot),
      env,
      say,
    }
    const out = await onDagNodeFailed(node.id, failure, deps)
    return out.salvaged ? { ...r, exit: 0, detail: null, salvaged: true } : r
  }
  const runNodeBody = async node => {
    if (node.kind === 'cmd') {
      const timeoutSec = opts.timeoutSec
      return runDagCmd(node, { repoRoot, env, stderr, spawnImpl: cmdSpawn, timeoutSec, abort })
    }
    if (abort.aborted) return { exit: ABORT_EXIT_CODE, detail: 'aborted' }
    const autoMerge = node.autoMerge ?? opts.autoMerge
    const own = hasOwnNodeTarget(node) // unset node keys keep the CLI-level opts byte-identical
    const targetRefusal = own ? nodeTargetRefusal(opts, node) : null
    if (targetRefusal) {
      say(
        `[kovo-dispatch] DAG_NODE_TARGET_REFUSED id=${node.id} reason=${JSON.stringify(targetRefusal)}`,
      )
      return { exit: 1, detail: 'node-target-invalid' }
    }
    const nodeOpts = {
      ...opts,
      jobs: [node.job],
      autoMerge,
      ...(own ? effectiveNodeTarget(opts, node) : {}),
    }
    const ownTarget = own && nodeOpts.targetBranch !== null
    if (ownTarget) {
      // fail closed: a node-owned target is never planned against an unsynced / missing integration branch
      if (!host.nodeTarget) return { exit: 1, detail: 'node-target-unwired' }
      if (!(await host.nodeTarget.ensure(nodeOpts)).ok) return { exit: 1, detail: 'target-branch' }
    }
    const logOf = r =>
      `${r.log && existsSync(r.log) ? readFileSync(r.log, 'utf8') : ''}\n${r.tail ?? ''}`
    // `requires` preflight against each launch's exact plan baseSha: a missing prerequisite never spawns a worker.
    const launch = (p, o) => executePlan(p, o, { signalTarget: nodeSignals, overrun })
    const run = await runWithTimeoutAutoResume(nodeOpts, {
      planFor,
      execute: withRequiresPreflight(node, launch, say),
      git: defaultSalvageGit,
      isTimeout: r => r.exit === TIMEOUT_EXIT_CODE,
      rescueOf: r => parseJobLog(logOf(r)).rescue,
      enabled: node[AUTO_RESUME_TIMEOUT_KEY] !== false,
      isAborted: () => abort.aborted,
      say,
      env,
    }).catch(err => {
      const refused = requiresRefusalResult(err) // the node fails at $0; any other error propagates
      if (!refused) throw err
      return { refused }
    })
    if (run.refused) return run.refused
    const { plan } = run
    let { exitCode, rows } = run
    if (RED_MAIN_WAIT_DETAILS.has(rows[0]?.detail) && remerge) {
      const gate = { say, env, touchedFiles: host.leaseTouchedFiles, overrun }
      const planJob = plan.jobs?.[0]
      const preEnqueueOpts = {
        postJobPool: opts.postJobPool ?? null,
        noPreEnqueueCheck: opts.noPreEnqueueCheck === true,
      }
      // The node's own ticket facts: a node whose pre-enqueue check failed has no ticket the train could re-read.
      const warmBuildInfo = preEnqueueWarmBuildInfo(
        { localWorktree: planJob?.local?.worktree ?? null },
        repoRoot,
      )
      // One main-health probe per main sha across every waiting node (main-health-verdict.mts single-flight).
      const probeMain = () => sharedMainHealth({ repoRoot, env, warmBuildInfo, say, abort })
      const recheckDeps = { repoRoot, env, say, job: planJob, ...preEnqueueOpts, probeMain, abort }
      const recheck = host.recheckDeferred ?? (r => recheckDeferredBranch(r, recheckDeps))
      const wait = widened => {
        const node = widenedNodeTicket(planJob, widened)
        return { ...redWait, recheck, remerge: branch => remerge(branch, { abort, node }) }
      }
      const row = await landWithLeaseGate(rows[0], planJob, plan, gate, ({ widened }) =>
        waitRedMainThenRemerge(rows[0], wait(widened)),
      )
      rows = [row, ...rows.slice(1)]
      exitCode = finalExitCode(rows.map(r => r.exit))
    }
    if (rows[0]?.detail === REPAIR_OWNED_DETAIL) {
      // pending handoff: dependents stay un-started until the owning repair's ticket settles
      const { now = Date.now, sleep = defaultSleep } = host
      const wait = {
        now,
        sleep,
        lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS,
        lockPollMs: MERGE_LOCK_POLL_MS,
      }
      const r = await awaitRepairOwnedLanding(node.id, rows[0], { repoRoot, env, say, ...wait })
      rows = [{ ...rows[0], exit: r.exit, detail: r.detail }, ...rows.slice(1)]
      exitCode = finalExitCode(rows.map(x => x.exit))
    }
    stdout.write(formatSummary(rows, exitCode))
    let detail = rows[0]?.detail ?? null
    // handoff_override (gate-override.mts): nothing landed, so no promotion and no lease audit.
    if (exitCode === 0 && detail === HANDOFF_OVERRIDE_DETAIL)
      return { exit: 0, detail, early: null }
    if (ownTarget && nodeOpts.promoteMain) {
      // promoteTargetToMain relays a red node's code unchanged; a changed code is the promotion's own outcome
      const promoted = await host.nodeTarget.promote(nodeOpts, exitCode)
      if (promoted !== exitCode) detail = 'promote-main-unsettled'
      exitCode = promoted
    }
    const leaseGate = { overrun, say, env }
    const audit =
      exitCode === 0 ? auditNodeLease(node, plan, host.leaseTouchedFiles, leaseGate) : null
    if (audit && !audit.ok) say(`[kovo-dispatch] DAG_LEASE_VIOLATION id=${node.id} ${audit.note}`)
    const repaired = rows[0]?.repaired ?? 0
    const r = audit && !audit.ok ? { exit: 1, detail: audit.note } : { exit: exitCode, detail }
    const early = audit && !audit.ok ? null : earlySalvageFacts(rows[0], plan, overrun)
    return { ...markMainlineLanding({ ...r, repaired }, node, plan, rows[0], say), early }
  }
  /** dag-runner.mts NodeFailure facts of a failed implement row: branch, plan base, lazy verdict, ONE landing. */
  const earlySalvageFacts = (row, plan, overrun) => {
    const branch = row?.branch ?? plan?.jobs?.[0]?.branch ?? null
    if (!row || !branch) return { branch }
    const baseSha = plan?.baseSha ?? null
    const touched = () => branchTouchedFiles({ repoRoot, baseSha, branch })
    const verdict = row.merge
      ? () =>
          classifyMergeResult(
            row.merge,
            branchKernelScope({ repoRoot, branch, baseSha, say }),
            () => branchFilesFrom(touched()),
          )
      : null
    const planJob = plan?.jobs?.[0]
    const gate = { say, env, touchedFiles: host.leaseTouchedFiles, overrun }
    const land = remerge
      ? () =>
          landWithLeaseGate(row, planJob, plan, gate, async ({ widened }) => {
            const node = widenedNodeTicket(planJob, widened)
            const m = await unlessAborted(remerge(branch, { abort, node }), abortCtl.signal)
            if (m === ABORTED) return { exit: ABORT_EXIT_CODE, detail: 'aborted' }
            return { exit: m.exit, detail: m.exit === 0 ? null : mergeFailureDetail(m) }
          })
      : null
    // A deliverable-fault retry re-runs the brief's `## Deliverable Check` on the tip before it lands (dag-runner.mts);
    // no brief path = no recheck (null), never the gate's vacuous `no brief` pass.
    const promptFile = planJob?.promptFile ?? null
    const recheckDeliverable = promptFile
      ? () =>
          runHostDeliverableGate(
            { stream: row.stream, branch, promptFile },
            { repoRoot, env, git: defaultGit, say, runHeavy: jobDoneHeavyRunner() },
          )
      : null
    return { branch, baseSha, verdict, land, recheckDeliverable }
  }
  const dagStartedAt = new Date().toISOString()
  const retryLanded = node =>
    node.job?.stream
      ? retryStreamLandedOnMainline({ repoRoot, stream: node.job.stream, since: dagStartedAt })
      : null
  let results
  try {
    const dagOpts = { runNode, say, isAborted: () => abort.aborted, live, env, retryLanded }
    results = await runDag(opts.dag, dagOpts)
  } finally {
    live?.close()
    signalTarget.off?.('SIGTERM', onSigterm)
    signalTarget.off?.('SIGINT', onSigint)
    nodeSignals.removeAllListeners()
  }
  const outcomes = opts.dag.map(n => dagJobOutcome(results.get(n.id)))
  let exitCode = finalExitCode(outcomes.map(o => o.exit))
  if (abort.aborted && exitCode === 0) exitCode = ABORT_EXIT_CODE
  stdout.write(formatDagSummary(opts.dag, results, exitCode))
  // Only a DAG whose every job landed re-enqueues its targets: an unlanded node is missing from the target head.
  const unlanded = opts.dag.filter((_, i) => outcomes[i].kind !== 'ok').map(n => n.id)
  if (exitCode === 0 && unlanded.length)
    say(`[kovo-dispatch] DAG_TARGET_REQUEUE_WITHHELD unlanded=${unlanded.join(',')}`)
  if (exitCode === 0 && !unlanded.length && !external)
    await requeueTargetHeads(opts, { repo: repoRoot, env, say })
  return exitCode
}

/**
 * Typed per-job DAG outcome. Every node maps to exactly one kind; a skipped, aborted or never-run job carries a
 * non-zero exit so the DAG can never report success with work left undone (null exits are never filtered out).
 */
function dagJobOutcome(r) {
  if (r === undefined) return { kind: 'not-run', exit: 1 }
  switch (r.status) {
    case 'ok':
      return { kind: 'ok', exit: 0 }
    case 'failed':
      return { kind: 'failed', exit: r.exit }
    case DAG_HANDOFF_OVERRIDE:
      return { kind: 'unlanded', exit: 0 }
    case DAG_SKIPPED:
      return { kind: 'not-run', exit: 1 }
    case DAG_ABORTED:
      return { kind: 'not-run', exit: ABORT_EXIT_CODE }
    default:
      throw new Error(`dagJobOutcome: unknown DAG status ${JSON.stringify(r.status)}`)
  }
}

/**
 * A green DAG's unpromoted integration targets re-enter the merge train: each target's failed ticket takes the head
 * the DAG left (merge-train-requeue-moved-head.mts; a promoted target landed through `--promote-main` instead).
 */
async function requeueTargetHeads(opts, io) {
  const effective = opts.dag.filter(n => n.kind === 'job').map(n => effectiveNodeTarget(opts, n))
  const refs = new Set(
    effective.filter(t => t.targetBranch && !t.promoteMain).map(t => t.targetBranch),
  )
  if (refs.size === 0) return
  // A green DAG stays green: per-target failures are retried (busy flock) or ledgered (kovo-dispatch-dag-requeue.mts).
  const budget = { lockTimeoutMs: MERGE_LOCK_TIMEOUT_MS, lockPollMs: MERGE_LOCK_POLL_MS }
  await requeueTargetHeadsSafely(refs, io, await defaultTargetRequeueDeps(budget))
}
