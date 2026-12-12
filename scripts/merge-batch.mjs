#!/usr/bin/env node
/**
 * Speculative batch merge train (Bors / GitHub-Merge-Queue style).
 *
 * N ready branches -> ONE combined ephemeral merge tip -> ONE gate. PASS fast-forwards <base> in a
 * single CAS ref update. FAIL (not MAIN_RED) gates every member SOLO on the same base in parallel, one gate per
 * eligible pool node (headless workers ahead of `local`; legacy remote/local pair when no remote is eligible), the
 * rest queued as nodes free up (scripts/lib/merge-batch-solo-fanout.mts); solo passers land on a rolling basis as
 * slots free up (base + waiting passers gated once), and a red rolling group bisects (O(log N)) only its passers.
 *
 * Invariants (shared with scripts/merge-stream.sh):
 *   - `main-red.lock` blocks everything unless --clear-red-lock (lock removed only after a PASS landing);
 *   - a gate whose failing tests also fail on the base SHA is MAIN_RED (attempt-free; writes main-red.lock);
 *   - every branch clears the independent kernel review lane (R3-05) or is partitioned out as
 *     BLOCKED_KERNEL_REVIEW — it never poisons the rest of the batch;
 *   - the general 8-Rule Opus seam review never blocks the train: after a landing it runs DETACHED over
 *     <pre-batch base>..<landed base> (scripts/lib/post-merge-review.mts), attributes findings to the landed
 *     branches, and ledgers them (`post-merge-reviews.jsonl`; scripts/check-post-merge-review.mts backstops
 *     flips). BLOCKED_OPUS_REVIEW is never emitted. A range whose every landed branch carries a
 *     `refs/notes/premerge-opus-review` PASS note bound to its exact tree SHA AND the exact base SHA (or is a
 *     gate-only non-kernel DAG ticket) skips that redundant review (any mismatch -> review, fail-closed);
 *   - `runQueuedBatch()` (the merge-train-queue.mjs `consume` cycle) claims every ready queue ticket (pinned
 *     to the claimed SHAs) and settles each claim from this run's verdicts (the rolling single-consumer train);
 *   - every landed SHA is exactly the gated SHA (stamped with a `refs/notes/merge-gate` PASS note so
 *     .githooks/reference-transaction accepts it). When <base> moved (our own earlier landing or an
 *     external push) the group is re-merged on the new base and re-gated before it lands;
 *   - with --push every landing reaches origin as it lands, after the flocked red-lock / CAS / stamp checks and
 *     BEFORE the local <base> moves (plain fast-forward push);
 *     origin moved -> the group re-gates on origin's tip; its tickets settle `landed` at that push
 *     (scripts/lib/merge-batch-publish.mts).
 *
 * Usage: node scripts/merge-batch.mjs <branch1> [branch2 ...] [--base main]
 *          [--remote-gate auto|force|off] [--clear-red-lock] [--push] [--sync-warm-farm] [--dry-run] [--no-opus-review] [--json]
 * Env:   KOVO_NO_OPUS_REVIEW=1        same as --no-opus-review (no post-merge review)
 *        KOVO_MERGE_AUTO_PUSH=1       same as --push
 *        KOVO_MERGE_NO_PUSH=1         never push (beats --push / KOVO_MERGE_AUTO_PUSH; merge-train opt-out)
 *        KOVO_MERGE_AUTO_SYNC_FARM=1  same as --sync-warm-farm
 *        KOVO_SYNC_WARM_FARM_BIN      override the --sync-warm-farm script (default scripts/sync-warm-farm.sh)
 *        KOVO_REVIEW_QUEUE_FILE       Opus review audit queue (default <state dir>/review-queue.json)
 *        KOVO_MERGE_BATCH_GATE_CMD   custom gate command (runs locally in the tip worktree)
 *        remote gate host: a leased pool-scheduler pick of the best headless node, then a leased
 *                                     headless rescue (any online headless node >= 10% headroom), else local
 *        KOVO_MERGE_GATE_PLACE_WAIT_SEC / _POLL_SEC  bounded re-pick on transient capacity waits (default 120 / 15)
 *        KOVO_MERGE_GATE_LEASE_RENEW_SEC  merge-gate lease heartbeat while a remote gate runs (default 60)
 *                                     (scripts/lib/merge-gate-placement.mjs; tunables, not feature flags)
 *        KOVO_GATE_STATE_DIR          dir holding main-red.lock + merge-logs (default ~/.config/kovo)
 *        KOVO_GATE_CACHE_BYPASS=1     ignore the tree-SHA refs/notes/gate-cache PASS cache (forced fresh gate run)
 *        KOVO_TSC_CACHE_DIR / KOVO_TSC_CACHE_FILE  host incremental-tsc seed a green local gate promotes its buildinfo to
 *                                     (default ~/.cache/kovo/main.tsbuildinfo; scripts/lib/tsc-seed.mts promoteMainSeed)
 *        KOVO_MERGE_LOCK_WAIT_SEC / KOVO_MERGE_LOCK_DIR  bounded wait (default 3600) / path of the repo-wide
 *                                     kovo-dispatch-merge.lock held across gate + landing (scripts/lib/merge-batch-build-cache.mts)
 * Exit:  0 all candidates landed (or already in base), 1 anything left behind, 2 usage error.
 */
import { spawn, spawnSync } from 'node:child_process'
import { isTrainSpecialPath } from './lib/kovo-dispatch-kernel-review.mjs'
import { reviewCandidateRange, reviewLandingTip } from './lib/merge-train-kernel-review.mts'
import { partitionKernelMembers } from './lib/merge-batch-kernel-isolation.mts'
import { blameVerdict } from './lib/merge-infra-verdict.mts'
import {
  existsSync, mkdirSync, mkdtempSync, openSync, closeSync, readFileSync, rmSync, statSync, unlinkSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { JOB_PROFILES, leaseTtlMs, loadPoolConfig, probePool, runRemoteJob, selectNode } from './pool-scheduler.mjs'
import { leaseLocalGate } from './lib/merge-gate-local-lease.mts'
import { transactPlacement, withContainerReservations } from './lib/pool-leases.mjs'
import { applyBatchResults, claimableCount, dequeueReadyBatch, describeRedLock, markLanded, releaseClaims, verifyPremergeReview }
  from './lib/merge-train-queue.mjs'
import { runSpeculativeBatches } from './lib/merge-train-speculative.mts'
import { recordReviewSkipped, startPostMergeReview } from './lib/post-merge-review.mts'
import { gateCacheKey, lookupGateCache, recordGatePass } from './lib/gate-tree-cache.mts'
import { parsePickDecision, pickWithBoundedWait, startLeaseHeartbeat } from './lib/merge-gate-placement.mjs'
import { formatGatePlacementLine, planGatePlacement } from './lib/merge-gate-load-placement.mts'
import { localGateReason, writeGateLogPlacement } from './lib/merge-gate-log-placement.mts'
import { DEFAULT_GATE_CMD, fastForward, identityEnv, mergeGateCmd, runLandingChecks } from './lib/merge-batch-landing.mts'
import { buildReusable, createBuildCache, lockUnavailableSummary, withBatchMergeLock } from './lib/merge-batch-build-cache.mts'
import { WORKTREE_DEP_LINKS, linkWorktreeDeps } from './lib/link-worktree-deps.mts'
import { promoteMainSeed } from './lib/tsc-seed.mts'
import { runShardedRemoteGate } from './lib/remote-sharded-gate.mts'
import { GATE_TIMINGS_FILE, harvestGateLogTimings } from './lib/gate-shard-balance.mts'
import { createMainRedClassifier, rerunTestsOnBase, writeMainRedLock } from './lib/merge-batch-main-red.mts'
import { makeRemoteRerunOnBase } from './lib/merge-batch-remote-rerun.mts'
import { createFlakyTracker } from './lib/merge-batch-flaky.mts'
import { defaultFlakyDispatchDeps } from './lib/flaky-test-dispatch.mts'
import { isKernelOrCriticalTestFileWithTags } from './test-tiers.ts'
import { formatSoloFanoutLine, partitionSolo, runRollingFanout, soloFanoutSlots } from './lib/merge-batch-solo-fanout.mts'
import { LANDING_GIT_TIMEOUT_MS, createLandingPublisher, defaultRunHook, runPostLandingHooks, spawnRemoteSync }
  from './lib/merge-batch-publish.mts'
import { deferringOnLanded, landedAwareRelease } from './lib/merge-train-settle.mts'
import { createLandingTiming } from './lib/merge-batch-landing-timing.mts'
import { createCycleLanding, withCycleLanding } from './lib/merge-batch-ticket-landing.mts'
import { isManifestOnlyConflict, mergeTreeConflictPaths, resolveManifestConflict, resolveManifestConflictDetached }
  from './lib/merge-train-manifest-conflict.mts'
import { USAGE, formatTable, parseArgs } from './lib/merge-batch-cli.mts'
export { DEFAULT_GATE_CMD, USAGE, buildReusable, fastForward, formatTable, parseArgs, runPostLandingHooks }

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url))
export const REMOTE_UNREACHABLE = 75
const LABEL_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/


function git(cwd, args, { env, allowFail = false } = {}) {
  const childEnv = ensureKovoTmpEnv(env ? { ...process.env, ...env } : process.env)
  const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: childEnv, maxBuffer: 64 << 20 })
  if (r.status !== 0 && !allowFail) throw new Error(`git ${args.join(' ')} failed (${r.status}): ${(r.stderr || '').trim().split('\n').slice(-3).join(' | ')}`)
  return { ok: r.status === 0, status: r.status, out: (r.stdout || '').trim(), err: (r.stderr || '').trim() }
}
const revParse = (repo, ref) => { const r = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { allowFail: true }); return r.ok ? r.out : '' }
const isAncestor = (repo, a, b) => git(repo, ['merge-base', '--is-ancestor', a, b], { allowFail: true }).ok
const short = (sha) => (sha ? sha.slice(0, 8) : '-')
const slug = (s) => s.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)

/** Ephemeral merge tip of `branches` on `baseSha` without touching any worktree (merge-tree + commit-tree). */
export function buildTip(repo, baseSha, branches, idEnv = identityEnv(repo)) {
  let head = baseSha
  const included = []
  const conflicts = []
  for (const b of branches) {
    if (isAncestor(repo, b.sha, head)) { included.push(b); continue }
    if (isAncestor(repo, head, b.sha)) { head = b.sha; included.push(b); continue }
    const mt = git(repo, ['merge-tree', '--write-tree', '--no-messages', head, b.sha], { allowFail: true })
    if (!mt.ok) { // manifest-only conflicts regenerate (lib/merge-train-manifest-conflict.mts); all else fails closed
      const rr = isManifestOnlyConflict(mergeTreeConflictPaths(repo, head, b.sha) ?? []) && resolveManifestConflictDetached({
        repo, head, branch: b, message: `Merge ${b.name} (merge batch)`, env: { ...process.env, ...idEnv } })
      if (rr && rr.ok) { head = rr.sha; included.push(b) } else conflicts.push(b)
      continue
    }
    const tree = mt.out.split('\n')[0]
    head = git(repo, ['commit-tree', tree, '-p', head, '-p', b.sha, '-m', `Merge ${b.name} (merge batch)`], { env: idEnv }).out
    included.push(b)
  }
  return { tip: head, included, conflicts }
}

/**
 * R3-05 kernel review: the ONE entry point for every merge-batch run (merge train, CLI, --fast-lane, repair
 * merges). Kernel-lane paths of pre-merge..merge (`isTrainSpecialPath`: manifest-unlisted `src/server/kernel/**`
 * files and the manifest itself) go to `trainKernelReview`, which re-runs the trusted checker from this checkout
 * (never the candidate's copy) in a fresh child with a widened manifest. Fails closed when the diff is unreadable
 * or the checker is missing. A direct run used to call the checker with the plain manifest and so passed a new
 * unlisted kernel file the train blocked; `tests/merge-batch-kernel-lane-unmanifested-file.test.ts` pins parity.
 */
export function defaultKernelReview({ worktree, base }, script = join(SCRIPT_DIR, 'check-kernel-review.ts')) {
  return reviewCandidateRange({ worktree, base, isSpecial: isTrainSpecialPath, script })
}

function runLogged(cmd, args, { cwd, env, logPath }) {
  return new Promise((resolveP) => {
    const fd = openSync(logPath, 'a')
    const child = spawn(cmd, args, { cwd, env: ensureKovoTmpEnv({ ...process.env, ...env }), stdio: ['ignore', fd, fd] })
    child.on('error', () => { closeSync(fd); resolveP(127) })
    child.on('close', (code) => { closeSync(fd); resolveP(code ?? 1) })
  })
}

/**
 * Pick a merge-gate pool node: a parsePickDecision() decision `{ action, host, leaseId, reason, bestNode, ... }`.
 * `node` pins the pick to one pool node, `excludeNode` skips one (name or ssh host). `host` is '' unless a remote
 * node was placed; `leaseId` is the placement lease pool-scheduler recorded (the caller MUST releasePoolLease it).
 * A missing scheduler is a non-transient wait.
 */
export function pickPoolHost(repo, run = spawnSync, { node = '', excludeNode = '' } = {}) {
  const sched = join(SCRIPT_DIR, 'pool-scheduler.mjs')
  if (!existsSync(sched)) return { ...parsePickDecision('{}'), reason: 'pool_scheduler_missing' }
  const pin = [...(node ? ['--node-name', node] : []), ...(excludeNode ? ['--exclude-node', excludeNode] : [])]
  const argv = [sched, 'pick', '--job', 'merge-gate', '--json', ...pin]
  const r = run(process.execPath, argv, { cwd: repo, env: ensureKovoTmpEnv(), encoding: 'utf8', timeout: 20_000 })
  if (r?.stderr) process.stderr.write(r.stderr) // PLACE_SCORE / lease diagnostics stay in the merge log
  return parsePickDecision(r?.stdout) // its scores -> the gate log GATE_PLACEMENT header
}

/**
 * Headless rescue floor: below the scheduler's 15% gate floor, any online headless node >= 5% still beats `local`.
 * Gates run in kovo-gates.slice (CPUWeight 400 vs workers 100, worker-memcap SLICE_CAPS) with a 4800% quota on headless
 * nodes, while local's gate slice is capped at 1200%: a full gate took 250-295 s on local vs 100-145 s on a busy worker.
 * Same floor as SHARD_GATE_MIN_HEADROOM (pool-headroom.mjs).
 */
export const HEADLESS_RESCUE_MIN_RATIO = 0.05

/**
 * Pure: a merge-gate selectNode() decision over ONLINE headless (non-local, non-interactive) nodes only, admitted
 * down to `minRatio` headroom (normal capability / disk / Docker / core / RAM admission still applies).
 */
export function selectHeadlessRescue(nodes, inflightByNode = {}, { lastPlacedAt = {}, minRatio = HEADLESS_RESCUE_MIN_RATIO } = {}) {
  const headless = (nodes ?? []).filter((n) => n?.online && !n.local && !n.interactive)
  return selectNode(headless, 'merge-gate', inflightByNode, { minHeadroom: minRatio, lastPlacedAt })
}

/**
 * Leased headless rescue for a merge gate the scheduler would run on `local` (or not place): probe the pool,
 * then ONE pool-leases transaction over selectHeadlessRescue(). Returns a parsePickDecision() shape; a config,
 * probe, or ledger error is reported on stderr and is a `headless_rescue_failed` wait (the caller goes local).
 */
export async function placeHeadlessRescue({ probe = probePool, loadNodes = loadPoolConfig, transact = transactPlacement } = {}) {
  try {
    const { nodes } = await probe({ nodes: loadNodes() })
    const now = Date.now()
    const prof = JOB_PROFILES['merge-gate']
    const { decision, lease } = transact({
      jobKind: 'merge-gate',
      now,
      select: ({ lastPlacedAt, leases, inflightByNode }) =>
        selectHeadlessRescue(withContainerReservations(nodes, leases, now), inflightByNode, { lastPlacedAt }),
      lease: () => ({ jobKind: 'merge-gate', pid: process.pid, caller: 'merge-batch:headless-rescue', ttlMs: leaseTtlMs('merge-gate'),
        cores: prof.cores, ramGb: prof.ramGb, containers: prof.containers }),
    })
    return parsePickDecision(JSON.stringify({ ...decision, ...(lease ? { leaseId: lease.id } : {}) }))
  } catch (err) {
    process.stderr.write(`merge-batch: headless rescue failed (${err?.name || 'Error'}: ${String(err?.message ?? err).split('\n')[0]})\n`)
    return { ...parsePickDecision('{}'), reason: 'headless_rescue_failed' }
  }
}

/** Release a pool-scheduler placement lease (best-effort: a failed release only warns; leases also expire). */
export function releasePoolLease(repo, leaseId, run = spawnSync) {
  if (!leaseId) return
  const argv = [join(SCRIPT_DIR, 'pool-scheduler.mjs'), 'release', '--lease-id', leaseId, '--json']
  const r = run(process.execPath, argv, { cwd: repo, env: ensureKovoTmpEnv(), encoding: 'utf8', timeout: 20_000 })
  if (r?.status !== 0) process.stderr.write(`merge-batch: warning: pool lease ${leaseId} release exited ${r?.status}\n`)
}

/**
 * Fan-out placement over probePool() state: EVERY eligible headless remote for a merge gate; `local` is a candidate
 * only when < 2 remotes are eligible. Load-aware (lib/merge-gate-load-placement.mts): ranked by load per core, then
 * headroom; a node above 1.0 load per core is skipped while a less-loaded one exists; `local` pads last. One
 * GATE_PLACEMENT stderr line per candidate. null when no remote is eligible (the gate's own placement applies).
 * Solo fan-out uses all picks; the bisect pins its two halves to the top-2 (one pick: both halves on it).
 */
export function pickSoloFanoutNodes(poolState, { jobKind = 'merge-gate' } = {}) {
  const nodes = Array.isArray(poolState) ? poolState : poolState?.nodes ?? []
  const cand = (n, d) => ({ name: n.local ? 'local' : n.name, local: !!n.local, load1: n.load1, nproc: n.nproc,
    freeRatio: d?.effectiveFreeRatio ?? 0 })
  const remotes = nodes.filter((n) => !n.local).map((n) => [n, selectNode([n], jobKind)])
    .filter(([, d]) => d?.action === 'place').map(([n, d]) => cand(n, d))
  if (!remotes.length) return null
  const pad = remotes.length >= 2 ? [] : [cand(nodes.find((n) => n.local) ?? { local: true }, null)]
  const plan = planGatePlacement([...remotes, ...pad])
  for (const d of plan.decisions) process.stderr.write(`merge-batch: ${formatGatePlacementLine(d)}\n`)
  return [...plan.hosts]
}
export const pickBisectNodes = (poolState, o = {}) => {
  const p = pickSoloFanoutNodes(poolState, o)
  return p && (p.length >= 2 ? p.slice(0, 2) : [p[0], p[0]])
}

/** Pure: map picked pool node names to SSH host aliases (`local` stays `local`; unknown names pass through). */
export function resolveBisectHosts(picked, nodes) {
  if (!picked) return null
  const byName = new Map((nodes ?? []).map((n) => [n.name, n]))
  return picked.map((name) => (name === 'local' ? 'local' : byName.get(name)?.host ?? name))
}

/**
 * Fan-out / bisect placement: probe the pool once per round and resolve `pick`'s nodes to hosts. null (no eligible
 * remote, or a config/probe error) leaves gates on the gate's own remote/local placement; an error is reported on
 * stderr so it is never confused with "no eligible node".
 */
async function probeHosts(pick, what) {
  try {
    const nodes = loadPoolConfig()
    return resolveBisectHosts(pick(await probePool({ nodes })), nodes)
  } catch (err) {
    const kind = err?.name || 'Error'
    const msg = String(err?.message ?? err).split('\n')[0].slice(0, 200)
    process.stderr.write(`merge-batch: ${what} placement failed (${kind}: ${msg}); using the gate's remote/local placement\n`)
    return null
  }
}
export const defaultBisectHosts = () => probeHosts(pickBisectNodes, 'bisect')
export const defaultSoloFanoutHosts = () => probeHosts(pickSoloFanoutNodes, 'solo fan-out')
/** Solo fan-out pool picker. Injected gates (tests) never probe the real pool unless a picker is injected too. */
const soloHostPicker = (deps, remoteGate) => deps.pickSoloFanoutHosts
  || (deps.gate || process.env.KOVO_MERGE_BATCH_GATE_CMD || remoteGate === 'off' ? async () => null : defaultSoloFanoutHosts)

/**
 * Default gate: remote via pool-scheduler remote-gate (exit 75 => unreachable: one sibling headless node via
 * `pick --exclude-node`, then the local worktree gate), else local worktree gate.
 * A PASS already recorded in refs/notes/gate-cache for the identical tip tree + base tree + gate fingerprint
 * skips the run (scripts/lib/gate-tree-cache.mts); every fresh PASS is recorded there (never on --dry-run).
 * Every placement is a leased pool-scheduler pick (bounded re-pick on transient capacity waits): bisect pins and `local`
 * halves pick on their pinned node (`--node-name`; an unplaceable remote pin re-picks unpinned); leases are renewed every
 * 60s while a remote or scheduler-held local gate runs and always released (lib/merge-gate-placement.mjs).
 * io (tests): { spawnSync, runLogged } replace the pool-scheduler pick/release and gate process runners; { sleep, now,
 * renewLease } replace the placement-wait clock / lease renewal. io.shardedGate (runBatch: lib/remote-sharded-gate.mts)
 * shards unpinned gates of every fast-suite lane (decided once on the merged tip) over 2..3 headless nodes
 * (null => the single-node gate below).
 */
export function makeDefaultGate(opts, io = {}) {
  const runSync = io.spawnSync || spawnSync
  const runGate = io.runLogged || runLogged
  const customCmd = process.env.KOVO_MERGE_BATCH_GATE_CMD || ''
  const gateCmd = mergeGateCmd()
  const say = (m) => process.stderr.write(`${m}\n`)
  const logDir = join(opts.stateDir, 'merge-logs')
  async function local({ baseSha, tipSha, logPath }) {
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-gate-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(opts.repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
      const reuse = buildReusable(opts.repo, baseSha, tipSha)
      linkWorktreeDeps(opts.repo, wt, [...WORKTREE_DEP_LINKS, ...(reuse.ok ? ['build'] : [])])
      if (!reuse.ok && existsSync(join(opts.repo, 'build'))) {
        process.stderr.write(`merge-batch: not sharing build/ with the gate worktree (${reuse.reason}); gate prebuilds fresh\n`)
      }
      const env = {
        KOVO_CONTRACT_BASE: baseSha, KOVO_GATE_BASE_REF: baseSha, KOVO_MERGE_STREAM_BASE: opts.base, KOVO_MERGE_BATCH_TIP: tipSha,
      }
      const rc = await runGate('bash', ['-c', gateCmd], { cwd: wt, logPath, env })
      if (rc === 0) {
        const seed = promoteMainSeed({ root: wt, from: join(wt, '.kovo', 'tsc.tsbuildinfo') }, tipSha, opts.base)
        if (seed.promoted) process.stderr.write(`merge-batch: promoted the green gate tsc buildinfo to ${seed.file}\n`)
        // runMergeBatch owns the cache (promoted only once tipSha lands); bare makeDefaultGate callers never land.
        if (opts.buildCache && !opts.dryRun) opts.buildCache.stage(wt, tipSha)
      }
      return { ok: rc === 0, host: 'local', rc }
    } finally {
      git(opts.repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
  }
  const idEnv = identityEnv(opts.repo)
  const timingsPath = join(opts.stateDir, GATE_TIMINGS_FILE)
  return async function gate(req) {
    const key = gateCacheKey(git, opts.repo, { baseSha: req.baseSha, tipSha: req.tipSha, gateCmd })
    const cached = lookupGateCache(git, opts.repo, key)
    if (cached.hit) {
      process.stderr.write(`merge-batch: gate-cache hit (tree ${short(key.tree)}, base tree ${short(key.baseTree)}); skipping ${gateCmd}\n`)
      return { ok: true, host: 'cache', cached: true, rc: 0, logPath: '' }
    }
    const t = Date.now()
    let placeMs = 0 // LANDING_TIMING gate_place: gate call -> first single-node placement header (pick waits, rescue)
    const started = () => { if (req.onStarted) setImmediate(req.onStarted) } // after this tick's gate child spawn
    const r = await placedGate(req, { placed: () => { placeMs ||= Date.now() - t; started() }, started })
    harvestGateLogTimings(r.logPath, timingsPath) // per-file GATE_FILE_MS -> shard balancing (placement only)
    if (r.ok && !opts.dryRun) recordGatePass(git, opts.repo, key, { host: r.host, env: idEnv })
    return { ...r, placeMs }
  }
  /** hooks.placed(): a single-node gate child spawns this tick; hooks.started(): a sharded attempt began. */
  async function placedGate({ baseSha, tipSha, label, hint, host: pinned }, hooks) {
    mkdirSync(logDir, { recursive: true })
    const logPath = join(logDir, `${slug(label)}-${Date.now()}.log`)
    const mode = customCmd ? 'off' : opts.remoteGate
    const leases = new Set()
    // One leased merge-gate pick (`pin`: { node, excludeNode }); `once` skips the bounded transient re-pick.
    const place = async (pin, once = false) => {
      const pickOnce = () => pickPoolHost(opts.repo, runSync, pin)
      const pick = once ? pickOnce() : await pickWithBoundedWait(pickOnce, { sleep: io.sleep, now: io.now, tag: 'merge-batch' })
      if (pick.leaseId) leases.add(pick.leaseId)
      return pick
    }
    const drop = (id) => { if (leases.delete(id)) releasePoolLease(opts.repo, id, runSync) }
    const shardedRun = io.shardedGate && mode !== 'off' && !pinned && hint !== 'local'
      ? io.shardedGate({ repo: opts.repo, baseSha, tipSha, baseRef: opts.base, label, logPath, gateCmd, timingsPath }) : null
    // Its shards spawn only after async placement: the post-gate checks' blocking work may overlap that wait, and any
    // delay it adds to the shards is bounded by the post-gate time it takes off the critical path.
    if (shardedRun) hooks.started()
    const sharded = shardedRun ? await shardedRun : null
    // Every gate log starts with its GATE_PLACEMENT header (newest placement first: a sibling retry sits above).
    const header = (node, host, reason, p) => writeGateLogPlacement(logPath, { node, host, reason, scores: p?.scores ?? [] })
    const mark = (node, host, reason, p) => (hooks.placed(), header(node, host, reason, p))
    if (sharded) return (header(sharded.host, sharded.host, 'sharded', null), sharded)
    let host = ''
    let placedVia = ''
    let pick = null
    // Bisect pins and `local` halves are leased picks on that node; a remote pin that cannot place re-picks unpinned.
    const target = mode === 'force' ? (pinned && pinned !== 'local' ? pinned : '') : pinned || (hint === 'local' ? 'local' : '')
    if (mode !== 'off') {
      if (target) pick = await place({ node: target }, target !== 'local')
      if (target !== 'local' && pick?.action !== 'place') pick = await place({})
      // Headless-first: the scheduler chose `local` / could not place -> any online headless node >= 10% headroom.
      if (target !== 'local' && !pick.host) {
        const rescue = await (io.headlessRescue || placeHeadlessRescue)()
        if (rescue.leaseId) leases.add(rescue.leaseId)
        if (rescue.host) {
          if (pick.leaseId) drop(pick.leaseId)
          const was = pick.node || pick.reason || 'wait'
          say(`merge-batch: headless rescue placed ${label} on ${rescue.node || rescue.host} (scheduler: ${was})`)
          pick = rescue
          placedVia = `headless_rescue:${was}`
        }
      }
      host = pick.host
      const why = pick.action === 'place' ? `placed ${pick.node || 'local'}` : pick.reason || 'wait'
      const then = mode === 'force' ? 'remote gate unavailable (--remote-gate force)' : 'gate runs locally'
      if (!host && target !== 'local') say(`merge-batch: no headless pool node placeable for ${label} (${why}); ${then}`)
    }
    // The placement leases cover the whole gate (remote, sibling retry, or local fallback) and are always released.
    try {
      if (!host && mode === 'force') return { ok: false, unavailable: true, host: 'no-headless-node', rc: REMOTE_UNREACHABLE, logPath }
      for (let attempt = 0; host && attempt < 2; attempt++) {
        mark(pick?.node || host, host, placedVia || pick?.reason || 'placed', pick)
        const r = await remote(host, pick?.leaseId, { baseSha, tipSha, label, logPath })
        if (r.rc !== REMOTE_UNREACHABLE) return { ok: r.rc === 0, host, rc: r.rc, logPath }
        if (mode === 'force' && attempt === 1) return { ok: false, unavailable: true, host, rc: r.rc, logPath }
        // Exit 75 (unreachable): one sibling headless node before the local fallback; the dead node's lease goes now.
        if (pick?.leaseId) drop(pick.leaseId)
        const failed = host
        pick = attempt === 0 ? await place({ excludeNode: failed }, true) : null
        host = pick?.action === 'place' && pick.host !== failed ? pick.host : ''
        placedVia = `sibling_retry:${failed}_unreachable`
        if (host) say(`merge-batch: remote gate on ${failed} unreachable; retrying ${label} on sibling ${host}`)
        else if (mode === 'force') return { ok: false, unavailable: true, host: failed, rc: r.rc, logPath }
      }
      // A held local pick is renewed like a remote one; else the one logged forced-lease path (lib/merge-gate-local-lease.mts).
      const held = pick?.action === 'place' && !pick.host && leases.has(pick.leaseId)
      const unlease = held ? startLeaseHeartbeat(pick.leaseId, { renew: io.renewLease, tag: 'merge-batch', log: say })
        : await leaseLocalGate({ reason: mode === 'off' ? 'remote_gate_off' : 'no_remote_eligible', label })
      const retried = placedVia.startsWith('sibling_retry')
      mark('local', 'local', localGateReason({ remoteGateOff: mode === 'off', held, retried, pickReason: pick?.reason }), pick)
      try { return { ...(await local({ baseSha, tipSha, logPath })), logPath } } finally { unlease() }
    } finally {
      for (const id of [...leases]) drop(id)
    }
  }
  /** Run the default gate on `host` via pool-scheduler remote-gate, renewing `leaseId` while it runs; resolves { rc }. */
  async function remote(host, leaseId, { baseSha, tipSha, label, logPath }) {
    const args = [join(SCRIPT_DIR, 'pool-scheduler.mjs'), 'remote-gate', '--host', host, '--repo', opts.repo, '--sha', tipSha,
      '--base-sha', baseSha, '--base-ref', opts.base, '--gate-cmd', gateCmd]
    if (LABEL_RE.test(label)) args.push('--branch', label)
    // runLogged is an async child, so the in-process heartbeat timer fires while the remote gate runs.
    const stopHeartbeat = startLeaseHeartbeat(leaseId ?? '', { renew: io.renewLease, tag: 'merge-batch', log: say })
    try { return { rc: await runGate(process.execPath, args, { cwd: opts.repo, logPath, env: {} }) } } finally { stopHeartbeat() }
  }
}

/** Snapshot of an existing red lock (inode + exact content), or null when absent / unreadable. */
export function snapshotRedLock(lockFile) {
  try {
    const st = statSync(lockFile, { bigint: true })
    return { ino: st.ino.toString(), content: readFileSync(lockFile, 'utf8') }
  } catch { return null }
}

/** BH20-02: a --clear-red-lock waiver covers ONLY the exact lock observed at preflight; a new/rewritten lock is not waived. */
export function isWaivedRedLock(lockFile, waived) {
  if (!waived) return false
  const cur = snapshotRedLock(lockFile)
  return !!cur && cur.ino === waived.ino && cur.content === waived.content
}

export const MERGE_HOOK_ENV_KEYS = ['KOVO_MERGE_AUTO_PUSH', 'KOVO_MERGE_AUTO_SYNC_FARM']
/** Read the post-landing opt-ins once, then delete them so no gate / child test / temp-repo run inherits them. */
export function consumeMergeHookEnv(env = process.env) {
  const out = { push: env.KOVO_MERGE_AUTO_PUSH === '1', syncWarmFarm: env.KOVO_MERGE_AUTO_SYNC_FARM === '1' }
  for (const k of MERGE_HOOK_ENV_KEYS) delete env[k]
  return out
}

/**
 * Programmatic entry. deps (all optional, injectable for hermetic tests):
 *   gate({ baseSha, tipSha, label, branches, hint: 'any'|'remote'|'local', onStarted }) => Promise<{ ok, unavailable?, host?, logPath?,
 *     placeMs? }> (onStarted(): the gate child is running -> the tip's post-gate checks start beside it)
 *   kernelReview({ repo, worktree, base, branch }) => { ok, note? } (preflight per branch + every landing tip)
 *   postMergeReview({ repo, baseSha, headSha, branches, stateDir, queueFile }) => start result (fire-and-forget;
 *     default: detached scripts/lib/post-merge-review.mts child)
 *   rerunOnBase({ repo, baseSha, files }) => Promise<{ ok, failedCases, error }> (ONE base re-run of failing tests; 3x:
 *     >=2/3 red -> MAIN_RED lock, 1/3 FLAKY (same cases) -> ledger + quarantine, one re-gate lands on a pass; default: a
 *     pool node via runRemoteJob, local worktree fallback — lib/merge-batch-remote-rerun.mts)
 *   flakyDispatch: Partial<FlakyDispatchDeps> (fix-worker spawn for the first FLAKY row per test; lib/flaky-test-dispatch.mts)
 *   wrapGate(gate) => gate (speculative train: reuse an exact base+tree speculative verdict, observe the head tip)
 *   pickBisectHosts() / pickSoloFanoutHosts() => Promise<string[] | null> (bisect pair / solo fan-out pool hosts)
 *   runHook(cmd, args, { cwd, timeoutMs }) => { status, stderr, error? } (push/fetch/post-landing hooks; landingGitTimeoutMs)
 *   onLanded({ branches, sha }) (settle tickets once their landing is pushed; runQueuedBatch: queue markLanded)
 *   startSync() (pool sync after each pushed landing; default sync-remote-main.mjs --async, off with skipSync)
 *   claimedAt: { [branch]: ms } (merge-train claim times -> LANDING_TIMING `claim`; lib/merge-batch-landing-timing.mts)
 *   now() => ms
 */
export async function runMergeBatch(rawOpts, deps = {}) {
  const repo = resolve(rawOpts.repo || git(process.cwd(), ['rev-parse', '--show-toplevel']).out)
  const buildCache = createBuildCache(repo, (m) => process.stderr.write(`${m}\n`))
  const startedAt = (deps.now || Date.now)() // LANDING_TIMING: the merge-lock wait starts here
  const run = async () => {
    try { return await runBatch({ ...rawOpts, repo }, deps, buildCache, startedAt) } finally { buildCache.dispose() }
  }
  // The merge lock is held across gate + landing so merge-stream.sh never lands underneath us (dry-runs never land).
  const held = rawOpts.dryRun ? { acquired: true, value: await run() } : await withBatchMergeLock(repo, run, buildCache.log)
  return held.acquired ? held.value : lockUnavailableSummary(repo, rawOpts, held.reason)
}

const stateDirOf = (o) => o.stateDir || process.env.KOVO_GATE_STATE_DIR || join(homedir(), '.config', 'kovo')

async function runBatch(rawOpts, deps, buildCache, startedAt) {
  const envHooks = consumeMergeHookEnv()
  const repo = rawOpts.repo
  const opts = {
    repo, base: rawOpts.base || 'main', remoteGate: rawOpts.remoteGate || 'auto', clearRedLock: !!rawOpts.clearRedLock,
    push: (!!rawOpts.push || envHooks.push) && process.env.KOVO_MERGE_NO_PUSH !== '1',
    syncWarmFarm: !!rawOpts.syncWarmFarm || envHooks.syncWarmFarm,
    dryRun: !!rawOpts.dryRun,
    stateDir: stateDirOf(rawOpts),
    opusReview: rawOpts.opusReview !== false && process.env.KOVO_NO_OPUS_REVIEW !== '1', integration: !!rawOpts.integration,
    buildCache,
  }
  opts.queueFile = rawOpts.queueFile || process.env.KOVO_REVIEW_QUEUE_FILE || join(opts.stateDir, 'review-queue.json')
  const now = deps.now || Date.now
  const t0 = now()
  const gate = (deps.wrapGate || ((g) => g))(deps.gate || makeDefaultGate(opts, { shardedGate: runShardedRemoteGate }))
  const remotePlacement = !process.env.KOVO_MERGE_BATCH_GATE_CMD && opts.remoteGate !== 'off'
  // Injected gates (tests) never probe the real pool unless a picker is injected too.
  const bisectHosts = deps.pickBisectHosts || (deps.gate || !remotePlacement ? async () => null : () => defaultBisectHosts())
  const soloHosts = soloHostPicker(deps, opts.remoteGate)
  const kernelReview = deps.kernelReview || defaultKernelReview
  const say = (m) => process.stderr.write(`${m}\n`)
  const timing = createLandingTiming({ now, startedAt, claimedAt: deps.claimedAt || {}, logDir: join(opts.stateDir, 'merge-logs'), say })
  timing.shared.lock = t0 - startedAt
  const isKernelTest = (f) => isKernelOrCriticalTestFileWithTags(f, repo) // kernel/FP-corpus: lock red, never FLAKY
  const rerunOnBase = deps.rerunOnBase || makeRemoteRerunOnBase({ pickHosts: soloHosts, runRemoteJob, local: rerunTestsOnBase, say,
    exists: (r, sha, f) => git(r, ['cat-file', '-e', `${sha}:${f}`], { allowFail: true }).ok })
  const mainRed = createMainRedClassifier({ repo, rerunOnBase, say, isKernelTest })
  const flaky = createFlakyTracker({ repo, stateDir: opts.stateDir, dryRun: opts.dryRun, identityEnv: identityEnv(repo), isKernelTest,
    now, say, dispatch: { ...defaultFlakyDispatchDeps(say), ...deps.flakyDispatch } })
  const postMergeReview = deps.postMergeReview || startPostMergeReview
  const opusCleared = new Map() // branch sha -> 'PREMERGE_NOTE' (a bound premerge note; the range review may skip)
  const opusFindings = [] // never filled pre-merge any more (post-merge findings live in the ledger); wire-compat
  let postMerge = null
  const landingChecks = deps.landingChecks || runLandingChecks
  const idEnv = identityEnv(repo)
  const warn = (m) => say(`merge-batch: warning: ${m}`)
  const publisher = createLandingPublisher({ repo, base: opts.base, push: opts.push && !opts.dryRun, now, say, warn,
    stateDir: opts.stateDir, timeoutMs: deps.landingGitTimeoutMs || LANDING_GIT_TIMEOUT_MS, // a stalled origin fails the push, never wedges
    run: deps.runHook || defaultRunHook, revParse: (ref) => revParse(repo, ref), isAncestor: (a, b) => isAncestor(repo, a, b),
    startSync: deps.startSync || (deps.skipSync ? () => {} : () => spawnRemoteSync(repo, warn)),
    onLanded: (l) => timing.time(publishing, 'queue_write', () => deps.onLanded?.(l)) })
  let publishing = {} // LANDING_TIMING phases of the landing publisher.land() is publishing (sync: never interleaved)
  const branchNames = [...new Set(rawOpts.branches || [])]
  const order = branchNames // summary rows follow input order, not landing order
  const results = new Map()
  // `logPath` (gate log of a failed row) lets kovo-dispatch --auto-repair summarize + classify the bounce.
  const set = (name, status, sha = '', note = '', logPath = '') => {
    results.set(name, { branch: name, status, sha, elapsedMs: now() - t0, note, ...(logPath ? { logPath } : {}) })
  }
  let gateCalls = 0
  let landings = 0
  const summary = () => ({ base: opts.base, baseSha: revParse(repo, opts.base), dryRun: opts.dryRun, gateCalls, landings, elapsedMs: now() - t0,
    results: order.map((n) => results.get(n) || { branch: n, status: 'UNRESOLVED', sha: '', elapsedMs: now() - t0, note: 'internal: no verdict recorded' }),
    merged: order.filter((n) => ['MERGED', 'WOULD_MERGE'].includes(results.get(n)?.status)),
    failed: order.filter((n) => results.get(n)?.status === 'GATE_FAILED'),
    opusFindings, ...(Object.keys(hooks).length ? { hooks } : {}), ...(postMerge ? { postMergeReview: postMerge } : {}) })
  let hooks = {}

  // --- Step 1: preflight ------------------------------------------------------------------------
  const lockFile = join(opts.stateDir, 'main-red.lock')
  const redWhy = () => describeRedLock(lockFile) // reason + structured failed_jobs / failed_tests
  const blockRed = (group, ctx) => {
    const note = `${ctx} (${redWhy()}); ${opts.base} not moved — fix base and re-run with --clear-red-lock`
    for (const b of group) set(b.name, 'BLOCKED_RED_MAIN', b.sha, note)
  }
  // BH20-02: --clear-red-lock waives only this exact snapshot (null when no lock existed: any later lock blocks).
  const waivedRedLock = opts.clearRedLock ? snapshotRedLock(lockFile) : null
  if (existsSync(lockFile) && !opts.clearRedLock) {
    const why = redWhy()
    for (const n of branchNames) set(n, 'BLOCKED_RED_MAIN', '', `main is locked red (${why}); fix base and re-run with --clear-red-lock`)
    return summary()
  }
  const startBase = revParse(repo, opts.base)
  if (!startBase) throw new Error(`base ref '${opts.base}' does not resolve to a commit`)
  const pending = []
  for (const name of branchNames) {
    const sha = revParse(repo, rawOpts.pins?.[name] || name) // --from-queue: exactly the claimed SHA
    if (!sha) set(name, 'MISSING', '', 'branch does not resolve')
    else if (isAncestor(repo, sha, startBase)) set(name, 'NOOP', sha, `already in ${opts.base}`)
    else pending.push({ name, sha })
  }
  const candidates = []
  if (pending.length) {
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(repo, ['worktree', 'add', '--quiet', '--detach', wt, startBase])
      for (const b of pending) {
        const pre = git(wt, ['rev-parse', 'HEAD']).out
        if (!git(wt, ['merge', '--no-edit', '-q', '-m', `Merge ${b.name} (merge batch preflight)`, b.sha], { env: idEnv, allowFail: true }).ok
          && !resolveManifestConflict({ worktree: wt, base: pre, branch: b.name, depsSource: repo,
            env: { ...process.env, ...idEnv } }).ok) {
          git(wt, ['merge', '--abort'], { allowFail: true }); git(wt, ['reset', '--hard', '-q', pre], { allowFail: true })
          set(b.name, 'CONFLICT_DEFERRED', b.sha, 'conflicts with an earlier batch branch; re-queue after this batch')
          continue
        }
        const kr = await timing.timeAsync(timing.shared, 'preflight_review',
          () => kernelReview({ repo, worktree: wt, base: pre, branch: b.name }))
        if (!kr.ok) {
          git(wt, ['reset', '--hard', '-q', pre])
          set(b.name, 'BLOCKED_KERNEL_REVIEW', b.sha, kr.note || 'independent kernel review lane (R3-05) required')
          continue
        }
        candidates.push(b)
      }
    } finally {
      git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
  }
  timing.shared.preflight = now() - t0

  // A tree+base-bound premerge note skips ONLY the seam review, and only for a SOLO landing on the exact base it binds.
  const clearNote = ([b, ...rest], baseSha) => opts.opusReview && !rest.length && !b.carry && verifyPremergeReview({ repo,
    branchSha: b.sha, baseSha, opusReviewSha: rawOpts.opusReviewShas?.[b.name] || null }).ok && opusCleared.set(b.sha, 'PREMERGE_NOTE')

  // --- Step 2/3: speculative gate + parallel binary bisect ----------------------------------------
  const state = { base: startBase }
  const label = (group) => `merge-batch-${group.length}-${slug(group[0].name)}`
  async function test(group, hint, host) {
    const baseSha = state.base
    const rec = {} // LANDING_TIMING compose + gate of this group
    const built = timing.time(rec, 'compose', () => buildTip(repo, baseSha, group, idEnv))
    for (const c of built.conflicts) set(c.name, 'CONFLICT_DEFERRED', c.sha, `conflicts on ${short(baseSha)}`)
    if (!built.included.length) return { group: [], pass: false }
    if (built.tip === baseSha) { for (const b of built.included) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`); return { group: [], pass: false } }
    gateCalls += 1
    const names = built.included.map((b) => b.name)
    let onStarted
    const started = new Promise((res) => { onStarted = res })
    const gated = timing.timeAsync(rec, 'gate', () => gate({
      baseSha, tipSha: built.tip, label: label(built.included), hint, ...(host ? { host } : {}), branches: names, onStarted }))
    // The tip's post-gate checks start once the gate child runs (off the critical path; land() awaits them) — never
    // before it, so their blocking spawns cannot delay the gate. A gate that never signals start: after it settles.
    const checks = Promise.race([started, gated.catch(() => {})])
      .then(() => postGateChecks(baseSha, built.tip, names, rec)).catch(() => null)
    const g = await gated
    rec.gate_place = (rec.gate_place ?? 0) + (g.placeMs ?? 0)
    // gatedTip: a reused speculative verdict lands its exact gated commit (same base + tree, checked by the wrapper).
    return { group: built.included, baseSha, tip: g.gatedTip || built.tip, pass: !!g.ok, passedAt: now(),
      unavailable: !!g.unavailable, logPath: g.logPath || '', host: g.host || '', timing: rec, checks }
  }
  /** Pre-landing checks of the exact (base, tip, members): the merge-stream.sh parity lanes (Docker boundary fidelity +
   *  `--integration` early Layer-1; started first: an async child) and R3-05 bound to the tip (manifest + kernel range
   *  read from tip's tree on baseSha; its checker is a blocking spawnSync). Both only read the tip. */
  const postGateChecks = async (baseSha, tip, refs, rec) => {
    const lc = timing.timeAsync(rec, 'landing_checks', () => landingChecks({ repo, baseSha, tipSha: tip, refs,
      integration: opts.integration, stateDir: opts.stateDir }))
    const kr = timing.timeAsync(rec, 'kernel_review', () => reviewLandingTip({ repo, base: baseSha, tip,
      review: (worktree) => kernelReview({ repo, worktree, base: baseSha, branch: refs.join(',') }) }))
    const [k, l] = await Promise.all([kr, lc])
    return { baseSha, tip, refs: refs.join(','), kr: k, lc: l }
  }
  const opusNote = (b) => {
    const v = opusCleared.get(b.sha)
    return v ? `; opus=${v}` : ''
  }
  async function land(res, externalRetries) {
    let external = false
    if (!opts.dryRun) {
      const actual = revParse(repo, opts.base)
      if (actual !== state.base) { state.base = actual; external = true } // someone else pushed while we gated
    }
    if (res.baseSha !== state.base) { // base moved since this tip was built: re-merge + re-gate (never land an ungated tree)
      if (!external) return solve(res.group, externalRetries) // our own sibling landing
      if (externalRetries <= 0) { for (const b of res.group) set(b.name, 'BASE_MOVED', b.sha, `${opts.base} kept moving (${short(state.base)}); re-run`); return }
      return solve(res.group, externalRetries - 1)
    }
    const branches = res.group.map((b) => b.name)
    const rec = res.timing
    if (!opts.dryRun) res = { ...res, tip: timing.time(rec, 'quarantine', () => flaky.quarantineOnto(res.tip)) } // FLAKY rides along
    // The checks started beside the gate count only for this exact (base, tip, members); a quarantine commit, a reused
    // speculative tip or a failed pre-start re-runs them here. The kernel review verdict is consulted first.
    const { kr, lc } = await timing.timeAsync(rec, 'post_gate', async () => {
      const pre = await res.checks
      const same = pre && pre.baseSha === res.baseSha && pre.tip === res.tip && pre.refs === branches.join(',')
      return same ? pre : postGateChecks(res.baseSha, res.tip, branches, rec)
    })
    if (!kr.ok) { // block only kernel-lane members (solo or group alike); the rest are not to blame and re-gate solo
      const tickets = res.group.filter((b) => !b.carry)
      const iso = partitionKernelMembers({ repo, baseSha: res.baseSha, tip: res.tip, members: tickets })
      const note = `landing tip ${short(res.tip)} on ${short(res.baseSha)}: ${kr.note || 'R3-05 review required'}`
      // No kernel-lane member: the review itself faulted (nobody to blame) -> transient, never a re-roll loop.
      const blame = blameVerdict(iso.kernel, 'no member touches the kernel lane')
      if (blame.kind === 'inconclusive') { for (const b of tickets) set(b.name, 'GATE_UNAVAILABLE', b.sha, note); return }
      for (const b of blame.value) set(b.name, 'BLOCKED_KERNEL_REVIEW', b.sha, iso.failClosed ? `${note}; ${iso.failClosed}` : note)
      return iso.clean.length ? soloFanout(iso.clean, externalRetries) : undefined
    }
    // A landing fault takes the gate-failure path (MAIN_RED / transient classification), then splits down to solo
    // runs; bisect (not the rolling fan-out, which re-groups passers) so every re-landing group strictly shrinks.
    if (!lc.ok) return settleFail({ ...res, group: res.group.filter((b) => !b.carry), unavailable: lc.fault === 'infra',
      logPath: lc.logPath, landingFault: lc.reason }, externalRetries, bisect)
    // Check for a new red lock. The flock'd fast-forward checks again before stamping the tip.
    if (!opts.dryRun && existsSync(lockFile) && !isWaivedRedLock(lockFile, waivedRedLock)) {
      blockRed(res.group, 'main became locked red while the gate ran'); return
    }
    if (opts.dryRun) {
      state.base = res.tip; clearNote(res.group, res.baseSha)
      for (const b of res.group) set(b.name, 'WOULD_MERGE', res.tip, `dry-run tip ${short(res.tip)}${opusNote(b)}`)
      return
    }
    // Flocked prepare (red lock / CAS / ff-feasibility / stamp) -> push -> local follow: origin never moves on a refusal.
    const tickets = res.group.filter((b) => !b.carry)
    const landing = { group: landings + 1, sha: res.tip, branches: tickets.map((b) => b.name), passedAt: res.passedAt }
    publishing = rec
    const out = timing.time(rec, 'publish', () => publisher.land(landing, (stage) => timing.time(rec, 'ff', () =>
      fastForward(repo, opts.base, res.baseSha, res.tip, `batch [${branches.join(',')}]`, lockFile, waivedRedLock, stage))))
    if (out.kind === 'rejected') {
      const carry = { name: `origin/${opts.base}`, sha: out.originTip, carry: true } // origin's landings ride first
      if (externalRetries > 0) return solve([carry, ...tickets], externalRetries - 1)
      for (const b of tickets) set(b.name, 'BASE_MOVED', b.sha, `origin/${opts.base} kept moving (${short(carry.sha)}); re-run`)
      return
    }
    if (out.kind === 'landed') {
      state.base = res.tip
      landings += 1
      timing.landed({ group: landings, sha: res.tip, branches: landing.branches, phases: rec, logPath: res.logPath })
      flaky.confirmLanded(res.tip)
      buildCache.promote(res.tip); clearNote(res.group, res.baseSha)
      const note = `${res.host ? `gate@${res.host}` : 'gated'}; batch of ${res.group.length}${res.flakyNote ? `; ${res.flakyNote}` : ''}`
      const lag = out.localLag ? `; local ${opts.base} lags origin (${out.localLag})` : ''
      for (const b of res.group) set(b.name, 'MERGED', res.tip, `${note}${opusNote(b)}${lag}`)
      return
    }
    const ff = out.ff
    if (ff.status === 'BLOCKED_RED_MAIN') { blockRed(res.group, 'main became locked red during the fast-forward'); return }
    if (ff.status === 'BASE_MOVED' && externalRetries > 0) {
      state.base = ff.current || revParse(repo, opts.base)
      return solve(res.group, externalRetries - 1)
    }
    for (const b of res.group) set(b.name, ff.status, b.sha, ff.reason || `${opts.base} moved during gate`)
  }
  function fail(res) {
    const status = res.unavailable ? 'GATE_UNAVAILABLE' : 'GATE_FAILED'
    const note = res.landingFault || (res.unavailable
      ? `remote gate unreachable (${res.host})`
      : `gate failed${res.host ? ` @${res.host}` : ''}; log: ${res.logPath || '-'}`)
    for (const b of res.group) set(b.name, status, b.sha, note, res.logPath)
  }
  /** Failed gate: all failing tests red on base too -> MAIN_RED; blame unknown (base re-run errored) -> GATE_UNAVAILABLE
   *  (bounded retry, never branch blame); else blame/`split`. */
  async function settleFail(res, retries, split = soloFanout) {
    const red = res.unavailable ? null : await mainRed.classify({ baseSha: res.baseSha, logPath: res.logPath })
    if (red?.flaky.length) flaky.note(red.flaky)
    if (red?.flakyOnly && !res.landingFault && !res.flakyRegate) { // FLAKY noise: lands ONLY on a passing re-gate
      say(`merge-batch: ${red.note}; re-gating once`)
      const again = await test(res.group, 'any')
      if (!again.group.length) return
      return again.pass ? land({ ...again, flakyNote: 'FLAKY gate, re-gate passed' }, retries)
        : settleFail({ ...again, flakyRegate: true }, retries, split) // red again: normal blame / split
    }
    if (red?.mainRed) { for (const b of res.group) set(b.name, 'MAIN_RED', b.sha, red.note, res.logPath); return }
    if (red?.inconclusive) { for (const b of res.group) set(b.name, 'GATE_UNAVAILABLE', b.sha, red.note, res.logPath); return }
    // An unreachable gate host is nobody's fault (no split); a transient landing fault still isolates per member.
    return (res.unavailable && !res.landingFault) || res.group.length === 1 ? fail(res) : split(res.group, retries)
  }
  /** Red batch: every member solo (one gate per pool node); passers land in rolling groups as slots free up. */
  async function soloFanout(group, retries) {
    const t = now()
    const slots = soloFanoutSlots(await soloHosts())
    const solos = await runRollingFanout(group, slots, { now, say, gateOne: (b, slot) => test([b], slot.hint, slot.host),
      isPass: (res) => res.group.length > 0 && res.pass,
      roll: (passers, slot) => rollPassers(passers, slot, retries),
      isLanded: (res) => ['MERGED', 'WOULD_MERGE'].includes(results.get(res.group[0].name)?.status) })
    const { passed, failed } = partitionSolo(solos)
    say(formatSoloFanoutLine({ batch: group.length, nodes: slots.length, passed: passed.length, failed: failed.length, wallMs: now() - t }))
    for (const res of failed) await settleFail(res, retries) // exact solo log (or MAIN_RED) per failure
  }
  /** One rolling group on a free slot: a lone passer gated on the current base lands as-is, else gate base + group. */
  async function rollPassers(passers, slot, retries) {
    if (passers.length === 1 && passers[0].baseSha === state.base) return land(passers[0], retries)
    const combined = await test(passers.flatMap((res) => res.group), slot.hint, slot.host)
    // A moved base re-gates the group on the new base inside land(); a red group bisects only its own passers.
    if (combined.group.length) await (combined.pass ? land(combined, retries) : settleFail(combined, retries, bisect))
  }
  async function bisect(group, retries) {
    const mid = Math.ceil(group.length / 2)
    const halves = [group.slice(0, mid), group.slice(mid)]
    // Both halves speculate in parallel on the same base: top-2 pool nodes (worker-1 + worker-2), else remote/local.
    const hosts = await bisectHosts()
    const [l, r] = await Promise.all([test(halves[0], 'remote', hosts?.[0]), test(halves[1], 'local', hosts?.[1])])
    for (const res of [l, r]) if (res.group.length && res.pass) await land(res, retries)
    for (const res of [l, r]) {
      if (res.group.length && !res.pass) await settleFail(res, retries, bisect)
    }
  }
  async function solve(group, retries) {
    if (!group.length) return
    const res = await test(group, 'any')
    if (!res.group.length) return
    if (res.pass) return land(res, retries)
    return settleFail(res, retries)
  }
  await solve(candidates, 1)

  // --- Post-landing housekeeping ------------------------------------------------------------------
  if (landings > 0 && !opts.dryRun) {
    if (isWaivedRedLock(lockFile, waivedRedLock)) { try { unlinkSync(lockFile) } catch { /* already cleared */ } }
    hooks = publisher.finish(revParse(repo, opts.base), opts, deps) // catch-up push / pool sync / warm-farm hooks
    postMerge = startLandedReview({ opts, repo, startBase, candidates, results, opusCleared, postMergeReview })
  }
  // FLAKY ledger rows, fix-landing markers and the rule-b action per flaky test (fix worker / structural ticket line).
  const landedNames = order.filter((n) => results.get(n)?.status === 'MERGED')
  try { await flaky.finish({ branches: landedNames, sha: revParse(repo, opts.base) }) } catch (err) {
    say(`FLAKY_LEDGER_ERROR merge-batch: flaky ledger / fix dispatch failed: ${err?.message ?? err}`) // landings stand
  }
  // One clear signal: tests red on the CURRENT base (no green landing since) lock main until a PASS landing clears it.
  const redBase = revParse(repo, opts.base)
  const redTests = mainRed.redOn(redBase)
  if (redTests.length) {
    process.stderr.write(`MAIN_RED base=${redBase} tests=${redTests.join(',')}\n`)
    if (!opts.dryRun) writeMainRedLock(lockFile, { base: opts.base, baseSha: redBase, tests: redTests, at: new Date(now()).toISOString() })
  }
  return summary()
}

/**
 * Post-merge seam review of the whole landed range (pre-batch base..landed base), started fire-and-forget after
 * the landing (and push). Skipped with --no-opus-review or when every landed branch carries a bound premerge note.
 */
function startLandedReview({ opts, repo, startBase, candidates, results, opusCleared, postMergeReview }) {
  const landed = candidates.filter((b) => results.get(b.name)?.status === 'MERGED')
  if (!landed.length) return null
  const headSha = revParse(repo, opts.base)
  const range = { base: startBase, head: headSha, landed: landed.map((b) => b.name) }
  // Intentional skips are ledgered so `merge-queue --status` never reports them as silent review gaps.
  if (!opts.opusReview) { recordReviewSkipped(opts.stateDir, range, 'opus_disabled'); return null }
  if (landed.every((b) => opusCleared.has(b.sha))) {
    recordReviewSkipped(opts.stateDir, range, 'premerge_notes')
    return { started: false, ...range, skipped: 'premerge_notes' }
  }
  try {
    return postMergeReview({ repo, baseSha: startBase, headSha, branches: landed, stateDir: opts.stateDir, queueFile: opts.queueFile })
  } catch (err) {
    process.stderr.write(`merge-batch: warning: post-merge review not started: ${err?.message ?? err}\n`)
    return { started: false, ...range, error: String(err?.message ?? err) }
  }
}

/** Rolling-train consumer: claim every ready ticket, run ONE batch pinned to the claimed SHAs, settle each claim from its
 * verdict, and speculatively gate the next batch on this batch's tip (lib/merge-train-speculative.mts). A crash before
 * verdicts returns unlanded claims to the queue (lib/merge-train-settle.mts). */
export async function runQueuedBatch(o, deps = {}, queueOpts = {}) {
  const repo = resolve(o.repo || git(process.cwd(), ['rev-parse', '--show-toplevel']).out)
  const base = o.base || 'main'
  const stateDir = stateDirOf(o)
  // Consumer-wide opt-ins fold into the tickets' 'default' landing once; each claimed ticket's `landing` decides the rest.
  const envHooks = consumeMergeHookEnv()
  const landing = createCycleLanding({ push: (!!o.push || envHooks.push) && process.env.KOVO_MERGE_NO_PUSH !== '1',
    remoteGate: o.remoteGate || 'auto', syncWarmFarm: envHooks.syncWarmFarm }, (l) => process.stderr.write(`merge-batch: ${l}\n`))
  let specGate = null // speculative gates run only after the head claim fixed the cycle landing
  const gate = deps.gate || ((req) => (specGate ??= makeDefaultGate({ repo, base, remoteGate: landing.resolved().remoteGate, stateDir,
    dryRun: !!o.dryRun }, { shardedGate: runShardedRemoteGate }))(req))
  const treeOf = (r, sha) => git(r, ['rev-parse', '--verify', '--quiet', `${sha}^{tree}`], { allowFail: true }).out
  // A pushed landing is final: early settle errors are deferred; release-on-throw settles contained claims landed.
  const settle = { markLanded, log: (l) => process.stderr.write(`${l}\n`), ...deps.settle }
  const claimedAt = {} // branch -> claim ms (this consume cycle only) -> LANDING_TIMING `claim`
  const claim = (qo) => { const c = dequeueReadyBatch(qo); for (const x of c) claimedAt[x.branch] = (deps.now || Date.now)(); return c }
  const queue = { applyBatchResults, claimableCount, dequeueReadyBatch: claim, releaseClaims: landedAwareRelease({ ...settle,
    releaseClaims, isAncestor: (a, b) => isAncestor(repo, a, b), baseRef: base }) }
  const settleEarly = (po, pd) => runMergeBatch(po, { ...pd, claimedAt, onLanded: deferringOnLanded(po.pins, queueOpts.file, settle) })
  const io = withCycleLanding({ runMergeBatch: settleEarly, gate, buildTip, revParse, treeOf, queue,
    redLockPath: join(stateDir, 'main-red.lock'), ...deps.speculative }, landing)
  // Adaptive batch ceiling = SOLO_ROUNDS_BUDGET x the solo fan-out slots a red batch splits across (merge-train-batch-size.mts).
  const soloSlots = soloFanoutSlots(await soloHostPicker(deps, o.remoteGate || 'auto')()).length
  const s = await runSpeculativeBatches({ ...o, repo, base }, deps, { ...queueOpts, soloSlots }, io)
  return s || { base, dryRun: !!o.dryRun, gateCalls: 0, landings: 0, elapsedMs: 0, results: [], merged: [], failed: [],
    opusFindings: [], queue: { dequeued: 0, settled: null } }
}

async function main(argv) {
  let o
  try { o = parseArgs(argv) } catch (e) { process.stderr.write(`merge-batch: ${e.message}\n${USAGE}`); return 2 }
  if (o.help) { process.stdout.write(USAGE); return 0 }
  const s = await runMergeBatch(o)
  process.stdout.write(o.json ? `${JSON.stringify(s)}\n` : formatTable(s))
  return s.results.every((r) => ['MERGED', 'WOULD_MERGE', 'NOOP'].includes(r.status)) ? 0 : 1
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main(process.argv.slice(2)).then((code) => { process.exitCode = code }, (err) => {
    process.stderr.write(`merge-batch: fatal: ${err?.message ?? err}\n`)
    process.exitCode = 2
  })
}
