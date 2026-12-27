#!/usr/bin/env node
/**
 * Speculative batch merge train (Bors / GitHub-Merge-Queue style).
 *
 * N ready branches -> ONE combined ephemeral merge tip -> ONE gate. PASS fast-forwards <base> in a single CAS ref update. FAIL
 * (not MAIN_RED) ejects the culprits a triage model names (lib/merge-batch-smart-triage.mts), else the owners of every failing
 * test (lib/merge-batch-blame.mts), and re-gates the rest; else each member gates SOLO, one per pool node, rolling landings.
 * A typecheck / static-only FAIL ejects its culprits round by round instead (lib/merge-batch-static-attribution.mts).
 *
 * Invariants (shared with scripts/merge-stream.sh):
 *   - `main-red.lock` blocks everything unless --clear-red-lock (removed after a PASS landing on which all it names passes);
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
 *        state dir                    main-red.lock + merge-logs: --state-dir, else lib/kovo-state-dir.mts `gate`
 *        KOVO_TSC_CACHE_DIR / KOVO_TSC_CACHE_FILE  host incremental-tsc seed a green local gate promotes its buildinfo to
 *                                     (default ~/.cache/kovo/main.tsbuildinfo; scripts/lib/tsc-seed.mts promoteCheckoutSeeds)
 *        KOVO_MERGE_LOCK_WAIT_SEC / KOVO_MERGE_LOCK_DIR  bounded wait (default 3600) / path of the repo-wide
 *                                     kovo-dispatch-merge.lock held across gate + landing (scripts/lib/merge-batch-build-cache.mts)
 * Exit:  0 all candidates landed (or already in base), 1 anything left behind, 2 usage error.
 */
import { spawnSync } from 'node:child_process'
import { TRAIN_KERNEL_REVIEW_CLI, reviewRangeInChild } from './lib/merge-train-kernel-review-child.mts'
import { buildTipInChild, resolveManifestConflictInChild } from './lib/merge-train-compose-child.mts'
import { landingReviewDecision } from './lib/merge-batch-kernel-isolation.mts'
import { assertNever, blameVerdict, faultOutcome, foldInfraVerdict, gateResultOutcome, infraFaultLine, reviewOutcome }
  from './lib/merge-infra-verdict.mts'
import { publishLiveness, unpublishableTickets } from './lib/merge-batch-live-tickets.mts'
import { settlePreflightViolation } from './lib/merge-batch-preflight-review.mts'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { readRedLock } from './lib/main-red-lock-ownership.mts'
import { clearProvenRedLock } from './lib/main-red-lock-proof.mts'
import { resolveKovoStatePath, resolveMergeTrainQueueDir } from './lib/kovo-state-dir.mts'
import { resolveKovoTmpDir } from './lib/kovo-tmpdir.mjs'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { loadPoolConfig, probePool, runRemoteJob } from './pool-scheduler.mjs'
import { createPoolBusy, POOL_HAS_ROOM } from './lib/merge-train-pool-busy.mts'
import { verifyPremergeReview } from './lib/merge-train-git-facts.mts'
import { claimableTickets, criticalClaimable, dequeueReadyBatch, describeRedLock } from './lib/merge-train-queue.mjs'
import { queuePath, readQueue, withQueue } from './lib/merge-train-queue-store.mts'
import { applyBatchResults, markFailed, markLanded, releaseClaims } from './lib/merge-train-settlement.mts'
import { rebaseConflictSiblings } from './lib/merge-train-sibling-rebase.mts'
import { runSpeculativeBatches, speculatePollMsFromEnv } from './lib/merge-train-speculative.mts'
import { memberSelector } from './lib/merge-train-speculative-member-union.mts'
import { writeCriticalLaneRecord } from './lib/merge-train-critical-lane.mts'
import { formatPiggybackEjectLine, leadsFirst, splitPiggybacked } from './lib/merge-batch-piggyback.mts'
import { recordReviewSkipped, startPostMergeReview } from './lib/post-merge-review.mts'
import { git } from './lib/merge-batch-git.mts'
import { DEFAULT_GATE_CMD, announceMainLanding, fastForward, identityEnv, runLandingChecks }
  from './lib/merge-batch-landing.mts'
import { createTipChecks, withSpecChecks } from './lib/merge-batch-spec-checks.mts'
import { entryPriority } from './lib/merge-train-priority.mts'
import { mainLandingPathsIn } from './lib/main-landing-bus.mts'
import { buildReusable, createBuildCache, lockUnavailableSummary, withBatchMergeLock } from './lib/merge-batch-build-cache.mts'
import { plannedShardedGate } from './lib/merge-tip-plan.mts'
import { MAIN_RED_UNKNOWN, createMainRedClassifier, openFlakyTests, rerunTestsOnBase, lockRedBase,
  rerunChecksAtCommits, rerunChecksOnBase } from './lib/merge-batch-main-red.mts'
import { makeRemoteRerunOnBase } from './lib/merge-batch-remote-rerun.mts'
import { probeBaseFiles, spawnGit } from './lib/merge-batch-base-rerun-io.mts'
import { startDetachedProbe } from './lib/gate-worker-health.mts'
import { createGateHealthRecorder } from './lib/gate-worker-health-evidence.mts'
import { createFlakyTracker } from './lib/merge-batch-flaky.mts'
import { defaultFlakyDispatchDeps } from './lib/flaky-test-dispatch.mts'
import { isKernelOrCriticalTestFileWithTags } from './test-tiers.ts'
import { landingTurns, runBinarySplit, runBlameEjection, runSoloFanout, serialLanding } from './lib/merge-batch-solo-fanout.mts'
import { testReachIn } from './lib/merge-batch-flake-attribution.mts'
import { createBatchDecisionLedger } from './lib/merge-batch-decision-ledger.mts'
import { composedTip, createStaticAttribution, redGateOf } from './lib/merge-batch-static-attribution.mts'
import { createSmartTriage, newFailureIn } from './lib/merge-batch-smart-triage.mts'
import { NO_TOP_UP } from './lib/merge-batch-top-up.mts'
import { gateFindings, lineOwnership } from './lib/merge-batch-static-findings.mts'
import { LANDING_GIT_TIMEOUT_MS, createLandingPublisher, defaultRunHook, runPostLandingHooks, spawnRemoteSync }
  from './lib/merge-batch-publish.mts'
import { deferringOnLanded, landedAwareRelease } from './lib/merge-train-settle.mts'
import { createLandingTiming } from './lib/merge-batch-landing-timing.mts'
import { gateRunMs, planRegate } from './lib/merge-batch-regate.mts'
import { DEFAULT_SHARD_REQUEST } from './lib/merge-batch-shard-request.mts'
import { processCodeFreshness } from './lib/merge-train-code-freshness.mts'
import { createCycleLanding, MERGE_HOOK_ENV_KEYS, resolveBatchPush, withCycleLanding } from './lib/merge-batch-ticket-landing.mts'
import { adaptiveCeiling, batchPassRate, ceilingSoloSlots } from './lib/merge-train-batch-size.mts'
import { probeConfiguredGatePoolCapacity as probeGatePool } from './lib/merge-gate-placement.mjs' // configured gate slots
import { batchConflictMessage, composeConflictMessage } from './lib/merge-conflict-message.mts'
import { preflightMergeStep } from './lib/merge-batch-git-verdict.mts'
import { USAGE, formatTable, parseArgs } from './lib/merge-batch-cli.mts'
import { resolvePending } from './lib/merge-batch-pin.mts'
import { findStaleReverts, formatStaleRevert } from './lib/stale-revert-guard.mts'
import { findUnlandedUpstreams, formatUnlandedUpstream } from './lib/unlanded-upstream-guard.mts'
import { blameBranchDefect } from './lib/merge-batch-defect-blame.mts'
import { defaultBisectHosts, defaultSoloFanoutHosts, localGateState, makeDefaultGate } from './lib/merge-batch-default-gate.mts'
export { DEFAULT_GATE_CMD, USAGE, buildReusable, fastForward, formatTable, parseArgs, runPostLandingHooks }
// Default gate + its pool placement: lib/merge-batch-default-gate.mts (re-exported: one public surface).
export { HEADLESS_RESCUE_MIN_RATIO, REMOTE_UNREACHABLE, defaultBisectHosts, defaultSoloFanoutHosts, makeDefaultGate,
  localGateState, pickBisectNodes, pickPoolHost, pickSoloFanoutNodes, placeHeadlessRescue, releasePoolLease,
  resolveBisectHosts, selectHeadlessRescue } from './lib/merge-batch-default-gate.mts'

// Every sharded gate's lane + start placement feed the speculative overlap guard (no speculation beside a full-lane
// pool gate, or beside any gate still placing its shard nodes). Its default gates share one tip plan per (base, tip).
const planned = plannedShardedGate() // one sharded gate + the tip plans it selects from, shared by every default gate

const revParse = (repo, ref) => {
  const r = git(repo, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`], { allowFail: true })
  return r.ok ? r.out : ''
}
const isAncestor = (repo, a, b) => git(repo, ['merge-base', '--is-ancestor', a, b], { allowFail: true }).ok
/** Tri-state ancestry: exit 0 true, 1 false, anything else (bad ref, git error) null = unknown, never "no". */
const ancestry = (repo, a, b) => {
  const r = git(repo, ['merge-base', '--is-ancestor', a, b], { allowFail: true })
  return r.status === 0 ? true : r.status === 1 ? false : null
}
/** The oldest first-parent commit of `ref` containing `sha` (a fast-forward landing: `sha` itself). */
const landingCommitOf = (repo, sha, ref) =>
  git(repo, ['rev-list', '--first-parent', '--ancestry-path', '--reverse', `${sha}..${ref}`], { allowFail: true })
    .out.split('\n').find(Boolean) || sha
const short = (sha) => (sha ? sha.slice(0, 8) : '-')
const slug = (s) => s.replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 60)

/**
 * R3-05 kernel review: the ONE entry point for every merge-batch run (merge train, CLI, --fast-lane, repair
 * merges). Kernel-lane paths of pre-merge..merge (`isTrainSpecialPath`: manifest-unlisted `src/server/kernel/**`
 * files and the manifest itself) go to `trainKernelReview`, which re-runs the trusted checker from this checkout
 * (never the candidate's copy) with a widened manifest. The whole review is an awaited child (the range CLI `cli`), so a
 * pool wait never blocks this event loop. Fails closed when the child names no verdict. A direct run used to call the checker with the plain manifest and so passed a new
 * unlisted kernel file the train blocked; `tests/merge-batch-kernel-lane-unmanifested-file.test.ts` pins parity.
 */
export function defaultKernelReview({ worktree, base }, cli = TRAIN_KERNEL_REVIEW_CLI) {
  return reviewRangeInChild({ worktree, base, cli })
}

/** Solo fan-out pool picker. Injected gates (tests) never probe the real pool unless a picker is injected too. */
const soloHostPicker = (deps, remoteGate) => deps.pickSoloFanoutHosts
  || (deps.gate || process.env.KOVO_MERGE_BATCH_GATE_CMD || remoteGate === 'off' ? async () => null : defaultSoloFanoutHosts)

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

export { MERGE_HOOK_ENV_KEYS } // one list: lib/merge-batch-ticket-landing.mts
/** Resolve the push (`push`: the run's own flag) and the farm-sync opt-in once, then delete them so no gate / child test inherits them. */
export function consumeMergeHookEnv(push, env = process.env) {
  const out = { push: resolveBatchPush(push, env), syncWarmFarm: env.KOVO_MERGE_AUTO_SYNC_FARM === '1' }
  for (const k of MERGE_HOOK_ENV_KEYS) delete env[k]
  return out
}

/**
 * Programmatic entry. deps (all optional, injectable for hermetic tests):
 *   gate({ baseSha, tipSha, label, branches, hint: 'any'|'remote'|'local', onStarted, shardRequest }) => Promise<{ ok, unavailable?,
 *     host?, logPath?, placeMs? }> (onStarted(): the gate child is running -> the tip's post-gate checks start beside it)
 *   kernelReview({ repo, worktree, base, branch }) => TrainKernelReview | { ok, note? } (preflight per branch + every
 *     landing tip; an `infra_fault` = never ran -> GATE_UNAVAILABLE retry, merge-infra-verdict.mts reviewOutcome)
 *   postMergeReview({ repo, baseSha, headSha, branches, stateDir, queueFile }) => start result (fire-and-forget;
 *     default: detached scripts/lib/post-merge-review.mts child)
 *   rerunOnBase({ repo, baseSha, files }) => Promise<{ ok, failedCases, error }> (ONE base re-run of failing tests; 3x:
 *     >=2/3 red -> MAIN_RED lock, 1/3 FLAKY (same cases) -> ledger, one re-gate lands on a pass; default: a
 *     pool node via runRemoteJob, local worktree fallback — lib/merge-batch-remote-rerun.mts)
 *   rerunChecksAtCommits({ repo, baseSha, commits, phases }) (static attribution; default: one pool placement)
 *   flakyDispatch: Partial<FlakyDispatchDeps> (fix-worker spawn for the first FLAKY row per test; lib/flaky-test-dispatch.mts)
 *   wrapGate(gate) => gate (speculative train / critical lane: reuse an exact base+tree stacked verdict, observe the head tip)
 *   pickBisectHosts() / pickSoloFanoutHosts() => Promise<string[] | null> (bisect pair / solo fan-out pool hosts)
 *   runHook(cmd, args, { cwd, timeoutMs }) => { status, stderr, error? } (push/fetch/post-landing hooks; landingGitTimeoutMs)
 *   onLanded({ branches, sha }) (settle tickets once their landing is pushed; runQueuedBatch: queue markLanded)
 *   startSync() (pool sync after each pushed landing; default sync-remote-main.mjs --async, off with skipSync)
 *   claimedAt: { [branch]: ms } (merge-train claim times -> LANDING_TIMING `claim`; lib/merge-batch-landing-timing.mts)
 *   claimWindow: ClaimWindow (speculative / critical pass: its speculative gate + settle clock -> LANDING_TIMING claim split)
 *   startHealthProbe({ repo, sha, logPath }) (gate host left drained: probe it; default: detached lib/gate-worker-health.mts --probe)
 *   poolBusy: PoolBusy (may a named culprit gate beside the rest's retest; default: the train's pool probe)
 *   topUp(kept) => ClaimOpts | null (waiting tickets that join a red batch's retest; lib/merge-batch-top-up.mts)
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
  if (held.acquired) return held.value
  const s = lockUnavailableSummary(repo, rawOpts, held.reason) // nothing gated: an infra fault, never a spent attempt
  process.stderr.write(`${infraFaultLine({ site: 'gate', branches: s.results.map((r) => r.branch), fault: 'setup',
    detail: held.reason })}\n`)
  return { ...s, results: s.results.map((r) => ({ ...r, outcome: 'infra_fault', fault: 'setup' })) }
}

async function runBatch(rawOpts, deps, buildCache, startedAt) {
  const envHooks = consumeMergeHookEnv(rawOpts.push)
  const repo = rawOpts.repo
  const opts = {
    repo, base: rawOpts.base || 'main', remoteGate: rawOpts.remoteGate || 'auto', clearRedLock: !!rawOpts.clearRedLock,
    clearRedLockIf: rawOpts.clearRedLockIf || null,
    push: envHooks.push,
    syncWarmFarm: !!rawOpts.syncWarmFarm || envHooks.syncWarmFarm,
    dryRun: !!rawOpts.dryRun, pins: rawOpts.pins || {}, // branch -> claimed SHA (queue claim / CLI --pin)
    stateDir: rawOpts.stateDir || resolveKovoStatePath('gate'), // --state-dir, else the ONE merge-train state resolver
    queueDir: rawOpts.stateDir || resolveMergeTrainQueueDir(), // landing bus + flake ledger dir; --state-dir is both
    opusReview: rawOpts.opusReview !== false && process.env.KOVO_NO_OPUS_REVIEW !== '1', integration: !!rawOpts.integration,
    buildCache,
  }
  opts.queueFile = rawOpts.queueFile || process.env.KOVO_REVIEW_QUEUE_FILE || join(opts.stateDir, 'review-queue.json')
  const now = deps.now || Date.now, t0 = now()
  const gate = (deps.wrapGate || ((g) => g))(deps.gate || makeDefaultGate(opts, { planned }))
  const remotePlacement = !process.env.KOVO_MERGE_BATCH_GATE_CMD && opts.remoteGate !== 'off'
  // Injected gates (tests) never probe the real pool unless a picker is injected too.
  const bisectHosts = deps.pickBisectHosts || (deps.gate || !remotePlacement ? async () => null : () => defaultBisectHosts())
  const soloHosts = soloHostPicker(deps, opts.remoteGate)
  const kernelReview = deps.kernelReview || defaultKernelReview, say = (m) => process.stderr.write(`${m}\n`)
  const timing = createLandingTiming({ now, startedAt, claimedAt: deps.claimedAt || {}, claimWindow: deps.claimWindow || { kind: 'head' },
    logDir: join(opts.stateDir, 'merge-logs'), say })
  timing.shared.lock = t0 - startedAt
  const isKernelTest = (f) => isKernelOrCriticalTestFileWithTags(f, repo) // kernel/FP-corpus: lock red, never FLAKY
  // Gate worker health: per-host gate / base re-run evidence of this run (lib/gate-worker-health.mts).
  const health = createGateHealthRecorder({ stateDir: opts.stateDir, dryRun: opts.dryRun, now, say, nodes: () => loadPoolConfig() })
  const rerunOnBase = deps.rerunOnBase || makeRemoteRerunOnBase({ pickHosts: soloHosts, runRemoteJob, local: rerunTestsOnBase, say,
    observe: (o) => health.rerun(o),
    probe: (r, sha, files) => probeBaseFiles(spawnGit, r, sha, files) }) // a git fault is inconclusive, never absent
  // Red = N/N on base (red-revert's probe count) and no open FLAKY ledger record; else normal flaky handling, no lock.
  const mainRed = createMainRedClassifier({ repo, rerunOnBase, say, isKernelTest,
    openFlakyTests: () => openFlakyTests(opts.stateDir), rerunChecksOnBase: deps.rerunChecksOnBase || rerunChecksOnBase })
  const flaky = createFlakyTracker({ repo, stateDir: opts.stateDir, queueDir: opts.queueDir, dryRun: opts.dryRun, isKernelTest,
    now, say, dispatch: { ...defaultFlakyDispatchDeps(say), ...deps.flakyDispatch } })
  const smartTriage = createSmartTriage({ git, repo, opts, say, model: deps.smartTriageModel }) // SMART-TRIAGE: model names culprits
  const statics = createStaticAttribution({ git, repo, say, record: (d, baseSha) => ledger.staticAttributed(d, baseSha),
    compose: (baseSha, b) => composedTip(() => buildTipInChild(repo, baseSha, [b])),
    rerun: deps.rerunChecksAtCommits || rerunChecksAtCommits })
  const postMergeReview = deps.postMergeReview || startPostMergeReview
  const opusCleared = new Map() // branch sha -> 'PREMERGE_NOTE' (a bound premerge note; the range review may skip)
  let postMerge = null; const landingChecks = deps.landingChecks || runLandingChecks
  const idEnv = identityEnv(repo, process.env), warn = (m) => say(`merge-batch: warning: ${m}`)
  const publisher = createLandingPublisher({ repo, base: opts.base, push: opts.push && !opts.dryRun, now, say, warn,
    stateDir: opts.stateDir, timeoutMs: deps.landingGitTimeoutMs || LANDING_GIT_TIMEOUT_MS, // a stalled origin fails the push, never wedges
    run: deps.runHook || defaultRunHook, revParse: (ref) => revParse(repo, ref), isAncestor: (a, b) => isAncestor(repo, a, b),
    startSync: deps.startSync || (deps.skipSync ? () => {} : () => spawnRemoteSync(repo, warn)),
    onLanded: (l) => timing.time(publishing, 'queue_write', () => deps.onLanded?.(l)) })
  let publishing = {} // LANDING_TIMING phases of the landing publisher.land() is publishing (sync: never interleaved)
  const branchNames = [...new Set(rawOpts.branches || [])]
  const order = branchNames // summary rows follow input order, not landing order
  const results = new Map()
  // `logPath` (gate log of a failed row) lets kovo-dispatch --auto-repair summarize + classify the bounce;
  // `mainRed` (MAIN_RED_UNKNOWN) is the structured red-main fact of a non-red status (never read from `note`).
  // `outcome` (merge-infra-verdict.mts MergeOutcome kind): `infra_fault` rows come only from fault(), which logs the distinct
  // MERGE_INFRA_FAULT line; their `fault` (FaultKind) is settled by every consumer through merge-infra-verdict settleRow
  // (re-queued without spending an attempt, a repeating head fault bounded by RETRY_BUDGET). `baseRedTests` (GATE_FAILED):
  // the failing tests settleFail classed red on main; the refail set excludes them.
  const row = (outcome, fault = '') => (name, status, sha = '', note = '', logPath = '', mainRed = null, baseRedTests = null) => {
    results.set(name, { branch: name, status, sha, elapsedMs: now() - t0, note, outcome, ...(fault ? { fault } : {}),
      ...(logPath ? { logPath } : {}), ...(mainRed ? { mainRed } : {}), ...(baseRedTests ? { baseRedTests } : {}) })
  }
  const setVerdict = row('violation')
  const set = (name, status, ...rest) =>
    (['MERGED', 'WOULD_MERGE', 'NOOP'].includes(status) ? row('pass') : setVerdict)(name, status, ...rest)
  /** Infra fault of `group` at `site`: one MERGE_INFRA_FAULT line, retry status rows (GATE_UNAVAILABLE / FF_FAILED).
   *  `namesHead: false` (a fault of other heads, e.g. earlier batch siblings): the row names no head, so settleRow
   *  re-queues it without charging this head's infra budget. */
  const fault = (group, site, f, detail, { status = 'GATE_UNAVAILABLE', note = detail, logPath = '', mainRed = null,
    namesHead = true } = {}) => {
    say(infraFaultLine({ site, branches: group.map((b) => b.name), fault: f, detail }))
    for (const b of group) row('infra_fault', f)(b.name, status, namesHead ? b.sha : '', note, logPath, mainRed)
  }
  /** Members whose queue ticket changed mid-gate (lib/merge-batch-live-tickets.mts): name -> why (null: re-read faulted). */
  const liveness = publishLiveness(rawOpts)
  const goneTickets = (tickets) => {
    try { return unpublishableTickets(liveness, opts.pins, tickets.map((b) => b.name), withQueue) } catch (err) {
      fault(tickets, 'claim_reread', 'setup', `queue claim re-read before publish failed: ${err?.message ?? err}`)
      return null
    }
  }
  let gateCalls = 0
  let landings = 0
  const unresolved = (n) => ({ branch: n, status: 'UNRESOLVED', sha: '', elapsedMs: now() - t0, note: 'internal: no verdict recorded' })
  const summary = () => ({ base: opts.base, baseSha: revParse(repo, opts.base), dryRun: opts.dryRun, gateCalls, landings,
    elapsedMs: now() - t0, results: order.map((n) => results.get(n) || unresolved(n)),
    merged: order.filter((n) => ['MERGED', 'WOULD_MERGE'].includes(results.get(n)?.status)),
    failed: order.filter((n) => results.get(n)?.status === 'GATE_FAILED'),
    ...(Object.keys(hooks).length ? { hooks } : {}), ...(postMerge ? { postMergeReview: postMerge } : {}) })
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
  // --clear-red-lock-if: the caller (red-revert) validated one lock id (main-red-lock-ownership.mts): a same-writer
  // rewrite keeps the id and stays waived; any other / no lock is never waived.
  const seenId = opts.clearRedLockIf ? readRedLock(lockFile)?.token ?? null : null
  /** The waiver in force now: the preflight snapshot, or the on-disk lock while it still carries the validated id. */
  const waiverNow = () => {
    if (!opts.clearRedLockIf) return waivedRedLock
    const cur = readRedLock(lockFile)
    return cur && cur.token === opts.clearRedLockIf ? { ino: cur.ino, content: cur.text } : null
  }
  if (opts.clearRedLockIf && seenId !== opts.clearRedLockIf) {
    const lock = seenId ? `foreign main-red.lock id=${seenId.slice(0, 12)} (${redWhy()})` : 'no main-red.lock'
    const note = `--clear-red-lock-if ${opts.clearRedLockIf.slice(0, 12)}: ${lock} is not the validated lock; ` +
      `lock kept, ${opts.base} not moved`
    for (const n of branchNames) set(n, 'BLOCKED_RED_MAIN', '', note)
    return summary()
  }
  if (existsSync(lockFile) && !opts.clearRedLock && !opts.clearRedLockIf) {
    const why = redWhy()
    for (const n of branchNames) set(n, 'BLOCKED_RED_MAIN', '', `main is locked red (${why}); fix base and re-run with --clear-red-lock`)
    return summary()
  }
  const startBase = revParse(repo, opts.base)
  if (!startBase) throw new Error(`base ref '${opts.base}' does not resolve to a commit`)
  // Superseded-content reverts (stale-revert-guard.mts) and code of an unlanded upstream (unlanded-upstream-guard.mts):
  // blamed before any gate; a git fault never lands nor blames.
  const contentClear = (find, format) => (target) => (b) => {
    return foldInfraVerdict(find({ repo, base: opts.base, target, branch: b.name, tip: b.sha }), {
      inconclusive: (f, detail) => { fault([b], 'gate', f, detail); return false },
      conclusive: (found) => {
        if (!found.length) return true
        const note = found.map(format).join('; ')
        say(`merge-batch: ${b.name} ${short(b.sha)} blocked: ${note}`)
        set(b.name, 'GATE_FAILED', b.sha, note)
        return false
      },
    })
  }
  const staleRevertClear = contentClear(findStaleReverts, formatStaleRevert)
  const upstreamsLanded = contentClear(findUnlandedUpstreams, formatUnlandedUpstream)
  /** Preflight `names` on `base`: the members that may gate, in compose order; every other one gets its row here. */
  async function preflight(names, base) {
    const resolved = resolvePending(names, opts.pins, { ref: opts.base, sha: base }, { set, fault, // pins: claimed SHAs
      revParse: (ref) => revParse(repo, ref), ancestry: (a, b) => ancestry(repo, a, b) })
    // Lead (critical / drum) members compose first: a conflicting piggybacked ticket is the one deferred (merge-batch-piggyback.mts).
    const pending = leadsFirst(resolved.filter(staleRevertClear(base)).filter(upstreamsLanded(base)), rawOpts), ready = []
    if (!pending.length) return ready
    const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-pre-'))
    rmSync(wt, { recursive: true, force: true })
    try {
      git(repo, ['worktree', 'add', '--quiet', '--detach', wt, base])
      for (const b of pending) {
        const pre = git(wt, ['rev-parse', 'HEAD']).out
        const pm = await preflightMergeStep({ worktree: wt, base: pre, branch: b, depsSource: repo, env: idEnv,
          resolve: resolveManifestConflictInChild })
        if (pm.kind === 'fault') { fault([b], 'preflight_merge', pm.fault, `preflight merge faulted: ${pm.detail}`); continue }
        if (pm.kind === 'conflict') {
          const onto = pre === base ? `main ${short(base)}` : 'main or an earlier batch branch'
          set(b.name, 'CONFLICT_DEFERRED', b.sha, batchConflictMessage(onto, pm.reason))
          continue
        }
        const review = reviewOutcome(await timing.timeAsync(timing.shared, 'preflight_review',
          () => kernelReview({ repo, worktree: wt, base: pre, branch: b.name })))
        if (review.kind !== 'pass') {
          git(wt, ['reset', '--hard', '-q', pre])
          switch (review.kind) {
            case 'infra_fault': // the checker never ran (timeout / spawn / no verdict): re-queue, never blame
              fault([b], 'preflight_review', review.fault, `preflight R3-05 review faulted: ${review.detail}`)
              continue
            case 'violation': { // terminal only if it reproduces solo on `base` (`pre` carries earlier siblings)
              const d = await settlePreflightViolation({ repo, worktree: wt, startBase: base, pre, member: b, env: idEnv,
                note: review.note, kernelReview })
              switch (d.kind) {
                case 'requeue': fault([b], 'preflight_review', d.fault, d.note); break
                case 'sibling_requeue': fault([b], 'preflight_review', 'no_verdict', d.note, { namesHead: false }); break
                case 'blocked': set(b.name, d.status, b.sha, d.note); break
                default: assertNever(d)
              }
              continue
            }
            default: assertNever(review)
          }
        }
        ready.push(b)
      }
    } finally {
      git(repo, ['worktree', 'remove', '--force', wt], { allowFail: true })
      rmSync(wt, { recursive: true, force: true })
    }
    return ready
  }
  const candidates = await preflight(branchNames, startBase)
  timing.shared.preflight = now() - t0

  // A tree+base-bound premerge note skips ONLY the seam review, and only for a SOLO landing on the exact base it binds.
  const clearNote = ([b, ...rest], baseSha) => opts.opusReview && !rest.length && !b.carry && verifyPremergeReview({ repo,
    branchSha: b.sha, baseSha, opusReviewSha: rawOpts.opusReviewShas?.[b.name] || null }).ok && opusCleared.set(b.sha, 'PREMERGE_NOTE')

  // --- Step 2/3: speculative gate + parallel binary bisect ----------------------------------------
  const state = { base: startBase }
  /** <base> as landed. Origin may have taken a landing the local base could not follow (`behind`): the local base is
   *  caught up here, and until it is, the landing stands as the base (its stale local commit is nobody's push). */
  let behind = false
  const landedBase = () => {
    const local = revParse(repo, opts.base)
    if (!behind || !isAncestor(repo, local, state.base)) return local
    behind = !fastForward(repo, opts.base, local, state.base, 'catch up with origin', '', null, 'follow').ok
    return state.base
  }
  const ledger = createBatchDecisionLedger({ ...opts, batchId: `${short(startBase)}-${t0}`, now, base: () => state.base })
  const label = (group) => `merge-batch-${group.length}-${slug(group[0].name)}`
  const composeTurn = landingTurns() // one compose at a time, in call order: gates start in the order their groups were formed
  /** `regate` (lib/merge-batch-regate.mts): earlier gate runs' wall -> LANDING_TIMING `regate`, worker-gate cmd override. */
  async function test(group, hint, host, regate = null) {
    const rec = regate ? { regate: regate.priorMs } : {} // LANDING_TIMING compose + gate of this group
    let baseSha // read on this group's turn: an earlier group may have landed while it waited
    const built = await composeTurn(() => timing.timeAsync(rec, 'compose', () => buildTipInChild(repo, baseSha = state.base, group)))
    for (const c of built.conflicts)
      set(c.name, 'CONFLICT_DEFERRED', c.sha, composeConflictMessage(short(baseSha), c.reason))
    for (const c of built.faults) fault([c], 'compose', c.fault, `compose on ${short(baseSha)} faulted: ${c.detail}`)
    if (!built.included.length) return { group: [], pass: false }
    const blame = built.generatedReset.kind === 'branch_defect' // a culprit's own commits broke a train-owned row
      ? blameBranchDefect(built.included, built.generatedReset.culprits) : null // the origin carry is never blamed
    for (const b of blame?.kind === 'blame' ? blame.blamed : []) set(b.name, 'GATE_FAILED', b.sha, built.generatedReset.line)
    if (blame?.kind === 'blame') return test(blame.rest, hint, host, regate) // batchmates re-compose
    if (blame || built.generatedReset.kind === 'infra_fault') { // own regen / carry-only defect: never blame the branch
      fault(built.included, 'gate', 'setup', built.generatedReset.line)
      return { group: [], pass: false }
    }
    if (built.tip === baseSha) {
      for (const b of built.included) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`)
      return { group: [], pass: false }
    }
    gateCalls += 1
    const names = built.included.map((b) => b.name)
    let onStarted
    const started = new Promise((res) => { onStarted = res })
    const gated = timing.timeAsync(rec, 'gate', () => gate({
      baseSha, tipSha: built.tip, label: label(built.included), hint, ...(host ? { host } : {}), branches: names, onStarted,
      priorityLane: 'landing', // GATE-CPU-PRIORITY: the head / bisect / solo gate of the batch being landed
      shardRequest: regate ? regate.request : DEFAULT_SHARD_REQUEST }))
    // The tip's post-gate checks start once the gate child runs (off the critical path; land() awaits them) — never
    // before it, so their blocking spawns cannot delay the gate. A gate that never signals start: after it settles; a
    // reused speculative verdict brings the checks started beside ITS gate (land() re-checks base, tip and refs).
    const checks = Promise.race([started.then(() => null), gated.then((g) => g.checks ?? null, () => null)])
      .then((pre) => pre ?? postGateChecks(baseSha, built.tip, names, rec)).catch(() => null)
    const g = await gated
    health.gate({ host: g.host || '', sha: g.gatedTip || built.tip, logPath: g.logPath || '',
      unavailable: gateResultOutcome(g).kind === 'infra_fault' })
    rec.gate_place = (rec.gate_place ?? 0) + (g.placeMs ?? 0)
    // gatedTip: a reused speculative verdict lands its exact gated commit (same base + tree, checked by the wrapper).
    const outcome = gateResultOutcome(g)
    return { group: built.included, baseSha, tip: g.gatedTip || built.tip, pass: outcome.kind === 'pass', passedAt: now(),
      outcome, logPath: g.logPath || '', host: g.host || '', timing: rec, checks }
  }
  /** Pre-landing checks of the exact (base, tip, members) (lib/merge-batch-spec-checks.mts): the merge-stream.sh parity
   *  lanes + R3-05 bound to the tip. The only lease held is the early Layer-1 pool placement: a lapse is `fault: 'infra'`. */
  const tipChecks = createTipChecks({ repo, integration: opts.integration, stateDir: opts.stateDir, landingChecks, kernelReview })
  const postGateChecks = (baseSha, tip, refs, rec) => tipChecks(baseSha, tip, refs, (phase, run) => timing.timeAsync(rec, phase, run))
  const opusNote = (b) => (opusCleared.has(b.sha) ? `; opus=${opusCleared.get(b.sha)}` : '')
  /** One REGATE line + the re-gate plan of `res` (last gated on res.baseSha) re-gating on `to`. */
  const regateOf = (res, reason, { to = state.base, sameGroup = true } = {}) => planRegate({ reason, from: res.baseSha, to,
    sameGroup, priorMs: gateRunMs(res.timing || {}), say,
    git: (args) => git(repo, args, { allowFail: true }), tickets: () => readQueue(rawOpts.trainQueueFile || queuePath()).entries })
  // lib serialLanding: concurrent gates (eject lead + riders, split halves, rolling groups) land one turn at a time.
  const land = serialLanding(landNow)
  async function landNow(res, externalRetries) {
    let external = false
    if (!opts.dryRun) {
      const actual = landedBase()
      if (actual !== state.base) { state.base = actual; external = true } // someone else pushed while we gated
    }
    if (res.baseSha !== state.base) { // base moved since this tip was built: re-merge + re-gate (never land an ungated tree)
      if (!external) return solve(res.group, externalRetries, regateOf(res, 'own_sibling')) // our own sibling landing
      if (externalRetries <= 0) {
        for (const b of res.group) set(b.name, 'BASE_MOVED', b.sha, `${opts.base} kept moving (${short(state.base)}); re-run`)
        return
      }
      return solve(res.group, externalRetries - 1, regateOf(res, 'external_base_move'))
    }
    const branches = res.group.map((b) => b.name), rec = res.timing
    // The checks started beside the gate count only for this exact (base, tip, members); a reused speculative tip or a
    // failed pre-start re-runs them here. The kernel review verdict is consulted first.
    const { kr, lc } = await timing.timeAsync(rec, 'post_gate', async () => {
      const pre = await res.checks
      const same = pre && pre.baseSha === res.baseSha && pre.tip === res.tip && pre.refs === branches.join(',')
      return same ? pre : postGateChecks(res.baseSha, res.tip, branches, rec)
    })
    const review = reviewOutcome(kr)
    switch (review.kind) {
      case 'pass': break
      case 'infra_fault': { // the review never ran: fail-closed (no landing) but transient -> re-queue, never blame
        const note = `landing tip ${short(res.tip)} on ${short(res.baseSha)}: R3-05 review never ran (infra fault): ${review.detail}`
        fault(res.group.filter((b) => !b.carry), 'landing_review', review.fault, note)
        return
      }
      case 'violation': { // lib/merge-batch-kernel-isolation.mts: block a single-member landing; else kernel members re-gate solo
        const tickets = res.group.filter((b) => !b.carry)
        const note = `landing tip ${short(res.tip)} on ${short(res.baseSha)}: ${review.note || 'R3-05 review required'}`
        const d = landingReviewDecision({ repo, baseSha: res.baseSha, tip: res.tip, members: tickets, note })
        // No kernel-lane member: the review itself faulted (nobody to blame) -> transient, never a re-roll loop.
        if (d.kind === 'no_verdict') { fault(tickets, 'landing_review', 'no_verdict', note); return }
        for (const b of d.blocked) set(b.name, 'BLOCKED_KERNEL_REVIEW', b.sha, d.blockNote)
        for (const b of d.solo) await solve([b], externalRetries) // one at a time: each lands on its own reviewed range
        return d.clean.length ? soloFanout(d.clean, externalRetries) : undefined
      }
      default: assertNever(review)
    }
    // A landing fault takes the gate-failure path (MAIN_RED / transient classification), then splits down to solo
    // runs; bisect (not the rolling fan-out, which re-groups passers) so every re-landing group strictly shrinks.
    if (!lc.ok) return settleFail({ ...res, group: res.group.filter((b) => !b.carry), logPath: lc.logPath, landingFault: lc.reason,
      outcome: lc.fault === 'infra' ? faultOutcome('setup', lc.reason) : { kind: 'violation', note: lc.reason } },
    externalRetries, bisect)
    // Check for a new red lock. The flock'd fast-forward checks again before stamping the tip.
    if (!opts.dryRun && existsSync(lockFile) && !isWaivedRedLock(lockFile, waiverNow())) {
      blockRed(res.group, 'main became locked red while the gate ran'); return
    }
    if (opts.dryRun) {
      state.base = res.tip; clearNote(res.group, res.baseSha)
      for (const b of res.group) set(b.name, 'WOULD_MERGE', res.tip, `dry-run tip ${short(res.tip)}${opusNote(b)}`)
      return
    }
    // Flocked prepare (red lock / CAS / ff-feasibility / stamp) -> push -> local follow: origin never moves on a refusal.
    const tickets = res.group.filter((b) => !b.carry)
    // A ticket dropped / superseded while its batch gated never lands: re-read the claims under the queue lock.
    const gone = goneTickets(tickets)
    if (gone === null) return
    if (gone.size) {
      for (const b of tickets.filter((t) => gone.has(t.name))) {
        say(`PUBLISH_SKIPPED_DROPPED branch=${b.name} sha=${short(b.sha)} tip=${short(res.tip)} (${gone.get(b.name)})`)
        set(b.name, 'DROPPED', b.sha, `${gone.get(b.name)} while gating tip ${short(res.tip)}; not published`)
      }
      const rest = res.group.filter((b) => b.carry || !gone.has(b.name))
      return rest.some((b) => !b.carry) ? solve(rest, externalRetries) : undefined
    }
    const landing = { group: landings + 1, sha: res.tip, branches: tickets.map((b) => b.name), passedAt: res.passedAt }
    publishing = rec
    const out = timing.time(rec, 'publish', () => publisher.land(landing, (stage) => timing.time(rec, 'ff', () =>
      fastForward(repo, opts.base, res.baseSha, res.tip, `batch [${branches.join(',')}]`, lockFile, waiverNow(), stage))))
    if (out.kind === 'rejected') {
      const carry = { name: `origin/${opts.base}`, sha: out.originTip, carry: true } // origin's landings ride first
      if (externalRetries > 0) {
        return solve([carry, ...tickets], externalRetries - 1, regateOf(res, 'ff_base_moved', { to: carry.sha, sameGroup: false }))
      }
      for (const b of tickets) set(b.name, 'BASE_MOVED', b.sha, `origin/${opts.base} kept moving (${short(carry.sha)}); re-run`)
      return
    }
    if (out.kind === 'landed') {
      state.base = res.tip
      behind = out.localLag !== ''
      landings += 1
      timing.landed({ group: landings, sha: res.tip, branches: landing.branches, phases: rec, logPath: res.logPath })
      buildCache.promote(res.tip); clearNote(res.group, res.baseSha)
      // GENERALIZED-LANDING-BUS: main-landings.jsonl + detached subscribers (fail-open; origin's carried landings excluded).
      announceMainLanding({ repo, base: opts.base, oldSha: res.group.find((b) => b.carry)?.sha ?? res.baseSha, newSha: res.tip,
        tickets: tickets.map((b) => ({ name: b.name, sha: b.sha, priority: entryPriority({ priority: rawOpts.priorities?.[b.name] }) })),
        mergedAt: new Date(now()).toISOString() }, mainLandingPathsIn(opts.queueDir))
      const note = `${res.host ? `gate@${res.host}` : 'gated'}; batch of ${res.group.length}${res.flakyNote ? `; ${res.flakyNote}` : ''}`
      const lag = out.localLag ? `; local ${opts.base} lags origin (${out.localLag})` : ''
      for (const b of res.group) set(b.name, 'MERGED', res.tip, `${note}${opusNote(b)}${lag}`)
      return
    }
    if (out.kind === 'content_refused' && tickets.length > 1) return bisect(tickets, externalRetries) // isolate: strictly shrinks
    if (out.kind === 'content_refused' || out.kind === 'not_published') { // lone content member / origin-wide outage or infra
      const o = out.kind === 'content_refused' ? { kind: 'violation', note: out.note } : out.outcome
      if (o.kind === 'violation') { for (const b of tickets) set(b.name, 'FF_FAILED', b.sha, o.note); return }
      fault(tickets, 'landing_push', o.fault, o.detail, { status: 'FF_FAILED' }); return
    }
    const ff = out.ff
    if (ff.status === 'BLOCKED_RED_MAIN') { blockRed(res.group, 'main became locked red during the fast-forward'); return }
    if (ff.status === 'BASE_MOVED' && externalRetries > 0 && !behind) {
      state.base = ff.current || revParse(repo, opts.base)
      return solve(res.group, externalRetries - 1, regateOf(res, 'ff_base_moved'))
    }
    for (const b of res.group) set(b.name, ff.status, b.sha, ff.reason || `${opts.base} moved during gate`)
  }
  function fail(res, baseRedTests) {
    if (res.outcome.kind === 'infra_fault') {
      const detail = res.landingFault || res.outcome.detail || `remote gate unreachable (${res.host})`
      return fault(res.group, res.landingFault ? 'landing_check' : 'gate', res.outcome.fault, detail, { logPath: res.logPath })
    }
    const note = res.landingFault || `gate failed${res.host ? ` @${res.host}` : ''}; log: ${res.logPath || '-'}`
    for (const b of res.group) set(b.name, 'GATE_FAILED', b.sha, note, res.logPath, null, baseRedTests)
  }
  /** Failed gate: all failing tests red on base too -> MAIN_RED; blame unknown (base re-run errored) -> GATE_UNAVAILABLE
   *  (bounded retry, never branch blame); else blame/`split`. */
  async function settleFail(res, retries, split = soloFanout) {
    if (!res.group.length) return // test()'s empty result (conflicts / setup fault / NOOP): no outcome, members settled
    const unavailable = res.outcome.kind === 'infra_fault'
    // A lone ticket's type errors that no changed line explains may be main's own: ask it before the ticket is blamed.
    const typecheck = res.group.length === 1 && lineOwnership(git, repo, redGateOf(res)).kind === 'unnamed' ? 'rerun' : 'not_asked'
    const red = unavailable ? null : await mainRed.classify({ baseSha: res.baseSha, logPath: res.logPath, typecheck })
    if (red?.flaky.length) flaky.note(red.flaky)
    if (red?.flakyOnly && !res.landingFault && !res.flakyRegate) { // FLAKY noise: lands ONLY on a passing re-gate
      say(`merge-batch: ${red.note}; re-gating once`)
      const again = await test(res.group, 'any', undefined, regateOf(res, 'flaky_regate'))
      if (!again.group.length) return
      return again.pass ? land({ ...again, flakyNote: 'FLAKY gate, re-gate passed' }, retries)
        : settleFail({ ...again, flakyRegate: true }, retries, split) // red again: normal blame / split
    }
    if (red?.mainRed) { for (const b of res.group) set(b.name, 'MAIN_RED', b.sha, red.note, res.logPath); return }
    if (red?.unknown) return void fault(res.group, 'gate', red.unknown, red.note, { logPath: res.logPath, mainRed: MAIN_RED_UNKNOWN })
    const unreachable = !unavailable && !res.landingFault && flaky.attributeUnreachable(res) // FLAKY_UNREACHABLE: lands
    if (unreachable) return land({ ...res, flakyNote: unreachable }, retries)
    // An unreachable gate host is nobody's fault (no split); a transient landing fault still isolates per member.
    if ((unavailable && !res.landingFault) || res.group.length === 1) return fail(res, red?.tests ?? [])
    ledger.batchFail(res, red?.tests ?? [])
    const mix = splitPiggybacked(res.group, rawOpts) // piggybacked riders leave: critical / drum leads re-gate alone
    if (mix.kind === 'none') return split === soloFanout ? ejectOrFanout(res, red, retries) : split(res.group, retries)
    const eject = () => ejectRiders(mix, retries, split)
    // The model names the culprit before a mixed batch splits by priority (one gate round less), unless main is red.
    if ((mix.lane === 'critical' && existsSync(lockFile)) || res.triaged || split !== soloFanout) return eject()
    // A typecheck / static-only red ejects its culprits, never the priority split (it gates every member), when it can.
    if (gateFindings(gateLogOf(res)).kind === 'other') return triage(res, red, retries, eject)
    return staticBlames(res) ? ejectOrFanout({ ...res, triaged: true }, red, retries) : eject()
  }
  /** A mixed red group splits by priority: the leads re-gate alone at once, the riders settle apart from them. */
  async function ejectRiders(mix, retries, split) {
    say(formatPiggybackEjectLine(mix))
    await Promise.all([solve(mix.lead, retries, null, split), soloFanout(mix.piggybacked, retries)])
  }
  /** May static attribution take this red gate? A critical lead with riders waits for line blame (seconds) only, never
   *  for a pooled check re-run. */
  const staticBlames = (res) => {
    const mix = splitPiggybacked(res.group, rawOpts)
    return mix.kind === 'none' || mix.lane !== 'critical' || lineOwnership(git, repo, redGateOf(res)).kind === 'eject'
  }
  /** Blame named nobody: a mixed group splits by priority, so a rider never shares a half with a lead. */
  const fanoutUnblamed = (group, retries) => {
    const mix = splitPiggybacked(group, rawOpts)
    return mix.kind === 'none' ? soloFanout(group, retries) : ejectRiders(mix, retries, soloFanout)
  }
  const gateLogOf = (res) => (res.logPath && existsSync(res.logPath) ? readFileSync(res.logPath, 'utf8') : '')
  /** Waiting tickets that join the retest of `rest` (lib/merge-batch-top-up.mts), preflighted as this batch's members. */
  async function topUp(rest) {
    const joined = await (deps.topUp || NO_TOP_UP)(rest.map((b) => b.name))
    if (!joined) return []
    order.push(...joined.branches)
    Object.assign(opts.pins, joined.pins) // the caller's own object: its landing settle and claim re-read see them too
    for (const k of ['priorities', 'opusReviewShas']) rawOpts[k] = { ...rawOpts[k], ...joined[k] }
    const ready = await preflight(joined.branches, state.base)
    candidates.push(...ready)
    return ready
  }
  /** May a second gate run beside one? Injected gates (tests) never probe the real pool; two local gates never overlap. */
  const poolBusy = deps.poolBusy || (deps.gate ? POOL_HAS_ROOM : trainPoolBusy)
  const roomBeside = async () => (deps.gate || remotePlacement) && (await poolBusy.read()).kind === 'room'
  /** SMART-TRIAGE of a red group: culprits out, the rest re-gates together; `fallback` when it names none. */
  const triage = (res, red, retries, fallback) => smartTriage(res, { gateLog: gateLogOf(res), baseRed: red?.tests ?? [], fallback, topUp,
    regate: (g) => test(g, 'any'), land: (r) => land(r, retries), record: (d) => ledger.triage(d, res.baseSha), roomBeside,
    restFailed: (r) => {
      const { isNew, seen } = newFailureIn(gateLogOf(r), newFailureIn(gateLogOf(res), res.triagedTests ?? []).seen)
      return settleFail({ ...r, triaged: !isNew, triagedTests: seen }, retries) // a new failing test: the model names again
    },
    culpritsFailed: (r) => { // gated beside the rest: a culprit whose commits the rest just landed has nothing left to fail
      const landed = r.group.filter((b) => isAncestor(repo, b.sha, state.base))
      for (const b of landed) set(b.name, 'NOOP', b.sha, `already in ${opts.base}`)
      return settleFail({ ...r, group: r.group.filter((b) => !landed.includes(b)), triaged: true }, retries)
    } })
  async function ejectOrFanout(res, red, retries) { // SMART-TRIAGE first, then SPLIT-COST b / typecheck+static findings blame
    if (!res.triaged) return triage(res, red, retries, () => ejectOrFanout({ ...res, triaged: true }, red, retries))
    const gateLog = gateLogOf(res), baseRed = red?.tests ?? []
    const first = await statics.first({ ...res, gateLog }, baseRed, { reach: testReachIn(repo) })
    return runBlameEjection(first, res.group, { record: (o) => ledger.blame(o, res.baseSha), gated: (r) => r.group,
      regate: (rest) => test(rest, 'any'), alone: (g) => soloGates(g, retries),
      attribute: async (r, round) => (staticBlames(r) ? statics.round(redGateOf(r), round) : { kind: 'kept' }),
      isPass: (r) => r.group.length > 0 && r.pass, land: (r) => land(r, retries), fanout: (g) => fanoutUnblamed(g, retries),
      blame: (b, tests, note) => foldInfraVerdict(blameVerdict(tests.length ? [b] : [], `${b.name} reaches no failing test alone`), {
        inconclusive: (f, detail) => fault([b], 'gate', f, detail, { logPath: res.logPath }),
        conclusive: () => set(b.name, 'GATE_FAILED', b.sha, note, res.logPath, null, baseRed) }) })
  }
  /** Red group: >= 3 members binary-split (bisect); <= 2 every member solo, passers landing in rolling groups. */
  async function soloFanout(group, retries) { // lib/merge-batch-solo-fanout.mts runSoloFanout; each failure settles on its solo log
    return group.length >= 3 ? bisect(group, retries) : soloGates(group, retries)
  }
  async function soloGates(group, retries) {
    return runSoloFanout(group, { hosts: soloHosts, local: localGateState, now, say, fanout: ledger.soloFanout, landed: ledger.rollingLand,
      gateOne: async (b, slot) => ledger.solo(await test([b], slot.hint, slot.host)),
      roll: (passers, slot) => rollPassers(passers, slot, retries), settle: (res) => settleFail(res, retries),
      isLanded: (res) => ['MERGED', 'WOULD_MERGE'].includes(results.get(res.group[0].name)?.status) })
  }
  /** One rolling group on a free slot: a lone passer gated on the current base lands as-is, else gate base + group. */
  async function rollPassers(passers, slot, retries) {
    if (passers.length === 1 && passers[0].baseSha === state.base) return land(passers[0], retries)
    const combined = await test(passers.flatMap((res) => res.group), slot.hint, slot.host)
    // A moved base re-gates the group on the new base inside land(); a red group bisects only its own passers.
    if (combined.group.length) await (combined.pass ? land(combined, retries) : settleFail(combined, retries, bisect))
  }
  /** lib/merge-batch-solo-fanout.mts runBinarySplit: halves gate concurrently; a green half lands at once, a red one recurses. */
  async function bisect(group, retries, depth = 0) {
    // Both halves speculate in parallel on the same base: top-2 pool nodes (worker-1 + worker-2), else remote/local
    // (`local` parked in the registry: both halves remote-only, never a local hint).
    const hosts = await bisectHosts()
    const second = localGateState() === 'enabled' ? 'local' : 'remote'
    return runBinarySplit(group, depth, { say, record: ledger.binarySplit, land: (res) => land(res, retries),
      gateHalf: (half, i) => (i === 0 ? test(half, 'remote', hosts?.[0]) : test(half, second, hosts?.[1])),
      outcome: (res) => (!res.group.length ? 'dropped' : res.pass ? 'pass' : 'fail'),
      settleRed: (res, d) => settleFail(res, retries, (g, r) => bisect(g, r, d + 1)) })
  }
  async function solve(group, retries, regate = null, split = soloFanout) {
    if (!group.length) return
    const res = await test(group, 'any', undefined, regate)
    if (res.pass) return land(res, retries)
    return settleFail(res, retries, split)
  }
  await solve(candidates, 1)

  // --- Post-landing housekeeping ------------------------------------------------------------------
  if (landings > 0 && !opts.dryRun) {
    hooks = publisher.finish(landedBase(), opts, deps) // catch-up push / pool sync / warm-farm hooks
    postMerge = startLandedReview({ opts, repo, startBase, headSha: landedBase(), candidates, results, opusCleared, postMergeReview })
    const proof = { repo, lockFile, rerunOnBase, rerunChecksOnBase: deps.rerunChecksOnBase || rerunChecksOnBase, say,
      now: () => new Date(now()).toISOString() }
    await clearProvenRedLock(proof, landedBase(), (cur) => (opts.clearRedLockIf // only the validated lock id, or
      ? cur.token === opts.clearRedLockIf : cur.ino === waivedRedLock?.ino && cur.text === waivedRedLock.content)) // exact snapshot
  }
  // FLAKY ledger rows, fix-landing markers and the rule-b action per flaky test (fix worker / structural ticket line).
  const landedNames = order.filter((n) => results.get(n)?.status === 'MERGED')
  try { await flaky.finish({ branches: landedNames, sha: landedBase() }) } catch (err) {
    say(`FLAKY_LEDGER_ERROR merge-batch: flaky ledger / fix dispatch failed: ${err?.message ?? err}`) // landings stand
  }
  // One clear signal: tests / gate checks red on the CURRENT base (no green landing since) lock main until a PASS landing
  // clears it. redOn re-checks the FLAKY ledger after flaky.finish(): a test ledgered FLAKY this run never locks main.
  const redBase = landedBase()
  lockRedBase(mainRed.redOn(redBase),
    { lockFile, base: opts.base, baseSha: redBase, at: new Date(now()).toISOString(), dryRun: opts.dryRun })
  try { // a drained host is probed detached: its last host-specific file re-run on it at the current base
    const drained = health.flush()
    const logPath = join(opts.stateDir, 'merge-logs', 'gate-worker-health-probe.log')
    if (drained.length) (deps.startHealthProbe || startDetachedProbe)({ repo, sha: redBase, logPath })
  } catch (err) { say(`GATE_WORKER_HEALTH_ERROR merge-batch: ${err?.message ?? err}`) } // landings stand
  return summary()
}

/**
 * Post-merge seam review of the whole landed range (pre-batch base..landed base), started fire-and-forget after
 * the landing (and push). Skipped with --no-opus-review or when every landed branch carries a bound premerge note.
 */
function startLandedReview({ opts, repo, startBase, headSha, candidates, results, opusCleared, postMergeReview }) {
  const landed = candidates.filter((b) => results.get(b.name)?.status === 'MERGED')
  if (!landed.length) return null
  const range = { base: startBase, head: headSha, landed: landed.map((b) => b.name) }
  // Intentional skips are ledgered so `merge-queue --status` never reports them as silent review gaps. main already
  // moved: a ledger / start failure is reported on the summary (+ stderr), never thrown out of the landed batch.
  const skip = !opts.opusReview ? 'opus_disabled' : landed.every((b) => opusCleared.has(b.sha)) ? 'premerge_notes' : null
  try {
    if (skip) { recordReviewSkipped(opts.stateDir, range, skip); return { started: false, ...range, skipped: skip } }
    return postMergeReview({ repo, baseSha: startBase, headSha, branches: landed, stateDir: opts.stateDir, queueFile: opts.queueFile })
  } catch (err) {
    process.stderr.write(`merge-batch: POST_MERGE_REVIEW_NOT_STARTED ${skip ?? 'review'}: ${err?.message ?? err}\n`)
    return { started: false, ...range, ...(skip ? { skipped: skip } : {}), error: String(err?.message ?? err) }
  }
}

/** Is there room for a culprit's gate beside the retest? One reader per process, so its hysteresis spans the cycles. */
const trainPoolBusy = createPoolBusy({ probe: async () =>
  (await probePool({ nodes: loadPoolConfig().filter((n) => !n.local && n.gateDisabled !== true) })).nodes })

/** Rolling-train consumer: claim every ready ticket, run ONE batch pinned to the claimed SHAs, settle each claim from its
 * verdict, and speculatively gate the next batch on this batch's tip (lib/merge-train-speculative.mts). A crash before
 * verdicts returns unlanded claims to the queue (lib/merge-train-settle.mts). */
export async function runQueuedBatch(o, deps = {}, queueOpts = {}) {
  const repo = resolve(o.repo || git(process.cwd(), ['rev-parse', '--show-toplevel']).out)
  const base = o.base || 'main'
  const stateDir = o.stateDir || resolveKovoStatePath('gate')
  const pollMs = speculatePollMsFromEnv(process.env) // malformed KOVO_SPECULATE_POLL_MS fails before any claim
  // Consumer-wide opt-ins fold into the tickets' 'default' landing once; each claimed ticket's `landing` decides the rest.
  const envHooks = consumeMergeHookEnv(o.push)
  const landing = createCycleLanding({ push: envHooks.push,
    remoteGate: o.remoteGate || 'auto', syncWarmFarm: envHooks.syncWarmFarm }, (l) => process.stderr.write(`merge-batch: ${l}\n`),
  { localCeiling: adaptiveCeiling(null).ceiling }) // the solo ceiling a local (`off`) cycle's fan-out actually has
  let specGate = null // speculative gates run only after the head claim fixed the cycle landing
  const gate = deps.gate || ((req) => (specGate ??= makeDefaultGate({ repo, base, remoteGate: landing.resolved().remoteGate, stateDir,
    dryRun: !!o.dryRun }, { planned }))(req))
  const treeOf = (r, sha) => git(r, ['rev-parse', '--verify', '--quiet', `${sha}^{tree}`], { allowFail: true }).out
  // A pushed landing is final: early settle errors are deferred; release-on-throw settles contained claims landed.
  const settle = { markLanded, log: (l) => process.stderr.write(`${l}\n`), ...deps.settle }
  const originBase = `refs/remotes/origin/${base}` // a pushed landing can lead the local base: both count as landed
  const claimedAt = {} // branch -> claim ms (this consume cycle only) -> LANDING_TIMING `claim`
  const claim = (qo) => { const c = dequeueReadyBatch(qo); for (const x of c) claimedAt[x.branch] = (deps.now || Date.now)(); return c }
  // A batch-conflict sibling is rebased onto the new main by the train itself (TRAIN-SPEED: d), never bounced to budget;
  // decided before the settlement publishes, so a `failed` verdict a ticket waiter reads is final.
  const settleThenRebase = (claims, results, qo) => {
    const settleAll = (rows = results) => applyBatchResults(claims, rows, qo)
    return o.dryRun ? settleAll() : rebaseConflictSiblings(claims, results, settleAll,
      { queue: { withQueue, markFailed }, repo, file: qo.file || queuePath(), mainSha: qo.mainSha, log: settle.log })
  }
  const queue = { applyBatchResults: settleThenRebase, claimableTickets, criticalClaimable, dequeueReadyBatch: claim,
    batchPassRate: (file) => batchPassRate(readQueue(file || queuePath()).entries, (deps.now || Date.now)()),
    releaseClaims: landedAwareRelease({ ...settle, releaseClaims, isAncestor: (a, b) => ancestry(repo, a, b), landingOf: (sha, ref) =>
      landingCommitOf(repo, sha, ref), baseRefs: [base, ...(revParse(repo, originBase) ? [originBase] : [])] }) }
  const settleEarly = (po, pd) => runMergeBatch(po, { ...pd, claimedAt, onLanded: deferringOnLanded(po.pins, queueOpts.file, settle) })
  const checks = createTipChecks({ repo, integration: !!o.integration, stateDir, landingChecks: deps.landingChecks || runLandingChecks,
    kernelReview: deps.kernelReview || defaultKernelReview })
  const candidateGate = withSpecChecks(gate, checks, settle.log) // a candidate's tip checks start beside its gate
  const io = withCycleLanding({ runMergeBatch: settleEarly, gate: candidateGate, buildTip: buildTipInChild, revParse, treeOf, queue,
    selectMember: memberSelector(planned.tipPlans, repo, base), // PARITY-PIN-SCOPE b: per-member selection union
    redLockPath: join(stateDir, 'main-red.lock'), pollMs, codeFreshness: processCodeFreshness, ...deps.speculative,
    recordCriticalLane: (rec) => { if (!o.dryRun) writeCriticalLaneRecord(stateDir, rec) } }, landing)
  const picker = soloHostPicker(deps, o.remoteGate || 'auto'), configured = picker === defaultSoloFanoutHosts ? probeGatePool : null
  const soloSlots = await ceilingSoloSlots({ configured, soloHosts: picker, localGate: localGateState(), log: settle.log }) // ceiling
  const trainQueueFile = queueOpts.file || queuePath() // the claims liveTickets re-reads before a publish
  const s = await runSpeculativeBatches({ ...o, repo, base, trainQueueFile }, deps, { ...queueOpts, soloSlots }, io)
  return s || { base, dryRun: !!o.dryRun, gateCalls: 0, landings: 0, elapsedMs: 0, results: [], merged: [], failed: [],
    queue: { dequeued: 0, settled: null } }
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
