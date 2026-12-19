/**
 * kovo-dispatch helpers (pure or git-injected, hermetic-testable):
 *
 *   1. Integration branch (`--target-branch <ref>` + `--promote-main`): validate the ref, ensure it exists
 *      (branched from `main` when absent), fast-merge a green `agents/<stream>` onto it (fast-forward, else a
 *      conflict-free `git merge-tree --write-tree` merge commit; CAS `update-ref`) under a per-target lock,
 *      and the ONE authoritative `merge-stream.sh <ref>` promotion command.
 *   2. Transient `<synthetic>` frame retry: a v2 `.kovo-handoff.json` with `stopKind: 'transient_synthetic'`
 *      (only `<synthetic>` assistant mismatches, zero safety stops, no fallback credit) is a gateway blip worth
 *      ONE retry; every other / legacy / corrupt record keeps the exit-42 escalation ladder.
 *   3. File-size headroom preflight: backticked `src/` / `scripts/` files in a brief that are already
 *      `>= 720` lines get a `## File-Size Headroom Warning` section (the 800-line layer cap).
 *   4. Pool placement: `retryPlacementLadder` orders the single retry's placements (a job that failed on a
 *      headless worker tries its headless siblings before the interactive `local` desktop), and
 *      `recordCooldownLease` holds a brief (POST_JOB_COOLDOWN_MS) pool-leases lease on a node whose job just
 *      ended so the next placement does not stack onto a node still cleaning up; a `teardown` promise (or an
 *      explicit `releaseCooldown(lease)`) drops it the moment cleanup finishes (the TTL is only a crash backstop).
 *   5. `--model auto`: `applyAutoModelRoute` builds the router's pool state from the probed local node + the kernel
 *      manifest file set and rewrites the job through `routeAutoJob` (scripts/lib/dispatch-model-auto-route.mts).
 */

import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { extractCitedPaths, indexTrackedFiles, resolveCitedPath } from './dispatch-preflight.mts'
import { buildMergeCommand } from './kovo-dispatch-results.mjs'
import { TARGET_REF_NOT_FF, advanceRefToHead } from './kovo-dispatch-target-ref.mts'
import { leasesDisabled, releasePlacementLease, transactPlacement } from './pool-leases.mjs'
import { billedProfile, computeHeadroom } from './pool-headroom.mjs'
import { localCodexAvailable } from './pool-capabilities.mts'
import { AUTO_MODEL, routeAutoJob } from './dispatch-model-auto-route.mts'
import { JOB_PROFILES } from './pool-profiles.mjs'

// ---------------------------------------------------------------------------------------------
// 1. Integration branch
// ---------------------------------------------------------------------------------------------

export const TARGET_BASE_REF = 'main'
const PROTECTED_TARGETS = new Set(['main', 'master', 'HEAD'])
const TARGET_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/
const SHA_RE = /^[0-9a-f]{40}$/
const MAX_CONFLICT_FILES = 20

/** Error message for an unusable `--target-branch` value, or null when it is acceptable. */
export function targetBranchProblem(ref) {
  if (typeof ref !== 'string' || !TARGET_RE.test(ref))
    return `invalid branch name ${JSON.stringify(ref)}`
  if (PROTECTED_TARGETS.has(ref))
    return `${ref} cannot be an integration branch (use --promote-main to land on main)`
  if (/\/\/|\/$|\.\.|\.lock$|@\{/.test(ref) || ref.split('/').some(s => s.startsWith('.'))) {
    return `invalid branch name ${JSON.stringify(ref)}`
  }
  return null
}

/** Per-target-branch lock dir (intermediate landings onto one integration branch are serialized). */
export function targetLockDir(commonDir, ref) {
  return join(commonDir, `kovo-dispatch-int-${ref.replace(/[^A-Za-z0-9._-]/g, '_')}.lock`)
}

/** The ONE authoritative promotion: merge-stream.sh lands the whole wired integration branch onto main. */
export function buildPromoteCommand(ref) {
  return buildMergeCommand(ref)
}

const revParse = (git, cwd, ref) => {
  const r = git(cwd, ['rev-parse', '--verify', '--quiet', `${ref}^{commit}`])
  return r.code === 0 && SHA_RE.test(r.stdout) ? r.stdout : null
}

/** Tip sha of `refs/heads/<ref>`, or null. */
export function branchTipSha(git, repoRoot, ref) {
  return revParse(git, repoRoot, `refs/heads/${ref}`)
}

/**
 * Ensure `refs/heads/<ref>` exists, creating it at `main` when absent. Returns
 * `{ ok, created, sha, note }` (never moves an existing branch).
 */
export function ensureTargetBranch({ repoRoot, ref, git }) {
  const tip = branchTipSha(git, repoRoot, ref)
  if (tip)
    return { ok: true, created: false, sha: tip, note: `${ref} exists at ${tip.slice(0, 8)}` }
  const base = branchTipSha(git, repoRoot, TARGET_BASE_REF)
  if (!base)
    return {
      ok: false,
      created: false,
      sha: null,
      note: `cannot resolve ${TARGET_BASE_REF} to branch ${ref} from`,
    }
  if (git(repoRoot, ['branch', '--no-track', ref, base]).code !== 0) {
    const raced = branchTipSha(git, repoRoot, ref) // a concurrent dispatcher created it first
    return raced
      ? { ok: true, created: false, sha: raced, note: `${ref} exists at ${raced.slice(0, 8)}` }
      : { ok: false, created: false, sha: null, note: `git branch ${ref} failed` }
  }
  return {
    ok: true,
    created: true,
    sha: base,
    note: `created ${ref} from ${TARGET_BASE_REF} at ${base.slice(0, 8)}`,
  }
}

const identArgs = (git, cwd) =>
  git(cwd, ['config', 'user.email']).stdout
    ? []
    : ['-c', 'user.name=kovo-dispatch', '-c', 'user.email=kovo-dispatch@localhost']
const isAncestor = (git, cwd, a, b) => git(cwd, ['merge-base', '--is-ancestor', a, b]).code === 0

/**
 * Land `branch` onto integration branch `target` WITHOUT main's merge gate (the promotion run gates the
 * whole wired branch once). Fast-forward when possible; else a conflict-free merge commit built with
 * `git merge-tree --write-tree` + `commit-tree` and published by a compare-and-swap `update-ref`. A target
 * checked out in a worktree merges there instead (refused when that worktree is dirty).
 * Merges exactly `head` (the attested job head; a branch tip that moved since fails `head-moved`).
 * Returns `{ exit, status, line, sha? }` (status: merged|fast-forward|noop|conflict|not-ff|head-moved|failed; not-ff = TARGET_REF_NOT_FF).
 */
export function fastMergeOntoTarget({
  repoRoot,
  target,
  branch,
  head,
  git,
  targetWorktree = null,
  isDirty = () => false,
}) {
  const fail = (status, why) => ({
    exit: 1,
    status,
    line: `int-merge: ${status} ${branch} -> ${target}: ${why}`,
  })
  const tip = branchTipSha(git, repoRoot, target)
  const src = branchTipSha(git, repoRoot, branch)
  if (!tip) return fail('failed', 'target branch missing')
  if (!src) return fail('failed', 'source branch missing')
  // `head` = the job-done attested head (every pre-merge lane ran on it): a branch that moved since never lands.
  if (src !== head)
    return fail(
      'head-moved',
      `${branch} is at ${src.slice(0, 12)}, attested ${String(head).slice(0, 12)}`,
    )
  if (isAncestor(git, repoRoot, src, tip))
    return { exit: 0, status: 'noop', sha: tip, line: `int-merge: ${branch} already in ${target}` }
  const msg = `Merge branch '${branch}' into ${target} (kovo-dispatch integration)`
  if (isAncestor(git, repoRoot, tip, src)) {
    // The job head descends from the target: ONE compare-and-swap fast-forward (in a checked-out worktree: ff-only).
    const ff = advanceRefToHead({
      git,
      repoRoot,
      ref: target,
      head: src,
      worktree: targetWorktree,
      isDirty,
    })
    if (!ff.ok)
      return fail(ff.status, ff.status === 'not-ff' ? `${TARGET_REF_NOT_FF} ${ff.why}` : ff.why)
    return {
      exit: 0,
      status: 'fast-forward',
      sha: ff.sha,
      line: `int-merge: fast-forward ${branch} -> ${target} at ${ff.sha.slice(0, 8)}`,
    }
  }
  if (targetWorktree) {
    if (isDirty(targetWorktree))
      return fail(
        'failed',
        `${target} is checked out at ${targetWorktree} with uncommitted changes`,
      )
    const r = git(targetWorktree, [
      ...identArgs(git, targetWorktree),
      'merge',
      '--no-edit',
      '-m',
      msg,
      src,
    ])
    if (r.code === 0)
      return {
        exit: 0,
        status: 'merged',
        sha: branchTipSha(git, repoRoot, target),
        line: `int-merge: merged ${branch} -> ${target} (worktree)`,
      }
    const files = git(targetWorktree, ['diff', '--name-only', '--diff-filter=U'])
      .stdout.split('\n')
      .filter(Boolean)
    git(targetWorktree, ['merge', '--abort'])
    return fail(
      files.length ? 'conflict' : 'failed',
      files.length
        ? `conflicts in ${files.slice(0, MAX_CONFLICT_FILES).join(', ')}`
        : 'git merge failed',
    )
  }
  const mt = git(repoRoot, ['merge-tree', '--write-tree', '--name-only', '--no-messages', tip, src])
  const [tree, ...rest] = String(mt.stdout ?? '').split('\n')
  if (mt.code === 1)
    return fail(
      'conflict',
      `conflicts in ${rest.filter(Boolean).slice(0, MAX_CONFLICT_FILES).join(', ') || '(unknown)'}`,
    )
  if (mt.code !== 0 || !/^[0-9a-f]{40}$/.test(tree)) return fail('failed', 'git merge-tree failed')
  const ct = git(repoRoot, [
    ...identArgs(git, repoRoot),
    'commit-tree',
    tree,
    '-p',
    tip,
    '-p',
    src,
    '-m',
    msg,
  ])
  if (ct.code !== 0 || !SHA_RE.test(ct.stdout)) return fail('failed', 'git commit-tree failed')
  const next = ct.stdout
  if (git(repoRoot, ['update-ref', '-m', msg, `refs/heads/${target}`, next, tip]).code !== 0)
    return fail(
      'not-ff',
      `${TARGET_REF_NOT_FF} ${target} moved during the merge (compare-and-swap refused)`,
    )
  return {
    exit: 0,
    status: 'merged',
    sha: next,
    line: `int-merge: merged ${branch} -> ${target} at ${next.slice(0, 8)}`,
  }
}

/** Dry-run text lines describing the integration-branch wiring of a `--dag` / `--batch` run. */
export function formatTargetBranchPlan({ ref, autoMerge, promoteMain, jobCount, lockDir = null }) {
  const lines = [
    `target-branch: ${ref} (ensured: branched from ${TARGET_BASE_REF} when absent; every job branches from its current HEAD)`,
    autoMerge
      ? `  intermediate merges: fast-merge each green implement job onto ${ref}${lockDir ? ` under lock ${lockDir}` : ' under a per-target lock'}` +
        ` (main's check-unwired / R1 hollow-seam gate deferred to promotion; dependents start from the updated ${ref})`
      : `  intermediate merges: none (--hold; jobs only branch from ${ref})`,
    promoteMain
      ? `  promote-main: ${buildPromoteCommand(ref).join(' ')} (once, after all ${jobCount} jobs succeed)`
      : `  promote-main: off (land ${ref} later with ${buildPromoteCommand(ref).join(' ')})`,
  ]
  return `${lines.join('\n')}\n`
}

// ---------------------------------------------------------------------------------------------
// 2. Transient <synthetic> frame retry classifier
// ---------------------------------------------------------------------------------------------

// classifySyntheticHandoff / readFreshHandoff live in the cycle-free handoff schema module (dispatch-outcome.mts) so
// the R3-05 reviewer hop (kernel-review-cyber-hop.mts) shares them without importing this module's dispatcher graph.
export { classifySyntheticHandoff, readFreshHandoff } from './dispatch-outcome.mts'

// ---------------------------------------------------------------------------------------------
// 3. File-size headroom preflight
// ---------------------------------------------------------------------------------------------

export const FILE_SIZE_HEADING = '## File-Size Headroom Warning'
export const TIGHT_FILE_LINES = 720
export const FILE_LINE_CAP = 800
const TIGHT_ROOT_RE = /^(?:src|scripts)\//
const MAX_TIGHT_FILES = 15

/** Line count of a text (wc -l semantics, plus a final unterminated line). */
export function countLines(text) {
  const s = String(text)
  if (s === '') return 0
  return s.split('\n').length - (s.endsWith('\n') ? 1 : 0)
}

/**
 * Backticked `src/` / `scripts/` files (resolved through the path preflight index when cited by a stale
 * path) at `>= TIGHT_FILE_LINES` lines -> [{ path, lines }]. `lineCount(path)` returns null when unreadable.
 */
export function findTightFiles(
  prompt,
  { tracked = null, lineCount, threshold = TIGHT_FILE_LINES } = {},
) {
  const index = tracked
    ? tracked.files instanceof Set
      ? tracked
      : indexTrackedFiles(tracked)
    : null
  const seen = new Set()
  const out = []
  for (const { path } of extractCitedPaths(prompt)) {
    const actual = index && !index.files.has(path) ? (resolveCitedPath(path, index) ?? path) : path
    if (!TIGHT_ROOT_RE.test(actual) || seen.has(actual)) continue
    seen.add(actual)
    const lines = lineCount(actual)
    if (Number.isInteger(lines) && lines >= threshold) out.push({ path: actual, lines })
    if (out.length >= MAX_TIGHT_FILES) break
  }
  return out
}

export function formatFileSizeWarning(tight) {
  if (tight.length === 0) return ''
  return [
    FILE_SIZE_HEADING,
    ...tight.map(
      t =>
        `- \`${t.path}\`: ${t.lines}/${FILE_LINE_CAP} lines — extract a helper module instead of growing past ${FILE_LINE_CAP}L`,
    ),
  ].join('\n')
}

/** `{ prompt, tight }`: prompt with the headroom section appended (unchanged when no file is tight). */
export function applyFileSizePreflight(prompt, opts) {
  if (String(prompt).includes(FILE_SIZE_HEADING)) return { prompt, tight: [] }
  const tight = findTightFiles(prompt, opts)
  if (tight.length === 0) return { prompt, tight }
  const sep = prompt.endsWith('\n') ? '\n' : '\n\n'
  return { prompt: `${prompt}${sep}${formatFileSizeWarning(tight)}\n`, tight }
}

/** Default line counter rooted at `repoRoot` (null for missing / unreadable / directory paths). */
export function repoLineCounter(repoRoot, readFile = p => readFileSync(p, 'utf8')) {
  return rel => {
    try {
      return countLines(readFile(join(repoRoot, rel)))
    } catch {
      return null
    }
  }
}

// ---------------------------------------------------------------------------------------------
// 4. Pool placement: cross-headless retry ladder + post-job cooldown lease
// ---------------------------------------------------------------------------------------------

/**
 * Crash backstop for a cooldown lease nobody releases: how long a node stays (partially) leased after a dispatched
 * job ends when no `teardown` completion / `releaseCooldown` call ends it first.
 */
export const POST_JOB_COOLDOWN_MS = 30_000
/** Share of the finished job kind's JOB_PROFILES cost the cooldown lease reserves. */
const COOLDOWN_COST_SHARE = 0.25

const isHeadless = n => !n.local && !n.interactive

/**
 * Ordered retry placements for one failed job. registry: pool nodes ({ name, local?, interactive? }).
 * Returns [{ pool: 'remote'|'local', nodes: string[] }] (steps with no nodes are dropped).
 *  - pool 'local'  -> [{ pool:'local', nodes:[<local name>] }]
 *  - pool 'remote' -> [{ pool:'remote', nodes: headless siblings of `node` (all headless when none / node not headless) }]
 *  - pool 'auto' (or undefined): failed on a headless node -> headless siblings first (excluding `node`), then local;
 *    failed on local / unknown node -> all headless nodes, then local.
 * "headless" = !local && !interactive. Registry order is preserved.
 * localDisabled (post-job-remote-offload `isLocalNodeDisabled`: the registry parks `local`): no `local` step at all,
 * even under pool 'local' (a run-batch `--pool local` step is the explicit override that would recreate it).
 */
export function retryPlacementLadder({ node, pool, registry, localDisabled }) {
  if (typeof localDisabled !== 'boolean')
    throw new TypeError('retryPlacementLadder: localDisabled must be a boolean')
  const nodes = Array.isArray(registry) ? registry.filter(n => n && typeof n.name === 'string') : []
  const local = {
    pool: 'local',
    nodes: localDisabled ? [] : [nodes.find(n => n.local)?.name ?? 'local'],
  }
  const headless = nodes.filter(isHeadless).map(n => n.name)
  const siblings = headless.includes(node) ? headless.filter(n => n !== node) : headless
  const steps =
    pool === 'local'
      ? [local]
      : pool === 'remote'
        ? [{ pool: 'remote', nodes: siblings.length > 0 ? siblings : headless }]
        : [{ pool: 'remote', nodes: siblings }, local]
  return steps.filter(s => s.nodes.length > 0)
}

/**
 * Hold a short cooldown placement lease on `node` after a dispatched job finished there, so the next placement
 * (any process sharing the pool-leases ledger) does not stack onto a node still doing post-job cleanup. The lease
 * reserves COOLDOWN_COST_SHARE of the kind's billed cost (pool-headroom `billedProfile`; no container slot), is owned by this process, and
 * expires after `ttlMs` unless released first. `teardown` (optional promise for the node's worktree removal /
 * pull-back) releases the lease the moment it settles (fulfilled or rejected), so DAG waves never idle out the TTL.
 * `registry` supplies the node's local/host fields. leaseOpts: pool-leases { env, store, path, now }. Returns the
 * lease, or null when leases are off (tests, KOVO_POOL_LEASES_OFF) or on a ledger error,
 * which is reported as ONE `POOL_COOLDOWN_SKIPPED` stderr line and never thrown into the dispatch flow.
 */
export function recordCooldownLease({
  node,
  jobKind,
  ttlMs = POST_JOB_COOLDOWN_MS,
  registry = [],
  stderr = process.stderr,
  teardown,
  ...leaseOpts
}) {
  if (!node || typeof node !== 'string') return null
  // A copied env does not carry this process's `--test` execArgv: stay off the operator ledger under node --test.
  if (
    !leaseOpts.store &&
    !leaseOpts.path &&
    leasesDisabled(leaseOpts.env ?? process.env, process.execArgv)
  )
    return null
  const entry = Array.isArray(registry) ? registry.find(n => n?.name === node) : undefined
  const decision = {
    action: 'place',
    node,
    local: entry ? Boolean(entry.local) : node === 'local',
    ...(entry?.host ? { host: entry.host } : {}),
  }
  const prof = JOB_PROFILES[jobKind]
    ? billedProfile(JOB_PROFILES[jobKind], jobKind)
    : { cores: 0, ramGb: 0 }
  let lease
  try {
    lease = transactPlacement({
      ...leaseOpts,
      jobKind,
      select: () => decision,
      lease: () => ({
        jobKind,
        pid: process.pid,
        caller: 'kovo-dispatch:cooldown',
        ttlMs,
        cores: prof.cores * COOLDOWN_COST_SHARE,
        ramGb: prof.ramGb * COOLDOWN_COST_SHARE,
        containers: 0,
      }),
    }).lease
  } catch (err) {
    stderr.write(
      `[kovo-dispatch] POOL_COOLDOWN_SKIPPED node=${node} reason=${err?.name ?? 'Error'}\n`,
    )
    return null
  }
  if (lease && teardown) {
    const release = () => releaseCooldown(lease, { stderr, ...leaseOpts })
    Promise.resolve(teardown).then(release, release)
  }
  return lease
}

/**
 * Teardown-complete hook: drop a `recordCooldownLease` lease now (worktree removal / pull-back finished) instead
 * of waiting out its ttlMs. Idempotent (an already released / expired lease returns false). leaseOpts: the same
 * pool-leases { env, store, path, now } the lease was recorded with, plus `stderr`. A ledger error is reported
 * as ONE `POOL_COOLDOWN_RELEASE_FAILED` line (the TTL backstop still expires it) and never thrown.
 */
export function releaseCooldown(lease, { stderr = process.stderr, ...leaseOpts } = {}) {
  if (!lease?.id) return false
  try {
    return releasePlacementLease(lease.id, leaseOpts)
  } catch (err) {
    stderr.write(
      `[kovo-dispatch] POOL_COOLDOWN_RELEASE_FAILED node=${lease.node} reason=${err?.name ?? 'Error'}\n`,
    )
    return false
  }
}

// ---------------------------------------------------------------------------------------------
// 5. `--model auto` tier routing
// ---------------------------------------------------------------------------------------------

export { AUTO_MODEL, resolveAutoModelTier, routeAutoJob } from './dispatch-model-auto-route.mts'

/** Local effective free ratio of a probed pool node, or null when it is absent / offline (fail closed to Opus). */
export function localHeadroomRatio(localNode, inflight = {}) {
  if (!localNode?.online) return null
  const ratio = computeHeadroom(localNode, inflight).effectiveFreeRatio
  return Number.isFinite(ratio) ? ratio : null
}

/**
 * Resolve a `model: 'auto'` job (non-auto jobs pass through untouched): `kernelFiles` is the kernel-manifest file Set,
 * `localNode` the probed local pool node (pool-scheduler `probePool`), `inflight` its in-flight cost. Returns the
 * routed job plus a one-line `[kovo-dispatch] AUTO_MODEL_ROUTE` log line (null for non-auto jobs).
 */
export function applyAutoModelRoute(
  job,
  { kernelFiles, localNode, inflight = {}, codexAvailable = () => localCodexAvailable() },
) {
  if (job.model !== AUTO_MODEL) return { job, line: null }
  const routed = routeAutoJob(job, {
    kernelFiles,
    localCodexAuth: codexAvailable(),
    localHeadroomRatio: localHeadroomRatio(localNode, inflight),
  })
  const line =
    `[kovo-dispatch] AUTO_MODEL_ROUTE stream=${job.stream ?? '-'} model=${routed.model} ` +
    `pool=${routed.pool} reason=${routed.autoRoute}`
  return { job: routed, line }
}
