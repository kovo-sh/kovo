/**
 * kovo-dispatch `--dag` lease enforcement (extracted from kovo-dispatch-dag.mjs).
 *
 * A leased implement node's OWN commits must stay inside its declared `lease` globs (DAG_LEASE_VIOLATION
 * otherwise). The gate runs BEFORE landing (`preLandingLeaseVerdict`: the dispatch CLI refuses the merge-train
 * enqueue / `--target-branch` fast-merge) and again after the node (`auditNodeLease`, defense in depth). "Own commits" come from the shared `branchOwnChanges` primitive (dispatch-branch-changes.mts):
 * commits on the branch not reachable from the plan `baseSha`, main / origin/main, or the node's merge
 * target (`--target-branch` ref), plus hand-edited merge resolutions. Rebased-in or merged-in upstream
 * commits are therefore never attributed to the job, and an already-landed branch is bounded by the
 * target's pre-merge head. Unreadable history fails closed.
 *
 * ONE landing gate: every path that lands a node's branch (merge-train enqueue, `--target-branch` fast-merge,
 * auto-repair remerge incl. merge-batch.mjs, blocked-red-main re-merge) runs inside `landWithLeaseGate`
 * (static guard: tests/kovo-dispatch-landing-lease-gate.test.ts).
 *
 * Auto-maintained ledgers (`DAG_LEASE_LEDGER_FILES`) are allowed outside the lease by default (reported as
 * `ledgers`); pass `allowLedgers: false` for strict mode. A lease-bound admission never gets the exemption
 * (`leasePolicy`): its ledger edits must sit inside the explicit lease. Other out-of-lease edits fail, except a main merge-train
 * landing whose PRE_ENQUEUE_CHECK passed and whose overrun is zero-kernel, agent-doc-free and collides with no
 * sibling DAG node (dispatch-lease-overrun.mts): that one logs DAG_LEASE_OVERRUN_AUTO_ENQUEUED and lands. A job
 * admitted by its lease shape (dispatch-agy `leaseBoundAdmission`) never overruns it: DAG_LEASE_OVERRUN_REFUSED
 * reason=admission_bound_lease at landing, and the post-run audit never honors a ledger entry for it.
 * Per-ID sidecars the branch ADDS (absent at the plan base: `addedSidecars`) collide only with an exact sibling
 * claim, so a passing branch's new parity pins / plan docs / tests land despite a sibling's directory glob.
 * Companion artifacts (`classifyCompanionAdmission`: plan docs, parity corpus / pins, added tests, unwired baseline,
 * the kernel manifest under a kernel opt-in) land at any landing site that knows its DAG, PRE_ENQUEUE_CHECK or not,
 * when no sibling node and no other active registry worker (`activeRegistryHolds`) holds them:
 * COMPANION_LEASE_AUTO_ADMITTED; an append-only pin registry the branch only appended to is never held. Before
 * either, a kernel-cleared job's files touched ONLY by host-recorded R3-05 reviewer commits (`reviewerOnlyFiles`: pins,
 * the pin registry, a regenerated manifest, a tightened reviewed kernel file) land: R3_05_REVIEWER_LEASE_AUTO_ADMITTED.
 * `src/**` and every other file keep the strict rule.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import {
  BranchChangesError,
  TRUSTED_MAINLINE_REFS,
  branchOwnChanges,
} from './dispatch-branch-changes.mts'
import { fileInLease } from './kovo-dispatch-greening.mjs'
import {
  KERNEL_REVIEW_MODEL,
  kernelLaneFilesTouched,
  loadKernelManifest,
} from './kovo-dispatch-kernel-review.mjs'
import {
  APPEND_ONLY_REGISTRY_FILES,
  LEASE_OVERRUN_REASON,
  classifyCompanionAdmission,
  classifyLeaseOverrun,
  classifyReviewerAdmission,
  isCompanionPath,
  isPerIdSidecarPath,
} from './dispatch-lease-overrun.mts'
import { COMMIT_BODY_LOG_ARGS, parseCommitTrailerLog } from './git-commit-trailers.mts'
import { readReviewerSessions } from './kernel-reviewer-sessions.mts'
import { SHARED_CHECKOUT_MODES, workerRegistryPath } from './worker-registry.mjs'
import { reconcileRegistry } from '../sync-priorities.mjs'
import { leaseBoundAdmission } from './dispatch-agy.mts'
import {
  SUPERSEDED_STATUS,
  p0RepairSuperseded,
  p0SupersededLine,
} from './post-merge-p0-superseded.mts'

export const DAG_LEASE_DEFAULT_TARGET = 'main'
/** Auto-refreshed ledgers a job may rewrite outside its lease (allowed unless `allowLedgers: false`). */
export const DAG_LEASE_LEDGER_FILES = Object.freeze([
  'scripts/path-moves.json',
  'scripts/strict-scope-baseline.json',
  'scripts/clone-baseline.json',
])

/** Post-run lease audit: `{ ok, outOfLease, ledgers }` for the files a job touched (no lease -> ok). */
export function auditLeaseFiles(node, touchedFiles, { allowLedgers = true } = {}) {
  if (!node?.lease) return { ok: true, outOfLease: [] }
  const outside = [...new Set(touchedFiles)].filter(f => f && !fileInLease(f, node.lease)).sort()
  const isLedger = f => allowLedgers && DAG_LEASE_LEDGER_FILES.includes(f)
  const outOfLease = outside.filter(f => !isLedger(f))
  const ledgers = outside.filter(isLedger)
  return { ok: outOfLease.length === 0, outOfLease, ...(ledgers.length ? { ledgers } : {}) }
}

/** Files the job's own commits on `branch` touched (see module doc), or null when git cannot answer. */
export function branchTouchedFiles({
  repoRoot,
  baseSha,
  branch,
  targetRef = DAG_LEASE_DEFAULT_TARGET,
}) {
  try {
    return branchOwnChanges({ repoRoot, branch, baseSha, targetRefs: [targetRef] })
  } catch (err) {
    if (err instanceof BranchChangesError) return null
    throw err
  }
}

/**
 * The one lease policy of a leased implement job: its globs plus whether auto-maintained ledgers may sit outside
 * them. A job admitted by its lease shape (`leaseBoundAdmission`) gets no ledger exemption, so a docs-only
 * Gemini job can never land a loosened ratchet baseline; every other job keeps it unless `allowLedgers: false`.
 */
export function leasePolicy(job, lease, allowLedgers) {
  return { lease, allowLedgers: allowLedgers !== false && !leaseBoundAdmission(job, lease) }
}

/**
 * Lease verdict for one implement branch: every file its own commits touched must match `lease` (ledgers
 * aside unless `allowLedgers: false`). `{ ok, outOfLease, ledgers?, note }`; unreadable history fails closed.
 */
export function branchLeaseVerdict(
  { lease, allowLedgers = true },
  { repoRoot, baseSha, branch, targetRef = DAG_LEASE_DEFAULT_TARGET },
  touchedFiles = branchTouchedFiles,
) {
  const files = branch ? touchedFiles({ repoRoot, baseSha, branch, targetRef }) : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const r = auditLeaseFiles({ lease }, files, { allowLedgers })
  const shown = r.outOfLease.slice(0, 20).join(', ')
  return {
    ...r,
    note: r.ok ? null : `lease-violation (${r.outOfLease.length} file(s) outside lease): ${shown}`,
  }
}

/**
 * Pre-landing lease gate (S-P1-01): checked BEFORE a leased implement job's branch is enqueued on the main
 * merge train or fast-merged onto `--target-branch`, so out-of-lease commits are never landed. `planJob`
 * carries the DAG node's `lease` / `allowLedgers` (buildDispatchPlan); null when it declares no lease.
 */
export function preLandingLeaseVerdict(planJob, plan, branch, touchedFiles = branchTouchedFiles) {
  if (!planJob?.lease || planJob.mode !== 'implement') return null
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const where = { repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch, targetRef }
  const policy = leasePolicy(planJob, planJob.lease, planJob.allowLedgers)
  return branchLeaseVerdict(policy, where, touchedFiles)
}

/**
 * Post-run lease audit of one finished implement node (lease declared). Defense in depth behind
 * `preLandingLeaseVerdict`: also covers held nodes and repair landings that bypass the pre-landing gate.
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles, ledger = null) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const branch = plan?.jobs?.[0]?.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const verdict = branchLeaseVerdict(
    leasePolicy(node.job, node.lease, node.allowLedgers),
    { repoRoot: plan?.repoRoot, baseSha: plan?.baseSha, branch, targetRef },
    touchedFiles,
  )
  // An overrun the pre-landing gate auto-enqueued (exactly these files) is not re-failed after landing,
  // unless the node's admission was bound to its lease shape (never widened, whatever the ledger says).
  const bound = leaseBoundAdmission(node.job, node.lease)
  if (!verdict.ok && !bound && ledger?.covers(node.job.stream, verdict.outOfLease))
    return { ...verdict, ok: true, note: null }
  return verdict
}

/**
 * Per-ID sidecars among `files` (dispatch-lease-overrun.mts `isPerIdSidecarPath`) absent from the `baseSha` tree,
 * i.e. added by the branch. Unreadable base tree -> empty set: every file keeps the strict sibling-glob rule.
 */
function addedSidecars(repoRoot, baseSha, files, spawnSync = nodeSpawnSync) {
  const candidates = files.filter(isPerIdSidecarPath)
  if (!candidates.length || !repoRoot || !baseSha) return new Set()
  const args = ['-C', repoRoot, 'ls-tree', '-z', '--name-only', '--full-tree', baseSha, '--']
  const r = spawnSync('git', [...args, ...candidates], { encoding: 'utf8', maxBuffer: 64 << 20 })
  if (r.status !== 0) return new Set()
  const atBase = new Set(
    String(r.stdout ?? '')
      .split('\0')
      .filter(Boolean),
  )
  return new Set(candidates.filter(f => !atBase.has(f)))
}

/**
 * `APPEND_ONLY_REGISTRY_FILES` among `files` whose NET change on the branch (`<targetRef>...<branch>`) is pure line
 * additions. Any git failure, binary diff or deleted line -> not append-only (the strict holder rule applies).
 */
function appendOnlyRegistries({ repoRoot, branch, targetRef }, files, spawnSync = nodeSpawnSync) {
  const candidates = files.filter(f => APPEND_ONLY_REGISTRY_FILES.has(f))
  if (!candidates.length || !repoRoot || !branch) return new Set()
  const range = `${targetRef}...refs/heads/${branch}`
  const out = gitStdout(
    repoRoot,
    ['diff', '--numstat', '-z', range, '--', ...candidates],
    spawnSync,
  )
  if (out === null) return new Set()
  const ok = new Set()
  for (const rec of out.split('\0').filter(Boolean)) {
    const [adds, dels, path] = rec.split('\t')
    if (/^\d+$/.test(adds) && Number(adds) > 0 && dels === '0') ok.add(path)
  }
  return ok
}

const CASE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/

/**
 * Out-of-lease `files` touched ONLY by independent R3-05 reviewer commits among the branch's own commits
 * (`<branch> ^baseSha ^main ^origin/main ^targetRef`). Reviewer commits are anchored on HOST custody, never on a
 * commit's own trailers: they are exactly the commits of a host-recorded passed reviewer session `from..to`
 * (kernel-reviewer-sessions.mts, written by the kernel review chain) whose `to` the tip still contains, provided EVERY
 * commit of that range is a single-parent own commit attesting the reviewer (`Author-model:` all KERNEL_REVIEW_MODEL)
 * and one carries a valid `Reviewed-by: <model> <case-id>` whose `tests/parity/corpus/<case-id>.json` exists at the
 * tip; any other range contributes nothing. Any file a non-reviewer commit (worker, author revision, merge
 * resolution) touched is never reviewer-only. `{ files, problem }`: landed branch, git failure or no recorded session
 * -> empty set (every file keeps the strict rule); an unreadable ledger also names the `problem`.
 */
function reviewerOnlyFiles(where, files, spawnSync = nodeSpawnSync) {
  const none = { files: new Set(), problem: null }
  const { repoRoot, baseSha, branch, targetRef, env } = where
  if (!files.length || !repoRoot || !baseSha || !branch) return none
  const ledger = readReviewerSessions(env)
  if (ledger.kind === 'unreadable') return { files: new Set(), problem: ledger.reason }
  const sessions = ledger.sessions.filter(s => s.branch === branch)
  if (!sessions.length) return none
  const git = args => gitStdout(repoRoot, args, spawnSync)
  const rev = args => git(['rev-parse', '--verify', ...args])?.trim() || null
  const tip = rev(['--end-of-options', `refs/heads/${branch}^{commit}`])
  if (!tip) return none
  const exclude = [baseSha]
  const target = targetRef.startsWith('refs/') ? targetRef : `refs/heads/${targetRef}`
  for (const ref of new Set([...TRUSTED_MAINLINE_REFS, target])) {
    const sha = rev(['--quiet', '--end-of-options', `${ref}^{commit}`])
    if (!sha) continue
    const landed = spawnSync('git', ['-C', repoRoot, 'merge-base', '--is-ancestor', tip, sha])
    if (landed.status !== 1) return none // landed (0) or unreadable: no reviewer partition
    exclude.push(sha)
  }
  const range = [tip, ...exclude.map(s => `^${s}`)]
  const parents = git(['rev-list', '--parents', ...range])
  const log = git(['log', ...COMMIT_BODY_LOG_ARGS, ...range])
  if (parents === null || log === null) return none
  const authors = parseCommitTrailerLog(log, 'Author-model')
  const reviews = parseCommitTrailerLog(log, 'Reviewed-by')
  if (!authors || !reviews) return none
  const own = new Map(
    parents
      .split('\n')
      .filter(Boolean)
      .map(l => l.trim().split(/\s+/))
      .map(([c, ...p]) => [c, p]),
  )
  const attests = new Set(
    authors
      .filter(c => c.values.length && c.values.every(v => v === KERNEL_REVIEW_MODEL))
      .map(c => c.sha),
  )
  const caseExists = id =>
    CASE_ID_RE.test(id) && git(['cat-file', '-e', `${tip}:tests/parity/corpus/${id}.json`]) !== null
  const validReview = c =>
    attests.has(c.sha) &&
    c.values.length > 0 &&
    c.values.every(v => /^\S+ \S+$/.test(v) && caseExists(v.split(' ')[1]))
  const valid = new Set(reviews.filter(validReview).map(c => c.sha))
  const ancestor = (a, b) =>
    spawnSync('git', ['-C', repoRoot, 'merge-base', '--is-ancestor', a, b]).status === 0
  const reviewer = new Set()
  for (const { from, to } of sessions) {
    if (!ancestor(to, tip) || !ancestor(from, to)) continue // rewritten / foreign session: grants nothing
    const commits = git(['rev-list', `${from}..${to}`])
      ?.split('\n')
      .filter(Boolean)
    if (commits === undefined) return none
    const attested = c => own.get(c)?.length === 1 && attests.has(c)
    if (commits.length && commits.every(attested) && commits.some(c => valid.has(c)))
      for (const c of commits) reviewer.add(c)
  }
  if (!reviewer.size) return none
  const byWorker = new Set()
  const byReviewer = new Set()
  for (const sha of own.keys()) {
    const diff = [
      'diff-tree',
      '--root',
      '-c',
      '-r',
      '--no-commit-id',
      '--no-renames',
      '--name-only',
      '-z',
      sha,
    ]
    const out = git(diff)
    if (out === null) return none
    const into = reviewer.has(sha) ? byReviewer : byWorker
    for (const f of out.split('\0').filter(Boolean)) into.add(f)
  }
  return { files: new Set(files.filter(f => byReviewer.has(f) && !byWorker.has(f))), problem: null }
}

/**
 * Kernel-lane files may leave the lease only for a job that both opted into kernel edits AND runs the independent
 * review chain (`--allow-kernel` + `--kernel-review`): the ONE predicate of the reviewer and overrun paths.
 */
const kernelCleared = planJob => Boolean(planJob.allowKernel && planJob.kernelReview)

/**
 * R3-05 reviewer admission (dispatch-lease-overrun.mts `classifyReviewerAdmission`) for one out-of-lease verdict; only
 * a `kernelCleared` job runs an independent review, so no other job is partitioned (an `--allow-kernel`-only job's
 * "reviewer" commits would be self-authored).
 */
function reviewerAdmission(planJob, plan, files, { env, overrun, facts, targetRef, row, say }) {
  if (!kernelCleared(planJob)) return { admitted: [], rest: [...files] }
  const where = {
    repoRoot: plan.repoRoot,
    baseSha: plan.baseSha,
    branch: row.branch,
    targetRef,
    env,
  }
  const reviewerOnly = reviewerOnlyFiles(where, files)
  if (reviewerOnly.problem)
    say(
      `[kovo-dispatch] R3_05_REVIEWER_SESSIONS_UNREADABLE job=${row.stream} ${reviewerOnly.problem}`,
    )
  return classifyReviewerAdmission({
    stream: row.stream,
    outOfLease: files,
    reviewerOnly: reviewerOnly.files,
    siblings: dagSiblings(overrun),
    observedByOthers: overrun?.ledger?.observedByOthers(row.stream) ?? new Set(),
    kernelFiles: facts.kernelFiles,
    added: facts.added,
    appendOnly: facts.appendOnly,
    inLease: fileInLease,
  })
}

/** Kernel-lane files among `files`, or null when the kernel manifest is unreadable (callers fail closed). */
function kernelLaneFilesOf(repoRoot, files) {
  try {
    return kernelLaneFilesTouched(files, loadKernelManifest(repoRoot))
  } catch {
    return null // unreadable manifest: both classifiers fail closed (kernel_manifest_unreadable)
  }
}

/** Leased sibling nodes of the landing's DAG, or null when the landing site was not handed its DAG. */
function dagSiblings(overrun) {
  if (!Array.isArray(overrun?.dag)) return null
  return overrun.dag
    .filter(n => n.job && Array.isArray(n.lease))
    .map(n => ({ stream: n.job.stream, lease: n.lease }))
}

/**
 * Overrun check for a pre-landing verdict (see dispatch-lease-overrun.mts) over `files` (the out-of-lease files no
 * companion admission took). `overrun`: `{ dag, ledger, preEnqueueChecked }` from a `--dag` run; without a passed
 * PRE_ENQUEUE_CHECK no overrun is accepted. `facts`: `{ kernelFiles, added }` over the whole out-of-lease set.
 */
function overrunClass(row, planJob, files, overrun, facts) {
  if (!overrun?.preEnqueueChecked || !overrun.ledger || !Array.isArray(overrun.dag)) return null
  const kernel = facts.kernelFiles && facts.kernelFiles.filter(f => files.includes(f))
  return classifyLeaseOverrun({
    stream: row.stream,
    outOfLease: files,
    siblings: dagSiblings(overrun),
    ledger: overrun.ledger,
    kernelFiles: kernel,
    kernelCleared: kernelCleared(planJob),
    added: facts.added,
    inLease: fileInLease,
  })
}

/** `git -C cwd ...` stdout, or null on failure. */
function gitStdout(cwd, args, spawnSync) {
  const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', maxBuffer: 64 << 20 })
  return r.status === 0 ? String(r.stdout ?? '') : null
}

/** Changed + untracked paths of a worktree against its merge-base with `targetRef`; null when git cannot answer. */
function worktreeHeldFiles(worktree, targetRef, spawnSync) {
  const base = gitStdout(worktree, ['merge-base', targetRef, 'HEAD'], spawnSync)?.trim()
  if (!base) return null
  const changed = gitStdout(worktree, ['diff', '--name-only', '-z', base], spawnSync)
  const untracked = gitStdout(
    worktree,
    ['ls-files', '-z', '--others', '--exclude-standard'],
    spawnSync,
  )
  if (changed === null || untracked === null) return null
  return `${changed}${untracked}`.split('\0').filter(Boolean)
}

const commonDir = (cwd, spawnSync) =>
  gitStdout(cwd, ['rev-parse', '--path-format=absolute', '--git-common-dir'], spawnSync)?.trim() ||
  null

/**
 * Files OTHER active writer workers of `${KOVO_STATE_DIR}/worker-registry.json` hold: `file -> [registry key]`, read
 * from each running worker's worktree (committed + uncommitted + untracked changes since its merge-base with
 * `targetRef`). Rows of `self` (stream / branch), read-only shared-checkout modes and other repositories are skipped.
 * A missing registry holds nothing; an unparseable registry, or a running worker whose worktree cannot be read,
 * returns null (fail closed: no companion is admitted). Hermetic under the test runner without KOVO_STATE_DIR.
 */
export function activeRegistryHolds(
  { repoRoot, env = process.env, self, targetRef },
  { spawnSync = nodeSpawnSync, now = Date.now(), isAlive } = {},
) {
  if (env.NODE_TEST_CONTEXT && !env.KOVO_STATE_DIR) return new Map()
  const path = workerRegistryPath(env)
  if (!existsSync(path)) return new Map()
  let raw
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'))
  } catch {
    return null
  }
  const reg = reconcileRegistry(raw, { now, ...(isAlive ? { isAlive } : {}) })
  const isSelf = (key, w) =>
    [key, w.stream].includes(self.stream) ||
    (self.branch != null && [w.branch, `agents/${key}`].includes(self.branch))
  const ours = commonDir(repoRoot, spawnSync)
  if (!ours) return null
  const holds = new Map()
  for (const [key, w] of Object.entries(reg.workers)) {
    if (w.status !== 'running' || SHARED_CHECKOUT_MODES.includes(w.mode) || isSelf(key, w)) continue
    if (!w.worktree || !existsSync(w.worktree)) return null
    const theirs = commonDir(w.worktree, spawnSync)
    if (!theirs) return null
    if (theirs !== ours) continue // another repository's worker cannot hold this repository's files
    const files = worktreeHeldFiles(w.worktree, targetRef, spawnSync)
    if (!files) return null
    for (const f of files) holds.set(f, [...(holds.get(f) ?? []), key])
  }
  return holds
}

/**
 * Companion admission (dispatch-lease-overrun.mts `classifyCompanionAdmission`) for one out-of-lease verdict: unheld
 * companion artifacts land at every landing site; held ones, non-companions and blocked admissions keep the strict /
 * overrun rule. Reads the registry only when a companion candidate exists. Logs COMPANION_LEASE_* telemetry.
 */
function companionAdmission(row, planJob, plan, files, { env, overrun, say, facts, targetRef }) {
  const kernelOptIn = Boolean(planJob.allowKernel || planJob.kernelReview)
  if (!files.some(f => isCompanionPath(f, { added: facts.added, kernelOptIn }))) return null
  const self = { stream: row.stream, branch: row.branch ?? null }
  const activeHolds = activeRegistryHolds({ repoRoot: plan.repoRoot, env, self, targetRef })
  const r = classifyCompanionAdmission({
    stream: row.stream,
    outOfLease: files,
    siblings: dagSiblings(overrun),
    observedByOthers: overrun?.ledger?.observedByOthers(row.stream) ?? new Set(),
    activeHolds,
    kernelFiles: facts.kernelFiles,
    kernelOptIn,
    added: facts.added,
    appendOnly: facts.appendOnly,
    inLease: fileInLease,
  })
  const tag = `[kovo-dispatch] COMPANION_LEASE`
  if (r.blocked) say(`${tag}_ADMISSION_BLOCKED job=${row.stream} reason=${r.blocked}`)
  if (r.held.length) {
    const held = r.held.map(h => `${h.file}:${h.holders.join('+')}`).join(',')
    say(`${tag}_HELD job=${row.stream} held=${held}`)
  }
  return r
}

/**
 * Class of a failed pre-landing verdict: `{ ok: true, reviewed, admitted, files }` (R3-05 reviewer-only output,
 * unheld companions, accepted overrun files)
 * when the branch may land, `{ ok: false, reasons }` for a named refusal, null for a plain violation. A lease-bound
 * admission is refused first, at EVERY landing site, as `admission_bound_lease` (no companion, no overrun); a companion
 * another active job holds is a `sibling_collision`. An overrun accepted over the whole set keeps its legacy line
 * (`files` = every out-of-lease file); otherwise the files no companion admission took must pass the overrun rule.
 */
function outOfLeaseClass(row, planJob, plan, verdict, { env, overrun, say }) {
  if (verdict.outOfLease.length === 0) return null // unreadable history: the verdict note already fails closed
  if (leaseBoundAdmission(planJob, planJob.lease))
    return { ok: false, reasons: [LEASE_OVERRUN_REASON.admissionBound] }
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const all = verdict.outOfLease
  const where = { repoRoot: plan.repoRoot, branch: row.branch, targetRef }
  const facts = {
    kernelFiles: kernelLaneFilesOf(plan.repoRoot, all),
    added: addedSidecars(plan.repoRoot, plan.baseSha, all),
    appendOnly: appendOnlyRegistries(where, all),
  }
  const ctx = { env, overrun, say, facts, targetRef }
  // R3-05 reviewer output first: those files are the review's, never the worker's overrun.
  const { admitted: reviewed, rest: files } = reviewerAdmission(planJob, plan, all, { ...ctx, row })
  if (files.length === 0) return { ok: true, reviewed, admitted: [], files: [] }
  const companions = companionAdmission(row, planJob, plan, files, ctx)
  // A companion another active job holds never lands, whichever rule would otherwise take it.
  if (companions?.held.length) return { ok: false, reasons: [LEASE_OVERRUN_REASON.sibling] }
  const admitted = companions?.admitted ?? []
  const whole = overrunClass(row, planJob, files, overrun, facts)
  if (whole?.ok) return { ok: true, reviewed, admitted, files: whole.files } // legacy line: every file
  const rest = companions?.rest ?? files
  if (rest.length === 0) return { ok: true, reviewed, admitted, files: [] }
  const cls = rest.length < files.length ? overrunClass(row, planJob, rest, overrun, facts) : whole
  return cls?.ok ? { ok: true, reviewed, admitted, files: cls.files } : cls
}

/**
 * Gate verdict: null when `row` may land, else the refused row (exit 1, the verdict note as detail)
 * after logging `DAG_LEASE_VIOLATION ... (preserved; not landed)`. The branch and worktree stay untouched.
 * With `overrun` (main merge train, PRE_ENQUEUE_CHECK passed) a zero-kernel, agent-doc-free, non-colliding
 * overrun lands (DAG_LEASE_OVERRUN_AUTO_ENQUEUED); a failed invariant is named as `reason=` on the violation.
 */
function refuseOutOfLeaseLanding(
  row,
  planJob,
  plan,
  { say, env = process.env, touchedFiles = branchTouchedFiles, overrun = null },
) {
  let touched = null
  const capture = q => (touched = touchedFiles(q))
  const verdict = preLandingLeaseVerdict(planJob, plan, row.branch, capture)
  if (!verdict) return null
  if (touched) overrun?.ledger?.observe(row.stream, touched)
  if (verdict.ok) return null
  const cls = outOfLeaseClass(row, planJob, plan, verdict, { env, overrun, say })
  if (cls?.ok) {
    const { reviewed, admitted, files: extra } = cls
    overrun?.ledger?.accept(row.stream, [...reviewed, ...admitted, ...extra])
    if (reviewed.length)
      say(
        `[kovo-dispatch] R3_05_REVIEWER_LEASE_AUTO_ADMITTED job=${row.stream} count=${reviewed.length} files=${reviewed.join(',')}`,
      )
    if (admitted.length)
      say(
        `[kovo-dispatch] COMPANION_LEASE_AUTO_ADMITTED job=${row.stream} count=${admitted.length} files=${admitted.join(',')}`,
      )
    if (extra.length)
      say(
        `[kovo-dispatch] DAG_LEASE_OVERRUN_AUTO_ENQUEUED job=${row.stream} extra=${extra.length} files=${extra.join(',')}`,
      )
    return null
  }
  const reason = cls ? ` reason=${cls.reasons.join(',')}` : ''
  const bound = LEASE_OVERRUN_REASON.admissionBound
  if (cls?.reasons.includes(bound)) {
    const extra = verdict.outOfLease.length
    say(
      `[kovo-dispatch] DAG_LEASE_OVERRUN_REFUSED job=${row.stream} reason=${bound} extra=${extra}`,
    )
  }
  say(
    `[kovo-dispatch] DAG_LEASE_VIOLATION job=${row.stream} branch=${row.branch} (preserved; not landed)${reason} ${verdict.note}`,
  )
  return { ...row, exit: 1, detail: cls ? `${verdict.note}${reason}` : verdict.note }
}

/**
 * `overrun` context for a landing gate: a `--dag` run's DAG + ledger (companion admission + sibling checks). The
 * general zero-kernel overrun is accepted only when PRE_ENQUEUE_CHECK ran (`preEnqueueChecked`).
 */
export function landingOverrun(opts, ledger) {
  return { dag: opts.dag, ledger, preEnqueueChecked: !opts.noPreEnqueueCheck }
}

/**
 * A `fix-p0-<id>` row whose P0 is already closed (or deferred) in the post-merge review ledger settles as a clean,
 * non-failing SUPERSEDED exit: it is never enqueued / re-merged and never auto-repaired again. Null otherwise.
 */
export function supersededP0Row(row, { say, env }) {
  const s = row.branch ? p0RepairSuperseded({ branch: row.branch, stream: row.stream }, env) : null
  if (!s) return null
  const line = p0SupersededLine(s)
  say(`[kovo-dispatch] ${line}`)
  return {
    ...row,
    exit: 0,
    detail: 'superseded',
    merge: { exit: 0, status: SUPERSEDED_STATUS, line },
  }
}

/**
 * THE landing gate (S-P1-01): every path that lands a DAG node's branch on main or `--target-branch` calls its
 * landing primitive ONLY inside `land`. Resolves the refused row when the branch's own commits leave the job's
 * lease (`land` never runs), the SUPERSEDED row of a closed P0's fix-forward (`supersededP0Row`), else `land()`'s
 * result. `gate`: `{ say, env, touchedFiles?, overrun? }`.
 */
export async function landWithLeaseGate(row, planJob, plan, gate, land) {
  const { say, env, touchedFiles = branchTouchedFiles, overrun = null } = gate
  return (
    supersededP0Row(row, { say, env }) ??
    refuseOutOfLeaseLanding(row, planJob, plan, { say, env, touchedFiles, overrun }) ??
    land()
  )
}
