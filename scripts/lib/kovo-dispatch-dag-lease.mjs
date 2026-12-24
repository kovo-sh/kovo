/**
 * kovo-dispatch `--dag` lease hints + landing fences (extracted from kovo-dispatch-dag.mjs).
 *
 * OPTIMISTIC-GIT-CONCURRENCY (kovo-dispatch-optimistic-lease.mts): a leased implement node's `lease` globs are a soft
 * hint. Concurrent overlapping leases never serialize unless a side is `exclusive` (`orderConcurrentLeases`). At
 * landing, files the branch's own commits touched outside the hint land as SOFT_LEASE_WIDENED (the merge-train ticket's
 * lease widens); only the R3-05 kernel boundary (a kernel-lane file on a job without the kernel opt-in) and
 * train-owned generated JSON fail closed (`DAG_LEASE_VIOLATION reason=kernel_boundary|train_owned_generated`), as do a
 * lease-bound admission (dispatch-agy `leaseBoundAdmission`: `admission_bound_lease`) and unreadable history.
 * "Own commits" come from the shared `branchOwnChanges` primitive (dispatch-branch-changes.mts): commits on the branch
 * not reachable from the plan `baseSha`, main / origin/main, or the node's merge target (`--target-branch` ref), plus
 * hand-edited merge resolutions.
 *
 * ONE landing gate: every path that lands a node's branch (merge-train enqueue, `--target-branch` fast-merge,
 * auto-repair remerge incl. merge-batch.mjs, blocked-red-main re-merge) runs inside `landWithLeaseGate`
 * (static guard: tests/kovo-dispatch-landing-lease-gate.test.ts); the post-run audit (`auditNodeLease`) honors every
 * file a landing of the run admitted (the run ledger) and applies the same class to the rest.
 *
 * Auto-maintained ledgers (`DAG_LEASE_LEDGER_FILES`), merge-regenerated manifests a clean ENQUEUE_AUTOFIX commit wrote
 * and bookkeeping baselines no DAG sibling names literally (dispatch-lease-rules.mts) are admitted before the fences
 * (`allowLedgers: false`: strict mode); a train-owned file they do not take trips the train-owned fence.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { BranchChangesError, branchOwnChanges } from './dispatch-branch-changes.mts'
import { changedPathsArgv } from './git-branch-cas.mts'
import { fileInLease, leaseGlobsOverlap } from './kovo-dispatch-greening.mjs'
import {
  autofixOwnedLeaseRefusal,
  expandDirectTestImportersForLease,
  withAutofixRegenerated,
  withBookkeepingBaselines,
} from './dispatch-lease-rules.mts'
import { kernelLaneFilesTouched, loadKernelManifest } from './kovo-dispatch-kernel-review.mjs'
import { createDagLeaseLedger, leaseOverlapIsDagExempt } from './dispatch-lease-overrun.mts'
import {
  ADMISSION_BOUND_REASON,
  landingFenceLine,
  optimisticLandingFence,
  orderExclusiveLeases,
  softLeaseWidenedLine,
  widenTicketLease,
} from './kovo-dispatch-optimistic-lease.mts'
import { SHARED_CHECKOUT_MODES, workerRegistryPath } from './worker-registry.mjs'
import { reconcileRegistry } from '../sync-priorities.mjs'
import { leaseBoundAdmission } from './dispatch-agy.mts'
import { companionFanInSplitter } from './companion-lease-discovery.mts'
import { leaseSourceOf } from './merge-train-lease-source.mts'
import {
  SUPERSEDED_STATUS,
  p0RepairSuperseded,
  p0SupersededLine,
} from './post-merge-p0-superseded.mts'

export const DAG_LEASE_DEFAULT_TARGET = 'main'
/** Auto-refreshed ledgers a job may rewrite outside its lease (allowed unless `allowLedgers: false`). */
export const DAG_LEASE_LEDGER_FILES = Object.freeze(['scripts/path-moves.json'])

/**
 * A node's temporal ordering edges: `dependsOn` (code prerequisite: an upstream failure skips the node) plus
 * `leaseWait` (file-lease mutex: the node waits for the upstream to TERMINATE, then runs whatever its outcome).
 * Hand-built nodes / pre-leaseWait `meta.json` descriptors carry no `leaseWait` key (no lease-wait edges).
 */
export const orderingEdges = n => [...n.dependsOn, ...(n.leaseWait ?? [])]

/** Memoized `id -> Set<every transitive ordering upstream>` over `byId` (an unknown id has none). */
export function orderingAncestors(byId) {
  const memo = new Map()
  const of = id => {
    if (memo.has(id)) return memo.get(id)
    const set = new Set()
    memo.set(id, set)
    const n = byId.get(id)
    for (const d of n ? orderingEdges(n) : []) for (const x of [d, ...of(d)]) set.add(x)
    return set
  }
  return of
}

/**
 * Pre-dispatch lease ordering (OPTIMISTIC-GIT-CONCURRENCY): reject a lease naming an autofix-owned file literally
 * (`autofixOwnedLeaseRefusal`), then order concurrent overlapping leases (kovo-dispatch-optimistic-lease.mts
 * `orderExclusiveLeases`): only a pair with an `exclusive` side gains a `leaseWait` edge, every other overlap is a
 * SOFT_LEASE_OVERLAP_HINT (`leaseOverlapIsDagExempt` pairs stay silent). Returns the nodes with their pre-dispatch
 * companion files admitted (`expandCompanionLeases`; `ctx`: `{ repoRoot?, env?, say? }`); inputs are never mutated.
 */
export function orderConcurrentLeases(nodes, UsageError = Error, ctx = {}) {
  for (const n of nodes.filter(x => x.lease)) {
    const refusal = autofixOwnedLeaseRefusal(n.id, n.lease)
    if (refusal !== null) throw new UsageError(refusal)
  }
  const say = ctx.say ?? (line => process.stderr.write(`${line}\n`))
  const ordered = orderExclusiveLeases(nodes, {
    ancestorsOf: ns => orderingAncestors(new Map(ns.map(n => [n.id, n]))),
    overlap: leaseGlobsOverlap,
    exempt: leaseOverlapIsDagExempt,
    say,
  })
  return expandCompanionLeases(ordered, { ...ctx, say })
}

const SITE_CENSUS_TEST = 'tests/outcome-enabling-site-census.test.ts'
const KERNEL_ORACLE_GLOB = 'src/server/kernel/oracles/*.ts'
/**
 * Pre-dispatch companion rules (VELOCITY-3X-LEVERS a): a lease glob that can reach `trigger` pulls in the pin /
 * registry `files` such edits co-change. `adds`: the rule fires only when the lease can name a NEW file there (a
 * wildcard glob, or a literal path absent at the dispatch root).
 */
const PRE_DISPATCH_COMPANION_RULES = Object.freeze([
  {
    trigger: 'src/server/verify/coding-prove/oracle-spec-*.ts',
    adds: false,
    files: ['tests/oracle-spec-registry-split-parity.test.ts'],
  },
  {
    trigger: KERNEL_ORACLE_GLOB,
    adds: true,
    files: [
      'src/server/verify/leads/reject-codes/registry.ts',
      'src/server/verify/leads/reject-lattice.ts',
      'tests/verification-lead-lattice-and-admission.test.ts',
    ],
  },
  { trigger: KERNEL_ORACLE_GLOB, adds: false, files: [SITE_CENSUS_TEST] },
  { trigger: 'src/server/kernel/invariants/*.ts', adds: false, files: [SITE_CENSUS_TEST] },
])

const isWildcardGlob = g => /[*?{]/.test(g)

/** Companion files `lease` triggers that exist under `repoRoot` and the lease does not already cover (sorted). */
function companionCandidates(lease, repoRoot) {
  const out = new Set()
  for (const rule of PRE_DISPATCH_COMPANION_RULES) {
    const hits = lease.filter(g => leaseGlobsOverlap(g, rule.trigger))
    const adds = hits.some(g => isWildcardGlob(g) || !existsSync(join(repoRoot, g)))
    if (!hits.length || (rule.adds && !adds)) continue
    for (const f of rule.files)
      if (!fileInLease(f, lease) && existsSync(join(repoRoot, f))) out.add(f)
  }
  return [...out].sort()
}

/**
 * Direct test importers of a non-kernel job's literal leased files (`expandDirectTestImportersForLease`), admitted
 * through the same sibling / registry-hold rule as companions; an unreadable repo admits none (reason=importers_*).
 */
function testImporterCandidates(n, repoRoot, skip) {
  if (n.job.allowKernel || n.job.kernelReview) return []
  const r = expandDirectTestImportersForLease(n.lease, repoRoot)
  if (r.kind === 'expanded') return r.files
  skip(n, ['-'], `importers_unreadable detail=${JSON.stringify(r.reason)}`)
  return []
}

/**
 * Pre-dispatch companion lease expansion: each leased implement node whose lease triggers a companion rule gets the
 * companion files appended to its lease, ONLY when no other DAG node's lease covers the file, no earlier node in this
 * pass took it, and no other active registry worker holds it (`activeRegistryHolds`): COMPANION_LEASE_PRE_DISPATCH_ADDED.
 * A held file is skipped (COMPANION_LEASE_PRE_DISPATCH_SKIPPED reason=held); an unreadable registry or repository
 * admits nothing (reason=registry_unreadable / repo_unreadable). Already-expanded nodes are a no-op (idempotent).
 * A high-fan-in census test is never a candidate (companion-lease-discovery.mts: COMPANION_LEASE_SKIPPED_HIGH_FANIN).
 */
function expandCompanionLeases(nodes, ctx) {
  const { env = process.env, say = line => process.stderr.write(`${line}\n`) } = ctx
  const leased = nodes.filter(n => n.lease && n.job?.mode === 'implement')
  if (!leased.length) return nodes
  const repoRoot =
    ctx.repoRoot ??
    gitStdout(process.cwd(), ['rev-parse', '--show-toplevel'], nodeSpawnSync)?.trim()
  const skip = (n, files, reason) =>
    say(
      `[kovo-dispatch] COMPANION_LEASE_PRE_DISPATCH_SKIPPED job=${n.job.stream} files=${files.join(',')} reason=${reason}`,
    )
  const wants = new Map()
  const importersOf = new Map()
  let splitFanIn
  for (const n of leased) {
    if (!repoRoot) {
      if (
        n.lease.some(g => PRE_DISPATCH_COMPANION_RULES.some(r => leaseGlobsOverlap(g, r.trigger)))
      )
        skip(n, ['-'], 'repo_unreadable')
      continue
    }
    const importers = testImporterCandidates(n, repoRoot, skip)
    const split = (splitFanIn ??= companionFanInSplitter(repoRoot))([
      ...new Set([...companionCandidates(n.lease, repoRoot), ...importers]),
    ])
    if (split.kind === 'unreadable')
      skip(n, split.unmeasured, `fanin_unreadable detail=${JSON.stringify(split.reason)}`)
    else if (split.highFanIn.length)
      say(
        `[kovo-dispatch] COMPANION_LEASE_SKIPPED_HIGH_FANIN job=${n.job.stream} files=${split.highFanIn.join(',')}`,
      )
    const files = [...split.keep].sort()
    if (importers.length) importersOf.set(n.id, new Set(importers))
    if (files.length) wants.set(n.id, files)
  }
  if (!wants.size) return nodes
  const target = DAG_LEASE_DEFAULT_TARGET
  const holds = activeRegistryHolds({
    repoRoot,
    env,
    self: { stream: null, branch: null },
    targetRef: target,
  })
  const claimed = new Map()
  return nodes.map(n => {
    const want = wants.get(n.id)
    if (!want) return n
    if (holds === null) {
      skip(n, want, 'registry_unreadable')
      return n
    }
    const added = []
    for (const f of want) {
      const holders = [
        ...nodes.filter(o => o.id !== n.id && o.lease && fileInLease(f, o.lease)).map(o => o.id),
        ...(claimed.has(f) ? [claimed.get(f)] : []),
        ...(holds.get(f) ?? []).filter(k => k !== n.job.stream),
      ]
      if (holders.length) skip(n, [f], `held holders=${[...new Set(holders)].join('+')}`)
      else added.push(f)
    }
    if (!added.length) return n
    for (const f of added) claimed.set(f, n.id)
    say(
      `[kovo-dispatch] COMPANION_LEASE_PRE_DISPATCH_ADDED job=${n.job.stream} files=${added.join(',')}`,
    )
    const auto = added.filter(f => importersOf.get(n.id)?.has(f)).length
    if (auto) say(`[kovo-dispatch] AUTO_LEASE_EXPANDED job=${n.job.stream} added=${auto}`)
    return { ...n, lease: [...n.lease, ...added] }
  })
}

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
  const kernelOptIn = Boolean(job?.allowKernel || job?.kernelReview)
  return {
    lease,
    allowLedgers: allowLedgers !== false && !leaseBoundAdmission(job, lease),
    kernelOptIn,
  }
}

/**
 * The ONE ticket-fact declaration of a DAG node's plan job (merge-train-remerge-facts.mts `DeclaredNodeTicket`): its
 * first enqueue carries exactly these, and a ticket-less re-merge (its pre-enqueue check failed) re-declares them.
 */
export function nodeTicketFacts(job) {
  const leased = Boolean(job.lease)
  if (leased && !job.leaseOrigin)
    throw new Error(
      `nodeTicketFacts: leased job ${job.stream} carries no leaseOrigin (buildDispatchPlan sets it)`,
    )
  const { allowLedgers } = leased ? leasePolicy(job, job.lease, job.allowLedgers) : {}
  return {
    stream: job.stream,
    priority: job.mergePriority ?? undefined,
    criticalReason: job.criticalReason ?? null, // a critical ticket's reason (kovo-dispatch buildJobPlan; default p0)
    drum: job.drum ?? null, // DAG job field "drum": the value-stream drum a high ticket feeds
    // Typed owner / derived source (merge-train-lease-source.mts): a derived repair scope never lands as `lease`.
    lease: leased ? leaseSourceOf(job.leaseOrigin, { globs: job.lease, allowLedgers }) : undefined,
    resliceOf: job.resliceOf ?? null,
  }
}

/** `nodeTicketFacts` of a re-merge with the landing gate's widened soft-hint files (null job: null). */
export function widenedNodeTicket(job, widened) {
  return job ? widenTicketLease(nodeTicketFacts(job), widened) : null
}

/**
 * Lease verdict for one implement branch: every file its own commits touched must match `lease` (ledgers
 * aside unless `allowLedgers: false`; a merge-regenerated manifest only a clean ENQUEUE_AUTOFIX commit wrote aside
 * too: `regenerated`; bookkeeping baselines aside: `bookkeeping`, dispatch-lease-rules.mts). The raw hint audit the
 * landing class (`landingClass`) judges: `{ ok, outOfLease, ledgers?, regenerated?, bookkeeping?, note }`; unreadable
 * history fails closed.
 */
export function branchLeaseVerdict(
  { lease, allowLedgers = true, kernelOptIn = false },
  { repoRoot, baseSha, branch, targetRef = DAG_LEASE_DEFAULT_TARGET },
  touchedFiles = branchTouchedFiles,
) {
  const files = branch ? touchedFiles({ repoRoot, baseSha, branch, targetRef }) : null
  if (!files)
    return { ok: false, outOfLease: [], note: `lease-audit-unreadable branch=${branch ?? '-'}` }
  const audit = auditLeaseFiles({ lease }, files, { allowLedgers })
  const where = { repoRoot, baseSha, branch, targetRef }
  const regen = withAutofixRegenerated(audit, { allowLedgers, kernelOptIn }, where)
  const r = withBookkeepingBaselines(regen, { allowLedgers })
  return { ...r, note: r.ok ? null : violationNote(r.outOfLease) }
}

const violationNote = files =>
  `lease-violation (${files.length} file(s) outside lease): ${files.slice(0, 20).join(', ')}`

/**
 * Pre-landing lease audit (S-P1-01): run BEFORE a leased implement job's branch is enqueued on the main merge train
 * or fast-merged onto `--target-branch`; its out-of-lease files then meet the landing class (fences / soft hints).
 * `planJob` carries the DAG node's `lease` / `allowLedgers` (buildDispatchPlan); null when it declares no lease.
 */
export function preLandingLeaseVerdict(planJob, plan, branch, touchedFiles = branchTouchedFiles) {
  if (!planJob?.lease || planJob.mode !== 'implement') return null
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const where = { repoRoot: plan.repoRoot, baseSha: plan.baseSha, branch, targetRef }
  const policy = leasePolicy(planJob, planJob.lease, planJob.allowLedgers)
  return branchLeaseVerdict(policy, where, touchedFiles)
}

/**
 * Optimistic verdict of one recorded-lease branch outside a DAG run (merge-train orphan repair head check): the hint
 * audit plus the landing class with no kernel opt-in. `{ ok, note }`: only a fence or unreadable history refuses.
 */
export function fencedBranchVerdict(policy, where, touchedFiles = branchTouchedFiles) {
  let touched = null
  const verdict = branchLeaseVerdict(policy, where, q => (touched = touchedFiles(q)))
  if (!touched) return verdict
  const cls = landingClass(policy, { repoRoot: where.repoRoot }, verdict, touched)
  if (cls.ok) return { ...verdict, ok: true, note: null, widened: cls.files }
  const note = verdict.note ?? fenceNote(cls.fence)
  return { ...verdict, ok: false, note: `${note} reason=${cls.reasons.join(',')}` }
}

/**
 * Post-run lease audit of one finished implement node (lease declared). Defense in depth behind
 * `preLandingLeaseVerdict`: also covers held nodes and repair landings that skip the pre-landing gate.
 * `gate`: `{ overrun, say, env }` (the landing gate's `overrun` context). Every file a landing gate of this run
 * admitted for the node (ledger `accept`) is judged by that landing verdict; the rest gets the same optimistic
 * landing class (`landingClass`: only the kernel boundary / train-owned generated files fail).
 */
export function auditNodeLease(node, plan, touchedFiles = branchTouchedFiles, gate = {}) {
  if (!node.lease || node.job?.mode !== 'implement') return null
  const planJob = { ...(plan?.jobs?.[0] ?? node.job), lease: node.lease }
  const branch = planJob.branch
  const targetRef = plan?.targetBranch?.ref ?? DAG_LEASE_DEFAULT_TARGET
  const { overrun = null, say } = gate
  let touched = null
  const verdict = branchLeaseVerdict(
    leasePolicy(node.job, node.lease, node.allowLedgers),
    { repoRoot: plan?.repoRoot, baseSha: plan?.baseSha, branch, targetRef },
    q => (touched = touchedFiles(q)),
  )
  sayAutofixRegenerated(node.job.stream, verdict, say)
  if (!touched) return verdict // unreadable history: the verdict note fails closed
  const stream = node.job.stream
  // A node whose admission was bound to its lease shape never consults the ledger.
  const covered = f =>
    !leaseBoundAdmission(node.job, node.lease) && overrun?.ledger?.covers(stream, [f])
  const rest = verdict.outOfLease.filter(f => !covered(f))
  const open = { ...verdict, outOfLease: rest, note: rest.length ? violationNote(rest) : null }
  const cls = landingClass(planJob, plan, open, touched)
  if (!cls.ok) {
    const note = open.note ?? fenceNote(cls.fence)
    return { ...open, ok: false, note: `${note} reason=${cls.reasons.join(',')}` }
  }
  admitOutOfLease({ stream }, cls.files, open, { overrun, say })
  return { ...verdict, ok: true, note: null }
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
  const changed = gitStdout(worktree, changedPathsArgv(base), spawnSync)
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
 * `targetRef`). Rows of `self` (stream / branch), read-only shared-checkout modes, rows running on a pool node and
 * other repositories are skipped.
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
    // A failover relaunch row (run-batch-failover-registry.mts) runs on pool node `w.node` and never records a local
    // `worktree`: nothing local to read. A row that names a worktree is a local writer and is always read (fail closed).
    if (w.node && w.worktree == null) continue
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

/** Kernel-lane files among `files`, or null when the kernel manifest is unreadable (the fence fails closed). */
function kernelLaneFilesOf(repoRoot, files) {
  try {
    return kernelLaneFilesTouched(files, loadKernelManifest(repoRoot))
  } catch {
    return null
  }
}

/**
 * Class of a readable lease verdict (kovo-dispatch-optimistic-lease.mts): `{ ok: true, files }` (the out-of-lease
 * soft-hint files the landing widens) or `{ ok: false, reasons, fence? }`. A lease-bound admission (dispatch-agy
 * `leaseBoundAdmission`) never widens (`admission_bound_lease`); otherwise only the kernel boundary and train-owned
 * generated files fail closed, whatever the landing site knows about its DAG.
 */
function landingClass(planJob, plan, verdict, touched) {
  if (verdict.outOfLease.length && leaseBoundAdmission(planJob, planJob.lease))
    return { ok: false, reasons: [ADMISSION_BOUND_REASON] }
  const fence = optimisticLandingFence({
    touched: touched ?? [],
    outOfLease: verdict.outOfLease,
    kernelOptIn: leasePolicy(planJob, planJob.lease, planJob.allowLedgers).kernelOptIn,
    kernelLaneFiles: files => kernelLaneFilesOf(plan?.repoRoot, files),
  })
  if (fence.kind === 'open') return { ok: true, files: [...fence.widened] }
  return { ok: false, reasons: [fence.reason], fence }
}

/**
 * Record an admitted verdict (its autofix-regenerated / bookkeeping files + the widened soft-hint files) in the run
 * ledger, the landing verdict the post-run audit honors, and log SOFT_LEASE_WIDENED. Returns the widened files.
 */
function admitOutOfLease(row, files, verdict, { overrun, say }) {
  const regenerated = [...(verdict.regenerated ?? []), ...(verdict.bookkeeping ?? [])]
  overrun?.ledger?.accept(row.stream, [...regenerated, ...files])
  if (files.length) say(softLeaseWidenedLine(row.stream, files))
  return files
}

/** ENQUEUE_AUTOFIX_REGEN_ / BOOKKEEPING_BASELINE_LEASE_ADMITTED telemetry for a verdict (branchLeaseVerdict). */
function sayAutofixRegenerated(stream, verdict, say = line => process.stderr.write(`${line}\n`)) {
  const line = (tag, files) =>
    files?.length &&
    say(`[kovo-dispatch] ${tag}_LEASE_ADMITTED job=${stream} files=${files.join(',')}`)
  line('ENQUEUE_AUTOFIX_REGEN', verdict.regenerated)
  line('BOOKKEEPING_BASELINE', verdict.bookkeeping)
}

/**
 * Gate verdict: `{ widened }` when `row` may land (the out-of-lease soft-hint files, SOFT_LEASE_WIDENED), else
 * `{ refused }`: the refused row (exit 1, the verdict note as detail) after logging the fence line and
 * `DAG_LEASE_VIOLATION ... (preserved; not landed) reason=<fence>`. The branch and worktree stay untouched.
 */
function leaseLandingVerdict(
  row,
  planJob,
  plan,
  { say, touchedFiles = branchTouchedFiles, overrun = null },
) {
  let touched = null
  const capture = q => (touched = touchedFiles(q))
  const verdict = preLandingLeaseVerdict(planJob, plan, row.branch, capture)
  if (!verdict) return { widened: [] }
  sayAutofixRegenerated(row.stream, verdict, say)
  // Unreadable history (no file list) fails closed before any class.
  const cls = touched ? landingClass(planJob, plan, verdict, touched) : null
  if (cls?.ok) return { widened: admitOutOfLease(row, cls.files, verdict, { overrun, say }) }
  const reason = cls ? ` reason=${cls.reasons.join(',')}` : ''
  const bound = ADMISSION_BOUND_REASON
  if (cls?.reasons.includes(bound)) {
    const extra = verdict.outOfLease.length
    say(
      `[kovo-dispatch] DAG_LEASE_OVERRUN_REFUSED job=${row.stream} reason=${bound} extra=${extra}`,
    )
  }
  if (cls?.fence) say(landingFenceLine(row.stream, row.branch, cls.fence))
  const note = verdict.note ?? fenceNote(cls?.fence)
  say(
    `[kovo-dispatch] DAG_LEASE_VIOLATION job=${row.stream} branch=${row.branch} (preserved; not landed)${reason} ${note}`,
  )
  // Structured evidence for the dispatcher's lease-rebase backlog row (kovo-dispatch-lease-rebase.mts).
  const leaseViolation = { outOfLease: verdict.outOfLease, touched, reasons: cls?.reasons ?? [] }
  const refused = { ...row, exit: 1, detail: cls ? `${note}${reason}` : note, leaseViolation }
  return { refused }
}

/** Violation note of a fence that tripped on in-lease files (the kernel boundary binds in or out of lease). */
const fenceNote = fence =>
  `fence-violation (${fence?.files.length ?? 0} file(s)): ${(fence?.files ?? []).slice(0, 20).join(', ')}`

/**
 * `overrun` context for a landing gate: a `--dag` run's DAG (repair re-dispatches plan against it) + the run ledger of
 * files each landing admitted (the post-run audit honors those verdicts).
 */
export function landingOverrun(opts, ledger = createDagLeaseLedger()) {
  return { dag: opts.dag, ledger }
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
 * landing primitive ONLY inside `land`. Resolves the SUPERSEDED row of a closed P0's fix-forward (`supersededP0Row`),
 * the refused row when the branch trips a landing fence (`land` never runs), else `land({ widened })`'s result:
 * `widened` = the out-of-lease soft-hint files (callers widen the merge-train ticket's lease with them).
 * `gate`: `{ say, env, touchedFiles?, overrun? }`.
 */
export async function landWithLeaseGate(row, planJob, plan, gate, land) {
  const { say, env, touchedFiles = branchTouchedFiles, overrun = null } = gate
  const superseded = supersededP0Row(row, { say, env })
  if (superseded) return superseded
  const v = leaseLandingVerdict(row, planJob, plan, { say, touchedFiles, overrun })
  return v.refused ?? land({ widened: v.widened })
}
