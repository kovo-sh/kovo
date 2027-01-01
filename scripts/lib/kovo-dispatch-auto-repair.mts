/**
 * kovo-dispatch hot-resume merge repair (`--auto-repair <N>`): the attempt loop of one merge-failed row
 * (`runAutoRepair`), the rebase it starts from and the re-dispatch pool. `repairMergeFailedRow` (kovo-dispatch-dag-repair.mts)
 * wires it to the plan, the landing gate and the repair worker.
 *
 * Auto-repair: a mechanical merge bounce (see `classifyMergeFailure`) rebases `agents/<stream>` onto
 * `main`, then either re-merges (clean rebase of a conflict / moved base) or re-dispatches a focused
 * repair worker on the same local worktree, up to N attempts. Red main and R3-05 kernel-review blocks
 * are never repaired. A BLOCKED_OPUS_REVIEW bounce is re-dispatched at most ONCE per row, and only with
 * structured P0 `opusFindings` attached (else AUTO_REPAIR_STOP). An unclassified (`unknown`) bounce gets at most ONE
 * bounded Opus round when its gate log names 1..2 failing test files (kovo-dispatch-gate-repair.mts), else
 * AUTO_REPAIR_STOP reason=<classifier reason>.
 */

import { spawnSync as nodeSpawnSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { isLocalCliModel } from './dispatch-agy.mts'
import * as kernelFlake from './kernel-branch-flake-retry.mts'
import {
  BOUNDED_REPAIR_MODEL,
  unclassifiedBounceRepair,
  type NamedDeletionRepair,
} from './kovo-dispatch-gate-repair.mts'
import { REPAIR_DEFERRED_RED_MAIN } from './kovo-dispatch-dag-red-main.mts'
import { classifyMergeResult, extractMergeErrorSummary } from './kovo-dispatch-merge-failure.mts'
import { deferAutoRepairOnRedMain, type RedMainHold } from './kovo-dispatch-red-main.mts'
import * as escalate from './kovo-dispatch-repair-brief.mts'
import {
  REPAIR_BASE_REF,
  buildRepairPrompt,
  type RepairTier,
} from './kovo-dispatch-repair-brief.mts'
import { planAttemptSalvage } from './kovo-dispatch-repair-claim.mts'
import { preflightIndexLock, type GitRunner } from './kovo-dispatch-stale-index-lock.mts'
import {
  MAX_UNRELATED_FLAKE_REMERGES,
  UNRELATED_GATE_FLAKE,
  remergeUnrelatedFlake,
  type BranchFiles,
  type UnrelatedGateFlakeVerdict,
} from './kovo-dispatch-unrelated-flake.mts'
import {
  MAX_OPUS_REVIEW_REPAIRS,
  OPUS_REVIEW_REASON,
  buildOpusReviewRepairPrompt,
  opusFindingsOf,
  p0Findings,
  type OpusFinding,
} from './kovo-dispatch-velocity.mjs'
import { ensureKovoTmpEnv } from './kovo-tmpdir.mjs'
import {
  FORMAT_REASON,
  KERNEL_REVIEW,
  formatGatePhaseTails,
  type KernelScope,
} from './merge-gate-phases.mts'
import type { BranchLeaseDerivation } from './merge-train-orphan-derived-lease.mts'
import { FORMATTER_NO_VERDICT } from './pre-gate-oxfmt-sha.mts'
import { HOST_DEPS_REASON } from './pre-enqueue-host-deps.mts'

/** Reasons a clean rebase alone resolves (re-merge without a worker). */
const REBASE_ONLY: ReadonlySet<string> = new Set(['conflict', 'base-moved'])
/** classifyMergeFailure's verdict for a bounce no mechanical signal names (gate-repair classifier decides). */
const UNCLASSIFIED_BOUNCE = 'unknown'
/** Pre-enqueue STALE_REVERT bounce: a named-deletion one gets a $0 `Revert-of:` commit (repairNamedStaleDeletions). */
const STALE_REVERT_REASON = 'stale-revert'
const NAMED_DELETION_REPAIR_UNWIRED = (): NamedDeletionRepair => ({
  kind: 'stop',
  detail: 'named-deletion repair not wired',
})

type Say = (line: string) => void
export interface RebaseVerdict {
  readonly ok: boolean
  /** A conflicted rebase (aborted): the repair worker resolves it. */
  readonly conflict: boolean
  readonly note: string
  /** The pre-repair tip; absent when no rebase was attempted or it failed without a conflict. */
  readonly head?: string | null
}
export interface RebaseInput {
  readonly repoRoot: string
  readonly branch: string
  readonly worktree: string
  readonly baseSha: string
  readonly env: NodeJS.ProcessEnv
  readonly git: GitRunner
  readonly say: Say
  readonly spawnSync?: typeof nodeSpawnSync
}
/** The merge result fields the loop reads (merge-train / merge-batch / merge-stream producers, untyped .mjs). */
type RepairMerge = NonNullable<Parameters<typeof classifyMergeResult>[0]> & {
  readonly logPath?: string | null
  /** `preEnqueueMerge`'s warning lines of a failed pre-queue check. */
  readonly preEnqueueSlowTests?: readonly string[]
}
interface RepairOutcome {
  readonly exit: number | null
  readonly detail: string | null
  readonly merge?: RepairMerge | null
  readonly opusFindings?: readonly OpusFinding[]
  readonly attemptDiff?: string | null
}
interface RepairRow extends RepairOutcome {
  readonly stream: string
  readonly branch: string
  readonly model?: string | null
  readonly effort?: string | null
  readonly repaired?: number
}
interface FlakeRow {
  readonly stream: string
}
interface AutoRepairDeps {
  readonly attempts: number
  readonly rebase: (row: RepairRow) => Promise<RebaseVerdict> | RebaseVerdict
  readonly remerge: (
    row: FlakeRow,
    request: { readonly flakeRetry: boolean },
  ) => Promise<RepairOutcome>
  readonly redispatch: (
    row: RepairRow,
    prompt: string,
    attempt: number,
    tier: RepairTier & { readonly opus?: boolean },
  ) => Promise<RepairOutcome>
  readonly reformat: (row: RepairRow) => Promise<{ fixed: boolean; reason?: string | null } | null>
  readonly kernelScope: KernelScope | undefined
  readonly branchFiles: () => BranchFiles
  readonly deriveLease: () => BranchLeaseDerivation
  /** Other live streams' holds, read anew for the salvage of every attempt. */
  readonly leaseHolders: escalate.LeaseHolders
  readonly mainRedLocked: (row: RepairRow) => Promise<RedMainHold | boolean> | RedMainHold | boolean
  readonly kernelFlakeRetry?: (row: RepairRow) => kernelFlake.KernelFlakeRetry
  readonly revertNamedDeletions?: () => NamedDeletionRepair
  readonly lease?: readonly string[] | null
  /** The dispatch was stopped (DAG_ABORT): asked before every step that starts something. */
  readonly isStopped?: () => boolean
  readonly say?: Say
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
}: RebaseInput): RebaseVerdict {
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
 * `reformat` and re-merged for $0 (AUTO_REPAIR_OXFMT); only an unfixable one falls through to a worker, and one no pool
 * node could format (FORMATTER_NO_VERDICT) stops the loop: a host fault is never an LLM repair.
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
 * Each attempt's salvage (`planAttemptSalvage`: failing test files it may edit besides the branch's own) is planned from
 * `current`, the failure that attempt repairs. A later brief gets an earlier attempt's files only as `earlierFiles`.
 * `isStopped()` ends the loop before its next step (AUTO_REPAIR_STOP reason=aborted); the row stays merge-failed.
 */
export async function runAutoRepair(
  row: RepairRow,
  {
    attempts,
    rebase,
    remerge,
    redispatch,
    reformat,
    kernelScope,
    branchFiles,
    deriveLease,
    leaseHolders,
    mainRedLocked,
    kernelFlakeRetry = kernelFlake.KERNEL_FLAKE_RETRY_UNWIRED,
    revertNamedDeletions = NAMED_DELETION_REPAIR_UNWIRED,
    lease = null,
    isStopped = () => false,
    say = () => {},
  }: AutoRepairDeps,
): Promise<RepairRow> {
  const agentDocsOnly = escalate.agentDocsOnlyLease(lease) // Neon-authored: never escalates off Gemini
  let current: RepairRow = row
  let repaired = 0
  let flakeRemerges = 0 // $0 unrelated-flake re-merges (<= MAX_UNRELATED_FLAKE_REMERGES)
  let kernelFlakeRetried = false // kernel-branch-flake-retry.mts: one same-head re-enqueue per row
  let revertOfTried = false // one $0 named-deletion Revert-of commit per row
  let opusRepairs = 0
  let boundedRounds = 0 // kovo-dispatch-gate-repair.mts rounds spent on unclassified (`unknown`) bounces
  const salvagedFiles = new Set<string>() // test files a brief of this row already allowed
  // Repeated identical bounce -> next attempt one tier up (kovo-dispatch-repair-escalation.mts).
  let tier: RepairTier = { model: row.model ?? null, effort: row.effort ?? null }
  let escalation: escalate.RepairEscalation | null = null
  let fingerprint = escalate.repairFailureFingerprint(row)
  const stopped = () => {
    if (!isStopped()) return false
    say(
      `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=aborted (the dispatch was stopped)`,
    )
    return true
  }
  for (let k = 1; k <= attempts; k++) {
    if (stopped()) break
    let hold = await mainRedLocked(current)
    if (hold === 'fault') {
      say(
        `[kovo-dispatch] AUTO_REPAIR_MAIN_PROBE_FAULT job=${row.stream} attempt=${k} ` +
          '(a transient probe fault is never a verdict: re-probing main alone)',
      )
      hold = await mainRedLocked(current)
    }
    if (stopped()) break
    if (hold === HOST_DEPS_REASON) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${HOST_DEPS_REASON} ` +
          '(a host fault: install the host dependencies; never an LLM repair)',
      )
      break
    }
    if (deferAutoRepairOnRedMain(row.stream, k, () => hold, say))
      return { ...current, detail: REPAIR_DEFERRED_RED_MAIN, repaired }
    const salvage = await planAttemptSalvage(row.stream, current.merge, {
      holders: leaseHolders,
      classify: merge => classifyMergeResult(merge), // kernel scope unknown: every hard stop stays armed
      say,
    })
    if (stopped()) break
    if (salvage && salvage.merge !== current.merge) {
      current = { ...current, merge: salvage.merge } // an `unknown` bounce with its failing tests restored
      fingerprint = escalate.repairFailureFingerprint(current)
    }
    const text = current.merge?.summary || current.merge?.line || ''
    const verdict = classifyMergeResult(current.merge, kernelScope, branchFiles)
    if (verdict.reason === UNRELATED_GATE_FLAKE) {
      const again = flakeRemerges >= MAX_UNRELATED_FLAKE_REMERGES
      const next = await remergeUnrelatedFlake(row, verdict as UnrelatedGateFlakeVerdict, {
        again,
        remerge,
        say,
      })
      flakeRemerges += 1
      current = { ...current, ...next, opusFindings: opusFindingsOf(next) }
      if (!next || current.exit === 0 || current.detail !== 'merge-failed') break
      k -= 1 // the $0 re-merge spends no repair attempt; flakeRemerges bounds it
      continue
    }
    if (salvage) say(escalate.autoSalvageLogLine(row.stream, salvage.plan))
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
      const reenqueue = (r: FlakeRow) => remerge(r, { flakeRetry: true })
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
    if (stopped()) break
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
    if (fmt?.reason === FORMATTER_NO_VERDICT) {
      say(
        `[kovo-dispatch] AUTO_REPAIR_STOP job=${row.stream} reason=${FORMATTER_NO_VERDICT} ` +
          '(no pool node formatted the branch: a host fault, never an LLM repair)',
      )
      break
    }
    if (stopped()) break
    const summary = extractMergeErrorSummary(text)
    const phaseTails = formatGatePhaseTails(text)
    const lent = salvage?.plan.kind === 'salvage' ? salvage.plan.lease : null
    const prompt = bounded
      ? bounded.brief
      : opus
        ? buildOpusReviewRepairPrompt(row.branch, p0, { stream: row.stream, rebaseNote: rb.note })
        : buildRepairPrompt({
            stream: row.stream,
            branch: row.branch,
            reason: verdict.reason,
            summary,
            slowTests: current.merge?.preEnqueueSlowTests,
            failedTests:
              current.merge?.preEnqueueReason === 'fast-test'
                ? current.merge.preEnqueueFailedFiles
                : undefined,
            phaseTails,
            rebase: rb,
            attempt: k,
            attempts,
            touchesKernel: kernelScope?.touchesKernel !== false, // unknown scope: Parity-case rule stays armed
            autoSalvage: lent && {
              ...lent,
              earlierFiles: [...salvagedFiles].filter(f => !lent.files.includes(f)),
            },
          })
    for (const f of lent?.files ?? []) salvagedFiles.add(f)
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
export function repairPoolFor({
  rebase,
  pool,
  env = {},
}: {
  readonly rebase: RebaseVerdict | null
  readonly pool: string | null | undefined
  readonly env?: NodeJS.ProcessEnv
}): 'local' | 'auto' {
  if (env.KOVO_POOL_OFF === '1' || pool === 'local') return 'local'
  if (!rebase || (!rebase.ok && !rebase.conflict)) return 'local'
  return 'auto' // never 'remote': a resume pinned by a late dirty edit must still fall back local
}
