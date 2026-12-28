/**
 * kovo-dispatch arguments: the argv / `--dag` manifest parser (`parseDispatchArgs`), the DAG parallelism gate and the
 * target-branch option rules.
 */

import { readFileSync } from 'node:fs'
import { dirname } from 'node:path'
import { MAX_JOB_TIMEOUT_SEC, poolOffByEnv } from '../run-batch.mjs'
import { AGY_MOVE_SESSION_FLAG } from './agy-node-registry.mts'
import {
  ALLOW_DEEP_DAG_FLAG,
  analyzeDagCriticalPath,
  DAG_PARALLELISM_VIOLATION,
  dagParallelismGate,
} from './dag-parallelism-lint.mts'
import { applyGeminiOptIns, GEMINI_OPT_IN_KEYS, isLocalCliModel } from './dispatch-agy.mts'
import { ATTACH_FLAG } from './dispatch-attachments.mts'
import { autofixOwnedLeaseRefusal } from './dispatch-lease-rules.mts'
import { opsFlagConflict } from './dispatch-ops-mode.mjs'
import { ALLOW_PROACTIVE_CYBER_FLAG, opusCyber56SeatRefusal } from './dispatch-proactive-cyber.mts'
import { normalizeLabels, readDispatchManifest } from './dispatch-title-why.mjs'
import { effortChoiceError } from './dispatch-velocity-preamble.mts'
import { HOLD_FLAG, MERGE_PRIORITY_FLAG, resolveCliAutoMerge } from './kovo-dispatch-auto-merge.mts'
import { parseDagManifest, parseLease } from './kovo-dispatch-dag-manifest.mts'
import { MAX_RED_LOCK_WAIT_SEC } from './kovo-dispatch-dag-red-main.mts'
import { dagNodeTargetProblem } from './kovo-dispatch-dag-targets.mts'
import { MAX_AUTO_REPAIR } from './kovo-dispatch-dag.mjs'
import { NO_AUTO_ESCALATE_FLAG } from './kovo-dispatch-escalation.mts'
import { targetBranchProblem } from './kovo-dispatch-helpers.mjs'
import {
  choice,
  criticalReasonOf,
  drumIdOf,
  jobMergeLane,
  normalizeJob,
  parseLane,
} from './kovo-dispatch-job-fields.mts'
import { validateDispatchJobs } from './kovo-dispatch-job-validate.mts'
import { REVIEW_MODEL_CHOICES } from './kovo-dispatch-kernel-review-brief.mts'
import { parseAfterBranches, queueFlagProblem } from './kovo-dispatch-lease-queue.mts'
import { PREMERGE_FLAGS } from './kovo-dispatch-preflight-review.mjs'
import { CRITICAL_REASON_FLAG } from './kovo-dispatch-pressure.mts'
import { expandRepoDir, REPO_FLAG } from './kovo-dispatch-repo.mts'
import { KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import {
  applyDagSignoffOrigin,
  MILESTONE_ID_FLAG,
  ORIGIN_ROOM_FLAG,
} from './kovo-dispatch-signoff.mts'
import { parseSniperVerifyFlag, SNIPER_VERIFY_FLAG } from './kovo-dispatch-sniper-verify.mts'
import { SYNC_KERNEL_REVIEW_REASON_FLAG } from './kovo-dispatch-sync-kernel-review.mts'
import {
  AUDIT_BRANCH_FLAG,
  TARGET_SYNC_BOOL_FLAGS,
  targetSyncFlagProblem,
} from './kovo-dispatch-target-branch.mts'
import { ALREADY_FIXED_AFTER_FLAG, BRANCH_PREFIX, POOL_CHOICES } from './kovo-dispatch-usage.mts'
import { applyDispatchDrumAutoTag } from './merge-train-drum-autotag.mts'
import { REPEAT_PATCH_FLAG_KEYS } from './repeat-patch-tripwire.mts'
import type { ActiveDrum } from './merge-train-drum.mts'
import type {
  DispatchDagNode,
  DispatchJob,
  DispatchOpts,
  Env,
  Say,
} from './kovo-dispatch-types.mts'

// Typed dynamic import (scripts/check-* is a frozen set: the .mjs gets no typings file); it imports nothing back here.
const { ALLOW_RAW_SECURITY_TERMS_FLAG } = (await import(
  new URL('../check-worker-brief.mjs', import.meta.url).href
)) as { ALLOW_RAW_SECURITY_TERMS_FLAG: string }

/** The single job's fields as its flags collect them; `normalizeJob` validates them. */
type SingleFields = Record<string, unknown> & {
  extraRef?: string[]
  lease?: string[]
  attach?: string[]
}

const SINGLE_FLAGS: Record<string, string> = {
  '--stream': 'stream',
  '--prompt-file': 'promptFile',
  '--model': 'model',
  '--mode': 'mode',
  '--out': 'out',
}
Object.assign(SINGLE_FLAGS, { '--title': 'title', '--why': 'why' })
SINGLE_FLAGS[AUDIT_BRANCH_FLAG] = 'auditBranch'
Object.assign(SINGLE_FLAGS, {
  [ORIGIN_ROOM_FLAG]: 'originRoom',
  [MILESTONE_ID_FLAG]: 'milestoneId',
})
Object.assign(SINGLE_FLAGS, REPEAT_PATCH_FLAG_KEYS)
SINGLE_FLAGS[ALREADY_FIXED_AFTER_FLAG] = 'alreadyFixedAfterSha' // ci-auto-heal: the failed run's head sha
SINGLE_FLAGS['--prove-flip'] = 'proveFlip' // <case-id-csv>: the Proof-GT replay gate before R3-05 / enqueue
Object.assign(SINGLE_FLAGS, {
  '--target-mirror': 'targetMirror',
  '--job-kind': 'jobKind',
  '--lane': 'lane',
  '--service-tier': 'serviceTier',
})
const BOOL_FLAGS: Record<string, string> = {
  '--dry-run': 'dryRun',
  '--auto-merge': 'autoMerge',
  '--kernel-review': 'kernelReview',
  '--allow-kernel': 'allowKernel',
}
Object.assign(
  BOOL_FLAGS,
  { '--promote-main': 'promoteMain', '--no-seam-preamble': 'noSeamPreamble', '--json': 'jsonPlan' },
  PREMERGE_FLAGS,
)
BOOL_FLAGS['--no-pre-enqueue-check'] = 'noPreEnqueueCheck'
BOOL_FLAGS['--sync-kernel-review'] = 'syncKernelReview'
BOOL_FLAGS['--wait-leases'] = 'waitLeases'
BOOL_FLAGS['--allow-plan-doc'] = 'allowPlanDoc' // single job only: a Proof-GT / cutover branch may add plans/*.md
BOOL_FLAGS[HOLD_FLAG] = 'hold'
Object.assign(BOOL_FLAGS, GEMINI_OPT_IN_KEYS)
BOOL_FLAGS[NO_AUTO_ESCALATE_FLAG] = 'noAutoEscalate'
BOOL_FLAGS[ALLOW_PROACTIVE_CYBER_FLAG] = 'allowProactiveCyber'
BOOL_FLAGS[ALLOW_RAW_SECURITY_TERMS_FLAG] = 'allowRawSecurityTerms'
BOOL_FLAGS[AGY_MOVE_SESSION_FLAG] = 'agyMoveSession'
Object.assign(BOOL_FLAGS, TARGET_SYNC_BOOL_FLAGS)

function intFlag(flag: string, v: string, min: number, max: number): number {
  if (!/^\d{1,7}$/.test(v) || Number(v) < min || Number(v) > max) {
    throw new KovoDispatchUsageError(
      `${flag} must be an integer ${min}..${max} (got ${JSON.stringify(v)})`,
    )
  }
  return Number(v)
}

/** No published drum: parse-only callers (tests, the drainer's planner) never auto-tag from host state. */
const NO_PUBLISHED_DRUM: ActiveDrum = Object.freeze({ kind: 'unavailable', reason: 'missing' })

/**
 * Parse dispatcher argv. `notice` emits CLI deprecations (and DRUM_AUTOTAG lines) when provided; `activeDrum` is the
 * value-stream drum funnel jobs auto-tag against (merge-train-drum-autotag.mts; main passes the live one).
 */
export function parseDispatchArgs(
  argv: readonly string[],
  {
    readFile = p => readFileSync(p, 'utf8'),
    env = {},
    cwd = process.cwd(),
    notice,
    activeDrum = NO_PUBLISHED_DRUM,
  }: {
    readFile?: (path: string) => string
    env?: Env
    cwd?: string
    notice?: Say
    activeDrum?: ActiveDrum
  } = {},
): DispatchOpts {
  const opts: Omit<DispatchOpts, 'pool'> & { pool: DispatchOpts['pool'] | undefined } = {
    jobs: [],
    dag: null,
    pool: undefined,
    autoMerge: false,
    kernelReview: false,
    allowKernel: false,
    autoRepair: undefined,
    timeoutSec: undefined,
    redLockWaitSec: undefined,
    dryRun: false,
    help: false,
    targetBranch: null,
    promoteMain: false,
    hold: false,
  }
  const single: SingleFields = {}
  let manifestFlag: string | undefined
  let manifest: string | undefined
  for (let i = 0; i < argv.length; i++) {
    let flag = argv[i]
    let inline: string | undefined
    if (flag.startsWith('--') && flag.includes('=')) {
      inline = flag.slice(flag.indexOf('=') + 1)
      flag = flag.slice(0, flag.indexOf('='))
    }
    const take = () => {
      if (inline !== undefined) return inline
      if (i + 1 >= argv.length) throw new KovoDispatchUsageError(`${flag} requires a value`)
      return argv[++i]
    }
    if (flag === '-h' || flag === '--help') opts.help = true
    else if (BOOL_FLAGS[flag]) Object.assign(opts, { [BOOL_FLAGS[flag]]: true })
    else if (flag === '--target-branch') opts.targetBranch = take()
    else if (flag === REPO_FLAG) opts.repo = expandRepoDir(take(), cwd)
    else if (flag === '--effort') opts.effort = take()
    else if (flag === '--review-effort') opts.reviewEffort = take()
    else if (flag === SYNC_KERNEL_REVIEW_REASON_FLAG) opts.syncKernelReviewReason = take()
    else if (flag === ALLOW_DEEP_DAG_FLAG) opts.allowDeepDagReason = take()
    else if (flag === '--review-model')
      opts.reviewModel = choice(flag, take(), REVIEW_MODEL_CHOICES)
    else if (flag === MERGE_PRIORITY_FLAG) opts.mergePriority = parseLane(take(), flag)
    else if (flag === CRITICAL_REASON_FLAG) opts.criticalReason = criticalReasonOf(take())
    else if (flag === '--priority') opts.priority = parseLane(take(), flag)
    else if (flag === '--drum') opts.drum = take() // validated below against the single job's merge lane
    else if (flag === '--wave-title')
      opts.waveTitle = normalizeLabels({ title: take() }, '--wave-title').title ?? ''
    else if (SINGLE_FLAGS[flag]) single[SINGLE_FLAGS[flag]] = take()
    else if (flag === '--extra-ref') (single.extraRef ??= []).push(take())
    else if (flag === '--lease')
      (single.lease ??= []).push(
        ...take()
          .split(',')
          .map(g => g.trim())
          .filter(Boolean),
      )
    else if (flag === ATTACH_FLAG) (single.attach ??= []).push(take())
    else if (flag === SNIPER_VERIFY_FLAG)
      single.sniperVerify = parseSniperVerifyFlag(take(), KovoDispatchUsageError)
    else if (flag === '--dag' || flag === '--batch') {
      if (manifestFlag && flag !== manifestFlag)
        throw new KovoDispatchUsageError('--batch cannot be combined with --dag')
      if (flag === '--batch' && !manifestFlag) {
        notice?.(
          '[kovo-dispatch] notice: --batch is deprecated; use --dag (same engine, immediate merge)',
        )
        opts.jsonPlan = true
      }
      manifestFlag = flag
      manifest = take()
    } else if (flag === '--pool') opts.pool = choice('--pool', take(), POOL_CHOICES)
    else if (flag === '--post-job-pool') opts.postJobPool = choice(flag, take(), POOL_CHOICES)
    else if (flag === '--timeout-sec')
      opts.timeoutSec = intFlag('--timeout-sec', take(), 1, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--auto-repair')
      opts.autoRepair = intFlag('--auto-repair', take(), 0, MAX_AUTO_REPAIR)
    else if (flag === '--append-window-sec')
      opts.appendWindowSec = intFlag(flag, take(), 0, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--after-branch')
      (opts.afterBranches ??= []).push(...parseAfterBranches(take(), flag, KovoDispatchUsageError))
    else if (flag === '--queue-max-wait-sec')
      opts.queueMaxWaitSec = intFlag(flag, take(), 0, MAX_JOB_TIMEOUT_SEC)
    else if (flag === '--queue-poll-ms') opts.queuePollMs = intFlag(flag, take(), 10, 3_600_000)
    else if (flag === '--red-lock-wait-sec')
      opts.redLockWaitSec = intFlag('--red-lock-wait-sec', take(), 0, MAX_RED_LOCK_WAIT_SEC)
    else
      throw new KovoDispatchUsageError(
        flag.startsWith('-')
          ? `unknown option ${flag}`
          : `unexpected argument ${JSON.stringify(flag)}`,
      )
  }
  if (opts.help) return opts as DispatchOpts // --help never reads the placement
  if (opts.allowDeepDagReason !== undefined && manifest === undefined) {
    throw new KovoDispatchUsageError(`${ALLOW_DEEP_DAG_FLAG} only applies to --dag dispatches`)
  }
  const effortError = opts.effort === undefined ? null : effortChoiceError('--effort', opts.effort)
  const reviewEffortError =
    opts.reviewEffort === undefined ? null : effortChoiceError('--review-effort', opts.reviewEffort)
  if (effortError || reviewEffortError)
    throw new KovoDispatchUsageError(effortError ?? reviewEffortError ?? undefined)
  if (manifest !== undefined) {
    if (Object.keys(single).length) {
      const flags = Object.keys(single).map(
        k => `--${k.replace(/[A-Z]/g, c => `-${c.toLowerCase()}`)}`,
      )
      throw new KovoDispatchUsageError(
        `--dag cannot be combined with ${flags.join(', ')} (put them in the manifest)`,
      )
    }
    if (opts.drum !== undefined)
      throw new KovoDispatchUsageError(
        '--dag cannot be combined with --drum (put "drum" on the DAG job)',
      )
    if (opts.allowPlanDoc)
      throw new KovoDispatchUsageError(
        '--dag cannot be combined with --allow-plan-doc (DAG "allowPlanDoc")',
      )
    const read = readDispatchManifest(manifest, {
      readFile,
      cwd,
      UsageError: KovoDispatchUsageError,
    })
    const { path, list, waveTitle, allowDeepDagReason } = read
    opts.waveTitle ||= waveTitle
    // Each job node's `job` is the `normalizeJob` result handed in here (the manifest module types only what it reads).
    const dag = parseDagManifest(list, {
      baseDir: dirname(path),
      normalizeJob,
      UsageError: KovoDispatchUsageError,
    }) as DispatchDagNode[]
    opts.dag = dag
    applyDagSignoffOrigin(dag, read.signoffOrigin, KovoDispatchUsageError) // manifest-wide originRoom/milestoneId
    opts.allowDeepDagReason ??= allowDeepDagReason // the CLI flag wins over the manifest's
    opts.dagCriticalPath = gateDagParallelism({ ...opts, dag }, notice)
    opts.jobs = dag.flatMap(n => (n.job ? [n.job] : []))
  } else {
    if (!single.stream || !single.promptFile)
      throw new KovoDispatchUsageError('need --stream <name> --prompt-file <path>, or --dag <file>')
    const { lease: globs, ...raw } = single
    const job = normalizeJob(opts.allowPlanDoc ? { ...raw, allowPlanDoc: true } : raw, {
      baseDir: cwd,
      where: 'job',
    })
    const drum = opts.drum === undefined ? undefined : drumIdOf(opts.drum, '--drum')
    const leased = globs === undefined ? {} : { lease: singleJobLease(job, globs) }
    opts.jobs.push({ ...job, ...leased, ...(drum === undefined ? {} : { drum }) }) // drum: forwarded to the merge-train ticket
  }
  const lanes = {
    mergePriority: opts.mergePriority,
    priority: opts.priority,
    waveTitle: opts.waveTitle || undefined,
  }
  for (const line of applyDispatchDrumAutoTag(opts.jobs, { ...lanes, active: activeDrum }))
    notice?.(line)
  for (const job of opts.jobs) jobMergeLane(job, opts) // every drum vs its enqueued lane before any node runs
  // The one per-job validator --append also runs (agent-docs leases, sync-review reason + audit, repeat-patch tripwire, sign-off origin).
  validateDispatchJobs(opts.dag ?? opts.jobs.map(job => ({ job, lease: job.lease })), {
    origin: {
      kind: 'launch',
      syncKernelReview: opts.syncKernelReview,
      syncKernelReviewReason: opts.syncKernelReviewReason,
    },
    readFile,
    UsageError: KovoDispatchUsageError,
    notice: line => notice?.(line),
    repoDir: opts.repo ?? cwd,
    env,
  })
  if (
    opts.effort !== undefined &&
    opts.jobs.length &&
    opts.jobs.every(j => isLocalCliModel(j.model))
  ) {
    throw new KovoDispatchUsageError(
      '--effort only applies to Claude jobs (every job here is codex/agy)',
    )
  }
  const seatCli = {
    allowProactiveCyber: opts.allowProactiveCyber === true,
    allowKernel: opts.allowKernel,
    kernelReview: opts.kernelReview,
  }
  const seatRefusal = opusCyber56SeatRefusal(opts.jobs, seatCli) // every entry point (--validate too), 1-job included
  if (seatRefusal) throw new KovoDispatchUsageError(seatRefusal)
  applyGeminiOptIns(opts) // --allow-gemini-* rides each agy job (the DAG repair redispatch reads it back)
  opts.pool ??= poolOffByEnv(env) ? 'local' : 'auto'
  // AUTO-MERGE-DEFAULT: implement jobs land unless --hold; ops conflicts only fire on an explicit --auto-merge.
  const explicitAutoMerge = opts.autoMerge
  opts.autoMerge = resolveCliAutoMerge(opts, KovoDispatchUsageError)
  validateTargetOpts(opts)
  const queueProblem = queueFlagProblem(opts)
  if (queueProblem) throw new KovoDispatchUsageError(queueProblem)
  const opsConflict = opsFlagConflict({ ...opts, autoMerge: explicitAutoMerge })
  if (opsConflict) throw new KovoDispatchUsageError(opsConflict)
  return opts as DispatchOpts // the pool is resolved above
}

/** A single job's `--lease`, under the DAG manifest's own lease rules. */
function singleJobLease(job: DispatchJob, globs: readonly string[]): string[] {
  if (job.mode !== 'implement')
    throw new KovoDispatchUsageError('--lease only applies to implement jobs')
  const refusal = autofixOwnedLeaseRefusal(job.stream, globs)
  if (refusal !== null) throw new KovoDispatchUsageError(refusal)
  return parseLease(globs, '--lease', KovoDispatchUsageError)
}

/** ENCODE-ANTI-SEQUENCING a: a structurally serial DAG fails closed (exit 2) unless an audited override names why. */
function gateDagParallelism(
  opts: { dag: DispatchDagNode[]; afterBranches?: string[]; allowDeepDagReason?: string },
  notice: Say | undefined,
) {
  let analysis
  try {
    analysis = analyzeDagCriticalPath(opts.dag, opts.afterBranches ?? [])
  } catch (err) {
    throw new KovoDispatchUsageError(err instanceof Error ? err.message : String(err)) // a wait-edge cycle deadlocks
  }
  const verdict = dagParallelismGate(analysis, opts.allowDeepDagReason)
  if (verdict.kind === 'reject')
    throw Object.assign(new KovoDispatchUsageError(verdict.message), {
      code: DAG_PARALLELISM_VIOLATION,
    })
  if (verdict.kind === 'override') notice?.(verdict.line)
  return analysis
}

function validateTargetOpts(opts: Omit<DispatchOpts, 'pool'>) {
  const syncProblem = targetSyncFlagProblem(opts)
  if (syncProblem) throw new KovoDispatchUsageError(syncProblem)
  if (opts.promoteMain && !opts.targetBranch)
    throw new KovoDispatchUsageError('--promote-main requires --target-branch <ref>')
  if (opts.promoteMain && !opts.autoMerge) {
    throw new KovoDispatchUsageError(
      `--promote-main cannot be combined with ${HOLD_FLAG} (nothing would land on the target branch)`,
    )
  }
  const nodeProblem = opts.dag ? dagNodeTargetProblem(opts, opts.dag, BRANCH_PREFIX) : null // per-node targets
  if (nodeProblem) throw new KovoDispatchUsageError(nodeProblem)
  if (opts.targetBranch === null) return
  const problem = targetBranchProblem(opts.targetBranch)
  if (problem) throw new KovoDispatchUsageError(`--target-branch: ${problem}`)
  const clash = opts.jobs.find(j => `${BRANCH_PREFIX}${j.stream}` === opts.targetBranch)
  if (clash)
    throw new KovoDispatchUsageError(
      `--target-branch ${opts.targetBranch} is also job ${clash.stream}'s own branch`,
    )
}
