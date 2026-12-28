/**
 * kovo-dispatch plan of ONE job: the worker argv, the shell command its node runs, local-pin / resume / headroom-spill
 * placement rules, and `buildJobPlan`.
 */

import { createHash } from 'node:crypto'
import { basename, join } from 'node:path'
import {
  CODEX_SPILL_EFFORT,
  CODEX_SPILL_MODEL,
  codexSpillFields,
  jobRunModels,
} from './codex-headroom-spill.mts'
import {
  agyJobPlanFields,
  geminiDispatchRefusal,
  isLocalCliModel,
  localCliPlacement,
} from './dispatch-agy.mts'
import { ATTACH_FLAG } from './dispatch-attachments.mts'
import { codexJobPlanFields, placeCodexJob } from './dispatch-codex.mjs'
import { workerModelPinArgv } from './dispatch-cyber-env.mts'
import { OPS_MODE, opsJobPlanFields, opsLocalPin } from './dispatch-ops-mode.mjs'
import { deadlineEnvShellLine } from './dispatch-safeguards.mts'
import { labelArgv, labelEnvShellLines, normalizeLabels } from './dispatch-title-why.mjs'
import { jobMergeLane, resolveModel } from './kovo-dispatch-job-fields.mts'
import { namedCriticalReason } from './kovo-dispatch-pressure.mts'
import {
  EXTERNAL_WORKER_EXEC_FLAG,
  externalJobPlacement,
  wtNewArgs,
} from './kovo-dispatch-repo.mts'
import { buildMergeCommand, KovoDispatchUsageError } from './kovo-dispatch-results.mjs'
import { AUDIT_BRANCH_FLAG } from './kovo-dispatch-target-branch.mts'
import {
  BRANCH_PREFIX,
  JOB_KIND,
  MAX_PROMPT_BYTES,
  SELF,
  SELF_REL,
  SHA_RE,
} from './kovo-dispatch-usage.mts'
import { REMOTE_PATH_PREFIX } from './kovo-paths.mts'
import { KOVO_TMPDIR_SHELL_PRELUDE } from './kovo-tmpdir.mjs'
import { landingBaseShellLines } from './landing-base.mts'
import { defaultQuotaLane, quotaAdmission, readUsageQuota } from './pool-disk-quota.mjs'
import { excludeBrokerNodes, loadPoolConfig } from './pool-registry.mts'
import { shellQuote } from './pool-remote-run.mts'
import {
  DISPATCH_SELF_VAR,
  dispatchSelfShellLine,
  JOB_WORKTREE_ARG,
  jobWorktreeShellLine,
} from './pool-remote-worktree.mts'
import { ANTHROPIC_ENV_FILE } from './post-job-placement.mts'
import { proofGtJobCtx } from './proof-gt-enqueue-gates.mts'
import { execArgOverflow } from './remote-job-launch.mts'
import type { TightFile } from './kovo-dispatch-helpers.mjs'
import type { PreflightNote } from './dispatch-preflight.mts'
import type { JobLabels } from './dispatch-title-why.mjs'
import type { SpillGate } from './codex-headroom-spill.mts'
import type { SeamPreambleResult } from './kovo-dispatch-velocity.mjs'
import type { CriticalReason, TicketPriority } from './merge-train-priority.mts'
import type { DispatchJob, Env, PoolChoice, RepoContext } from './kovo-dispatch-types.mts'

/** `ctx` as one job's placement reads it: a hand-built context may lack the host probes (they fail closed). */
export type JobPlanContext = Omit<
  RepoContext,
  'agyNodes' | 'branchTip' | 'env' | 'poolConfig' | 'worktreeDirty'
> &
  Partial<Pick<RepoContext, 'agyNodes' | 'env' | 'poolConfig' | 'worktreeDirty'>> &
  Pick<RepoContext, 'branchTip'>
/** The dispatch-wide inputs of one job's plan (a per-job field wins over each default). */
export interface JobPlanOpts {
  readonly prompt: string
  readonly pool?: PoolChoice
  readonly autoMerge?: boolean
  readonly kernelReview?: boolean
  readonly allowKernel?: boolean
  readonly seamPreamble?: SeamPreambleResult
  readonly timeoutSec?: number | null
  readonly effort?: string | null
  readonly reviewEffort?: string | null
  readonly reviewModel?: string
  readonly priority?: TicketPriority
  readonly mergePriority?: TicketPriority
  readonly criticalReason?: CriticalReason | null
  readonly syncKernelReview?: boolean
  readonly pathPreflight?: readonly PreflightNote[]
  readonly fileSizeWarnings?: readonly TightFile[]
  readonly lease?: readonly string[] | null
  readonly agyMoveSession?: boolean
  readonly gateFailureLines?: readonly string[]
}
interface JobCommand {
  readonly stream: string
  readonly mode: string
  readonly model: string
  readonly baseSha: string
  readonly localWorktree: string | null
  readonly promptB64: string
  readonly resumeTip?: string | null
  readonly targetMirror?: string | null
  readonly serviceTier?: string | null
  readonly labels?: JobLabels
  readonly effort?: string | null
  readonly timeoutSec?: number | null
  readonly external?: boolean
  readonly auditBranch?: string | null
  readonly attach?: readonly string[]
  readonly gateFailureLines?: readonly string[]
  readonly landingLines?: readonly string[]
}
/** The context `externalRepoContext` built (`ctx.external`): its mirror + registry probes are always present. */
type ExternalJobContext = Parameters<typeof externalJobPlacement>[0]
/** The kernel-lane defaults a job without its own flags takes. */
type KernelLane = { readonly allowKernel?: boolean; readonly kernelReview?: boolean }
/** The remote resume of an existing clean agents/<stream> branch. */
interface JobResume {
  readonly branch: string
  readonly branchTipSha: string
  readonly worktree: string | null
  readonly detachDuringRemote: boolean
}

/** Local-only resume tip handoff (older worker-exec versions ignore unknown env, unlike unknown flags). */
export const RESUME_TIP_ENV = 'KOVO_JOB_RESUME_TIP'

/** The dispatch-worker argv a node runs (the prompt file is materialized on that node). */
export function buildWorkerArgv({
  mode,
  model,
  worktree,
  promptFile,
  labels,
  effort = null,
}: {
  mode: string
  model: string
  worktree: string
  promptFile: string
  labels?: JobLabels
  effort?: string | null
}): string[] {
  const { expectedModel, workerTierArgs, workerModel } = resolveModel(model)
  // Opus-first ladder: exit 42 escalates tier by tier in kovo-dispatch (kovo-dispatch-escalation.mts), never straight to OpenCode.
  return [
    ...(workerTierArgs ?? [
      '--tier',
      'standard',
      '--fallback',
      'handoff',
      '--auto-fallback',
      'none',
    ]),
    '--mode',
    mode,
    ...workerModelPinArgv(expectedModel, workerModel), // cyber tiers keep the pin (proxy-model-mismatch refusal)
    '--worktree',
    worktree,
    '--prompt-file',
    promptFile,
    ...(effort ? ['--effort', effort] : []),
    ...labelArgv(labels),
  ]
}

/**
 * The job's shell command (bash -c; cwd = repo root locally, the isolated worktree remotely).
 * Remote nodes source the Anthropic env + mise shims; KOVO_DISPATCH_CLAUDE_BIN resolves to claude on PATH.
 * TMPDIR / KOVO_TMPDIR default to `$HOME/.cache/kovo/tmp` on whichever node runs it.
 */
export function buildJobCommand({
  stream,
  mode,
  model,
  baseSha,
  localWorktree,
  promptB64,
  resumeTip = null,
  targetMirror = null,
  serviceTier = null,
  labels = {},
  effort = null,
  timeoutSec = null,
  external = false,
  auditBranch = null,
  attach = [],
  gateFailureLines = [],
  landingLines = [],
}: JobCommand): string {
  const args = [
    'worker-exec',
    ...(external ? [EXTERNAL_WORKER_EXEC_FLAG] : []),
    '--stream',
    stream,
    '--mode',
    mode,
    '--model',
    model,
    ...(serviceTier ? ['--service-tier', serviceTier] : []),
    ...(effort ? ['--effort', effort] : []),
    '--base',
    baseSha,
    // Bound at run time on the executing node (pool-remote-worktree): never a coordinator path on a pool node.
    ...(localWorktree ? ['--local-worktree', JOB_WORKTREE_ARG] : []),
    ...(targetMirror ? ['--target-mirror', targetMirror] : []),
    ...(auditBranch ? [AUDIT_BRANCH_FLAG, auditBranch] : []),
    ...attach.flatMap(p => [ATTACH_FLAG, p]), // worker-exec lists them in the prompt on the node
    '--prompt-b64',
    promptB64,
  ]
  if (resumeTip && !SHA_RE.test(resumeTip))
    throw new KovoDispatchUsageError(`resume tip must be a commit sha: ${resumeTip}`)
  return [
    // Scratch on the executing node's $HOME (remote nodes too), never the inode-capped /tmp tmpfs.
    KOVO_TMPDIR_SHELL_PRELUDE,
    ...labelEnvShellLines(labels, shellQuote), // display-only title / why (ACT-TITLES); unset when absent
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH; if [ -f "${ANTHROPIC_ENV_FILE}" ]; then . "${ANTHROPIC_ENV_FILE}"; fi; fi`,
    // The resume tip rides a local-only env var, never a CLI flag: a remote worktree is a fresh checkout of the
    // branch tip whose (possibly older) worker-exec rejects unknown flags, and it never needs re-attaching.
    ...(timeoutSec ? [deadlineEnvShellLine(timeoutSec)] : []), // dispatch-worker checkpoints WIP before the kill
    ...landingLines, // the landing base replaces the job script's session-start pin (landing-base.mts)
    ...gateFailureLines, // the train's failure history for the worker's self-check (worker-self-check-select.mts)
    ...(resumeTip
      ? [
          `if [ "\${KOVO_POOL_REMOTE:-0}" != 1 ]; then ${RESUME_TIP_ENV}=${resumeTip}; export ${RESUME_TIP_ENV}; fi`,
        ]
      : []),
    'if [ -z "${KOVO_DISPATCH_CLAUDE_BIN:-}" ]; then KOVO_DISPATCH_CLAUDE_BIN="$(command -v claude || echo claude)"; export KOVO_DISPATCH_CLAUDE_BIN; fi',
    ...(localWorktree ? [jobWorktreeShellLine(localWorktree)] : []),
    ...(external ? [dispatchSelfShellLine(SELF, SELF_REL)] : []), // a mirror node runs its own guardian checkout
    `exec node ${external ? `"$${DISPATCH_SELF_VAR}"` : SELF_REL} ${args
      .map(a => (a === JOB_WORKTREE_ARG ? a : shellQuote(a)))
      .join(' ')}`,
  ].join('\n')
}

/**
 * Why an implement job must stay local (null = remote-eligible). An existing CLEAN agents/<stream>
 * resumes remotely from its branch tip; only uncommitted local edits (or an explicit `--pool local` /
 * KOVO_POOL_OFF=1, which parseDispatchArgs maps to `local`) pin it. Probes a ctx lacks fail closed.
 */
export function localPinReason(
  job: DispatchJob,
  ctx: JobPlanContext,
  { pool }: { pool?: PoolChoice } = {},
): string | null {
  if (ctx.external) {
    const ext = externalJobPlacement(ctx as ExternalJobContext, {
      pool: pool as PoolChoice,
      localCli: isLocalCliModel(job.model),
    })
    if (ext.kind !== 'mirrored') return ext.reason // a mirrored job runs the node's guardian checkout, not HEAD's
  } else if (!ctx.selfInHead)
    return `${SELF_REL} is not committed in HEAD (remote worktrees would lack it)`
  if (job.targetMirror) return `target mirror ${job.targetMirror} is a local read-only directory`
  if (job.auditBranch) return `audit mirror of ${job.auditBranch} is a local worktree`
  if (job.mode === OPS_MODE)
    return opsLocalPin({
      pool,
      localEnabled: (ctx.poolConfig ?? (() => loadPoolConfig()))().some(n => n.local),
    })
  if (job.mode !== 'implement') return null
  const branch = `${BRANCH_PREFIX}${job.stream}`
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  if (pool === 'local') return `${branch} resumes locally (--pool local / KOVO_POOL_OFF=1)`
  if (typeof ctx.branchTip !== 'function' || !ctx.branchTip(branch))
    return `${branch} tip cannot be resolved (resume locally)`
  if (wt !== undefined && (typeof ctx.worktreeDirty !== 'function' || ctx.worktreeDirty(wt))) {
    return `${branch} is checked out at ${wt} with uncommitted changes (resume locally; never clobbered by a remote pull-back)`
  }
  return null
}

/** Remote resume of an existing clean agents/<stream>: ship its tip, detach a checked-out worktree meanwhile. */
function resumeFor(
  branch: string | null,
  ctx: JobPlanContext,
  remoteEligible: boolean,
): JobResume | null {
  if (!branch || !remoteEligible) return null
  const wt = ctx.worktreeByBranch.get(branch)
  if (wt === undefined && !ctx.branchExists(branch)) return null
  const branchTipSha = ctx.branchTip(branch)
  return branchTipSha
    ? { branch, branchTipSha, worktree: wt ?? null, detachDuringRemote: wt !== undefined }
    : null
}

/** Job kind a codex job's Opus spill variant runs as (a Claude kind, so the usage-quota lanes meter it). */
const spillKindOf = (job: DispatchJob) =>
  job.jobKind ?? (job.targetMirror ? 'code-audit' : JOB_KIND)

/** Whether `job` runs on an R3-05 kernel lane (codex-headroom-spill never switches a kernel lane's model). */
const spillKernelLane = (job: DispatchJob, { allowKernel, kernelReview }: KernelLane) =>
  Boolean(job.allowKernel ?? allowKernel) || Boolean(job.kernelReview ?? kernelReview)

/**
 * codex-headroom-spill SpillGate of `job`: its R3-05 kernel lane, and whether the current Claude usage-quota tier
 * admits the Opus spill's kind on the job's lane (the same quotaAdmission applyQuotaGate runs for Claude jobs).
 */
function spillGate(job: DispatchJob, opts: KernelLane, env: Env): SpillGate {
  const lane = job.lane ?? defaultQuotaLane(job.mode)
  const claudeQuotaAdmitted = quotaAdmission({
    jobKind: spillKindOf(job),
    lane,
    quota: readUsageQuota({ env }),
  }).ok
  return { kernel: spillKernelLane(job, opts), claudeQuotaAdmitted }
}

/**
 * Every model `job` may run as under this dispatch (brief lint input). The quota tier is a live input every later
 * buildJobPlan re-reads (DAG node start, timeout auto-resume, quota-gate / target-sync re-plans), so the lint assumes
 * the Claude lane admits the spill: it stays at least as strict as any later plan (fail closed on a tier recovery).
 */
export function dispatchRunModels(
  job: DispatchJob,
  opts: KernelLane & { readonly pool: PoolChoice },
  env: Env,
): readonly string[] {
  const registry = () => loadPoolConfig({ env })
  const codexAt = placeCodexJob(job.model, { pool: opts.pool, registry, env })
  if (!codexAt) return [job.model]
  const gate = { kernel: spillKernelLane(job, opts), claudeQuotaAdmitted: true }
  return jobRunModels(job.model, codexAt, gate, excludeBrokerNodes(registry()))
}

/** Brief-lint `isClaudeJob`: whether any model `job` may run as is a Claude one (a codex job's Opus spill included). */
export function mayRunOnClaude(...run: Parameters<typeof dispatchRunModels>): boolean {
  return dispatchRunModels(...run).some(m => !isLocalCliModel(m))
}

/** A job's parent post-review closes: only an implement job in the sync R3-05 lane can close them (else refused). */
function closesPostReviewsPlan(
  job: DispatchJob,
  {
    implement,
    kernelReview,
    opts,
  }: { implement: boolean; kernelReview: boolean; opts: JobPlanOpts },
): { closesPostReviews?: readonly string[] } {
  if (!job.closesPostReviews) return {}
  if (implement && kernelReview && (job.syncKernelReview ?? opts.syncKernelReview))
    return { closesPostReviews: job.closesPostReviews }
  throw new KovoDispatchUsageError(
    `${job.stream}: closesPostReviews needs an implement job with --kernel-review --sync-kernel-review`,
  )
}

/** Pure plan for one job. `prompt` is the brief text. */
export function buildJobPlan(
  job: DispatchJob,
  ctx: JobPlanContext,
  opts: JobPlanOpts = {} as JobPlanOpts,
) {
  const {
    prompt,
    pool = 'auto',
    autoMerge = false,
    kernelReview = false,
    allowKernel = false,
    seamPreamble,
    timeoutSec = null,
  } = opts
  // Per-job "effort" wins over the CLI --effort default; codex jobs never take a Claude effort.
  const effort = job.effort ?? (isLocalCliModel(job.model) ? null : (opts.effort ?? null))
  const reviewEffort = job.reviewEffort ?? opts.reviewEffort ?? null // per-job wins; null = the reviewer's default
  const reviewModel = job.reviewModel ?? opts.reviewModel // per-job override wins; the review chain applies the default
  const priority = job.priority ?? opts.priority // fleet lane: pool admission + the default merge lane
  const mergePriority = jobMergeLane(job, opts) // undefined -> the merge train's default lane
  const { pathPreflight = [], fileSizeWarnings = [] } = opts
  const promptBytes = Buffer.byteLength(prompt, 'utf8')
  if (promptBytes === 0)
    throw new KovoDispatchUsageError(`${job.stream}: prompt file ${job.promptFile} is empty`)
  if (promptBytes > MAX_PROMPT_BYTES)
    throw new KovoDispatchUsageError(
      `${job.stream}: prompt is ${promptBytes} bytes (max ${MAX_PROMPT_BYTES}); trim the brief and point at files instead`,
    )
  const { alias, expectedModel } = resolveModel(job.model, job.serviceTier)
  const implement = job.mode === 'implement'
  const branch = implement ? `${BRANCH_PREFIX}${job.stream}` : null
  const readOnlyDir = job.targetMirror ?? ctx.repoRoot
  const localWorktree = implement
    ? (ctx.worktreeByBranch.get(branch as string) ?? join(ctx.worktreesDir, job.stream))
    : readOnlyDir
  // The Gemini guardrail runs BEFORE placement: identical refusals whichever node (local / kovo-worker-N) would run it.
  const geminiRefusal = geminiDispatchRefusal(job, localWorktree, opts.lease ?? null)
  if (geminiRefusal) throw new KovoDispatchUsageError(geminiRefusal)
  // codex: attested local > attested remote (CODEX_AUTH_MISSING otherwise); agy places through agy-node-registry
  // (session pin > Gemini quota > local). Claude keeps --pool.
  const statePin = () => localPinReason(job, ctx, { pool })
  const ext = ctx.external
    ? externalJobPlacement(ctx as ExternalJobContext, {
        pool,
        localCli: isLocalCliModel(job.model),
      })
    : null
  if (ext?.kind === 'refused') throw new KovoDispatchUsageError(`${job.stream}: ${ext.reason}`)
  // A hand-built ctx without poolConfig reads the same registry (KOVO_COMPUTE_POOL / compute-pool.json / DEFAULT_POOL).
  const env = ctx.env ?? process.env
  const codexAt = placeCodexJob(job.model, {
    pool,
    registry: ctx.poolConfig ?? (() => loadPoolConfig()),
    env,
  })
  if (codexAt?.kind === 'refused')
    throw new KovoDispatchUsageError(`${job.stream}: ${codexAt.reason}`)
  const cli =
    codexAt?.kind === 'remote'
      ? { pool: 'remote' as const, pin: statePin(), agy: null }
      : localCliPlacement(job, {
          pool,
          moveSession: opts.agyMoveSession === true,
          localPin: statePin,
          store: ctx.agyNodes ?? null,
          ErrorClass: KovoDispatchUsageError,
        })
  const pin = cli ? cli.pin : pool === 'local' ? null : statePin()
  const mirrorOnly = ext?.kind === 'mirrored' && !ext.localEnabled && !pin // `local` disabled: mirror nodes only
  const opsOffload = job.mode === OPS_MODE && !cli && pool !== 'local' && !pin // `local` disabled in the registry: ops runs on a remote node
  const jobPool = cli ? cli.pool : mirrorOnly || opsOffload ? 'remote' : pool
  if (jobPool === 'remote' && pin)
    throw new KovoDispatchUsageError(`${job.stream}: --pool remote impossible: ${pin}`)
  const kind = job.jobKind ?? (job.targetMirror ? 'code-audit' : cli ? 'codex-worker' : JOB_KIND)
  const remoteEligible = jobPool !== 'local' && !pin
  const mirror = ext?.kind === 'mirrored' && remoteEligible ? ext : null
  const resume = resumeFor(branch, ctx, remoteEligible)
  const remoteBaseRef = resume?.branchTipSha ?? ctx.headSha
  // The landing base rides the bundle, so its merge-base with the branch resolves on the node.
  const landingRef =
    implement && ctx.landingSha && ctx.landingSha !== remoteBaseRef ? [ctx.landingSha] : []
  const extraRefs = [...(job.extraRef ?? []), ...landingRef]
  const promptB64 = Buffer.from(prompt, 'utf8').toString('base64')
  const labels = normalizeLabels(job, job.stream, KovoDispatchUsageError)
  const cmdArgs = {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    baseSha: ctx.headSha,
    localWorktree: implement ? localWorktree : null,
    promptB64,
    resumeTip: resume?.branchTipSha ?? null,
    targetMirror: job.targetMirror ?? null,
    serviceTier: job.serviceTier ?? null,
    labels,
    effort,
    timeoutSec,
    external: Boolean(ctx.external),
    auditBranch: job.auditBranch ?? null,
    attach: job.attach ?? [],
    gateFailureLines: opts.gateFailureLines ?? [],
    landingLines: implement ? landingBaseShellLines(ctx.landingSha) : [],
  }
  const cmd = buildJobCommand(cmdArgs)
  // Remote codex: Opus-medium overflow variant on the non-attested workers (lib/codex-headroom-spill.mts), never built
  // when the Claude usage-quota lane excludes it (the spilled worker would spend the Claude subscription unmetered).
  const spillArgs = {
    ...cmdArgs,
    model: CODEX_SPILL_MODEL,
    effort: CODEX_SPILL_EFFORT,
    serviceTier: null,
  }
  const spillCmd = codexAt?.kind === 'remote' ? buildJobCommand(spillArgs) : ''
  const gate = spillCmd
    ? spillGate(job, { allowKernel, kernelReview }, env)
    : { kernel: false, claudeQuotaAdmitted: false }
  const spillRegistry = spillCmd
    ? excludeBrokerNodes((ctx.poolConfig ?? (() => loadPoolConfig()))())
    : []
  const spillFields = codexSpillFields(
    codexAt,
    { model: job.model, gate, spillCmd, spillKind: spillKindOf(job) },
    spillRegistry,
  )
  // run-batch launches `cmd` as ONE argv string (`bash -c` locally, `remote-exec --cmd`): check that final size here.
  const argOverflow =
    execArgOverflow(`${job.stream}: launch command`, cmd) ??
    (spillFields.spill ? execArgOverflow(`${job.stream}: spill command`, spillCmd) : null)
  if (argOverflow) throw new KovoDispatchUsageError(argOverflow)
  return {
    stream: job.stream,
    mode: job.mode,
    model: job.model,
    claudeModel: alias,
    expectedModel,
    ...(effort ? { effort } : {}),
    ...(reviewEffort ? { reviewEffort } : {}),
    ...(reviewModel ? { reviewModel } : {}),
    ...labels,
    kind,
    lane: job.lane ?? defaultQuotaLane(job.mode),
    ...(job.targetMirror ? { targetMirror: job.targetMirror } : {}),
    ...(job.auditBranch ? { auditBranch: job.auditBranch } : {}),
    baseSha: ctx.headSha,
    branch,
    promptFile: job.promptFile,
    promptBytes,
    promptSha256: createHash('sha256').update(prompt).digest('hex'),
    ...(job.out ? { out: job.out } : {}),
    ...opsJobPlanFields(job, { offloaded: opsOffload }),
    placement: {
      scheduler: 'scripts/pool-scheduler.mjs selectNode (via run-batch runBatch)',
      pool: jobPool,
      candidates:
        jobPool === 'remote' ? ['remote'] : remoteEligible ? ['local', 'remote'] : ['local'],
      pinnedLocal: pin,
      ...(cli?.agy ? { agy: cli.agy } : {}),
      ...(codexAt?.kind === 'remote' ? { codex: codexAt } : {}),
      ...(resume ? { remoteEligible: true, branchTipSha: resume.branchTipSha } : {}),
      ...(mirror
        ? {
            externalMirror: {
              repo: mirror.repo,
              remoteRepoDir: mirror.remoteRepoDir,
              nodes: mirror.nodes,
            },
          }
        : {}),
    },
    resume,
    local: {
      worktree: localWorktree,
      setup: implement
        ? [
            'bash',
            ...wtNewArgs(Boolean(ctx.external)),
            '--reuse',
            branch,
            localWorktree,
            ctx.headSha,
          ]
        : null,
      readOnly: !implement,
    },
    remote: remoteEligible
      ? {
          transport: 'scripts/pool-scheduler.mjs remote-exec (git bundle + scp, BatchMode ssh)',
          ship: {
            from: resume ? branch : 'HEAD',
            sha: remoteBaseRef,
            into: 'isolated remote worktree at that sha (remote branches untouched)',
            ...(extraRefs.length ? { extraRefs } : {}),
            ...(job.attach
              ? { attach: job.attach.map(p => `$REMOTE_TMP/attachments/${basename(p)}`) }
              : {}),
          },
          symlinks: ['node_modules', 'worker/node_modules'],
          env: [ANTHROPIC_ENV_FILE, REMOTE_PATH_PREFIX, 'KOVO_DISPATCH_CLAUDE_BIN'],
          pullBack: implement
            ? {
                refspec: `+HEAD:refs/heads/${branch}`,
                forced: true,
                rescueOnFailure: true,
                ...(resume
                  ? {
                      from: resume.branchTipSha,
                      syncLocalWorktree: resume.worktree,
                      refuseIfDirty: true,
                    }
                  : {}),
              }
            : null,
          relayResult: !implement,
        }
      : null,
    worker: {
      script: 'scripts/dispatch-worker.mjs',
      argv: buildWorkerArgv({
        mode: job.mode,
        model: job.model,
        worktree: implement ? localWorktree : '<node repo dir>',
        promptFile: '<node temp prompt file>',
        labels,
        effort,
      }),
      claudeArgs: ['-p', '--model', alias],
      memoryMax: 'dispatch-worker default (12G scope)',
    },
    ...codexJobPlanFields(job, { cwd: implement ? localWorktree : readOnlyDir }),
    ...agyJobPlanFields(job),
    ...(job.allowGeminiImplement ? { allowGeminiImplement: true } : {}),
    autoMerge:
      implement && autoMerge
        ? { cmd: buildMergeCommand(branch as string), lock: ctx.mergeLockDir }
        : null,
    ...(implement && autoMerge && mergePriority ? { mergePriority } : {}),
    // Only a named reason rides on the ticket: without one admitTicketLane lands a critical job at `high`.
    ...(implement && autoMerge && mergePriority === 'critical'
      ? { criticalReason: namedCriticalReason(job, opts) }
      : {}),
    ...(implement && autoMerge && job.drum ? { drum: job.drum } : {}),
    ...(implement && autoMerge && job.resliceOf ? { resliceOf: job.resliceOf } : {}),
    ...(implement && autoMerge ? proofGtJobCtx(job) : {}), // proveFlip / allowPlanDoc gates (job-done, before R3-05)
    kernelReview: implement && Boolean(job.kernelReview ?? kernelReview),
    ...(implement && (job.syncKernelReview ?? opts.syncKernelReview)
      ? { syncKernelReview: true }
      : {}),
    ...closesPostReviewsPlan(job, {
      implement,
      kernelReview: Boolean(job.kernelReview ?? kernelReview),
      opts,
    }),
    allowKernel: implement && Boolean(job.allowKernel ?? allowKernel),
    ...(implement && job.sniperVerify ? { sniperVerify: job.sniperVerify } : {}),
    ...(job.alreadyFixedAfterSha ? { alreadyFixedAfterSha: job.alreadyFixedAfterSha } : {}),
    ...(pathPreflight.length ? { pathPreflight } : {}),
    ...(fileSizeWarnings.length ? { fileSizeWarnings } : {}),
    ...(seamPreamble && implement
      ? { seamPreamble: seamPreamble.applied ? 'applied' : `skipped:${seamPreamble.reason}` }
      : {}),
    runBatchJob: {
      name: job.stream,
      cmd,
      cwd: ctx.repoRoot,
      kind,
      repoDir: ctx.repoRoot,
      remoteBaseRef,
      remoteBundle: remoteEligible,
      ...(extraRefs.length && remoteEligible ? { remoteExtraRefs: extraRefs } : {}),
      ...(job.attach && remoteEligible ? { remoteAttach: job.attach } : {}), // remote-exec --attach
      ...(mirror ? { remoteRepoDir: mirror.remoteRepoDir } : {}), // remote-exec maps it to the node's mirror path
      ...(implement && remoteEligible ? { remoteBranch: branch } : {}),
      ...(job.mode === OPS_MODE ? { lightweight: true } : {}),
      ...(priority ? { priority } : {}),
      ...spillFields,
    },
  }
}
