/**
 * kovo-dispatch shared shapes (types only): the normalized job, the parsed options, the repository context, the injected
 * dependencies of a run and a settled result row.
 */
import type { spawnSync } from 'node:child_process'
import type { BatchJobResult, runBatch } from '../run-batch.mjs'
import type { AgyNodeStore } from './agy-node-registry.mts'
import type { LeaseWidenDagNode } from './kovo-dispatch-lease-widen.mts'
import type { JobLabels } from './dispatch-title-why.mjs'
import type { GEMINI_OPT_IN_KEYS } from './dispatch-agy.mts'
import type { JobDoneMergeV1, JobDoneResultV1 } from './harness-contracts.mts'
import type { DagLintNode, DagCriticalPathAnalysis } from './dag-parallelism-lint.mts'
import type { rebaseStreamOntoMain } from './kovo-dispatch-auto-repair.mts'
import type { OpenedNode } from './kovo-dispatch-dag-early-start.mts'
import type { DagNodeTarget } from './kovo-dispatch-dag-targets.mts'
import type { TargetMergeResult } from './kovo-dispatch-helpers.mjs'
import type { buildJobPlan } from './kovo-dispatch-job-plan.mts'
import type { buildDispatchPlan } from './kovo-dispatch-plan.mts'
import type { RecoveredGuardDeps } from './kovo-dispatch-recovered-attest.mts'
import type { createWorkerSessionTracker } from './kovo-dispatch-resume.mts'
import type { WorkerSession } from './kovo-dispatch-worker-session.mts'
import type { WideLease } from './dispatch-safeguards.mts'
import type { NodeTicketFacts } from './kovo-dispatch-dag-lease.mjs'
import type { LeaseOrigin } from './merge-train-lease-source.mts'
import type { SniperVerifySpec } from './kovo-dispatch-sniper-verify.mts'
import type { ResolverRun } from './kovo-dispatch-target-branch.mts'
import type { MergeTrain, MergeTrainOutcome } from './merge-train-dag-train.mts'
import type { CriticalReason, TicketPriority } from './merge-train-priority.mts'
import type { RunMode } from './merge-train-pressure-ledger.mts'
import type { readUsageQuota } from './pool-disk-quota.mjs'
import type { PoolNodeConfig, loadPoolConfig } from './pool-registry.mts'
import type { ProofGtJobFields } from './proof-gt-enqueue-gates.mts'
import type { RepeatPatchExemptionFields } from './repeat-patch-tripwire.mts'

export type Env = NodeJS.ProcessEnv
export type Say = (line: string) => void
export type Git = (
  cwd: string,
  args: readonly string[],
) => { code: number; stdout: string; stderr?: string }
export type Sink = { write(chunk: string): unknown }
export type PoolChoice = 'auto' | 'local' | 'remote'

type GeminiOptIns = {
  readonly [K in (typeof GEMINI_OPT_IN_KEYS)[keyof typeof GEMINI_OPT_IN_KEYS]]?: boolean
}
/** One normalized job (`normalizeJob`), before its plan is cut. */
export interface DispatchJob
  extends JobLabels, ProofGtJobFields, RepeatPatchExemptionFields, GeminiOptIns {
  readonly stream: string
  readonly promptFile: string
  readonly model: string
  readonly mode: RunMode
  readonly targetMirror?: string
  readonly auditBranch?: string
  readonly jobKind?: string
  readonly lane?: string
  readonly out?: string
  readonly kernelReview?: boolean
  readonly syncKernelReview?: boolean
  readonly syncKernelReviewReason?: string
  readonly closesPostReviews?: string[]
  readonly allowKernel?: boolean
  readonly autoEscalate?: boolean
  readonly allowProactiveCyber?: boolean
  readonly allowRawSecurityTerms?: boolean
  readonly serviceTier?: string
  readonly effort?: string
  readonly reviewEffort?: string
  readonly reviewModel?: string
  readonly mergePriority?: TicketPriority
  readonly priority?: TicketPriority
  readonly criticalReason?: CriticalReason | null
  readonly drum?: string
  readonly resliceOf?: string
  /** CI heal only: the failed run's head sha (no-commits-outcome.mts). */
  readonly alreadyFixedAfterSha?: string
  readonly extraRef?: string[]
  readonly attach?: string[]
  readonly sniperVerify?: SniperVerifySpec
  readonly originRoom?: string
  readonly milestoneId?: string
  /** A single job's `--lease` (a DAG job's lease sits on its node). */
  readonly lease?: string[]
}
/** One `--dag` manifest node (kovo-dispatch-dag-manifest.mts parses it; a cmd node carries no `job`). */
export type DispatchDagNode = DagLintNode &
  DagNodeTarget &
  LeaseWidenDagNode<DispatchJob> & {
    readonly id: string
    readonly autoMerge?: boolean
    readonly allowLedgers?: boolean
  }
/** An early-started DAG node's hooks into its run (kovo-dispatch-dag-early-start.mts). */
export type NodeStart = Extract<OpenedNode, { kind: 'run' }>['nodeStart']

/** The parsed dispatcher options (`parseDispatchArgs`). */
export interface DispatchOpts {
  jobs: DispatchJob[]
  dag: DispatchDagNode[] | null
  pool: PoolChoice
  autoMerge: boolean
  kernelReview: boolean
  allowKernel: boolean
  autoRepair: number | undefined
  timeoutSec: number | undefined
  redLockWaitSec: number | undefined
  dryRun: boolean
  help: boolean
  targetBranch: string | null
  promoteMain: boolean
  hold: boolean
  repo?: string
  effort?: string
  reviewEffort?: string
  reviewModel?: string
  syncKernelReview?: boolean
  syncKernelReviewReason?: string
  allowDeepDagReason?: string
  mergePriority?: TicketPriority
  priority?: TicketPriority
  criticalReason?: CriticalReason | null
  drum?: string
  waveTitle?: string
  jsonPlan?: boolean
  postJobPool?: PoolChoice
  appendWindowSec?: number
  afterBranches?: string[]
  waitLeases?: boolean
  queueMaxWaitSec?: number
  queuePollMs?: number
  allowPlanDoc?: boolean
  allowProactiveCyber?: boolean
  allowRawSecurityTerms?: boolean
  noSeamPreamble?: boolean
  noPreEnqueueCheck?: boolean
  noPreflightRepair?: boolean
  noTargetSync?: boolean
  preflightReview?: boolean
  agyMoveSession?: boolean
  dagCriticalPath?: DagCriticalPathAnalysis
  noSyntheticRetry?: boolean
  noLeaseWidenRetry?: boolean
  nodeStart?: NodeStart | null
}

/** The git + host facts one plan reads (`resolveRepoContext`); an external `--repo` adds `external` / `mirrorNodes`. */
export interface RepoContext {
  repoRoot: string
  commonDir: string
  mainRepo: string
  worktreesDir: string
  /** Where a job branch starts. */
  headSha: string
  /** What an implement branch lands on (landing-base.mts). */
  landingSha: string | null
  worktreeByBranch: Map<string, string>
  branchExists: (branch: string) => boolean
  branchTip: (branch: string) => string | null
  worktreeDirty: (worktree: string) => boolean
  selfInHead: boolean
  mergeLockDir: string
  agyNodes: AgyNodeStore
  poolConfig: () => PoolNodeConfig[]
  env: Env
  external?: true
  mirrorNodes?: () => readonly string[]
  /** The integration branch (or `main`) a `--target-branch` context was re-based on (`targetContext`). */
  targetFrom?: string
}

export type DispatchPlan = ReturnType<typeof buildDispatchPlan>
/** One planned job: `buildJobPlan` plus what the whole-dispatch plan adds (lease facts, target landing, rules). */
export type PlannedJob = ReturnType<typeof buildJobPlan> & {
  readonly lease?: readonly string[]
  readonly allowLedgers?: boolean
  readonly leaseOrigin?: LeaseOrigin
  readonly wideLease?: WideLease
  readonly injectedRules: readonly string[]
  readonly targetMerge?: {
    readonly into: string
    readonly lock: string | null
    readonly gate: string
  }
  workerSession?: WorkerSession | null
}

/** One finished run-batch job; `exit` null = it never reached an exit code. */
export type BatchRow = BatchJobResult
/** One job's result row (summary table, repairs, landings). */
export type SettledRow = {
  readonly stream: string
  readonly mode: string
  readonly model: string
  branch: string | null
  node?: string | null
  exit: number
  detail: string | null
  merge: JobDoneMergeV1 | TargetMergeResult | null
  readonly out: string | null
  readonly worktree: string | null
  readonly log: string | null
  readonly tail: string
  readonly opusFindings?: unknown
  readonly sha?: string | null
  /** The head every pre-merge lane ran on; landings merge exactly it. */
  readonly attestedHead?: string | null
  readonly gateOverride?: JobDoneResultV1['gateOverride'] | null
  readonly retried?: string
}
export interface DispatchResult {
  exitCode: number
  rows: SettledRow[]
}
export type PlanFor = (opts: DispatchOpts) => DispatchPlan

/** The merge train as a dispatch enqueues on it: no `landing`, so the ticket takes the train's default one. */
export type DispatchMergeTrain = Omit<MergeTrain, 'enqueue'> & {
  enqueue(
    branch: string,
    ticket: NodeTicketFacts & { readonly preflightVerified: boolean },
  ): Promise<MergeTrainOutcome>
}
/** Injected seams of one dispatch run: the real host's by default, a test's fakes otherwise. */
export interface DispatchDeps {
  readonly env?: Env
  readonly stdout?: Sink
  readonly stderr?: Sink
  readonly git?: Git
  readonly poolNodes?: PoolNodeConfig[]
  readonly loadPoolConfig?: typeof loadPoolConfig
  readonly probePool?: (
    nodes: PoolNodeConfig[],
  ) => Promise<{ nodes: Array<Record<string, unknown> & { name: string }> }>
  readonly readUsageQuota?: typeof readUsageQuota
  readonly runBatch?: typeof runBatch
  readonly inflightLedger?: unknown
  readonly poolProbeCache?: unknown
  readonly signalTarget?: unknown
  readonly sessions: ReturnType<typeof createWorkerSessionTracker>
  readonly mergeTrain?: DispatchMergeTrain
  readonly labelsLogged?: boolean
  readonly syncProofGtCassettes?: (
    jobs: readonly unknown[],
    needs: (job: unknown) => boolean,
    deps: { env: Env; say: Say },
  ) => Promise<unknown>
  readonly leaseTouchedFiles?: (...args: never[]) => unknown
  readonly overrun?: { readonly dag?: DispatchDagNode[] } | null
  readonly recoveryGates?: Pick<RecoveredGuardDeps, 'proofGtGates' | 'postMergeLane'>
  readonly rebaseStream?: typeof rebaseStreamOntoMain
  readonly mergeSpawn?: unknown
  readonly mergeScriptExists?: unknown
  readonly mergeSpawnSync?: typeof spawnSync
  readonly targetSyncResolver?: ResolverRun
  readonly syncTargetEarly?: (ref: string) => Promise<unknown>
}
