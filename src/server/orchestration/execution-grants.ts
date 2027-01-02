/**
 * `Execution` grant helpers: origin admission, per-worker broker grant hooks (tier-3 state-change approval, broker
 * audit + circuit handling), and capability vaults.
 */
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { scanTargetRefusal } from '../../domain/project-inputs.ts'
import { isFixTrial } from '../../domain.ts'
import { assertNever } from '../../shared/run-status.ts'
import { workerSubjectOf, type WorkerSubject } from '../../shared/worker-subject.ts'
import { err, flatMapResult, mapResult, ok, unwrapOrThrow, type Result } from '../core/fx/result.ts'
import type { ExecutionContext } from './execution-contract.ts'
import type { Run, Store } from '../store.ts'
import { resolveV9RepoDir } from '../engine/multirepo-layout.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { BrokerDenied, type Grant } from '../boundary/transport/broker.ts'
import { hiddenText, hideSecrets } from '../core/redact/hidden-text.ts'
import { redact, type NamedSecret } from '../redact.ts'
import {
  sharedReconDestructiveRefused,
  STATE_CHANGE_APPROVED,
  tier3ApprovalRequired,
} from '../boundary/transport/request-admission.ts'
import {
  authorizeStateChange,
  isLocalLabAutoApprovalOrigin,
} from '../boundary/transport/approval-judge.ts'
import type { DerivedCapabilityVault } from '../boundary/custody/derived.ts'
import { getOrCreatePrincipalCustodyStore } from '../boundary/custody/principal.ts'
import type { ExecActiveJob, ExecCoordinatorTask } from './exec-exchange.ts'

type Active = ExecActiveJob
type CoordinatorTask = ExecCoordinatorTask

/**
 * Breaker policy: a route-scoped 5xx cooldown is evidence (often the target's own response to an approved probe) and
 * never blocks traffic or pauses a run; an origin-wide trip blocks that origin, and pauses the run only once every
 * approved origin's circuit is open.
 */
function circuitBreakAction(input: {
  readonly originWide: boolean
  readonly approvedOrigins: readonly string[]
  readonly trippedOrigin: string
  /** True when that (other) approved origin's circuit is also open. */
  readonly isOpen: (origin: string) => boolean
}): 'continue' | 'block_origin' | 'pause_run' {
  if (!input.originWide) return 'continue'
  const others = input.approvedOrigins.filter(origin => origin !== input.trippedOrigin)
  return others.every(origin => input.isOpen(origin)) ? 'pause_run' : 'block_origin'
}

export function permitted(run: Run, origin: string): boolean {
  return run.candidates.some(asset => asset.origin === origin && run.approved.includes(asset.id))
}

export function approvedOriginsSet(run: Run): Set<string> {
  return new Set(
    run.candidates.filter(asset => run.approved.includes(asset.id)).map(asset => asset.origin),
  )
}

type ReposMount = { reposDir?: string; mountedRepos: string[] }
/** The folder is there, but the file system refused to list it (`code`: `EACCES`, `EIO`, ...). */
export type ReposUnreadable = {
  readonly kind: 'repos_unreadable'
  readonly reposDir: string
  readonly code: string
}

/** The project's mounted source, for a caller that goes on without it. */
export function readReposMount(
  ctx: Pick<ExecutionContext, 'storage'>,
  projectId: string,
): Result<ReposMount, ReposUnreadable> {
  const reposDir = projectReposDir(ctx.storage.directory, projectId)
  try {
    const mountedRepos = listMountedRepos(reposDir)
    return ok(mountedRepos.length > 0 ? { reposDir, mountedRepos } : { mountedRepos })
  } catch (error) {
    const { code, syscall } = error as NodeJS.ErrnoException
    if (code === undefined || syscall === undefined) throw error
    return err({ kind: 'repos_unreadable', reposDir, code })
  }
}

/** The project's mounted source, for work that needs it: a folder that cannot be read ends that work. */
export function projectReposMount(
  ctx: Pick<ExecutionContext, 'storage'>,
  projectId: string,
): ReposMount {
  return unwrapOrThrow(
    readReposMount(ctx, projectId),
    ({ code }) => new Error(`The project's source folder could not be read (${code}).`),
  )
}

/** Why a run may not start. The message is for the user, whole. */
export interface IntakeRefusal {
  readonly code:
    | 'target_missing'
    | 'target_not_local_lab'
    | 'source_missing'
    | 'source_unreadable'
    | 'mode_retired'
  readonly message: string
}

/** The refusal as the answer of a call from outside (an RPC handler, a benchmark cell), which can only throw. */
export const intakeError = ({ code, message }: IntakeRefusal): Error =>
  Object.assign(new Error(message), { code })

const sourceUnreadable = (what: string, errorName: string) =>
  err({
    code: 'source_unreadable',
    message: `Not started: Kovo could not read ${what} (${errorName}). Link or mount the repository again, then start a new scan.`,
  } as const)

/**
 * The folder of the project's source checkout: the repo itself, or the parent of several. Refused unless every mounted repo
 * can be listed and holds a file: a run never goes on without source. A project without any stays a draft.
 */
export function runSourceOf(storage: Store, projectId: string): Result<string, IntakeRefusal> {
  const source = resolveV9RepoDir(storage, projectId)
  if (source.kind === 'unreadable')
    return sourceUnreadable("the project's source code", source.errorName)
  if (source.kind === 'none_mounted')
    return err({
      code: 'source_missing',
      message:
        "Not started: this project has no source code. Add the app's repository to the project, then start a new scan.",
    })
  const reposDir = projectReposDir(storage.directory, projectId)
  for (const mountPath of listMountedRepos(reposDir)) {
    const name = mountPath.slice('/repos/'.length)
    let entries: string[]
    try {
      entries = readdirSync(join(reposDir, name))
    } catch (error) {
      return sourceUnreadable(name, (error as NodeJS.ErrnoException).code ?? 'unknown error')
    }
    if (entries.every(entry => entry === '.git'))
      return err({
        code: 'source_missing',
        message: `Not started: the checkout of ${name} has no files. Link or mount the repository again, then start a new scan.`,
      })
  }
  return ok(source.dir)
}

/** The addresses themselves, once each is known to be in a lab. */
function labTargetsOf(origins: ReadonlySet<string>): Result<ReadonlySet<string>, IntakeRefusal> {
  const message = scanTargetRefusal(origins)
  return message === null ? ok(origins) : err({ code: 'target_not_local_lab', message })
}

/**
 * The id of a project that a run may be created for, so a refused one leaves no run behind: it has at least one seed,
 * readable source, and only lab addresses among its seeds and the hosts its default scope approves for every run.
 */
export function projectIntakeOf(storage: Store, projectId: string): Result<string, IntakeRefusal> {
  const { seeds, defaultScope } = storage.project(projectId)
  if (seeds.length === 0)
    return err({
      code: 'target_missing',
      message:
        'Not started: this project has no address to scan. Start the app with `kovo lab boot`, add its address to the ' +
        'project, then start a new scan.',
    })
  const targets = labTargetsOf(new Set([...seeds, ...defaultScope]))
  return flatMapResult(targets, () => mapResult(runSourceOf(storage, projectId), () => projectId))
}

/**
 * Why a run that an older Kovo stored may not send requests; null when it may. Offline runs (tier 0) sent none, and `strict`
 * ones asked before every write. No mode left is as careful, so such a run never goes on under another one.
 */
export function retiredModeRefusal(
  run: Readonly<{ capabilityTier: number; approvalPolicy: string }>,
): IntakeRefusal | null {
  const retired =
    run.capabilityTier === 0 ? 'offline' : run.approvalPolicy === 'strict' ? 'strict' : null
  return retired === null
    ? null
    : {
        code: 'mode_retired',
        message: `Not started: this scan was created in the ${retired} mode, which Kovo no longer has. Start a new scan.`,
      }
}

/**
 * The approved addresses that a run may send requests to: it has a mode Kovo still has, and they are all on this computer or
 * in its labs.
 */
export function runTargetsOf(run: Run): Result<ReadonlySet<string>, IntakeRefusal> {
  const retired = retiredModeRefusal(run)
  return retired === null ? labTargetsOf(approvedOriginsSet(run)) : err(retired)
}

/**
 * What a scan needs before it sends a request: {@link runTargetsOf}, which it returns, and readable source. Asked at the wake
 * that starts the run, before any sign-in, and again before Phase 0.
 */
export function runIntakeOf(storage: Store, run: Run): Result<ReadonlySet<string>, IntakeRefusal> {
  return flatMapResult(runTargetsOf(run), targets =>
    mapResult(runSourceOf(storage, run.projectId), () => targets),
  )
}

/** Ends a run that may not start or go on, and says why. First no more requests, then the disk. */
export function refuseRunIntake(
  storage: Store,
  runId: string,
  { code, message }: IntakeRefusal,
): void {
  const fail = () => {
    storage.setStatus(storage.run(runId), 'failed')
    storage.event(runId, 'threat_model.failed', message, { code })
    storage.writeReport(storage.run(runId), true)
  }
  storage.lostAnswers.endBeforeForcing(runId, () => storage.transaction(fail))
}

/** Whether the job may still act. A storage read fault (e.g. `SQLITE_BUSY`) is thrown, never read as a revocation. */
export function authorize(ctx: ExecutionContext, job: Active): boolean {
  // Gone with its run or alone: either way nothing is left to act for.
  const worker = ctx.storage.findWorker(job.assignment.id)
  if (!worker.ok) return false
  const current = worker.value
  const found = ctx.storage.findRun(current.runId)
  if (!found.ok) return false
  const run = found.value
  if (current.lease !== job.assignment.lease) return false
  if (!['running', 'waiting_approval'].includes(current.status)) return false
  if (isFixTrial(current.phase)) {
    return [...job.origins].every(origin => permitted(run, origin))
  }
  return (
    run.status === 'running' &&
    run.phase === current.phase &&
    current.goalRevision === run.goalRevision &&
    [...job.origins].every(origin => permitted(run, origin))
  )
}

export function check(ctx: ExecutionContext, job: Active): Run {
  job.controller.signal.throwIfAborted()
  if (!authorize(ctx, job)) throw new BrokerDenied('The assignment is no longer authorized.')
  return ctx.storage.run(job.assignment.runId)
}

/** Whether the task still serves its run's current goal and scope. A storage read fault is thrown, as in `authorize`. */
export function currentCoordinator(
  ctx: ExecutionContext,
  runId: string,
  task: CoordinatorTask,
): boolean {
  if (task.controller.signal.aborted) return false
  const run = ctx.storage.findRun(runId)
  return (
    run.ok &&
    run.value.status === 'running' &&
    run.value.goalRevision === task.goalRevision &&
    (task.scopeRevision === undefined || run.value.scopeRevision === task.scopeRevision)
  )
}

/** What a worker was doing, for the audit record of an approval. */
function workNameOf(subject: WorkerSubject): string {
  switch (subject.kind) {
    case 'plan_step':
      return `step "${subject.stepId}"`
    case 'finding':
      return `the fix check of finding "${subject.findingId}"`
    case 'stored_proof':
      return `the replay of stored proof "${subject.replaySpecId}"`
    case 'none':
      return 'step "step"'
    default:
      return assertNever(subject, 'Unhandled WorkerSubject')
  }
}

/** Tier-3 state-change approver bound into a worker grant (`R3-03` single-use fingerprint / local-lab). */
export function grantStateChangeApprover(
  ctx: ExecutionContext,
  job: Active,
  run: Run,
  project: ReturnType<Store['project']>,
  allowLocalLab: boolean,
  currentSecrets: () => NamedSecret[],
): NonNullable<Grant['isStateChangeApproved']> {
  return (origin, method, pathAndQuery, rawContext) => {
    const fresh = ctx.storage.run(run.id)
    // R2 L11 P0-1: the consuming worker is host-attested (this grant's job), never request-supplied,
    // so a single-use Tier-3 grant scoped to one assignment can never be spent by another worker.
    const context = rawContext ? { ...rawContext, assignmentId: job.assignment.id } : rawContext
    const localLabAutoApproval =
      allowLocalLab && fresh.capabilityTier >= 3 && isLocalLabAutoApprovalOrigin(origin)
    // Approved only by the local-lab rule or an exact single-use fingerprint (`R3-03`).
    const verdict = authorizeStateChange({
      runId: run.id,
      origin,
      method,
      pathAndQuery,
      scopeRevision: fresh.scopeRevision,
      context,
      ledger: ctx.stateChangeApprovals,
      localLabAutoApproval,
    })
    if (verdict.via === 'local_lab') {
      // Persist the zero-trust audit trail BEFORE the state change leaves the broker:
      // origin-bound local-lab auto-approval is attributed distinctly from a single-use approval.
      ctx.storage.recordAutoApprovalDecision(fresh, job.assignment, {
        origin,
        method,
        pathAndQuery,
        personaHandle: context?.personaHandle ?? null,
        rationale: `Local-lab Tier-3 state change during ${workNameOf(workerSubjectOf(job.assignment))}`,
        decision: 'approved',
        decidedBy: 'auto-review:local-lab',
        riskLevel: 'medium',
        policyNote:
          'Authorized local-lab loopback/lab-internal origin; broker destructive-payload, webshell, SSRF metadata and RPS invariants enforced.',
        secrets: currentSecrets(),
      })
    }
    if (verdict.approved) return STATE_CHANGE_APPROVED
    // A local-lab shared explore/recon hop's destructive write is a typed refusal, never an approval prompt.
    // `Execution` worker grants bind no lab fork universe, so the refusal never recommends `kovo.fork()`.
    if (verdict.refusal)
      return sharedReconDestructiveRefused(method, pathAndQuery, verdict.refusal, 'prove_only')
    return tier3ApprovalRequired(origin, method, pathAndQuery, context)
  }
}

/** Broker audit hook bound into a worker grant: scrubbed audit events plus origin/route circuit handling. */
export function grantAuditHook(
  ctx: ExecutionContext,
  job: Active,
  run: Run,
  currentSecrets: () => NamedSecret[],
): Grant['audit'] {
  return (outcome, origin, status, meta) => {
    if (outcome === 'allowed') job.origins.add(origin)
    let host = origin
    try {
      host = new URL(origin).hostname
    } catch {
      /* keep raw origin */
    }
    const auditSecrets = currentSecrets()
    const scrubMeta = (value: string | undefined, maxLen: number): string | undefined => {
      if (typeof value !== 'string') return undefined
      const cleaned = redact(value, auditSecrets)
        .replace(/[\r\n\0]+/g, ' ')
        .trim()
      if (!cleaned) return undefined
      return cleaned.length > maxLen ? `${cleaned.slice(0, maxLen)}…` : cleaned
    }
    const reason = scrubMeta(meta?.reason, 512)
    const method = scrubMeta(meta?.method, 32)
    const path = scrubMeta(meta?.path, 512)
    const persona = scrubMeta(meta?.persona, 128)
    let message = `Broker ${outcome} for ${host}${status ? ` (${status})` : ''}.`
    if (outcome === 'denied' && (reason || method || path)) {
      const targetPart =
        method && path
          ? `${method} ${path} on ${host}`
          : method
            ? `${method} on ${host}`
            : path
              ? `${path} on ${host}`
              : `for ${host}`
      message = reason ? `Broker denied ${targetPart} (${reason})` : `Broker denied ${targetPart}.`
    }
    ctx.storage.event(run.id, 'broker.' + outcome, message, {
      assignmentId: job.assignment.id,
      origin,
      status,
      ...(meta !== undefined ? { reasonCode: meta.reasonCode } : {}),
      ...(reason !== undefined ? { reason } : {}),
      ...(method !== undefined ? { method } : {}),
      ...(path !== undefined ? { path } : {}),
      ...(persona !== undefined ? { persona } : {}),
    })
    if (outcome === 'circuit_open') {
      const fresh = ctx.storage.run(run.id)
      // A `circuit_open` audit also fires for *route-scoped* 5xx cooldowns (a single endpoint
      // returning 5xx, often the target's own response to an approved injection probe). Those
      // are evidence, not target unavailability: only an origin-wide trip may block traffic or
      // pause the run. Pausing on a route trip abandoned planned steps for the rest of the wall clock.
      const originWide = ctx.broker.isCircuitOpen(origin)
      const approvedOrigins = [...approvedOriginsSet(fresh)]
      const action = circuitBreakAction({
        originWide,
        approvedOrigins,
        trippedOrigin: origin,
        isOpen: candidate => ctx.broker.isCircuitOpen(candidate),
      })
      if (fresh.status === 'running' && action === 'continue') {
        ctx.storage.event(
          run.id,
          'broker.route_circuit',
          `Route-level 5xx cooldown on ${new URL(origin).hostname}${status ? ` (${status})` : ''}; dispatch continues.`,
          { assignmentId: job.assignment.id, origin, status },
        )
        return
      }
      if (fresh.status === 'running' && (action === 'pause_run' || action === 'block_origin')) {
        if (action === 'pause_run') ctx.storage.setStatus(fresh, 'paused')
        const notifyKey = `${run.id}:${origin}`
        if (!ctx.circuitNotified.has(notifyKey)) {
          ctx.circuitNotified.add(notifyKey)
          const at = hideSecrets(origin, auditSecrets)
          ctx.storage.message(
            run.id,
            fresh.coordinatorId,
            'kovo',
            action === 'pause_run'
              ? hiddenText`Defensive circuit breaker opened for ${at} due to elevated 5xx/429 responses. Run paused to protect target availability.`
              : hiddenText`Defensive circuit breaker opened for ${at} due to elevated 5xx/429 responses. Further traffic to ${at} is blocked while healthy hosts continue.`,
          )
          ctx.board.postBrokerBlocker(fresh, origin, status)
        }
      }
    }
  }
}

/** Return (or lazily create) the single run-scoped Layer-1 DerivedCapabilityVault shared across all workers. */
export function capabilityVaultFor(ctx: ExecutionContext, runId: string): DerivedCapabilityVault {
  const custody = getOrCreatePrincipalCustodyStore(runId, { persistDir: ctx.storage.directory })
  if (!ctx.capabilityVaults.has(runId)) ctx.capabilityVaults.set(runId, custody.vault)
  return custody.vault
}
