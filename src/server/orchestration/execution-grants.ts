/**
 * `Execution` grant helpers: origin admission, per-worker broker grant hooks (tier-3 state-change approval, broker
 * audit + circuit handling), capability vaults and endpoint/replay coverage marks.
 */
import { defaultRuntimeEnv } from '../core/fx/runtime-env.ts'
import type { ExecutionContext } from './execution-contract.ts'
import type { Assignment, Run, Store } from '../store.ts'
import { listMountedRepos, projectReposDir } from '../remediation/github-connector.ts'
import { BrokerDenied, type Grant } from '../boundary/transport/broker.ts'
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
import { consumeBurstInstance } from '../tier3-approval.ts'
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

export function projectReposMount(
  ctx: Pick<ExecutionContext, 'storage'>,
  projectId: string,
): { reposDir?: string; mountedRepos: string[] } {
  try {
    const dir = projectReposDir(ctx.storage.directory, projectId)
    const mountedRepos = listMountedRepos(dir)
    return mountedRepos.length > 0 ? { reposDir: dir, mountedRepos } : { mountedRepos: [] }
  } catch {
    return { mountedRepos: [] }
  }
}

export function authorize(ctx: ExecutionContext, job: Active): boolean {
  let current: Assignment
  let run: Run
  try {
    current = ctx.storage.worker(job.assignment.id)
    run = ctx.storage.run(current.runId)
  } catch {
    return false
  }
  if (current.lease !== job.assignment.lease) return false
  if (!['running', 'waiting_approval'].includes(current.status)) return false
  if (current.phase === 'retest') {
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

export function currentCoordinator(
  ctx: ExecutionContext,
  runId: string,
  task: CoordinatorTask,
): boolean {
  try {
    const run = ctx.storage.run(runId)
    return (
      run.status === 'running' &&
      run.goalRevision === task.goalRevision &&
      (task.scopeRevision === undefined || run.scopeRevision === task.scopeRevision) &&
      !task.controller.signal.aborted
    )
  } catch {
    return false
  }
}

/** Tier-3 state-change approver bound into a worker grant (`R3-03` lease / single-use fingerprint / local-lab). */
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
      project.environment === 'local-lab' &&
      allowLocalLab &&
      defaultRuntimeEnv().env.KOVO_ALLOW_LOCAL_LAB === '1' &&
      fresh.capabilityTier >= 3 &&
      (fresh.approvalPolicy ?? 'auto_review') !== 'strict' &&
      isLocalLabAutoApprovalOrigin(origin)
    // Skip the safety judge only for an active bounded durable lease or an exact single-use
    // fingerprint (`R3-03`). Durable authorization is owned exclusively by `approval_leases`
    // (enforcing TTL, maxUses, persona binding, and strict scopeRevision equality — never
    // unbounded legacy run-level patterns or `scopeRevision === undefined`).
    const verdict = authorizeStateChange({
      runId: run.id,
      origin,
      method,
      pathAndQuery,
      scopeRevision: fresh.scopeRevision,
      context,
      leaseAuthorizes:
        project.environment === 'local-lab'
          ? undefined
          : ctx.storage.approvalLeaseAuthorizer(run.id),
      ledger: ctx.stateChangeApprovals,
      localLabAutoApproval,
    })
    if (verdict.via === 'local_lab') {
      // Persist the zero-trust audit trail BEFORE the state change leaves the broker:
      // origin-bound local-lab auto-approval is attributed distinctly from rule/judge/yolo.
      ctx.storage.recordAutoApprovalDecision(fresh, job.assignment, {
        origin,
        method,
        pathAndQuery,
        rationale: `Local-lab Tier-3 state change during step "${job.assignment.stepId ?? 'step'}"`,
        requestPreview: `${method.toUpperCase()} ${origin}${pathAndQuery}`,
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
    // A synchronized burst of identical requests registers one single-use instance per request
    // under the same exact fingerprint; each retry consumes exactly one, never more.
    if (
      context &&
      consumeBurstInstance(ctx.burstApprovalInstances, {
        runId: run.id,
        origin,
        method,
        pathAndQuery,
        scopeRevision: fresh.scopeRevision,
        personaHandle: context.personaHandle ?? null,
        bodyHash: context.bodyHash,
        body: context.body,
        headers: context.headers,
        headersDigest: context.headersDigest,
        hasMultipart: context.hasMultipart,
        multipartKind: context.multipartKind,
        hasCompressedBody: context.hasCompressedBody,
        hasMethodOverride: context.hasMethodOverride,
        isRaceBurst: context.isRaceBurst,
        isRceProof: context.isRceProof,
        assignmentId: context.assignmentId,
      })
    )
      return STATE_CHANGE_APPROVED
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
        if (action === 'pause_run') {
          ctx.storage.setStatus(fresh, 'paused')
        } else {
          for (const st of ctx.storage.listChainSteps(run.id, fresh.goalRevision)) {
            if (
              (st.status === 'pending' || st.status === 'ready') &&
              st.sourceOrigins.length > 0 &&
              st.sourceOrigins.every(o => o === origin || ctx.broker.isCircuitOpen(o))
            ) {
              ctx.storage.updateChainStep(st.id, { status: 'blocked' })
            }
          }
        }
        const notifyKey = `${run.id}:${origin}`
        if (!ctx.circuitNotified.has(notifyKey)) {
          ctx.circuitNotified.add(notifyKey)
          ctx.storage.message(
            run.id,
            fresh.coordinatorId,
            'kovo',
            action === 'pause_run'
              ? `Defensive circuit breaker opened for ${origin} due to elevated 5xx/429 responses. Run paused to protect target availability.`
              : `Defensive circuit breaker opened for ${origin} due to elevated 5xx/429 responses. Further traffic to ${origin} is blocked while healthy hosts continue.`,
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

/** Persist real per-endpoint coverage for one exercised request. */
export function markEndpointCoverage(
  ctx: Pick<ExecutionContext, 'storage'>,
  run: Run,
  origin: string,
  method: string,
  pathAndQuery: string,
  testedClass: string,
): void {
  ctx.storage.noteEndpointProbe({
    runId: run.id,
    scopeRevision: run.scopeRevision,
    origin,
    method,
    pathAndQuery,
    testedClass,
    source: 'surface_probe',
  })
}

/** Mark every concrete request embedded in a declarative replay spec as tested. */
export function markReplaySpecCoverage(
  ctx: Pick<ExecutionContext, 'storage'>,
  run: Run,
  spec: unknown,
  testedClass: string,
): void {
  const visited = new Set<unknown>()
  const walk = (node: unknown, depth: number) => {
    if (depth > 8 || !node || typeof node !== 'object') return
    if (visited.has(node)) return
    visited.add(node)
    const record = node as Record<string, unknown>
    if (
      typeof record.origin === 'string' &&
      typeof record.pathAndQuery === 'string' &&
      typeof record.method === 'string'
    ) {
      markEndpointCoverage(ctx, run, record.origin, record.method, record.pathAndQuery, testedClass)
    }
    for (const value of Object.values(record)) walk(value, depth + 1)
  }
  walk(spec, 0)
}
