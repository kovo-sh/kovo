/**
 * PULSE17: a local-lab shared explore/recon hop's destructive write is a TYPED refusal
 * (`shared_recon_destructive_refused`) that tells the worker to re-send it inside an isolated `kovo-run --prove` round or
 * `kovo.fork()` — never the misleading "Tier 3 operator approval required" prompt. An isolated prove round stays
 * approved, and a genuine non-lab Tier-3 destructive request still fails closed as `tier3_approval_required`.
 */
import type { WorkerPhase } from '../src/domain.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import {
  BrokerApprovalRequired,
  BrokerDenied,
  RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  RequestAdmissionEngine,
  type StateChangeDecision,
} from '../src/server/boundary/transport/request-admission.ts'
import type { HopCustody } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SeamBrokerRefusal } from '../src/server/engine/coding-swarm/broker-refusal.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import type { ExecutionContext } from '../src/server/orchestration/execution-contract.ts'
import { grantStateChangeApprover } from '../src/server/orchestration/execution-grants.ts'
import type { Run } from '../src/server/store.ts'

const LAB_ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4013')
const PUBLIC_ORIGIN = requireCanonicalOrigin('https://app-a.example')

function allowLocalLab(t: TestContext): void {
  const prior = process.env.KOVO_ALLOW_LOCAL_LAB
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  t.after(() => {
    if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prior
  })
}

function v9Grant(environment: 'local-lab' | 'production', origin: string) {
  const events: { kind: string; meta: Record<string, unknown> }[] = []
  const run = {
    id: `run-${environment}`,
    projectId: `proj-${environment}`,
    candidates: [{ id: 'c1', origin }],
    approved: ['c1'],
    capabilityTier: 3,
    approvalPolicy: 'auto_review',
    status: 'running',
    scopeRevision: 1,
    maxRpsPerOrigin: 10,
  } as unknown as Run
  const host = {
    storage: {
      project: () => ({ seeds: [origin], tenantId: 't1' }),
      scopePolicy: () => ({ mode: 'ephemeral_lab', targetOrigins: [origin] }),
      run: () => run,
      worker: () => undefined,
      event: (_runId: string, kind: string, _msg: string, meta: Record<string, unknown>) =>
        events.push({ kind, meta }),
    },
    canaryBroker: {},
    signal: new AbortController().signal,
    permitted: () => true,
  } as unknown as LiveRunGraph
  const grant = buildV9Grant(
    host,
    run,
    `asg-${environment}`,
    new Map(),
    [],
    'prove_or_fork',
    UNTRACKED_DISPOSABLE_OBJECTS,
  )
  assert.ok(grant.isStateChangeApproved)
  // Admission is asked without a scope policy, so the answer is the approver's own and not that of a read-only scope.
  Object.assign(grant, { scopePolicy: undefined })
  return { grant, approve: grant.isStateChangeApproved, events }
}

const ctx = (hopCustody: HopCustody): StateChangeApprovalContext => ({ hopCustody, headers: {} })

function deniedReason(decision: StateChangeDecision): string {
  return decision.kind === 'approved' ? 'approved' : decision.reason
}

function assertProveHint(
  decision: StateChangeDecision,
  alternative: 'prove_or_fork' | 'prove_only' = 'prove_or_fork',
): void {
  assert.equal(decision.kind, 'denied')
  if (decision.kind !== 'denied') return
  assert.equal(decision.reason, 'shared_recon_destructive_refused')
  assert.match(decision.message, /kovo-run --prove/)
  if (alternative === 'prove_or_fork') assert.match(decision.message, /kovo\.fork\(\)/)
  // `Execution` worker grants bind no lab fork universe: the hint never recommends `kovo.fork()` there.
  else assert.doesNotMatch(decision.message, /kovo\.fork/)
  assert.match(decision.message, /DELETE/)
  assert.doesNotMatch(decision.message, /Tier 3 operator approval required/)
}

describe('PULSE17 typed shared-explore destructive refusal', () => {
  it('(a) a local-lab shared explore DELETE is a typed refusal with the isolated prove hint', async t => {
    allowLocalLab(t)
    const { grant, approve, events } = v9Grant('local-lab', LAB_ORIGIN)
    assertProveHint(approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('shared_explore')))
    assert.equal(events[0]?.meta.code, 'shared_recon_destructive_refused')

    // Admission surfaces the exact typed reason + message as a deny (operator approval can never admit it).
    const decision = new RequestAdmissionEngine().admit(
      {
        origin: LAB_ORIGIN,
        method: 'DELETE',
        pathAndQuery: '/api/entries/7',
        hopCustody: 'shared_explore',
      },
      grant,
    )
    assert.equal(decision.outcome, 'deny')
    assert.equal(decision.reasonCode, 'shared_recon_destructive_refused')
    assert.equal(decision.matchedRule, 'shared_recon_destructive_refused')
    assert.match(decision.reason, /kovo-run --prove/)
    assert.match(decision.reason, /kovo\.fork\(\)/)

    // The broker raises a typed `BrokerDenied` before the wire, never `BrokerApprovalRequired`.
    const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
    t.after(() => broker.closeTransport())
    await assert.rejects(
      broker.executeHttp(
        {
          origin: LAB_ORIGIN,
          method: 'DELETE',
          pathAndQuery: '/api/entries/7',
          hopCustody: 'shared_explore',
          egress: { plane: 'script_http', roundId: null },
        },
        grant,
        AbortSignal.timeout(4_000),
      ),
      (err: unknown) => {
        assert.ok(err instanceof BrokerDenied, `expected BrokerDenied, got ${String(err)}`)
        assert.ok(!(err instanceof BrokerApprovalRequired))
        assert.equal(err.reasonCode, 'shared_recon_destructive_refused')
        assert.match(err.message, /kovo-run --prove/)
        // The seam bridge's refusal forwards the host-authored isolated-prove hint to the worker transcript.
        const refusal = new SeamBrokerRefusal('BROKER_DENIED', LAB_ORIGIN, err.reasonCode, err)
        assert.match(
          refusal.message,
          /^BROKER_DENIED \(shared_recon_destructive_refused\): http:\/\/127\.0\.0\.1:4013 — /,
        )
        assert.match(refusal.message, /kovo-run --prove/)
        assert.match(refusal.message, /kovo\.fork\(\)/)
        return true
      },
    )
  })

  it('(a) an unrelated BrokerDenied code stays terse on the seam refusal', () => {
    const cause = new BrokerDenied('internal admission detail /api/entries/7', 'out_of_scope')
    const refusal = new SeamBrokerRefusal('BROKER_DENIED', LAB_ORIGIN, 'out_of_scope', cause)
    assert.equal(refusal.message, `BROKER_DENIED (out_of_scope): ${LAB_ORIGIN}`)
    assert.doesNotMatch(refusal.message, /internal admission detail/)
  })

  it('(a) the execution-grant approver returns the same typed refusal for a shared explore DELETE', t => {
    allowLocalLab(t)
    const run = {
      id: 'run-exec',
      capabilityTier: 3,
      approvalPolicy: 'auto_review',
      scopeRevision: 1,
    } as unknown as Run
    const recorded: unknown[] = []
    const execCtx = {
      storage: {
        run: () => run,
        recordAutoApprovalDecision: (...args: unknown[]) => recorded.push(args),
      },
      stateChangeApprovals: undefined,
    } as unknown as ExecutionContext
    const job = { assignment: { id: 'asg-exec', phase: 'investigation', stepId: 'step-1' } } as unknown as Parameters<
      typeof grantStateChangeApprover
    >[1]
    const project = { environment: 'local-lab' } as unknown as Parameters<
      typeof grantStateChangeApprover
    >[3]
    const approve = grantStateChangeApprover(execCtx, job, run, project, true, () => [])
    assertProveHint(
      approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('shared_explore')),
      'prove_only',
    )
    assert.equal(
      deniedReason(approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('isolated_prove'))),
      'approved',
    )
    assert.equal(
      recorded.length,
      1,
      'only the approved isolated prove hop is audited as a local-lab approval',
    )
  })

  it('(a) the audit of a local-lab approval names what the worker works on', t => {
    allowLocalLab(t)
    const rationaleOf = (phase: WorkerPhase, stepId: string | null) => {
      const run = { id: 'run-exec', capabilityTier: 3, scopeRevision: 1 }
      const rationales: string[] = []
      const storage = {
        run: () => run,
        recordAutoApprovalDecision: (_run: unknown, _worker: unknown, d: { rationale: string }) =>
          rationales.push(d.rationale),
      }
      const approve = grantStateChangeApprover(
        { storage } as unknown as ExecutionContext,
        { assignment: { id: 'asg-exec', phase, stepId } } as unknown as Parameters<
          typeof grantStateChangeApprover
        >[1],
        run as unknown as Run,
        { environment: 'local-lab' } as unknown as Parameters<typeof grantStateChangeApprover>[3],
        true,
        () => [],
      )
      approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('isolated_prove'))
      return rationales
    }
    const during = (what: string) => [`Local-lab Tier-3 state change during ${what}`]
    assert.deepEqual(rationaleOf('investigation', 'step-1'), during('step "step-1"'))
    assert.deepEqual(rationaleOf('investigation', null), during('step "step"'))
    for (const phase of ['retest', 'patch_trial'] as const)
      assert.deepEqual(rationaleOf(phase, 'f-1'), during('the fix check of finding "f-1"'))
  })

  it('(b) an isolated prove round DELETE is admitted cleanly', t => {
    allowLocalLab(t)
    const { grant, approve } = v9Grant('local-lab', LAB_ORIGIN)
    assert.deepEqual(approve(LAB_ORIGIN, 'DELETE', '/api/entries/7', ctx('isolated_prove')), {
      kind: 'approved',
    })
    const decision = new RequestAdmissionEngine().admit(
      {
        origin: LAB_ORIGIN,
        method: 'DELETE',
        pathAndQuery: '/api/entries/7',
        hopCustody: 'isolated_prove',
      },
      grant,
    )
    assert.equal(decision.outcome, 'allow')
    assert.equal(decision.reasonCode, 'allowed_state_change_approved')
  })

  it('(c) a genuine non-lab Tier-3 destructive request still fails closed as tier3_approval_required', () => {
    const { grant, approve, events } = v9Grant('production', PUBLIC_ORIGIN)
    const verdict = approve(PUBLIC_ORIGIN, 'DELETE', '/api/entries/7', ctx('shared_explore'))
    assert.equal(deniedReason(verdict), 'tier3_approval_required')
    assert.deepEqual(events, [])

    const engine = new RequestAdmissionEngine()
    const decision = engine.admit(
      { origin: PUBLIC_ORIGIN, method: 'DELETE', pathAndQuery: '/api/entries/7' },
      grant,
    )
    assert.equal(decision.outcome, 'require_approval')
    assert.equal(decision.reasonCode, 'approval_required')
    assert.equal(decision.matchedRule, 'tier3_approval_required')
    assert.match(decision.reason, /Tier 3 operator approval required for DELETE/)
    assert.doesNotMatch(decision.reason, /kovo\.fork/)

    const redirect = engine.admit(
      {
        origin: PUBLIC_ORIGIN,
        method: 'DELETE',
        pathAndQuery: '/api/entries/8',
        redirectHop: true,
      },
      grant,
    )
    assert.equal(redirect.outcome, 'require_approval')
    assert.equal(redirect.matchedRule, 'tier3_redirect_approval_required')
  })

  it('(c) a grant without an approver fails closed off-lab with the Tier-3 prompt', () => {
    const grant: Grant = {
      tier: 3,
      allowLocalLab: false,
      canRead: o => o === PUBLIC_ORIGIN,
      audit: () => {},
    }
    const decision = new RequestAdmissionEngine().admit(
      { origin: PUBLIC_ORIGIN, method: 'DELETE', pathAndQuery: '/api/entries/7' },
      grant,
    )
    assert.equal(decision.outcome, 'require_approval')
    assert.equal(decision.matchedRule, 'tier3_approval_required')
  })
})
