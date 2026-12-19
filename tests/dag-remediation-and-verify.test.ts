/**
 * Remediation -> kernel DAG (Council 15 Phase 2B), runtime half: the patch-retest workflow reaches
 * confirmation-kernel primitives only through the verify-layer `patchRetestKernel` handoff. The import-edge half
 * (type-only kernel edges, no upward exec-verify edge, leaf `core/ports/remediation-and-verify.ts`) is
 * `scripts/static-invariants/dag-remediation-and-verify.mts` (`check-repo-invariants`).
 */
import assert from 'node:assert/strict'
import test, { describe } from 'node:test'
import type { InlineVerificationVerdictPost } from '../src/server/core/ports/remediation-and-verify.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { resolvePersonaIdentity } from '../src/server/oracle-invariants.ts'
import type { ExecBoardManager } from '../src/server/orchestration/frontier/exec-board.ts'
import '../src/server/remediation/patch-workflow.ts'
import { patchWorkflowHost } from '../src/server/remediation/patch-workflow-types.ts'
import { assessRetestHealth } from '../src/server/retest-health.ts'
import { patchRetestKernel } from '../src/server/verify/replay/patch-retest-kernel.ts'

describe('remediation/verify kernel handoff', () => {
  test('the facade binds the verify-layer kernel handoff (one authoritative path)', () => {
    const port = patchWorkflowHost()
    for (const key of [
      'sha256Hex',
      'signHostRecord',
      'verifyHostRecordSignature',
      'hasVaultScrubbedToken',
      'compositeProofReceiptSchema',
      'verifyCompositeReceipt',
      'assessRetestHealth',
    ] as const)
      assert.equal(port[key], patchRetestKernel[key], key)
    assert.equal(patchRetestKernel.assessRetestHealth, assessRetestHealth)
    assert.equal(patchRetestKernel.resolvePersonaIdentity, resolvePersonaIdentity)
    assert.ok(Object.isFrozen(patchRetestKernel))
  })

  test('patch actor descriptors resolve persona identity through the kernel resolver', () => {
    const persona = {
      handle: 'acme-admin',
      roleLabel: 'admin@acme',
      tenantRef: 'acme',
      privilege: 'admin',
      authKind: 'cookie',
    }
    const grant = { personas: new Map([[persona.handle, persona]]) } as unknown as Grant
    const identity = resolvePersonaIdentity({
      roleLabel: persona.roleLabel,
      tenantRef: persona.tenantRef,
      privilege: persona.privilege,
      handle: persona.handle,
    })
    const actor = patchWorkflowHost().buildActorDescriptor(grant, persona.handle)
    assert.equal(actor.handle, persona.handle)
    assert.equal(actor.role, identity.privilege)
    assert.equal(actor.tenant, identity.tenant)
    assert.equal(actor.auth, 'cookie')
    assert.deepEqual(patchWorkflowHost().buildActorDescriptor(grant, null), {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    })
  })

  test('the board accepts the inline verdict payload structurally', () => {
    const payload: InlineVerificationVerdictPost = {
      replaySpecId: 'spec-1',
      title: 'IDOR',
      status: 'confirmed',
      attempt: 1,
    }
    const forwarded: Parameters<ExecBoardManager['postVerificationVerdict']>[1] = payload // compile-time contract
    assert.equal(forwarded.replaySpecId, 'spec-1')
  })
})
