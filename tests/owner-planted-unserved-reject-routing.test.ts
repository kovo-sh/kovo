/**
 * Owner-planted read whose planted content the probe does not serve (rung 1, hermetic, `$0`): the kernel code is
 * registered as `inconclusive`, so it neither refutes the claim nor admits a live lead, and the area worker brief asks for
 * planted content the kernel can tell from an ordinary word.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { WORKER_WORKFLOW_LINE } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { SDK_SURFACE_SPEC } from '../src/server/verify/coding-prove/sdk-surface-spec.ts'
import { SHARED_REJECT_CODES } from '../src/server/verify/leads/reject-codes/shared.ts'
import {
  classifyKernelRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
  readRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'

const PROVER_LINE = workerDutyLine('prover', 'mounted')

const CODE = 'owner_planted_content_not_served'

test('the unserved-content code is registered, not read through the unknown-code fallback', () => {
  assert.equal(SHARED_REJECT_CODES.kernel[CODE], 'inconclusive')
  assert.deepEqual(readRejectCode(CODE), { kind: 'registered', code: CODE, cls: 'inconclusive' })
  assert.equal(readRejectCode(`${CODE}_x`).kind, 'unregistered')
})

test('it never refutes and never admits a lead, even beside every admitting witness', () => {
  assert.equal(isKernelRefutation(CODE), false)
  const witnessed = classifyKernelRejectCode(CODE, {
    kind: 'sealed_capsule',
    oracle: 'intra_tenant_rbac',
    anonDeniedOnSameObject: true,
    bodyless204WriteNoReadback: true,
    policyPremiseVerified: true,
    anonymousWriteEffect: false,
    crossPrincipalStoredExecution: false,
  })
  for (const cls of [classifyKernelRejectCode(CODE), witnessed]) {
    assert.equal(cls, 'inconclusive')
    assert.ok(isHardDropRejectClass(cls))
  }
})

test('the area worker brief, and not the shared head, asks for a host canary in the owner create body', () => {
  const brief = PROVER_LINE
  const kind = /put a host canary \(`kovo\.mint\('(\w+)'\)`\)/.exec(brief)?.[1]
  assert.ok(kind !== undefined && Object.hasOwn(SDK_SURFACE_SPEC.mints, kind), String(kind))
  assert.match(brief, /in principal_b's create body/)
  assert.doesNotMatch(WORKER_WORKFLOW_LINE, /kovo\.mint|canary/)
})
