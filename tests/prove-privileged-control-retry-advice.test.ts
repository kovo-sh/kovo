/**
 * Rung-1 (<5s, `$0`, no network) pin: the script-authored intra-tenant RBAC privileged-control defects
 * (`privileged_control_not_before_readback`, `invalid_privileged_control`) are refused identically on every unchanged
 * re-run, so neither is host-resuppliable. Both stay hard drops (never a lead, never a refutation that reads a retest
 * as `fixed`), and the RBAC oracle spec documents the role order the kernel requires:
 * privilegedControl -> beforeRead -> probe -> afterRead.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const ORDER = 'privilegedControl -> beforeRead -> probe -> afterRead'
const CODES = ['privileged_control_not_before_readback', 'invalid_privileged_control'] as const

describe('privileged-control retry advice', () => {
  for (const code of CODES) {
    it(`${code}: hard drop, never a refutation, never host-resuppliable`, () => {
      assert.ok(isClassifiedRejectCode(code))
      const cls = classifyKernelRejectCode(code)
      assert.notEqual(cls, 'flash_suppliable')
      assert.ok(isHardDropRejectClass(cls), cls)
      assert.equal(isKernelRefutation(code), false)
    })
  }

  it('the host-supplied missing control keeps its retry class', () => {
    assert.equal(classifyKernelRejectCode('missing_privileged_control'), 'flash_suppliable')
  })

  it('the RBAC oracle spec documents the same role order', () => {
    const rbac = ROUTE_ORACLE_SPECS.find(r => r.canonicalName === 'intra_tenant_rbac')
    assert.ok(rbac?.note?.includes(ORDER), rbac?.note ?? 'missing note')
  })
})
