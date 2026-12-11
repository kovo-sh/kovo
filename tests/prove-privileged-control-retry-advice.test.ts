/**
 * Rung-1 (<5s, `$0`, no network) pin: the script-authored intra-tenant RBAC privileged-control defects
 * (`privileged_control_not_before_readback`, `invalid_privileged_control`) are refused identically on every unchanged
 * re-run, so the prove next move must never coach "re-run the same script unchanged" (22 identical retries burned a
 * live run). Both stay hard drops (never a lead, never a refutation that reads a retest as `fixed`) and both surface the
 * concrete role order the kernel requires: privilegedControl -> beforeRead -> probe -> afterRead.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ROUTE_ORACLE_SPECS } from '../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isHardDropRejectClass,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const ORDER = 'privilegedControl -> beforeRead -> probe -> afterRead'
const CODES = ['privileged_control_not_before_readback', 'invalid_privileged_control'] as const

const nextMove = (reasonCode: string, probeStatus = 200) =>
  proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: { status: probeStatus } })

describe('privileged-control retry advice', () => {
  for (const code of CODES) {
    it(`${code}: hard drop, never a refutation, never host-resuppliable`, () => {
      assert.ok(isClassifiedRejectCode(code))
      const cls = classifyKernelRejectCode(code)
      assert.notEqual(cls, 'flash_suppliable')
      assert.ok(isHardDropRejectClass(cls), cls)
      assert.equal(isKernelRefutation(code), false)
    })

    it(`${code}: coaches the concrete role order, never an unchanged re-run`, () => {
      const m = nextMove(code)
      assert.notEqual(m.category, 'retry_unchanged')
      assert.doesNotMatch(m.line, /re-run the same script unchanged/)
      assert.doesNotMatch(m.line, /host-resuppliable/)
      assert.ok(m.line.startsWith(`evidence_gap: ${code}: `), m.line)
      assert.ok(m.line.includes(ORDER), m.line)
    })

    it(`${code}: a denied probe still pivots`, () => {
      assert.equal(nextMove(code, 403).category, 'target_enforced_pivot')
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
