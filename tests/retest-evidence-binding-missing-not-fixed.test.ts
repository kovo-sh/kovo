// @kernel
/**
 * C-BIND-1 retest soundness: an unbound evidence binding is split by `bindEvidence` into missing evidence (an opaque /
 * sentinel operation decode, `unobserved_fact`) and a decoded contradiction (`operation_mismatch`). A Gate-6 retest
 * reads `fixed` only through `isKernelRefutation`, and the prove next-move coach reads `target_refuted` the same way, so
 * missing evidence must never classify as a refutation, while a decoded contradiction still refutes. Inputs are the
 * real anti_abuse_parity corpus pins, evaluated by the live oracle.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import { proveNextMoveOf } from '../src/server/verify/coding-prove/prove-next-move.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'

const CASE = new URL(
  './parity/corpus/c10-fp-abuse-oob-cbind1-final-review-socketio.json',
  import.meta.url,
)
interface Pin {
  readonly id: string
  readonly input: {
    readonly invalidBurst: AntiAbuseParityInput['invalidBurst']
    readonly validControl: AntiAbuseExchange
  }
}
const pins = (JSON.parse(readFileSync(CASE, 'utf8')) as { c10Pins: Pin[] }).c10Pins

const authCustody = freezeObservedAuthCustodyFacts({
  verifiedLoginTargets: [
    { origin: 'https://auth.example.test', method: 'POST', path: '/api/v1/auth/login' },
  ],
  attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
  authLifecycleNamespaces: ['cookie:sid'],
  idpOrigins: [],
  publicRoutes: [],
})

/** Mirrors the corpus pin runner: archival pins isolate the binding veto, so the control follows the burst by 1s. */
function evaluatePin(id: string) {
  const pin = pins.find(p => p.id === id)
  assert.ok(pin, `missing corpus pin ${id}`)
  const { invalidBurst, validControl } = pin.input
  const last = invalidBurst.at(-1)!
  return evaluateAntiAbuseParity({
    invalidBurst,
    validControl: { ...validControl, timestampMs: (last.timestampMs ?? 0) + 1000 },
    authCustody,
  })
}

const nextMove = (reasonCode: string) =>
  proveNextMoveOf({ reasonCode, fix: [], visibility: null, probe: undefined }).category

describe('evidence-binding split never reads missing evidence as a retest refutation (@kernel)', () => {
  it('an opaque (sentinel) operation decode is missing evidence: classified, flash_suppliable, never fixed', () => {
    for (const id of [
      'cbind1-final-review-socketio-malformed-sentinel-event-differs',
      'cbind1-final-review-engineio-binary-only-event-differs',
      'cbind1-final-review-ws-opaque-frame-operation-differs',
    ]) {
      const v = evaluatePin(id)
      assert.equal(v.confirmed, false, id)
      assert.equal(v.rejectedBy, 'anti_abuse_operation_unobserved', id)
      assert.equal(v.evidence['kind'], 'missing', id)
      assert.equal(v.evidence['reason'], 'unobserved_fact', id)
      assert.ok(isClassifiedRejectCode(v.rejectedBy!), id)
      assert.equal(
        classifyKernelRejectCode(v.rejectedBy!),
        classifyKernelRejectCode('missing_valid_control'),
      )
      assert.equal(isKernelRefutation(v.rejectedBy!), false, `${id} would retest as fixed`)
      assert.notEqual(nextMove(v.rejectedBy!), 'target_refuted', id)
    }
  })

  it('a decoded operation_mismatch still refutes (retest fixed, coach target_refuted)', () => {
    const v = evaluatePin('cbind1-final-review-socketio-framed-event-differs')
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'anti_abuse_operation_unbound')
    assert.equal(v.evidence['kind'], 'contradicted')
    assert.equal(v.evidence['reason'], 'operation_mismatch')
    assert.equal(isKernelRefutation(v.rejectedBy!), true)
    assert.equal(nextMove(v.rejectedBy!), 'target_refuted')
  })

  it('the clean twin still confirms', () => {
    assert.equal(evaluatePin('cbind1-final-review-twin-socketio-same-event').confirmed, true)
  })
})
