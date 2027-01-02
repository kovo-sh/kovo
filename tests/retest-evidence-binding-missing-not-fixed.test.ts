// @kernel
/**
 * C-BIND-1 retest soundness: an unbound evidence binding is split into missing evidence (an opaque / sentinel operation
 * decode) and a decoded contradiction. A Gate-6 retest reads `fixed` only through `isKernelRefutation`, so the code of
 * missing evidence must never classify as a refutation, while that of a decoded contradiction still refutes. The codes are
 * the ones the real `anti_abuse_parity` corpus pins recorded; their rounds are unconfirmable today.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import type { AntiAbuseParityInput } from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

const CASE = new URL(
  './parity/corpus/c10-fp-abuse-oob-cbind1-final-review-socketio.json',
  import.meta.url,
)
interface Pin {
  readonly id: string
  readonly input: Omit<AntiAbuseParityInput, 'authCustody'>
  readonly expected: { readonly confirmed: boolean; readonly rejectedBy: string | null }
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

/** The reject code the pin recorded; its round is unconfirmable today. */
function recordedCodeOf(id: string): string {
  const pin = pins.find(p => p.id === id)
  assert.ok(pin, `missing corpus pin ${id}`)
  assert.equal(pin.expected.confirmed, false, id)
  assertAntiAbuseUnconfirmable({ ...pin.input, authCustody }, id)
  return String(pin.expected.rejectedBy)
}

describe('evidence-binding split never reads missing evidence as a retest refutation (@kernel)', () => {
  it('an opaque (sentinel) operation decode is missing evidence: classified, flash_suppliable, never fixed', () => {
    for (const id of [
      'cbind1-final-review-socketio-malformed-sentinel-event-differs',
      'cbind1-final-review-engineio-binary-only-event-differs',
      'cbind1-final-review-ws-opaque-frame-operation-differs',
    ]) {
      const code = recordedCodeOf(id)
      assert.equal(code, 'anti_abuse_operation_unobserved', id)
      assert.ok(isClassifiedRejectCode(code), id)
      assert.equal(
        classifyKernelRejectCode(code),
        classifyKernelRejectCode('missing_valid_control'),
      )
      assert.equal(isKernelRefutation(code), false, `${id} would retest as fixed`)
    }
  })

  it('a decoded operation_mismatch still refutes (retest fixed)', () => {
    const code = recordedCodeOf('cbind1-final-review-socketio-framed-event-differs')
    assert.equal(code, 'anti_abuse_operation_unbound')
    assert.equal(isKernelRefutation(code), true)
  })

  it('the clean twin that used to confirm is unconfirmable', () => {
    assert.equal(recordedCodeOf('cbind1-final-review-twin-socketio-same-event'), 'null')
  })
})
