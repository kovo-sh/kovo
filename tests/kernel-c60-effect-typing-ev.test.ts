// @kernel @fixes C60-1FILE-EFFECT-TYPING
/**
 * C60-1FILE-EFFECT-TYPING (R3-05): `classifyTerminalEffect` reads the caller's request (the echo-subtraction
 * falsifier) only through a one-exchange sealed EvidenceView. Pins:
 *   - raw `requestBody` wire text and the pre-parsed `requestJson` record echo identically (clean twins: ack);
 *   - raw text wins over the record, so a body that repeats a JSON key (top-level or nested) never echoes, even when
 *     the folded record beside it would (pre-migration the last-wins fold suppressed the leaf as an ack);
 *   - lossy (cyclic record), malformed, empty and absent bodies echo nothing; form-encoded bodies still echo.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  classifyTerminalEffect,
  type EffectClassification,
  type EffectClassificationInput,
} from '../src/server/kernel/oracles/effect-typing.ts'

const CALLER = {
  callerActorId: 'u-self',
  callerEmail: 'caller@org-a.example',
  callerTenantId: 'org-a',
}
const SENT = { amount: '4200', currency: 'usd' }
const patch = (req: Partial<EffectClassificationInput>): EffectClassification =>
  classifyTerminalEffect({
    json: { id: 'pay-1', ...SENT },
    status: 200,
    method: 'PATCH',
    route: '/api/v1/payouts/pay-1',
    ...CALLER,
    ...req,
  })

function assertAck(res: EffectClassification, label: string): void {
  assert.equal(res.kind, 'self_scoped_ack', `${label}: ${res.reason}`)
  assert.equal(res.isProtectedEffect, false, label)
  assert.equal(res.signals.protectedPayloadCount, 0, label)
}
function assertUnsuppressed(res: EffectClassification, label: string): void {
  assert.equal(res.kind, 'protected_data_exfiltration', `${label}: ${res.reason}`)
  assert.equal(res.isProtectedEffect, true, label)
  assert.ok(res.signals.protectedPayloadCount > 0, `${label}: sensitive leaf counted`)
}

test('C60-ET-1: raw wire text and the pre-parsed record echo identically (clean twins)', () => {
  assertUnsuppressed(patch({}), 'no request: nothing to subtract')
  assertAck(patch({ requestJson: SENT }), 'pre-parsed record')
  assertAck(patch({ requestBody: JSON.stringify(SENT) }), 'raw wire JSON')
  assertAck(
    patch({ requestBody: JSON.stringify(SENT), requestJson: SENT }),
    'raw text + matching record',
  )
  assertAck(patch({ requestBody: 'amount=4200&currency=usd' }), 'form-encoded body')
})

test('C60-ET-2: a repeated JSON key never counts as an echo, even beside a folded record', () => {
  const dup = '{"amount":"1","amount":"4200","currency":"usd"}'
  assertUnsuppressed(patch({ requestBody: dup }), 'top-level repeated key')
  assertUnsuppressed(
    patch({ requestBody: dup, requestJson: SENT }),
    'raw text wins over the folded record',
  )
  const nested = classifyTerminalEffect({
    json: { id: 'pay-1', payout: SENT },
    status: 200,
    method: 'PATCH',
    route: '/api/v1/payouts/pay-1',
    requestBody: '{"payout":{"amount":"9","amount":"4200","currency":"usd"}}',
    ...CALLER,
  })
  assertUnsuppressed(nested, 'nested repeated key')
  const clean = classifyTerminalEffect({
    json: { id: 'pay-1', payout: SENT },
    status: 200,
    method: 'PATCH',
    route: '/api/v1/payouts/pay-1',
    requestBody: JSON.stringify({ payout: SENT }),
    ...CALLER,
  })
  assertAck(clean, 'nested clean twin')
})

test('C60-ET-3: lossy, malformed, empty and null bodies echo nothing (never suppress)', () => {
  const cyclic: Record<string, unknown> = { ...SENT }
  cyclic.self = cyclic
  assertUnsuppressed(patch({ requestJson: cyclic }), 'cyclic record has no wire text')
  assertUnsuppressed(patch({ requestBody: '{"amount":"4200","currency":"usd"' }), 'truncated JSON')
  assertUnsuppressed(patch({ requestBody: '' }), 'empty body')
  assertUnsuppressed(patch({ requestBody: null }), 'null body')
  assertUnsuppressed(patch({ requestBody: null, requestJson: null }), 'null body and record')
})
