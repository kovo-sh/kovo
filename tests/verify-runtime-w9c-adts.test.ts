/**
 * Wave-9c ADT leaves: lifecycle `SettlementResult` is an exclusive committed / known-race / reported-failure union, the
 * worker session decodes its NDJSON reply lines into a tagged `SessionReply` (no `ok?` / `error?` cast), and the
 * boolean-carrier, byte-parity and custody-target header fields read the shared `HeaderBag` plane. The scanner pin keeps
 * all five burned symbols from regressing to a primitive shape.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { scanSource } from '../scripts/check-adt-primitive-debt.mts'
import {
  settleOrReport,
  settleOrReportAsync,
  type SettlementResult,
} from '../src/server/run-disposers.ts'
import {
  verifyByteEnvelopeArmParity,
  type ByteParityRequest,
} from '../src/server/verify/coding-prove/prove-byte-parity.ts'

test('SettlementResult: committed, known-race and reported-failure variants stay exclusive', async () => {
  const reported: string[] = []
  const report = (_runId: string, kind: string): void => void reported.push(kind)

  const committed = settleOrReport('run-w9c', 'test.commit', () => 7, report)
  assert.ok(committed.ok)
  assert.equal(committed.value, 7)
  assert.equal(committed.race, undefined)
  assert.equal(committed.error, undefined)

  const race = settleOrReport(
    'run-w9c',
    'test.race',
    () => {
      throw new Error('Run not found.')
    },
    report,
  )
  assert.equal(race.ok, false)
  assert.equal(race.race, 'run_not_found')
  assert.equal(typeof race.error, 'string')
  assert.equal('value' in race, false)
  assert.deepEqual(reported, [], 'a classified race is never reported')

  const failed = await settleOrReportAsync(
    'run-w9c',
    'test.fail',
    async () => {
      throw new Error('SQLITE_BUSY: database is locked')
    },
    report,
  )
  assert.equal(failed.ok, false)
  assert.equal(failed.race, undefined)
  assert.match(failed.error ?? '', /SQLITE_BUSY/)
  assert.deepEqual(reported, ['lifecycle.settlement_failed'])

  // Compile-time exclusivity: a failure cannot carry a value, nor a commit an error.
  // @ts-expect-error -- `value` is `never` on a failed settlement
  const badFailure: SettlementResult<number> = { ok: false, error: 'x', value: 1 }
  // @ts-expect-error -- `error` is `never` on a committed settlement
  const badCommit: SettlementResult<number> = { ok: true, value: 1, error: 'x' }
  void badFailure
  void badCommit
})

test('byte parity reads the HeaderBag plane case-insensitively and still fails closed on a header value drift', () => {
  const actor = { actorPersona: 'alice', credentialFingerprint: 'fp-alice' }
  const req = (headers: ByteParityRequest['headers'], body: string): ByteParityRequest => ({
    ...actor,
    method: 'POST',
    url: '/api/search',
    headers,
    body,
  })
  const [hA, hEq, hNeq] = ['1', '2', '3'].map(d => `__KOVO_MINT_${d.repeat(16)}__`) as [
    string,
    string,
    string,
  ]
  const handleSpans = {
    trueHandles: [
      { slot: 'ops.a', handle: hA },
      { slot: 'ops.bEqual', handle: hEq },
    ],
    falseHandles: [
      { slot: 'ops.a', handle: hA },
      { slot: 'ops.bUnequal', handle: hNeq },
    ],
  }
  const same = verifyByteEnvelopeArmParity({
    baselineReq: req({ 'x-tenant': 't1' }, '{"q":"x"}'),
    trueReq: req({ 'X-Tenant': 't1' }, `{"q":"x ${hA} ${hEq}"}`),
    falseReq: req({ 'X-TENANT': 't1' }, `{"q":"x ${hA} ${hNeq}"}`),
    handleSpans,
  })
  assert.deepEqual(same, { ok: true })

  const drift = verifyByteEnvelopeArmParity({
    baselineReq: req({ 'x-tenant': 't1' }, '{"q":"x"}'),
    trueReq: req({ 'x-tenant': 't1' }, `{"q":"x ${hA} ${hEq}"}`),
    falseReq: req({ 'x-tenant': 't2' }, `{"q":"x ${hA} ${hNeq}"}`),
    handleSpans,
  })
  assert.equal(drift.ok === false && drift.reasonCode, 'arm_envelope_mismatch')
})

test('scanner pin: burned wave-9c verify / runtime / root leaves stay ADT-typed', () => {
  const CP = 'src/server/verify/coding-prove'
  const burned: Record<string, readonly string[]> = {
    'src/server/run-disposers.ts': ['SettlementResult.ok'],
    'src/server/runtime/sandbox/worker-backend-session.ts': ['SessionMessage.ok'],
    [`${CP}/boolean-carrier-guard.ts`]: ['BooleanCarrierExchange.rawRequestHeaders'],
    [`${CP}/prove-byte-parity.ts`]: ['ByteParityRequest.headers'],
    [`${CP}/prove-exchange-custody.ts`]: ['ProveExchangeCustodyTarget.requestHeaders'],
  }
  for (const [rel, symbols] of Object.entries(burned)) {
    const hits = scanSource(rel, readFileSync(rel, 'utf8'))
    for (const symbol of symbols)
      assert.ok(
        !hits.some(h => h.symbol === symbol),
        `${rel}: ${symbol} regressed to a primitive shape`,
      )
    assert.deepEqual(hits, [], `${rel}: no primitive-debt hits remain`)
  }
})
