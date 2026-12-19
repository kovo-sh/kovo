/**
 * Rung-1 (<5s, `$0`) pins for the tenancy settlement's unobserved-absence relabel (`tenancySettledResult`): a kernel
 * small-int FK reject carrying `subReason: 'small_int_fk_unproven'` (the dropped typed field) and a
 * `canary_absent_from_probe_data` over a broker-captured non-UTF-8 probe body settle as registered INCONCLUSIVE host
 * gaps (never the refuted code they ride on); every other kernel reject, and every confirmation, is relayed verbatim.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import { emptyEvidence } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import {
  classifyKernelRejectCode,
  isKernelRefutation,
} from '../src/server/verify/leads/reject-lattice.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  tenancySettledResult,
  tenancyUnobservedGapOf,
} from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'

const verdict = (over: Partial<TenancyCanaryVerdict>): TenancyCanaryVerdict => ({
  confirmed: false,
  oracleId: 'tenancy_canary',
  mode: 'secondary_fk_write',
  transport: 'unknown',
  operationKey: null,
  rejectedBy: 'baseline_id_invalid',
  reason: 'small-int FK id lacks refused unissued-id control on the probe op',
  evidence: emptyEvidence(),
  ...over,
})

const probe = (over: Partial<RecordedProveExchange> = {}): RecordedProveExchange => ({
  exchangeId: 'p',
  seq: 2,
  origin: 'http://o',
  method: 'GET',
  path: '/api/exports/7',
  pathAndQuery: '/api/exports/7',
  query: {},
  rawRequestUrl: '/api/exports/7',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'content-type': 'application/octet-stream' },
  responseBody: '��',
  responseJson: undefined,
  actorPersona: 'org_b',
  actorTenant: 'tenant-b',
  actorRole: null,
  credentialFingerprint: 'fp-org_b',
  roleTag: 'probe',
  usedHandles: [],
  ...over,
})
const BINARY = { binaryCustody: { bodyBase64: 'AAEC', truncated: false } } as const

describe('tenancyUnobservedGapOf: only an absence the kernel never observed', () => {
  it('relays the typed small_int_fk_unproven subReason, never the proven small_int_fk', () => {
    const unproven = verdict({ subReason: 'small_int_fk_unproven' })
    assert.equal(tenancyUnobservedGapOf(unproven, probe()), 'small_int_fk_unproven')
    assert.equal(tenancyUnobservedGapOf(verdict({ subReason: 'small_int_fk' }), probe()), null)
    assert.equal(tenancyUnobservedGapOf(verdict({}), probe()), null)
  })

  it('canary absence is unobservable only over a broker-captured non-UTF-8 body', () => {
    const absent = verdict({ mode: 'read', rejectedBy: 'canary_absent_from_probe_data' })
    assert.equal(tenancyUnobservedGapOf(absent, probe(BINARY)), 'canary_absence_unobservable')
    // A decoded text / JSON body the kernel searched is an OBSERVED absence: the refutation stands.
    assert.equal(tenancyUnobservedGapOf(absent, probe({ responseBody: '{"rows":[]}' })), null)
    const other = verdict({ mode: 'read', rejectedBy: 'probe_not_ok_or_empty_data' })
    assert.equal(tenancyUnobservedGapOf(other, probe(BINARY)), null)
  })

  it('a confirmed verdict is never relabelled', () => {
    const ok = verdict({ confirmed: true, rejectedBy: null, subReason: 'small_int_fk_unproven' })
    assert.equal(tenancyUnobservedGapOf(ok, probe(BINARY)), null)
  })
})

describe('tenancySettledResult: the gap code is registered inconclusive; the kernel code stays in the hint', () => {
  it('small_int_fk_unproven settles inconclusive (was the refuted baseline_id_invalid)', () => {
    const r = tenancySettledResult(verdict({ subReason: 'small_int_fk_unproven' }), probe(), [])
    assert.equal(r.confirmed, false)
    assert.equal(r.reasonCode, 'small_int_fk_unproven')
    assert.equal(r.failedStage, 'small_int_fk_unproven')
    assert.match(r.hint ?? '', /kernel baseline_id_invalid\/small_int_fk_unproven/)
    assert.equal(classifyKernelRejectCode(r.reasonCode), 'inconclusive')
    assert.equal(isKernelRefutation(r.reasonCode), false)
  })

  it('canary_absence_unobservable settles inconclusive', () => {
    const v = verdict({ mode: 'read', rejectedBy: 'canary_absent_from_probe_data' })
    const r = tenancySettledResult(v, probe(BINARY), [])
    assert.equal(r.reasonCode, 'canary_absence_unobservable')
    assert.equal(classifyKernelRejectCode(r.reasonCode), 'inconclusive')
  })

  it('every other reject keeps the kernel machine code and its refutation class (0 FP, no recall laundering)', () => {
    const r = tenancySettledResult(verdict({ subReason: 'small_int_fk' }), probe(), [])
    assert.equal(r.reasonCode, 'baseline_id_invalid')
    assert.equal(isKernelRefutation('baseline_id_invalid'), true)
    const absent = verdict({ mode: 'read', rejectedBy: 'canary_absent_from_probe_data' })
    const observed = tenancySettledResult(absent, probe({ responseBody: '{"rows":[]}' }), [])
    assert.equal(observed.reasonCode, 'canary_absent_from_probe_data')
    assert.equal(isKernelRefutation(observed.reasonCode), true)
  })
})
