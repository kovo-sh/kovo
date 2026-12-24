/**
 * recall-e69ee7f335 (QA bug-hunt da924206b): accessReadImpactError's c60-f7910c6032 early `unread` return vetoed a
 * whole, lossless NDJSON variant (`isWholeJsonFrameSequence`) as if it were a cut or a repeated-key body. A whole frame
 * sequence is now read as the array of its sealed frame documents, so the record binding, own-tenant and masked vetoes
 * read decoded frames; a cut, a repeated key, a broker cut mark and a refused `[`-leading text still fail closed.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { accessReadImpactError } from '../src/server/kernel/oracles/family-4.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'

const SIG = 'host-sig-recall-e69ee7f335-ndjson-read'
const T0 = 1_766_000_000_000
const rec = (id: string, ts: number, body: string, responseHeaders?: Record<string, string>) => ({
  id,
  hostSignature: SIG,
  timestampMs: ts,
  status: 200,
  method: 'GET',
  route: '/api/projects/export',
  body,
  ...(responseHeaders ? { responseHeaders } : {}),
})
const input = (
  body: string,
  extra: Record<string, unknown> = {},
  headers?: Record<string, string>,
) => ({
  control: rec('ctl', T0, '{"error":"forbidden"}'),
  variant: rec('var', T0 + 10, body, headers),
  protectedRecordId: 'p_a1',
  protectedRecordReturned: true,
  ownTenants: ['tenant-b'],
  ...extra,
})
const frames = (...docs: string[]): string => `${docs.join('\n')}\n`
const VICTIM = '{"id":"p_a1","tenant_id":"tenant-a","name":"Roadmap","budget":42000}'
const SIBLING = '{"id":"p_a2","tenant_id":"tenant-a","name":"Hiring","budget":9000}'
const NDJSON_TP = frames(VICTIM, SIBLING)

describe('recall-e69ee7f335: a whole NDJSON variant proves the protected record, cut twins stay unread', () => {
  test('TP: a whole lossless NDJSON variant carrying the protected record confirms', () => {
    assert.equal(accessReadImpactError(input(NDJSON_TP)), null)
    assert.equal(accessReadImpactError(input(NDJSON_TP, { protectedDataObserved: true })), null)
    assert.equal(accessReadImpactError(input(NDJSON_TP, { protectedRecordId: undefined })), null)
  })

  test('clean twin: an NDJSON stream of own-tenant frames only stays own_tenant_only_response', () => {
    const own = frames(
      '{"id":"p_a1","tenant_id":"tenant-b","name":"Mine","budget":1}',
      '{"id":"p_b2","tenant_id":"tenant-b","name":"Also mine","budget":2}',
    )
    assert.equal(accessReadImpactError(input(own)), 'own_tenant_only_response')
    assert.equal(
      accessReadImpactError(input(own, { protectedDataObserved: true })),
      'own_tenant_only_response',
    )
  })

  test('clean twin: an NDJSON stream that never carries the protected record binds none', () => {
    assert.equal(
      accessReadImpactError(
        input(frames(SIBLING, '{"id":"p_a3","tenant_id":"tenant-a","name":"Ops"}')),
      ),
      'protected_data_not_returned_or_mutated',
    )
  })

  test('clean twin: a masked NDJSON record stays masked_read_without_protected_data', () => {
    const masked = frames(
      '{"id":"p_a1","tenant_id":"tenant-a","name":"[redacted]","budget":"****"}',
      '{"id":"p_a2","tenant_id":"tenant-a","name":"[redacted]"}',
    )
    assert.equal(accessReadImpactError(input(masked)), 'masked_read_without_protected_data')
  })

  test('clean twins: a repeated-key frame, a cut last frame, a broker cut and `[`-leading text stay unread', () => {
    const repeated = frames(
      '{"id":"p_a1","tenant_id":"tenant-a","name":"Roadmap","name":null}',
      SIBLING,
    )
    const cut = `${VICTIM}\n{"id":"p_a2","tenant_id":"tenant-a","na`
    for (const body of [repeated, cut, '[INFO] p_a1 tenant-a Roadmap budget 42000']) {
      for (const extra of [{}, { protectedDataObserved: true }]) {
        assert.equal(
          accessReadImpactError(input(body, extra)),
          'protected_data_not_returned_or_mutated',
          body,
        )
      }
    }
    assert.equal(
      accessReadImpactError(input(NDJSON_TP, {}, { [BROKER_CUT_MARK_HEADER]: 'declared_length' })),
      'protected_data_not_returned_or_mutated',
    )
  })
})
