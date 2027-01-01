/**
 * Independent R3-05 kernel review pins for `exported-artifact-read-effect.ts` (`authenticated_shared` scope):
 *  - an `authenticated_shared` round never confirms, even when forged refusal keys are attached to the scope;
 *  - a same-tenant, session-unattested, pre-plant, truncated, or canary-free `outsiderSourceServed` read fails closed
 *    before reaching `authenticated_shared_scope`;
 *  - pairing `authenticated_shared` with `auth_gated_resource_id` rejects `auth_gated_target_not_outsider`;
 *  - a confirming `cross_tenant_refused` round beside ordinary noisy traffic (`204` write, prior `400` retry,
 *    `charset=utf-8`, RFC 3339 timestamps, bare `%`, small integer id, Mongo `_id`) still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { ExportedArtifactCausalRequest } from '../src/server/kernel/causal/adapters/exported-artifact-causal-adapter.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'

interface ArtifactPin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly expected: { readonly confirmed: boolean; readonly reason: string }
  readonly request: ExportedArtifactCausalRequest
}

const readPins = (file: string): readonly ArtifactPin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${file}`, import.meta.url), 'utf8')) as {
      readonly exportedArtifactPins: readonly ArtifactPin[]
    }
  ).exportedArtifactPins

const FP_PIN = readPins('r305-a2102-s2g-authenticated-shared-scope-bypass-fp.json')[0]!
const TP_PIN = readPins('r305-a2102-s2g-authenticated-shared-scope-bypass-tp.json')[0]!

function reasonOf(request: ExportedArtifactCausalRequest): string {
  const r = settleCausalProofRequest(request)
  if (r.ok) return r.confirmed ? 'confirmed' : 'unconfirmed'
  return 'cause' in r.unsat ? r.unsat.code : String(r.unsat.reason)
}

describe('R3-05 exported-artifact-read authenticated_shared boundary (@kernel)', () => {
  it('FP pin with forged refusal keys on authenticated_shared rejects authenticated_shared_scope', () => {
    const r = settleCausalProofRequest(FP_PIN.request)
    assert.equal(r.ok, false)
    assert.equal(r.confirmed, false)
    assert.equal(reasonOf(FP_PIN.request), FP_PIN.expected.reason)
  })

  it('TP pin beside ordinary noisy traffic confirms on cross_tenant_refused', () => {
    const r = settleCausalProofRequest(TP_PIN.request)
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.equal(r.confirmed, true)
    assert.equal(reasonOf(TP_PIN.request), TP_PIN.expected.reason)
  })

  type Row = ExportedArtifactCausalRequest['ledger'][number]
  const withOutSource = (edit: Partial<Row>): string => {
    const ledger = FP_PIN.request.ledger
      .map(r => (r.exchangeId === 'outSource' ? { ...r, ...edit } : r))
      .sort((a, b) => a.seq - b.seq)
    return reasonOf({ ...FP_PIN.request, ledger })
  }

  it('same-tenant, unattested-session, pre-plant, truncated, and outsider-target variants fail closed', () => {
    assert.equal(withOutSource({ tenant: 'tenant-a' }), 'outsider_not_refused')
    assert.equal(withOutSource({ sessionDoubt: true }), 'outsider_not_refused')
    assert.equal(withOutSource({ evidenceInvalid: 'stale_generation' }), 'outsider_not_refused')
    assert.equal(
      withOutSource({ seq: 0, sentOrder: 50, doneOrder: 55, startedAtMs: 50, endedAtMs: 55 }),
      'outsider_source_before_plant',
    )
    assert.equal(
      withOutSource({
        responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
      }),
      'outsider_source_not_whole',
    )
    assert.equal(
      reasonOf({ ...FP_PIN.request, target: { kind: 'auth_gated_resource_id' } }),
      'auth_gated_target_not_outsider',
    )
  })
})
