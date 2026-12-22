/**
 * Rung-1 (<5s) pins for the factual RBAC hints (the white-box premise-gap bridge was retired in C46: the prove host's
 * RBAC settlement auto-resolves a verified route guard itself, pinned in `c46-prove-ergonomics.test.ts`):
 *   - `missingPremiseHint` prints raw facts only (`veto=`, `probe=<METHOD> <template> status=<n> typedDenial=`,
 *     `denialWitnessCount=`, `unresolved=`); two `role: 'probe'` steps fail fast with `ambiguous_probe_tag`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ambiguousProbeTagOf } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectSettlementProbe } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

describe('missing_role_restriction_premise hint facts', () => {
  const reason = 'no role premise'
  it('prints probe=<METHOD> <template> status=403 as raw facts', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'patch', template: '/api/teams/{id}', status: 403 },
      0,
      null,
      { kind: 'not_probed' },
    )
    assert.match(
      hint,
      /veto=missing_role_restriction_premise probe=PATCH \/api\/teams\/\{id\} status=403 typedDenial=false denialWitnessCount=0/,
    )
    assert.doesNotMatch(hint, /stop retrying|pursue|cannot confirm/)
  })

  it('a 2xx probe prints raw facts only (no recipe prose)', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'DELETE', template: '/api/teams/{id}', status: 204 },
      1,
      'read_premise_no_same_handler_denial',
      { kind: 'not_probed' },
    )
    assert.equal(
      hint,
      `${reason} veto=missing_role_restriction_premise probe=DELETE /api/teams/{id} status=204 typedDenial=false ` +
        'denialWitnessCount=1 unresolved=read_premise_no_same_handler_denial',
    )
  })

  it('two role: probe steps fail fast with ambiguous_probe_tag naming both step indices', () => {
    const ex = (exchangeId: string, roleTag?: string) =>
      ({
        exchangeId,
        actorPersona: 'org_a_member',
        actorTenant: 'org-a',
        credentialFingerprint: 'fp',
        ...(roleTag ? { roleTag } : {}),
      }) as unknown as RecordedProveExchange
    const exchanges = [ex('a'), ex('b', 'probe'), ex('c'), ex('d', 'probe')]
    const selected = selectSettlementProbe(exchanges, () => true)
    assert.deepEqual(selected, { kind: 'ambiguous_probe_tag', steps: [2, 4] })
    assert.equal(ambiguousProbeTagOf([ex('a'), ex('b', 'probe')]), null)
  })
})
