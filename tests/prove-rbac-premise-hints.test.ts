/**
 * Rung-1 (<5s) pins for the factual RBAC hints (the white-box premise-gap bridge was retired in C46: the prove host's
 * RBAC settlement auto-resolves a verified route guard itself, pinned in `c46-prove-ergonomics.test.ts`):
 *   - `missingPremiseHint` prints `probe=<METHOD> <template> status=<n>`, `probe_denied_by_target` on 401/403/404, and
 *     an untagged session-liveness step; two `role: 'probe'` steps fail fast with `ambiguous_probe_tag`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ambiguousProbeTagOf } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import { missingPremiseHint } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectSettlementProbe } from '../src/server/verify/coding-prove/prove-tenant-choreography.ts'

describe('missing_role_restriction_premise hint facts', () => {
  const reason = 'no role premise'
  it('prints probe=<METHOD> <template> status=403 and probe_denied_by_target', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'patch', template: '/api/teams/{id}', status: 403 },
      0,
      null,
    )
    assert.match(hint, /probe=PATCH \/api\/teams\/\{id\} status=403 denialWitnessCount=0/)
    assert.match(hint, /probe_denied_by_target — access control enforced, stop retrying/)
  })

  it('a 2xx probe carries no denial note; the session-liveness GET is explicitly untagged', () => {
    const hint = missingPremiseHint(
      reason,
      { method: 'DELETE', template: '/api/teams/{id}', status: 204 },
      1,
      null,
    )
    assert.match(hint, /probe=DELETE \/api\/teams\/\{id\} status=204/)
    assert.doesNotMatch(hint, /probe_denied_by_target/)
    assert.match(hint, /UNTAGGED probe-persona 2xx GET/)
    assert.match(hint, /never role: "probe"/)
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
