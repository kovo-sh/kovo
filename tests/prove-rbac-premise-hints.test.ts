/**
 * Rung-1 (<5s) pins for the factual RBAC hints: `rbacRejectHintHead` prints raw facts only (a served probe's open policy,
 * or `probe_<outcome>` leading for a probe the target refused), and two `role: 'probe'` steps fail fast with
 * `ambiguous_probe_tag`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ambiguousProbeTagOf } from '../src/server/verify/coding-prove/prove-probe-tag.ts'
import {
  probeServedFactOf,
  rbacRejectHintHead,
} from '../src/server/verify/coding-prove/prove-rbac-hints.ts'
import type { RolePremiseGapFacts } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { selectSettlementProbe } from '../src/server/verify/coding-prove/support/settlement-probe.ts'

describe('RBAC reject hint facts', () => {
  const recorded = (method: string, status: number, body: string) =>
    ({
      exchangeId: 'p',
      seq: 1,
      origin: 'http://127.0.0.1:9',
      method,
      path: '/api/teams/7',
      pathAndQuery: '/api/teams/7',
      query: {},
      requestHeaders: {},
      status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: body,
      responseJson: body === '' ? undefined : JSON.parse(body),
      actorPersona: 'member',
      actorTenant: 'org-a',
      actorRole: null,
      credentialFingerprint: 'fp',
      usedHandles: [],
    }) as unknown as RecordedProveExchange
  const gap = (denialWitnessCount: number): RolePremiseGapFacts => ({
    kind: 'role_premise_gap',
    probeMethod: 'DELETE',
    probeIsReadOperation: false,
    probePath: '/api/teams/{id}',
    probePersona: 'member',
    probeServed: true,
    denialWitnessCount,
    writeDenialWitnesses: 0,
    writeDenialRoutes: [],
    peerPivot: null,
    crossTenantPivot: null,
    wireEffectSealed: false,
  })
  const headOf = (probe: RecordedProveExchange, g: RolePremiseGapFacts | null) =>
    rbacRejectHintHead('why', g, probe, '/api/teams/{id}', probeServedFactOf(probe, []))

  it('a refused probe leads with its own outcome', () => {
    const head = headOf(recorded('patch', 403, '{"error":"forbidden"}'), gap(0))
    assert.match(
      head,
      /^probe_denied: probe_outcome=denied probe=PATCH \/api\/teams\/\{id\} status=403 typedDenial=false; why$/,
    )
  })

  it('a served probe prints raw facts only (no recipe prose)', () => {
    assert.equal(
      headOf(recorded('DELETE', 204, ''), gap(1)),
      'why: probe=DELETE /api/teams/{id} status=204 typedDenial=false denialWitnessCount=1',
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
