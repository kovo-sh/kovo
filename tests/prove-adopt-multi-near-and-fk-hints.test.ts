/**
 * Rung-1 (<5s, `$0`, pure) pins for a prove-host attribution fix:
 *   - kernel hints naming a FactGraph key (`exchangeId#seq`, `oracleFactId`) attribute the in-round grant hop instead
 *     of "outside this round", and the typed grant citation resolves the victim-issued handle's hop.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  citedIdsOf,
  exchangeIdOfFactKey,
  runWideGrantIdsOf,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const exchange = (id: string, seq: number, persona: string): RecordedProveExchange => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: `/api/docs/${seq}`,
  pathAndQuery: `/api/docs/${seq}`,
  query: {},
  rawRequestUrl: `/api/docs/${seq}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: persona,
  actorTenant: null,
  actorRole: null,
  credentialFingerprint: `fp-${persona}`,
  roleTag: persona === 'member_a' ? 'probe' : undefined,
  usedHandles: [],
})

describe('FactGraph `#seq` keys name the in-round hop', () => {
  it('strips only a trailing numeric `#seq`', () => {
    assert.equal(exchangeIdOfFactKey('gx-3f1c#12'), 'gx-3f1c')
    assert.equal(exchangeIdOfFactKey('gx-3f1c'), 'gx-3f1c')
    assert.equal(exchangeIdOfFactKey('gx-3f1c#x1'), 'gx-3f1c#x1')
    assert.equal(exchangeIdOfFactKey('#5'), '#5')
    const runWide = { exchangeIds: ['gx-9a#4'], scope: 'run_wide', role: 'grant' } as const
    assert.deepEqual(runWideGrantIdsOf(runWide), ['gx-9a'])
    assert.deepEqual(runWideGrantIdsOf({ ...runWide, scope: 'in_window' }), [])
  })

  it('grant contamination detail attributes the victim-issued handle hop in the round', () => {
    const issuer = exchange('gx-roster-1', 2, 'owner_b')
    const probe = exchange('gx-probe-1', 3, 'member_a')
    const lines = proveRejectionDetailOf({
      result: {
        reasonCode: 'intervening_share_or_grant',
        failedStage: 'intervening_share_or_grant',
        hint: `intervening_share_or_grant: victim-issued handle ${issuer.exchangeId}#${issuer.seq}`,
        citations: { exchangeIds: [`${issuer.exchangeId}#${issuer.seq}`], role: 'grant' },
      },
      exchanges: [issuer, probe],
      guardAnchors: { kind: 'unavailable', reason: 'no_repo' },
      evidence: { kind: 'unbound', reason: 'no_fact_log' },
    })
    assert.ok(
      lines.some(l => l.startsWith('grant hop: #1 owner_b GET')),
      lines.join('\n'),
    )
    assert.ok(!lines.some(l => l.includes('outside this round')), lines.join('\n'))
  })

  it('a grant citation resolves the handle hop from any key form (FactGraph key or bare id)', () => {
    for (const key of ['gx-roster-1#2', 'gx-roster-1'])
      assert.deepEqual(citedIdsOf({ exchangeIds: [key], role: 'grant' }, 'grant'), ['gx-roster-1'])
  })
})
