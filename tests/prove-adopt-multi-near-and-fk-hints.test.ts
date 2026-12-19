/**
 * Rung-1 (<5s, `$0`, pure) pins for two prove-host selection / attribution fixes:
 *   - `adoptRecordedValue` text spans accept a `near` anchor that repeats inside ONE row (link text, `title`, hidden input)
 *     when every anchor hit names the same trimmed value; distinct values (tied at one hit, or near different hits)
 *     still fail closed;
 *   - kernel hints naming a FactGraph key (`exchangeId#seq`, `oracleFactId`) attribute the in-round grant hop instead
 *     of "outside this round", and the typed grant citation resolves the victim-issued handle's hop.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { textSpanValue } from '../src/server/verify/coding-prove/prove-adopt-text-span.ts'
import {
  citedIdsOf,
  exchangeIdOfFactKey,
  runWideGrantIdsOf,
} from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import { proveRejectionDetailOf } from '../src/server/verify/coding-prove/prove-rejection-detail.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

const miss = (what: string): Error => new Error(what)
const span = (body: string, before: string, until: string, near: string | null): string =>
  textSpanValue(body, { before, until, near }, 'gx-page', miss).value
const refusal = (body: string, before: string, until: string, near: string): string => {
  try {
    span(body, before, until, near)
  } catch (err) {
    return (err as Error).message
  }
  assert.fail('expected the read to fail closed')
}

const row = (id: number, name: string): string =>
  `<tr><td><a href="/items/${id}" title="${name}">${name}</a></td>` +
  `<td><input type="hidden" value="${name}"></td></tr>\n`

describe('adoptRecordedValue near: a multi-occurrence anchor inside one row', () => {
  const page = row(41, 'Alpha') + row(42, 'kv_row_canary_9c1e') + row(43, 'Gamma')

  it('every anchor hit naming the same value adopts it', () => {
    assert.equal(page.split('kv_row_canary_9c1e').length - 1, 3)
    assert.equal(span(page, 'href="/items/', '"', 'kv_row_canary_9c1e'), '42')
  })

  it('a single anchor keeps its nearest row', () => {
    assert.equal(span(row(7, 'Solo') + row(8, 'Other'), 'href="/items/', '"', 'Other'), '8')
  })

  it('an anchor shared by rows fails closed even when one row sits strictly nearer', () => {
    // `items</td>` closes every row; the shortest row markup would win a global minimum-gap pick.
    const shared =
      '<tr><td><a href="/items/1">A</a> items</td></tr>' +
      '<tr><td><a href="/items/2">Longer name</a> items</td></tr>'
    assert.match(
      refusal(shared, 'href="/items/', '"', ' items</td>'),
      /near occurs 2 times .* 2 distinct values/,
    )
  })

  it('distinct values tied at one anchor hit still fail closed', () => {
    assert.match(refusal('[id=1]kv_anchor[id=2]', '[id=', ']', 'kv_anchor'), /equally near/)
  })

  it('an absent anchor still fails closed', () => {
    assert.match(refusal(page, 'href="/items/', '"', 'Nowhere'), /near occurs 0 times/)
  })
})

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
