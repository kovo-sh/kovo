/**
 * QA 55351bc6b n7 (@kernel, hermetic, <1s): the seal joins a repeated request header name into one `, `-joined record,
 * which is not the single copy a first- or last-wins server parsed. Every header-reading seal site (operation decode,
 * the object / operation / principal / requestPlane dimensions, the sealed delta event) fails closed on it; the clean
 * twin (one copy) still decodes and binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView } from '../src/server/kernel/evidence-view/types.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const epoch = { id: 'round-n7' }
const CLEAN = { authorization: 'Bearer n7-bob', 'content-type': 'application/json' }

const witnessed = (
  id: string,
  seq: number,
  requestHeaders: WitnessedWireExchange['requestHeaders'],
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: ORIGIN,
    method: 'POST',
    path: '/api/items',
    status: 200,
    principal: 'bob',
    requestHeaders,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    requestBody: '{"title":"x"}',
    sentOrder: seq * 10,
    doneOrder: seq * 10 + 1,
  })

function sealPair(claimHeaders: WitnessedWireExchange['requestHeaders']): {
  readonly view: EvidenceView
  readonly a: AttestedExchangeRef
  readonly b: AttestedExchangeRef
} {
  const view = sealLiveEvidenceView({
    kind: 'witnessed_exchanges',
    epoch,
    custody: 'live_custody',
    exchanges: [witnessed('n7-a', 1, claimHeaders), witnessed('n7-b', 2, CLEAN)],
  })
  const [a, b] = [view.ref('n7-a'), view.ref('n7-b')]
  if ('kind' in a || 'kind' in b) throw new Error('unsealed ref')
  return { view, a, b }
}

const REPEATS = {
  'content-type json then form': {
    ...CLEAN,
    'content-type': ['application/json', 'application/x-www-form-urlencoded'],
  },
  'method override repeated': { ...CLEAN, 'x-http-method-override': ['DELETE', 'PUT'] },
  'case-folded content-type': { ...CLEAN, 'Content-Type': 'application/x-www-form-urlencoded' },
} as const

describe('QA 55351bc6b n7: a repeated request header name never decodes or binds', () => {
  for (const [label, headers] of Object.entries(REPEATS)) {
    it(`${label}: operation decode is unobserved`, () => {
      const { view, a } = sealPair(headers)
      assert.deepEqual(view.decodedOperation(a), {
        ok: false,
        source: 'raw_wire',
        reason: 'operation_undecodable',
      })
    })
    for (const dimension of ['object', 'operation', 'principal', 'requestPlane'] as const) {
      it(`${label}: ${dimension} dimension misses`, () => {
        const { view, a, b } = sealPair(headers)
        const bound = view.bind(a, b, [dimension], { baseline: null })
        assert.equal('kind' in bound && bound.kind, 'miss')
      })
    }
  }

  it('clean twin (one copy of each name) decodes and binds every request dimension', () => {
    const { view, a, b } = sealPair(CLEAN)
    const op = view.decodedOperation(a)
    assert.ok(op.ok)
    const bound = view.bind(a, b, ['object', 'operation', 'principal', 'requestPlane'], {
      baseline: null,
    })
    assert.ok(!('kind' in bound && bound.kind === 'miss'), JSON.stringify(bound))
  })
})
