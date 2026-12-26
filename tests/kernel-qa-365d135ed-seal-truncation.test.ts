/**
 * QA-365D135ED-SEAL-TRUNCATION (n3): the broker's reserved `x-kovo-truncated` response header marks the captured body
 * cut, so every EvidenceView seal adapter reads the envelope as `truncated` (`capture_flagged`) and withholds the body.
 * An unmarked response still seals complete. Pure, sync, <1s.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, LiveSealSource } from '../src/server/kernel/evidence-view/types.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import { sealWitnessedWireExchange } from '../src/server/kernel/wire-leaves.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4365'
const epoch = { id: 'qa-365d135ed' }
const BODY = '{"id":"item-1","url":"/uploads/a"}'
const CUT = Object.freeze({ kind: 'truncated', cause: 'capture_flagged' })
type Headers = Readonly<Record<string, string>>
const MARKED: Headers = { 'content-type': 'application/json', 'x-kovo-truncated': '1' }
const PLAIN: Headers = { 'content-type': 'application/json' }

function refOf(view: EvidenceView, id: string): AttestedExchangeRef {
  const ref = view.ref(id)
  if ('kind' in ref) throw new Error(`no ref for ${id}: ${ref.suffix}`)
  return ref
}

const fact = (id: string, seq: number, responseHeaders: Headers): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/item-1',
  status: 200,
  requestHeaders: { authorization: 'Bearer qa365' },
  responseHeaders,
  responseBody: BODY,
  sentOrder: seq * 10,
  doneOrder: seq * 10 + 1,
})

const factSource = (headers: Headers): LiveSealSource => ({
  kind: 'fact_exchanges',
  epoch,
  custody: 'live_custody',
  exchanges: buildEvidenceFactGraph({ exchanges: [fact('x', 1, headers)] }).exchanges,
})

const entry = (responseHeaders: Headers): HydratableEntry => ({
  exchangeId: 'x',
  seq: 1,
  origin: ORIGIN,
  step: {
    arm: 'probe',
    method: 'GET',
    pathAndQuery: '/api/items/item-1',
    status: 200,
    actor: { handle: 'bob' },
    requestHeaders: { authorization: 'Bearer qa365' },
    responseHeaders,
    body: BODY,
  },
})

const outcome = (responseHeaders: Headers) => ({
  exchangeId: 'x',
  seq: 1,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/items/item-1',
  status: 200,
  responseHeaders,
  responseBody: BODY,
})

const witnessed = (responseHeaders: Headers) =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness('x'),
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/items/item-1',
    status: 200,
    principal: 'bob',
    requestHeaders: { authorization: 'Bearer qa365' },
    responseHeaders,
    responseBody: BODY,
    sentOrder: 10,
    doneOrder: 11,
  })

const ADAPTERS: readonly (readonly [string, (h: Headers) => LiveSealSource])[] = [
  ['fact_exchanges', factSource],
  [
    'hydratable_entries',
    h => ({
      kind: 'hydratable_entries',
      epoch,
      custody: 'legacy_host_window',
      entries: [entry(h)],
    }),
  ],
  [
    'outcome_oracle_exchanges',
    h => ({
      kind: 'outcome_oracle_exchanges',
      epoch,
      custody: 'legacy_host_window',
      exchanges: [outcome(h)],
    }),
  ],
  [
    'protocol_state_arms',
    h => ({
      kind: 'protocol_state_arms',
      epoch,
      custody: 'legacy_host_window',
      exchanges: [outcome(h)],
    }),
  ],
  [
    'witnessed_exchanges',
    h => ({
      kind: 'witnessed_exchanges',
      epoch,
      custody: 'live_custody',
      exchanges: [witnessed(h)],
    }),
  ],
]

describe('QA-365D135ED n3: broker x-kovo-truncated fails the sealed envelope closed', () => {
  for (const [name, source] of ADAPTERS) {
    it(`${name}: a broker-marked response is truncated and never read; an unmarked twin stays complete`, () => {
      const cut = sealLiveEvidenceView(source(MARKED))
      const ref = refOf(cut, 'x')
      assert.deepEqual(cut.envelope(ref), CUT)
      assert.deepEqual(cut.rawBodyText(ref, 'response'), {
        kind: 'unobserved',
        suffix: 'envelope_truncated',
      })
      assert.ok('kind' in cut.responseJson(ref), 'a cut body never decodes JSON')
      assert.equal(cut.walkPayload(ref, 'response', 'item-1').kind, 'unwalked')

      const whole = sealLiveEvidenceView(source(PLAIN))
      const wref = refOf(whole, 'x')
      assert.equal(whole.envelope(wref).kind, 'complete')
      const text = whole.rawBodyText(wref, 'response')
      assert.ok(!('kind' in text))
      assert.equal(whole.read(text), BODY)
    })
  }

  it('the reserved header name matches case-insensitively and under any value', () => {
    for (const [name, value] of [
      ['X-Kovo-Truncated', '1'],
      ['x-kovo-truncated', 'true'],
      [' X-KOVO-TRUNCATED ', '0'],
      ['x-kovo-truncated', ''],
    ] as const) {
      for (const [adapter, source] of ADAPTERS.filter(([n]) => n !== 'fact_exchanges')) {
        const view = sealLiveEvidenceView(source({ ...PLAIN, [name]: value }))
        assert.deepEqual(view.envelope(refOf(view, 'x')), CUT, `${adapter} ${name}=${value}`)
      }
    }
  })

  it('fact graph: a mixed-case broker header survives normalization and still cuts the envelope', () => {
    const view = sealLiveEvidenceView(factSource({ ...PLAIN, 'X-Kovo-Truncated': '1' }))
    assert.deepEqual(view.envelope(refOf(view, 'x')), CUT)
  })
})
