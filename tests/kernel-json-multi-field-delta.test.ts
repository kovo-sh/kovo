/**
 * @kernel
 * Gap 2A/2B sign-off, Gap 4b: the JSON multi-field delta is enforced on kernel replay (`small-domain-diff.ts`
 * `jsonFieldDeltaMiss`, called by `transition-value.ts` `judgeFieldTransition`), never only by the host's target
 * derivation. A JSON owner readback binds a small-domain field transition only when the field is the ONE scalar
 * position that changed from the baseline; positions the baseline and its pre-probe re-read already disagree on are
 * volatile and never count. Every scenario is a pin of the R3-05 corpus case `r305-gap2ab-signoff-json-multi-field-fp`
 * (`jsonDeltaPins`): each rejecting pin is a clean twin of a confirming one.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateSmallDomainTransition,
  type SmallDomainTransitionWitness,
} from '../src/server/kernel/causal/transition-value.ts'

const BASE = { id: 'it-1', title: 'quarterly', archived: false, rev: 3, tags: ['a'] }
type Item = Record<string, unknown>

const served = (item: Item) =>
  ({
    kind: 'served',
    url: '/api/items/it-1',
    document: { kind: 'json', root: { ...BASE, ...item } },
  }) as const

/** One scenario: the owner's reads around the probe `{"archived":true}` (`reRead` absent: a single read). */
interface Scenario {
  readonly before: Item
  readonly reRead?: Item
  readonly after: Item
}

function witness(s: Scenario): SmallDomainTransitionWitness {
  return {
    createResponse: { kind: 'json', root: BASE },
    entityPath: [{ kind: 'key', key: 'id' }],
    target: {
      kind: 'field',
      fieldPath: [{ kind: 'key', key: 'archived' }],
      domain: { kind: 'boolean' },
    },
    ownerBefore: served(s.before),
    stability:
      s.reRead === undefined
        ? { kind: 'single_read' }
        : { kind: 're_read', read: served(s.reRead) },
    ownerAfter: served(s.after),
    postReads: [],
    intent: {
      kind: 'body_text',
      codec: { kind: 'json' },
      text: '{"archived":true}',
      path: [{ kind: 'key', key: 'archived' }],
    },
    submission: {
      origin: 'https://app.example.test',
      method: 'PATCH',
      pathAndQuery: '/api/items/it-1',
      actorIds: ['usr-actor'],
    },
  }
}

const verdict = (s: Scenario): string => {
  const r = evaluateSmallDomainTransition(witness(s))
  return r.ok ? 'confirmed' : r.reject
}

const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/r305-gap2ab-signoff-json-multi-field-fp.json', import.meta.url),
    'utf8',
  ),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly jsonDeltaPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly scenario: Scenario
    readonly expected: { readonly confirmed: boolean; readonly outcome: string }
  }[]
}

describe('Gap 4b: JSON multi-field delta on kernel replay (@kernel)', () => {
  test('the corpus case is a rejecting FP with a confirming twin and every multi-field shape', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const tp = corpus.jsonDeltaPins.filter(p => p.side === 'tp')
    assert.ok(tp.length >= 2 && corpus.jsonDeltaPins.length - tp.length >= 4)
    for (const p of corpus.jsonDeltaPins) assert.equal(p.expected.confirmed, p.side === 'tp', p.id)
  })
  for (const p of corpus.jsonDeltaPins)
    test(`${p.side} ${p.id}`, () => assert.equal(verdict(p.scenario), p.expected.outcome))
})
