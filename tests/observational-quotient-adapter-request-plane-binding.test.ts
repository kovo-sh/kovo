/**
 * @kernel
 * kernel-r305-p2-2d4a2-delete-3220f9ab9b57 P0s (C-BIND-2 origin binding + request-plane binding): every arm of a
 * `query_differential` round must send the baseline's request outside the one slot leaf. `sealedQuotientRequest` now
 * carries the recorded origin in the route and decodes the whole request plane (sealed query pairs, every JSON body
 * leaf plus its shape, lossless form pairs, per-part multipart leaves, or one opaque `body:` leaf), so a false arm sent to another
 * origin, with another opaque body, or with another GraphQL document never confirms. The rejecting FP pin is
 * `r305-qdiff-request-plane-binding-e0e67cfab9e1-fp`; each fp pin confirmed before the fix and its clean twin still
 * confirms. Synthetic (`app-a` / `app-b`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'
import {
  assertQdiffPin,
  qdiffPinInput,
  settleQueryDiffFixture,
  type QdiffPin,
  type QueryDiffExchange,
  type QueryDiffInput,
} from './helpers/query-diff-canaries.ts'

const CASE = 'r305-qdiff-request-plane-binding-e0e67cfab9e1-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly qdiffPins: readonly QdiffPin[]
}
const pin = (id: string): QdiffPin => {
  const p = corpus.qdiffPins.find(x => x.id === id)
  assert.ok(p, id)
  return p
}

/** The fp pin's input with each false arm rewritten by `edit` (the twin's request plane otherwise). */
const editFalseArms = (
  i: QueryDiffInput,
  edit: (e: QueryDiffExchange) => QueryDiffExchange,
): QueryDiffInput => ({
  ...i,
  pair1: { ...i.pair1, falseStep: edit(i.pair1.falseStep) },
  pair2: { ...i.pair2, falseStep: edit(i.pair2.falseStep) },
})

describe('query_differential binds origin and the whole request plane outside the slot (@kernel)', () => {
  it('corpus pin: every fp pin rejects (also with host canaries); every clean twin confirms', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(
      corpus.covers.files.includes(
        'src/server/kernel/causal/adapters/observational-quotient-adapter.ts',
      ),
    )
    assert.equal(corpus.qdiffPins.filter(p => p.side === 'fp').length, 3)
    for (const p of corpus.qdiffPins) assertQdiffPin(p)
  })

  it('false arms sent to another origin on the same path reject route_mismatch', () => {
    const fp = pin('e0e67cfab9e1-origin-fp')
    assert.equal(fp.input.roundCanaries?.round_1.kind, 'host_minted')
    assert.notEqual(fp.input.pair1.falseStep.origin, fp.input.baseline.origin)
    const route = (e: QueryDiffExchange) => e.pathAndQuery.split('?', 1)[0]
    assert.equal(route(fp.input.pair1.falseStep), route(fp.input.baseline))
    const v = settleQueryDiffFixture(fp.input)
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'route_mismatch')
  })

  it('an opaque text body and a GraphQL document outside the slot reject slot_unresolved', () => {
    for (const id of ['e0e67cfab9e1-text_body-fp', 'e0e67cfab9e1-graphql_document-fp']) {
      const v = settleQueryDiffFixture(pin(id).input)
      assert.equal(v.confirmed, false, id)
      assert.equal(v.reasonCode, 'slot_unresolved', id)
    }
  })

  it('an opaque body or a GraphQL document differing on one false arm only rejects slot_variance', () => {
    for (const id of ['e0e67cfab9e1-text_body-twin', 'e0e67cfab9e1-graphql_document-twin']) {
      const twin = pin(id).input
      const fp = pin(id.replace(/-twin$/, '-fp')).input
      const v = settleQueryDiffFixture({
        ...twin,
        roundCanaries: fp.roundCanaries!,
        pair2: { ...twin.pair2, falseStep: fp.pair2.falseStep },
      })
      assert.equal(v.confirmed, false, id)
      assert.equal(v.reasonCode, 'slot_variance', id)
    }
  })

  it('a JSON body key added as null on the false arms (no scalar leaf) rejects on the body shape', () => {
    const twin = pin('e0e67cfab9e1-graphql_document-twin').input
    const fp = pin('e0e67cfab9e1-graphql_document-fp').input
    const v = settleQueryDiffFixture({
      ...editFalseArms(twin, e => {
        const body = JSON.parse(e.requestBody!) as Record<string, unknown>
        return { ...e, requestBody: JSON.stringify({ ...body, operationName: null }) }
      }),
      roundCanaries: fp.roundCanaries!,
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'slot_unresolved')
  })

  it('a GET GraphQL document in the query string is a query leaf, never dropped by the decoder', () => {
    const twin = pin('e0e67cfab9e1-graphql_document-twin').input
    const fp = pin('e0e67cfab9e1-graphql_document-fp').input
    const asGet = (e: QueryDiffExchange): QueryDiffExchange => {
      const body = JSON.parse(e.requestBody!) as { query: string; variables: { q: string } }
      const qs = new URLSearchParams({
        query: body.query,
        variables: JSON.stringify(body.variables),
      })
      return { ...e, method: 'GET', pathAndQuery: `/graphql?${qs}`, requestBody: undefined }
    }
    const all = (i: QueryDiffInput): QueryDiffInput => ({
      ...i,
      baseline: asGet(i.baseline),
      pair1: { trueStep: asGet(i.pair1.trueStep), falseStep: asGet(i.pair1.falseStep) },
      pair2: { trueStep: asGet(i.pair2.trueStep), falseStep: asGet(i.pair2.falseStep) },
    })
    const v = settleQueryDiffFixture({ ...all(fp), roundCanaries: fp.roundCanaries! })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'slot_unresolved')
    // Fail closed: the clean GET twin's slot is the whole JSON-string `variables` carrier, a query-DSL slot.
    const t = settleQueryDiffFixture({ ...all(twin), roundCanaries: fp.roundCanaries! })
    assert.equal(t.confirmed, false)
    assert.equal(t.reasonCode, 'intentional_query_dsl_slot')
  })

  it('R3-05 closed loop: every Family I clean-twin mutator point rejects on the real kernel', () => {
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => v.name === 'splitQueryDiffFalseArmsOffSlot',
    )
    assert.deepEqual(
      points.map(v => v.variant),
      ['false_arm_origin', 'false_arm_opaque_body', 'false_arm_graphql_document'],
    )
    const twins = corpus.qdiffPins.filter(p => p.side === 'tp')
    for (const v of points) {
      let applied = 0
      for (const t of twins) {
        const input = qdiffPinInput(t)
        assert.equal(settleQueryDiffFixture(input).confirmed, true, `${t.id} seed confirms`)
        const r = v.mutate({ kind: 'oracle_input', oracle: 'query_differential', input })
        if (!r.applied) continue
        applied += 1
        assert.equal(r.mutated.kind, 'oracle_input')
        if (r.mutated.kind !== 'oracle_input') continue
        const verdict = settleQueryDiffFixture(r.mutated.input as QueryDiffInput)
        assert.equal(verdict.confirmed, false, `${v.variant} on ${t.id}: ${verdict.reasonCode}`)
      }
      assert.ok(applied > 0, `${v.variant} reaches no confirming twin`)
    }
  })
})
