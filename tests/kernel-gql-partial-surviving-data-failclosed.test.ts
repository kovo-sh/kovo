/**
 * @kernel c60-26461ca638: `gqlPartialSurvivingData` control polarity fails closed on a pathless GraphQL error.
 * An error with no `path` does not say which root it voided, so a control/veto/commit-window reader must still see
 * the non-null roots as surviving data. Before the fix a pathless error returned `null` for both polarities, so a
 * typed-denied `2xx` mutation whose own root came back populated left the intervening-mutation window
 * (`mutationMayHaveCommitted` false) and an anonymous populated read lost its public veto. The probe polarity stays
 * `null` (a pathless error never credits a probe). Clean twins: all-null data and a pathed error on the only populated
 * root still read as "no surviving data", so a cleanly refused mutation stays outside the window.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  gqlPartialSurvivingData,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const JSON_HDR = { 'content-type': 'application/json' }
const DENIED = { message: 'Forbidden', extensions: { code: 'FORBIDDEN' } }
const MUTATION = 'mutation Upd { updateProject(id: "p_1", name: "renamed") { id name } }'

const raw = (over: Partial<RawFactExchangeInput> & { exchangeId: string; seq: number }) =>
  ({
    origin: ORIGIN,
    method: 'POST',
    status: 200,
    pathAndQuery: '/graphql',
    responseHeaders: JSON_HDR,
    ...over,
  }) satisfies RawFactExchangeInput

const pathlessPopulated = {
  data: { updateProject: { id: 'p_1', name: 'renamed' } },
  errors: [DENIED],
}
const pathlessAllNull = { data: { updateProject: null }, errors: [DENIED] }
const pathedOnlyRoot = {
  data: { updateProject: null, viewer: null },
  errors: [{ ...DENIED, path: ['updateProject'] }],
}

const mutationGraph = (responseJson: unknown) => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      raw({
        exchangeId: 'mut',
        seq: 1,
        actorPersona: 'member_b',
        requestHeaders: { authorization: 'Bearer member_b' },
        requestJson: { query: MUTATION },
        responseJson,
      }),
    ],
  })
  const mut = graph.exchangesById.get('mut')
  assert.ok(mut && !mut.isReadOperation && mut.hasTypedDenialError)
  return { graph, mut }
}

test('@kernel pathless GraphQL error: control polarity keeps populated roots, probe polarity never credits', () => {
  assert.deepEqual(Object.keys(gqlPartialSurvivingData(pathlessPopulated, 'control') ?? {}), [
    'updateProject',
  ])
  assert.equal(gqlPartialSurvivingData(pathlessPopulated, 'probe'), null)
  // Batched bodies take the same rule per item.
  assert.ok(gqlPartialSurvivingData([pathlessAllNull, pathlessPopulated], 'control'))
  assert.equal(gqlPartialSurvivingData([pathlessAllNull, pathlessPopulated], 'probe'), null)
  // A pathless error beside a pathed one still voids only the pathed root on the control side.
  const mixed = {
    data: { updateProject: null, audit: { count: 3 } },
    errors: [DENIED, { ...DENIED, path: ['updateProject'] }],
  }
  assert.deepEqual(Object.keys(gqlPartialSurvivingData(mixed, 'control') ?? {}), ['audit'])
  assert.equal(gqlPartialSurvivingData(mixed, 'probe'), null)
})

test('@kernel FP bypass: typed-denied 2xx mutation with pathless error and populated data stays in the commit window', () => {
  const { graph, mut } = mutationGraph(pathlessPopulated)
  assert.notEqual(mut.semanticOutcome, 'error')
  assert.equal(mutationMayHaveCommitted(mut), true)
  assert.ok(graph.interveningMutations.some(m => m.exchangeId === 'mut'))
})

test('@kernel FP bypass: anonymous populated read with a pathless error keeps its public veto', () => {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      raw({
        exchangeId: 'anon',
        seq: 1,
        requestJson: { query: 'query P { project(id: "p_1") { id name } }' },
        responseJson: {
          data: { project: { id: 'p_1', name: 'quarterly plan' } },
          errors: [DENIED],
        },
      }),
    ],
  })
  const anon = graph.exchangesById.get('anon')
  assert.ok(anon?.isAnonymous && anon.hasTypedDenialError)
  assert.ok(graph.publicVetoes.some(v => v.exchangeId === 'anon' && v.isSubstantive))
})

test('@kernel clean twins: no surviving root reads as no data and a refused mutation leaves the window', () => {
  for (const body of [pathlessAllNull, pathedOnlyRoot]) {
    assert.equal(gqlPartialSurvivingData(body, 'control'), null)
    assert.equal(gqlPartialSurvivingData(body, 'probe'), null)
  }
  // QA-799f24772 n10: `viewer` is a null root no error names, so its resolver ran: the mutation may have committed.
  assert.equal(mutationMayHaveCommitted(mutationGraph(pathedOnlyRoot).mut), true)
  for (const body of [pathlessAllNull, { ...pathedOnlyRoot, data: { updateProject: null } }]) {
    const { graph, mut } = mutationGraph(body)
    assert.notEqual(mut.semanticOutcome, 'error')
    assert.equal(mutationMayHaveCommitted(mut), false)
    assert.ok(!graph.interveningMutations.some(m => m.exchangeId === 'mut'))
  }
  // A clean success without errors is not a partial body at all.
  const ok = { data: { updateProject: { id: 'p_1', name: 'renamed' } } }
  assert.equal(gqlPartialSurvivingData(ok, 'control'), null)
})
