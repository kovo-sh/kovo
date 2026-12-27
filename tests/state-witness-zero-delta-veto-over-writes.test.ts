/**
 * @kernel R3-05 P0 kernel-r305-p0-c60-e4f5019ac-ecb2bcb73774-p0-4fa8917fd0: the zero-delta veto reads every cited
 * post-chain candidate; only readback credit needs a proven read. A GraphQL document id is classed a write, so its
 * unchanged answer must still refuse a terminal that merely echoes its request. Clean-twin mutator Family BT
 * (`scripts/lib/clean-twin-mutators-r305-bt-unchanged-gql-readback.mts`) replays the class over the corpus TPs.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const PIN = byId('r305-p0-zero-delta-registered-id-readback-bbeec6ac5be4-fp')
const SEED = byId('cbind2c-composite-post-mutation-readback-object-tp')
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }

type Ex = { id: string; body: string; requestJson?: unknown }
/** The pin with its cited readback rewritten. */
const withReadback = (rewrite: (rb: Ex, base: Ex) => Partial<Ex>): CorpusCase => {
  const xs = (PIN as unknown as { exchanges: Ex[] }).exchanges
  const base = xs.find(x => x.id === 'base')!
  return {
    ...PIN,
    exchanges: xs.map(x => (x.id === 'rb' ? { ...x, ...rewrite(x, base) } : x)),
  } as unknown as CorpusCase
}
const stored = (body: string): string => body.replace('"private"', '"public"')
const MUTATION = {
  query: 'mutation T($id: ID!) { touchProject(id: $id) { id tenantId visibility } }',
  variables: { id: 'prj_58213' },
}

test('FP pin: an unchanged registered-id read refuses the echoed no-op write', () => {
  assert.deepEqual(replayCase(PIN), REJECTED)
})

test('FP pin: a mutation returning the unchanged record refuses the echoed no-op write', () => {
  assert.deepEqual(replayCase(withReadback(() => ({ requestJson: MUTATION }))), REJECTED)
})

test('TP twin: the owner reading the written value back over query text confirms', () => {
  const twin = withReadback((rb, base) => ({
    requestJson: base.requestJson,
    body: stored(rb.body),
  }))
  assert.equal(replayCase(twin).confirmed, true)
})

test('TP twin: a registered-id read showing the written value is no zero delta and vetoes nothing', () => {
  assert.equal(replayCase(withReadback(rb => ({ body: stored(rb.body) }))).confirmed, true)
})

const OPAQUE_PIN = byId('r305-review-zero-delta-opaque-id-both-reads-fp')
const HASH_ONLY = {
  operationName: 'Project',
  variables: { id: 'prj_58213' },
  extensions: { persistedQuery: { version: 1, sha256Hash: 'ab'.repeat(32) } },
}
/** The opaque pin with both owner reads sent as `request` and the readback serving `body(prior)`. */
const bothReads = (request: unknown, body: (prior: string) => string): CorpusCase =>
  ({
    ...OPAQUE_PIN,
    exchanges: (OPAQUE_PIN as unknown as { exchanges: Ex[] }).exchanges.map(x =>
      x.id === 'base' || x.id === 'rb'
        ? { ...x, requestJson: request, body: x.id === 'rb' ? body(x.body) : x.body }
        : x,
    ),
  }) as unknown as CorpusCase
const REGISTERED = { id: 'project-by-id-v1', variables: { id: 'prj_58213' } }

test('FP pin: an opaque read identical before and after the echoed no-op write refuses it', () => {
  assert.deepEqual(replayCase(OPAQUE_PIN), REJECTED)
  assert.deepEqual(replayCase(bothReads(HASH_ONLY, b => b)), REJECTED)
})

test('TP twin: an opaque read whose state changed across the write vetoes nothing', () => {
  assert.equal(replayCase(bothReads(REGISTERED, stored)).confirmed, true)
  assert.equal(replayCase(bothReads(HASH_ONLY, stored)).confirmed, true)
})

const respelled = (id: string, rewrite: (body: string) => string = b => b): CorpusCase => {
  const c = byId(id)
  return {
    ...c,
    exchanges: (c as unknown as { exchanges: Ex[] }).exchanges.map(x =>
      x.id === 'base' || x.id === 'rb' ? { ...x, body: rewrite(x.body) } : x,
    ),
  } as unknown as CorpusCase
}
const repeatKey = (body: string): string =>
  body.replace('"visibility"', '"visibility":"private","visibility"')

test('FP pin: a respelled route or a repeated key never hides an unchanged opaque read', () => {
  const id = 'r305-review2-zero-delta-opaque-respelled-route-fp'
  assert.deepEqual(replayCase(respelled(id)), REJECTED)
  assert.deepEqual(replayCase(respelled(id, repeatKey)), REJECTED)
})

test('TP twin: the respelled opaque read whose state changed confirms', () => {
  assert.equal(
    replayCase(byId('r305-review2-opaque-respelled-route-changed-state-tp')).confirmed,
    true,
  )
})

test('clean twin Family BT: every variant applies to the readback TP and rejects', () => {
  assert.equal(replayCase(SEED).confirmed, true)
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    v => mutatorCategoryOf(v.name) === 'r305_bt_unchanged_gql_readback',
  )
  assert.deepEqual(points.map(p => p.variant).sort(), ['registered_id', 'unchanged_mutation'])
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: SEED })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', p.variant)
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, p.variant)
  }
})
