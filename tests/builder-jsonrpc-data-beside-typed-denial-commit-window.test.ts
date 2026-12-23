// @kernel
/**
 * Proof (kernel-r305-qa-cf0e-leak6-se-43f7c7577d27 P0s): QA-CF0E-A narrowed the C47 commit reading
 * (`mutationMayHaveCommitted`) to `servedBesideRefusal` for every non-GraphQL transport. That primitive's member grammar
 * reads only a tRPC / JSON-RPC `result`, so a JSON-RPC `2xx` role grant whose typed FORBIDDEN error rides beside a served
 * `data` root (the base `gqlPartialSurvivingData` reading) read as cleanly refused: the write left
 * `graph.interveningMutations` and canonical refusal credited `auth_denied`. The C47 reading must stay monotone: the base
 * readings (a cut body on any transport, a surviving `data` root beside `errors`) are kept as a disjunct beside the new
 * primitive. Clean twin: the same typed denial serving nothing stays refused and outside the window.
 * (The cut Server Action half of the finding is pinned by `builder-next-action-cut-commit-window.test.ts`.)
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import { servedBesideRefusal } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { exchangeRefusal } from '../src/server/kernel/support/canonical-refusal.ts'

const JSON_CT = { 'content-type': 'application/json' }
const ERR = '"error":{"code":-32003,"message":"no","data":{"code":"FORBIDDEN"}}'
const SERVED = `{"jsonrpc":"2.0","id":1,${ERR},"errors":[{"code":"FORBIDDEN"}],"data":{"setRole":{"userId":"u-b","role":"owner"}}}`
const REFUSED = `{"jsonrpc":"2.0","id":1,${ERR}}`

const grant = (id: string, seq: number, responseBody: string): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4000',
  method: 'POST',
  pathAndQuery: '/rpc',
  requestHeaders: { ...JSON_CT, authorization: 'Bearer owner-a' },
  requestBody:
    '{"jsonrpc":"2.0","id":1,"method":"members.setRole","params":{"userId":"u-b","role":"owner"}}',
  status: 200,
  responseHeaders: JSON_CT,
  responseBody,
  actorPersona: 'owner-a',
})
const graphOf = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] })
const factOf = (raw: RawFactExchangeInput) => {
  const f = graphOf([raw]).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'jsonrpc')
  assert.equal(f.isReadOperation, false)
  assert.equal(f.hasTypedDenialError, true)
  return f
}

test('a JSON-RPC typed denial beside a served data root may have committed (base reading kept)', () => {
  const f = factOf(grant('served', 1, SERVED))
  // The `data` root sits outside servedBesideRefusal's JSON-RPC member grammar (`result` only): the base reading holds it.
  assert.equal(servedBesideRefusal(f), false)
  assert.equal(mutationMayHaveCommitted(f), true)
  assert.equal(exchangeRefusal(f), 'none')
})

test('clean twin: the JSON-RPC typed denial serving nothing stays cleanly refused', () => {
  const f = factOf(grant('refused', 1, REFUSED))
  assert.equal(mutationMayHaveCommitted(f), false)
  assert.equal(exchangeRefusal(f), 'auth_denied')
})

test('graph.interveningMutations keeps the served-root grant and drops its refused twin', () => {
  const ids = graphOf([
    grant('served', 1, SERVED),
    grant('refused', 2, REFUSED),
  ]).interveningMutations.map(m => m.exchangeId)
  assert.deepEqual(ids, ['served'])
})
