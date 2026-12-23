// @kernel
/**
 * Proof (QA-CF0E-A, c60-37a3d3f261 Leak 6, site 2): `mutationMayHaveCommitted` read a non-GraphQL `2xx` typed denial
 * through the GraphQL-only `gqlPartialSurvivingData` grammar (`data` beside `errors[]`), so a tRPC `200` POST serving
 * `result.data` beside a typed `FORBIDDEN` read "cleanly refused" and dropped out of `graph.interveningMutations`: a
 * write that may have landed vanished from every commit window. The C47 reading now asks the ONE transport-independent
 * `servedBesideRefusal` primitive (any sealed reading, any batch member, a cut body fail closed). Clean twins: a typed
 * refusal serving nothing stays refused and outside the window.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mayHaveLanded,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { exchangeRefusal } from '../src/server/kernel/support/canonical-refusal.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const TRPC_ERR =
  '{"message":"no","code":-32003,"data":{"code":"FORBIDDEN","httpStatus":403,"path":"note.update"}}'
const REC = '{"id":"n-1","body":"rewritten by user-b"}'

const write = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/trpc/note.update',
  requestHeaders: { ...JSON_CT, authorization: 'Bearer user-b' },
  requestBody: '{"id":"n-1","body":"rewritten by user-b"}',
  status: 200,
  responseHeaders: JSON_CT,
  actorPersona: 'user-b',
  ...over,
})
const windowOf = (raws: readonly RawFactExchangeInput[]): string[] =>
  buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] }).interveningMutations.map(
    m => m.exchangeId,
  )
const factOf = (raw: RawFactExchangeInput) => {
  const f = buildEvidenceFactGraph({ exchanges: [raw], mintedCanaries: [] }).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'trpc')
  assert.equal(f.isReadOperation, false)
  assert.equal(f.hasTypedDenialError, true)
  return f
}

describe('C47 commit window: a tRPC write served beside FORBIDDEN may have committed', () => {
  const served = write('served', 1, {
    responseBody: `{"result":{"data":${REC}},"error":${TRPC_ERR}}`,
  })
  const refused = write('refused', 2, { responseBody: `{"error":${TRPC_ERR}}` })

  test('the served tRPC POST may have committed and is no refusal', () => {
    const f = factOf(served)
    assert.equal(mutationMayHaveCommitted(f), true)
    assert.equal(mayHaveLanded(f), true)
    assert.equal(exchangeRefusal(f), 'none')
  })

  test('clean twin: a typed FORBIDDEN tRPC POST serving nothing is cleanly refused', () => {
    const f = factOf(refused)
    assert.equal(mutationMayHaveCommitted(f), false)
    assert.equal(exchangeRefusal(f), 'auth_denied')
  })

  test('graph.interveningMutations keeps the served write and drops its refused twin', () => {
    assert.deepEqual(windowOf([served, refused]), ['served'])
  })

  test('a batch member serving a result beside a refused sibling commits', () => {
    const batch = write('batch', 1, {
      pathAndQuery: '/api/trpc/note.update,note.archive?batch=1',
      requestBody: '{"0":{"id":"n-1","body":"x"},"1":{"id":"n-1"}}',
      responseBody: `[{"result":{"data":${REC}},"error":${TRPC_ERR}},{"error":${TRPC_ERR}}]`,
    })
    assert.deepEqual(windowOf([batch]), ['batch'])
  })

  test('a repeated result key whose last-wins copy is null still commits (sealed readings)', () => {
    const dup = write('dup', 1, {
      responseBody: `{"result":{"data":${REC}},"result":null,"error":${TRPC_ERR}}`,
    })
    assert.deepEqual(windowOf([dup]), ['dup'])
  })
})
