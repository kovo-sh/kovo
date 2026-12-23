// @kernel
/**
 * Proof (pmr-2d16332d0ca0): after QA-CF0E-A, `mutationMayHaveCommitted` asked `servedBesideRefusal` first and then
 * returned `false` for every non-GraphQL transport, so a transport outside that primitive's member grammar (a Next.js
 * Server Action whose 2xx Flight payload decodes a typed `rsc_auth_denial`) read a truncated / unobserved body (`cut`
 * sealed readings) as a clean refusal: the write dropped out of `graph.interveningMutations` (C47) and canonical
 * refusal credited it. A cut body may hold a committed write on EVERY transport (fail closed). Clean twin: the same
 * denial with a whole body stays cleanly refused and outside the window.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildEvidenceFactGraph,
  mutationMayHaveCommitted,
} from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { exchangeRefusal } from '../src/server/kernel/support/canonical-refusal.ts'
import { sealedResponseJsonReadings } from '../src/server/kernel/support/principal-planes.ts'

const FLIGHT = '0:{"a":"$@1","f":"","b":"dev"}\n1:{"serverError":"Not authorized"}\n'

const action = (id: string, seq: number, truncated: boolean): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: 'http://127.0.0.1:4000',
  method: 'POST',
  pathAndQuery: '/settings',
  requestHeaders: {
    'next-action': 'a41c0d9e62b7f3851e0c4a9d7b26f1e3c58d0a94',
    'content-type': 'text/plain;charset=UTF-8',
    authorization: 'Bearer user-b',
  },
  requestBody: '[{"plan":"team"}]',
  status: 200,
  responseHeaders: { 'content-type': 'text/x-component' },
  responseBody: FLIGHT,
  ...(truncated
    ? { responseBinary: { bodyBase64: Buffer.from(FLIGHT).toString('base64'), truncated } }
    : {}),
  actorPersona: 'user-b',
})
const graphOf = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] })
const factOf = (raw: RawFactExchangeInput) => {
  const f = graphOf([raw]).exchanges[0]
  assert.ok(f)
  assert.equal(f.transport, 'next-action')
  assert.equal(f.isReadOperation, false)
  assert.equal(f.hasTypedDenialError, true)
  return f
}

test('a truncated Server Action typed denial may have committed (cut body fails closed)', () => {
  const f = factOf(action('cut', 1, true))
  assert.deepEqual(sealedResponseJsonReadings(f), { kind: 'cut' })
  assert.equal(mutationMayHaveCommitted(f), true)
  assert.equal(exchangeRefusal(f), 'none')
})

test('clean twin: the whole-body Server Action typed denial stays cleanly refused', () => {
  const f = factOf(action('whole', 1, false))
  assert.equal(sealedResponseJsonReadings(f).kind, 'read')
  assert.equal(mutationMayHaveCommitted(f), false)
})

test('graph.interveningMutations keeps the cut write and drops its whole-body twin', () => {
  const ids = graphOf([action('cut', 1, true), action('whole', 2, false)]).interveningMutations.map(
    m => m.exchangeId,
  )
  assert.deepEqual(ids, ['cut'])
})
