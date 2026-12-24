// @kernel
/**
 * Proof (QA bug-hunt b89e7d551, c60-0a80a4e2f2 site 1): the builder's public-veto substance read data served beside a
 * REFUSAL only (`servedBesideRefusal`), and `vetoSubstantive` needs an `ok` decode. An anonymous tRPC batch
 * `[ok(notes), BAD_REQUEST | INTERNAL_SERVER_ERROR]` folds to `invalid` / `error`, so neither fired: the anonymous
 * reader got the notes yet `graph.publicVetoes` stayed `[]` and a member's read of the same procedure could confirm.
 * The veto now also counts a 2xx batch-member codec decode that served data in any member (`hasSubstantiveData`).
 * Credit is untouched: the batch stays non-substantive. Clean twin: an anonymous batch failing on every member vetoes
 * nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const NOTES = '[{"id":"n-1","title":"tenant-a private note"}]'
const err = (code: string, httpStatus: number, path: string): string =>
  `{"error":{"message":"no","code":-32600,"data":{"code":"${code}","httpStatus":${httpStatus},"path":"${path}"}}}`
const BATCH_PATH = '/api/trpc/notes.list,user.me?batch=1&input=%7B%7D'

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: BATCH_PATH,
  requestHeaders: JSON_CT,
  status: 200,
  responseHeaders: JSON_CT,
  actorPersona: null,
  ...over,
})
const probe = ex('prb', 1, {
  pathAndQuery: '/api/trpc/notes.list?batch=1&input=%7B%7D',
  requestHeaders: { ...JSON_CT, authorization: 'Bearer member-b' },
  actorPersona: 'member-b',
  tenant: 'tenant-b',
  responseBody: `[{"result":{"data":${NOTES}}}]`,
})
const graphOf = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] })
const vetoed = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(graphOf(raws), { probeExchangeId: 'prb' }).ok

const SIBLINGS = [
  ['BAD_REQUEST', 400],
  ['INTERNAL_SERVER_ERROR', 500],
] as const

describe('anonymous tRPC batch: a served member beside a non-refusal error sibling is public', () => {
  for (const [code, http] of SIBLINGS) {
    const mixed = ex('anon', 2, {
      responseBody: `[{"result":{"data":${NOTES}}},${err(code, http, 'user.me')}]`,
    })
    test(`${code}: the batch decodes a non-ok failure, never credit-substantive`, () => {
      const anon = graphOf([probe, mixed]).exchangesById.get('anon')!
      assert.equal(anon.transport, 'trpc')
      assert.notEqual(anon.semanticOutcome, 'ok')
      assert.notEqual(anon.semanticOutcome, 'denied')
      assert.equal(anon.isSubstantive, false)
    })
    test(`${code}: the served anonymous batch mints a public-access veto over the probe`, () => {
      assert.deepEqual(
        graphOf([probe, mixed]).publicVetoes.map(v => v.exchangeId),
        ['anon'],
      )
      assert.equal(vetoed([probe, mixed]), true)
    })
    test(`${code} clean twin: an anonymous batch failing on every member never vetoes`, () => {
      const failed = ex('anon', 2, {
        responseBody: `[${err(code, http, 'notes.list')},${err(code, http, 'user.me')}]`,
      })
      const g = graphOf([probe, failed])
      assert.deepEqual(g.publicVetoes, [])
      assert.equal(vetoed([probe, failed]), false)
    })
  }
})
