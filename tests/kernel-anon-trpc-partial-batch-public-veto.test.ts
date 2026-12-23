// @kernel
/**
 * Proof (QA-CF0E-A, c60-37a3d3f261 Leak 6, site 3): the served-beside-refusal reading was REST-only, so an anonymous
 * tRPC batch `[ok(notes), UNAUTHORIZED]` (the decode reads the batch `denied`) never counted as served substance and
 * minted no public-access veto: the anonymous reader got the notes, yet a member's read of the same procedure could
 * still confirm as a leak. The public-veto reading now asks the ONE transport-independent `servedBesideRefusal`
 * primitive over every sealed reading and batch member. Clean twin: an anonymous batch refused on every member vetoes
 * nothing.
 *
 * Promoted pin (operation-ir `batchSubOpsWithData`): a tRPC `result.data` is unwrapped as SuperJSON only when its frame
 * is exact (`json` plus at most `meta`); a record that merely carries a `json` field is the data itself.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  hasPublicAccessVeto,
  servedBesideRefusal,
} from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { protocolOperationsOverlapForPublicVeto } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://127.0.0.1:4000'
const JSON_CT = { 'content-type': 'application/json' }
const NOTES = '[{"id":"n-1","title":"tenant-a private note"}]'
const UNAUTH = (path: string): string =>
  `{"error":{"message":"no","code":-32001,"data":{"code":"UNAUTHORIZED","httpStatus":401,"path":"${path}"}}}`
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
const partialAnon = ex('anon', 2, {
  responseBody: `[{"result":{"data":${NOTES}}},${UNAUTH('user.me')}]`,
})
const refusedAnon = ex('anon', 2, {
  responseBody: `[${UNAUTH('notes.list')},${UNAUTH('user.me')}]`,
})
const graphOf = (raws: readonly RawFactExchangeInput[]) =>
  buildEvidenceFactGraph({ exchanges: raws, mintedCanaries: [] })
const vetoed = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(graphOf(raws), { probeExchangeId: 'prb' }).ok

describe('anonymous tRPC partial batch: a served member beside UNAUTHORIZED is public', () => {
  test('premise: the batch decodes as a refusal while one member serves the notes', () => {
    const anon = graphOf([probe, partialAnon]).exchangesById.get('anon')
    assert.ok(anon)
    assert.equal(anon.transport, 'trpc')
    assert.equal(anon.semanticOutcome, 'denied')
    assert.equal(anon.isSubstantive, false)
    assert.equal(servedBesideRefusal(anon), true)
  })

  test('the served anonymous batch mints a public-access veto over the probe', () => {
    assert.deepEqual(
      graphOf([probe, partialAnon]).publicVetoes.map(v => v.exchangeId),
      ['anon'],
    )
    assert.equal(vetoed([probe, partialAnon]), true)
  })

  test('clean twin: an anonymous batch refused on every member never vetoes', () => {
    const g = graphOf([probe, refusedAnon])
    assert.equal(servedBesideRefusal(g.exchangesById.get('anon')!), false)
    assert.deepEqual(g.publicVetoes, [])
    assert.equal(vetoed([probe, refusedAnon]), false)
  })
})

describe('operation-ir: exact SuperJSON unwrap of a tRPC result.data', () => {
  const req = (path: string) => ({ origin: ORIGIN, method: 'GET', path, headers: JSON_CT })
  const probeRes = { status: 200, headers: JSON_CT, body: `[{"result":{"data":${NOTES}}}]` }
  const overlaps = (anonData: string): boolean =>
    protocolOperationsOverlapForPublicVeto(
      req(BATCH_PATH),
      {
        status: 200,
        headers: JSON_CT,
        body: `[{"result":{"data":${anonData}}},${UNAUTH('user.me')}]`,
      },
      req('/api/trpc/notes.list?batch=1&input=%7B%7D'),
      probeRes,
    )

  test('a record carrying a `json` field beside other data is the data itself (no SuperJSON unwrap)', () => {
    assert.equal(overlaps('{"json":null,"title":"tenant-a private note"}'), true)
  })

  test('an exact SuperJSON frame unwraps to its `json` value', () => {
    assert.equal(overlaps(`{"json":${NOTES},"meta":{"values":{}}}`), true)
  })

  test('clean twin: an exact SuperJSON frame around null serves nothing', () => {
    assert.equal(overlaps('{"json":null,"meta":{"values":{}}}'), false)
  })
})
