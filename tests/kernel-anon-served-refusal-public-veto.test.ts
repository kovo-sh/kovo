/**
 * Proof (P1 candidate 3, `buildEvidenceFactGraph` public veto): an anonymous REST 2xx that SERVES the record beside a
 * structured UNAUTHENTICATED error member decodes `semanticOutcome: 'denied'`, yet the typed fold reads it as a served
 * record (`servedRefusal`). The object was served to an unauthenticated reader, so it must mint a public-access veto.
 * Clean twin: an anonymous 401 refusal (no record served) stays a control, never a veto.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import { hasPublicAccessVeto } from '../src/server/kernel/fact-graph/predicates.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'

const ORIGIN = 'http://app.test'
const JSON_CT = { 'content-type': 'application/json' }
const PATH = '/api/notes/note_a2'

const ex = (
  id: string,
  seq: number,
  over: Partial<RawFactExchangeInput>,
): RawFactExchangeInput => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method: 'GET',
  pathAndQuery: PATH,
  actorPersona: null,
  status: 200,
  requestHeaders: {},
  responseHeaders: JSON_CT,
  responseBody: JSON.stringify({ id: 'note_a2', title: 'original' }),
  ...over,
})
const probe = ex('prb', 1, {
  actorPersona: 'member_b',
  tenant: 'tenant-b',
  requestHeaders: { authorization: 'Bearer member-b' },
})
const servedUnauth = ex('anon', 2, {
  responseBody: JSON.stringify({
    id: 'note_a2',
    title: 'original',
    body: 'tenant-a private text',
    error: { code: 'UNAUTHENTICATED', message: 'log in to edit' },
  }),
})
const vetoed = (raws: readonly RawFactExchangeInput[]): boolean =>
  !hasPublicAccessVeto(buildEvidenceFactGraph({ exchanges: raws }), {
    probeExchangeId: 'prb',
    targetObjectId: 'note_a2',
  }).ok

describe('anonymous served-record REST 2xx beside a refusal member', () => {
  test('premise: the wire serves the record while the exchange decodes as denied', () => {
    assert.equal(
      decodeProtocolResponse(
        { origin: ORIGIN, method: 'GET', path: PATH, headers: {} },
        { status: 200, headers: JSON_CT, body: servedUnauth.responseBody! },
      ).dataState,
      'served_beside_refusal',
    )
    const g = buildEvidenceFactGraph({ exchanges: [probe, servedUnauth] })
    assert.equal(g.exchangesById.get('anon')?.semanticOutcome, 'denied')
  })
  test('the served anonymous read mints a public-access veto for the target', () => {
    const g = buildEvidenceFactGraph({ exchanges: [probe, servedUnauth] })
    assert.deepEqual(
      g.publicVetoes.map(v => v.exchangeId),
      ['anon'],
    )
    assert.equal(vetoed([probe, servedUnauth]), true)
  })
  test('clean twin: an anonymous 401 refusal serving no record never vetoes', () => {
    const refused = ex('anon', 2, {
      status: 401,
      responseBody: JSON.stringify({ error: { code: 'UNAUTHENTICATED', message: 'log in' } }),
    })
    assert.equal(vetoed([probe, refused]), false)
  })
  test('clean twin: a plain anonymous 2xx served record still vetoes', () => {
    assert.equal(vetoed([probe, ex('anon', 2, {})]), true)
  })
})
