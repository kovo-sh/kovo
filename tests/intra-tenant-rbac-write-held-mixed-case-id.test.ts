/**
 * @kernel
 * `recall-6ec41630fd`: a caller may pass a lowercased id hint, and `transcriptWriteHeld` compared it byte for byte with
 * the raw wire, so a recorded later write to a mixed-case id (a ULID, a global id) never ended the window. The id is now
 * the raw spelling the probe carries, compared exactly in a decoded argument: a write to a sibling whose id differs only in
 * letter case ends nothing (`kernel-r305-qa-complete-writ-2e15d51798d3-p0-d2d553ceb9`). A refused write, a write to
 * another id and a value dropped with no recorded write still reject. Synthetic apps only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

const ULID = '01HXAbCdEfGhJkMnPqRsTvWxYz'
const OTHER = '01HXZzCdEfGhJkMnPqRsTvWxYz'
/** Other records whose case-sensitive ids equal the target's under a case fold. */
const SIBLINGS = [ULID.toLowerCase(), ULID.toUpperCase(), ULID.replace('Ab', 'aB')]

describe('transcriptWriteHeld: a lowercased hint against decoded arguments', () => {
  type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
  const gql = (who: string, query: string, id: string, title: string): Raw => ({
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json', cookie: `sid=${who}` },
    requestBody: JSON.stringify({ query, variables: { id } }),
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ data: { doc: { title } } }),
  })
  const GET = 'query Doc($id: ID!) { doc(id: $id) { title } }'
  const SET = 'mutation Set($id: ID!) { doc: setTitle(id: $id) { title } }'
  const RESET = 'mutation Reset($id: ID!) { doc: resetTitle(id: $id) { title } }'
  function held(...later: readonly Raw[]): boolean {
    const round = [
      gql('owner', GET, ULID, 'old'),
      gql('member', SET, ULID, 'mark'),
      gql('owner', GET, ULID, 'mark'),
    ]
    const facts = buildEvidenceFactGraph({
      exchanges: [...round, ...later].map((r, i) => ({
        origin: 'https://app-a.example.test',
        ...r,
        exchangeId: `x${i}`,
        seq: i + 1,
        sentOrder: 10 * i + 1,
        doneOrder: 10 * i + 5,
      })),
    }).exchanges
    return transcriptWriteHeld({
      exchanges: facts,
      before: facts[0]!,
      probe: facts[1]!,
      readback: facts[2]!,
      targetId: ULID.toLowerCase(),
      controls: [],
      stillShown: f => (f.responseBody ?? '').includes('mark'),
    })
  }
  const dropped = gql('owner', GET, ULID, 'old')

  test('TP twin: a later mutation naming the mixed-case id ends the window', () => {
    assert.equal(held(gql('owner', RESET, ULID, 'old'), dropped), true)
  })
  test('FP: a mutation naming another id, a refused one, or none at all rejects', () => {
    assert.equal(held(dropped), false)
    assert.equal(held(gql('owner', RESET, OTHER, 'old'), dropped), false)
    assert.equal(held({ ...gql('owner', RESET, ULID, 'old'), status: 403 }, dropped), false)
  })
  test('FP: a mutation naming a sibling id that differs only in letter case rejects', () => {
    for (const id of SIBLINGS)
      assert.equal(held(gql('owner', RESET, id, 'old'), dropped), false, id)
  })
})
