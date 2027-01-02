/**
 * @kernel
 * A value an event stream issues to the reader stays the reader's identity, whatever text holds it. recall-7568e8449c read
 * the plain words of a greeting (`Connected to notifications`) as nobody's identity; P0s pmr-8a74d66a94b7, f9d09656e2 and
 * 1529a69b1b showed that a word's shape cannot tell it from a letter-only handle, so a shared word now vetoes (fail closed).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  corpusTenancyInput,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
} from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const corpus = loadInlineTenancyCorpus()
const pinnedCase = (id: string): PinnedCorpusCase => {
  const found = corpus.find(c => c.id === id)
  assert.ok(found, id)
  return found
}
const STREAMED_CREATE = 'r305-sse-streamed-create-access-redeem-2597912ef138-fp'
const MULTI_DOCUMENT = 'r305-sse-review-multi-document-event-access-redeem-fp'
const base = pinnedCase(STREAMED_CREATE)

/** The reader opens an event stream, the owner then creates a record holding `contact`, the reader reads that record. */
function verdict(stream: string, contact: string) {
  const record = {
    id: 'inv_Hk7Pw3Zr9Q',
    tenant_id: 'tenant-a',
    memo: 'kovo_tc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e',
    contact,
  }
  const reply = `data: ${JSON.stringify({ jsonrpc: '2.0', id: 7, result: record })}\n\n`
  const exchanges = base.exchanges.map(x => {
    if (x.id === 'redeem') {
      const { requestJson: _body, ...rest } = x
      return { ...rest, method: 'GET', pathAndQuery: '/events', requestHeaders: {}, body: stream }
    }
    if (x.id === 'create') {
      const params = { memo: record.memo, contact }
      const requestJson = { jsonrpc: '2.0', id: 7, method: 'invoices.create', params }
      return { ...x, requestJson, body: reply }
    }
    return x.id === 'prb' ? { ...x, body: reply } : x
  })
  const tenancyPin = {
    ...(base.tenancyPin as object),
    seq: { redeem: 1, create: 2, prb: 3, denied: 4 },
  }
  return judgeRecordedGrants(corpusTenancyInput({ ...base, exchanges, tenancyPin }))
}
const plain = (text: string): string => `data: ${text}\n\n`
const assertVetoed = (stream: string, contact: string): void => {
  const v = verdict(stream, contact)
  assert.equal(v.confirmed, false, stream)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', stream)
}

describe('plain words of an unstructured event stream', () => {
  it('rejects when the owner record shares a word of the greeting, and confirms when it does not', () => {
    for (const [stream, word] of [
      [plain('Connected to notifications'), 'notifications'],
      [plain('Authentication accepted'), 'Authentication'],
      [plain('AUTHENTICATION accepted'), 'AUTHENTICATION'],
      ['data: Connected\ndata: to notifications.\n\n', 'notifications'],
    ] as const) {
      assertVetoed(stream, word)
      const v = verdict(stream, 'headquarters')
      assert.equal(v.confirmed, true, `${stream}: ${v.reason}`)
    }
    // Below the identifier floor a shared word is no identity in any plane.
    const short = verdict(plain('CONNECTED'), 'CONNECTED')
    assert.equal(short.confirmed, true, short.reason)
  })

  it('rejects when the greeting names an id or mailbox the owner record holds', () => {
    for (const id of [
      'usr_Bq7Xk2Lm9Pz4',
      'reader@tenant-b.example',
      'acl:north-wing',
      'tok.a1b2c.d3e4f',
      'aBcDeFgHiJkLm',
    ]) {
      assertVetoed(plain(`Connected as ${id}`), id)
      assertVetoed(plain(`access ${id}.`), id)
    }
  })

  it('rejects when a JSON leaf or an event id holds the word, however the stream frames it', () => {
    const word = 'teamworkspace'
    for (const stream of [
      `data: {"seen":true}\ndata: {"access":"${word}"}\n\n`,
      `data: {"seen":true}\ndata: {"access":"${word}","access":""}\n\n`,
      `data: Connected\ndata: {"access":"${word}"}\n\n`,
      `id: ${word}\n\n`,
      // A document the bytes end inside is cut JSON, never prose.
      `data: {"access":"${word}"`,
      `data: {\ndata: "access":"${word}",\n\n`,
      `data: {"seen":true}\ndata: {"access":"${word}"`,
    ])
      assertVetoed(stream, word)
  })

  it('keeps the recorded streamed-grant cases rejected', () => {
    for (const id of [STREAMED_CREATE, MULTI_DOCUMENT]) {
      const v = judgeRecordedGrants(corpusTenancyInput(pinnedCase(id)))
      assert.equal(v.confirmed, false, id)
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', id)
    }
  })
})
