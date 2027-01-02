// @kernel
/**
 * R3-05 review of pmr-8fc70de19adc: a mailbox that only the decoded JSON string of a framed, cut stream event names whole
 * stays the reader's identity (no bare-text scan reads it), and seating any other mailbox still raises no grant veto.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'

const ID = 'r305-sse-review-quoted-only-mailbox-seated-8fc70de19adc-fp'
const pinned = JSON.parse(
  readFileSync(`tests/parity/corpus/${ID}.json`, 'utf8'),
) as PinnedCorpusCase
const streamed = (edit: (body: string) => string) =>
  judgeRecordedGrants(
    corpusTenancyInput({
      ...pinned,
      exchanges: pinned.exchanges.map(x => (x.id === 'stream' ? { ...x, body: edit(x.body) } : x)),
    }),
  )

test('FP pin: the owner seating the mailbox a framed and cut event issued to the reader rejects', () => {
  const v = streamed(body => body)
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'intervening_share_or_grant')
  assert.match(v.reason, /prober_identity_in_window_write/)
})

test('TP twin: the same noisy stream naming another mailbox raises no grant veto', () => {
  const v = streamed(body => body.replace('ann(ops)', 'bob(ops)'))
  assert.equal(v.confirmed, true, v.reason)
})
