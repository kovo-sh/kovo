// @kernel @fixes pmr-890f2c56afbd
/**
 * R3-05 closed loop: a create sent again under the same own id never explains why the record it made is gone. Family
 * `r305_dm_webhook_redelivered_create` builds the listed-once-then-dropped twin from every confirming webhook round. The
 * TP twins replace the second delivery with an accepted delete of the row, or change a record that was there before.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  R305_DM_REDELIVERY,
  R305_DM_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-dm-webhook-redelivered-create-890f2c56afbd.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { recordedFact, writesCreditedTarget } from '../src/server/kernel/support/write-held.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
/** The delete twins below still confirm, so the dropped record alone is what this refuses. */
const UNBOUND = 'proof_receipt/webhook:oracle_disagreement'
const pin = corpus.find(c => c.id === 'r305-webhook-redelivered-create-890f2c56afbd-fp')!

/** `c` with the exchange `id` turned into an accepted delete of the listed delivery. */
const deletingInstead = (c: CorpusCase, id: string): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => {
    if (x.id !== id) return x
    const { requestJson, ...rest } = x
    const { event } = requestJson as { event: { id: string } }
    const list = c.exchanges.findLast(r => r.method === 'GET')!.pathAndQuery
    return { ...rest, method: 'DELETE', pathAndQuery: `${list}/${event.id}`, status: 204, body: '' }
  }),
})

test('FP pin: a second delivery under the same event id explains no dropped record', () => {
  const v = replayCase(pin)
  assert.equal(v.confirmed, false)
  assert.equal(v.reason, UNBOUND)
  assert.equal(replayCase(deletingInstead(pin, 'redelivery')).confirmed, true, 'TP twin')
})

test('FP: family r305_dm_webhook_redelivered_create, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dm_webhook_redelivered_create',
  )
  assert.equal(points.length, R305_DM_VARIANTS.redeliverDroppedWebhook.length)
  const mutated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || !replayCase(c).confirmed) continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const label = `${c.id} ${String(p.variant)}`
      const mutant = r.mutated.input as CorpusCase
      const v = replayCase(mutant)
      assert.equal(v.confirmed, false, label)
      assert.equal(v.reason, UNBOUND, label)
      const twin = replayCase(deletingInstead(mutant, R305_DM_REDELIVERY))
      assert.equal(twin.confirmed, true, `${label}: ${twin.reason}`)
      assert.equal(p.mutate(r.mutated).applied, false, 'never mutates twice')
      mutated.add(c.id)
    }
  assert.ok(mutated.has('r305-c60whk-sibling-fields-bound-tp'), [...mutated].join())
})

const fact = (method: string, pathAndQuery: string, over: object) => {
  const built = recordedFact({
    ...{ id: 'x', arm: 'setup', method, pathAndQuery, route: pathAndQuery, status: 200 },
    actor: { handle: 'owner-a', role: null, tenant: null, auth: 'bearer', sameSite: null },
    ...{ origin: 'https://app-a.example.test', startedAt: 1, endedAt: 2 },
    ...{ requestHeaders: { 'content-type': 'application/json' } },
    ...{ responseHeaders: { 'content-type': 'application/json' }, ...over },
  })
  assert.ok(built)
  return built
}
const read = (json: unknown) =>
  fact('GET', '/api/me/items', { json, body: JSON.stringify(json), requestHeaders: {} })
const send = (method: string, path: string, requestJson: object) =>
  fact(method, path, { requestJson, json: { ok: true }, body: '{"ok":true}' })
/** Whether a second write of the same request shape, with another note, explains what became of record 7. */
const explains = (method: string, path: string, before: unknown): boolean =>
  writesCreditedTarget(send(method, path, { id: 7, note: 'old' }), {
    probe: send(method, path, { id: 7, note: 'new' }),
    before: before === null ? null : read(before),
    readback: read({
      items: [
        { id: 3, note: 'x' },
        { id: 7, note: 'new' },
      ],
    }),
    ...{ targetId: null, leakedRowId: '7' },
  })

test('a rewrite explains a change only of a record the probe did not create', () => {
  const held = { items: [{ id: 7, note: 'old' }] }
  const absent = { items: [{ id: 3, note: 'x' }] }
  const otherKind = { items: [{ id: 3, note: 'x', customer: { id: 7 } }] }
  for (const path of ['/api/items/save', '/api/items/7']) {
    assert.equal(explains('POST', path, held), true, `TP: ${path}`)
    assert.equal(explains('POST', path, absent), false, `FP: created by the probe, ${path}`)
    assert.equal(explains('POST', path, otherKind), false, `FP: another kind of record, ${path}`)
    assert.equal(explains('POST', path, null), false, `FP: no read before the probe, ${path}`)
  }
  assert.equal(explains('PATCH', '/api/items/7', absent), true, 'TP: a partial update of its path')
  assert.equal(explains('PATCH', '/api/items/7', null), true, 'TP: a partial update of its path')
  assert.equal(explains('PATCH', '/api/items/save', absent), false)
})
