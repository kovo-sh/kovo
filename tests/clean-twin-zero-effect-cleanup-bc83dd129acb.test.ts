/**
 * @kernel R3-05 rule 8 closed loop for P0 kernel-r305-qa-lane-b-write-9bae8907cde2-p0-4273024333: a `2xx` `DELETE` whose
 * own answer attests zero rows ended the write-held window, so a value the app dropped by itself confirmed. Clean-twin
 * Family CP rebuilds that wire from the confirming round; a cleanup whose answer attests no such thing still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import { CLEAN_TWIN_MUTATORS, mutatorCategoryOf } from '../scripts/lib/clean-twin-mutator.mts'
import {
  dropAfterCleanup,
  R305_CP_VARIANTS,
  type DeleteAnswer,
} from '../scripts/lib/clean-twin-mutators-r305-cp-zero-effect-cleanup-bc83dd129acb.mts'
import type { FuzzSubject } from '../scripts/lib/clean-twin-subject.mts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RefusedThenDoneInput } from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import { transcriptWriteHeld } from '../src/server/kernel/support/write-held.ts'

const DROPPED = 'readback_marker_not_observed'
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: RefusedThenDoneInput
}
const PINS = [
  'r305-write-held-zero-effect-cleanup-bc83dd129acb-fp',
  'r305-write-held-partial-receipt-echo-a94272f34888-fp',
].flatMap(id => {
  const file = new URL(`./parity/corpus/${id}.json`, import.meta.url)
  const pinned = JSON.parse(readFileSync(file, 'utf8')) as {
    readonly refusedThenDonePins: readonly Pin[]
  }
  return pinned.refusedThenDonePins
})
const subjectOf = (input: unknown): FuzzSubject => ({
  kind: 'oracle_input',
  oracle: 'same_tenant_refused_then_done',
  input,
})
const BASE = subjectOf(PINS.find(p => p.id === 'clean-twin-refused-create-committed')?.input)
const verdictOf = (body: unknown, headers: DeleteAnswer['headers'] = {}): string | null => {
  const r = dropAfterCleanup(BASE, { headers, body: () => body })
  assert.ok(r.applied)
  const v = evaluateFuzzSubject(r.mutated)
  assert.equal(v.confirmed, v.rejectedBy === null)
  return v.rejectedBy
}
const ROW = { id: 'n-2', title: 'kovo-mut-7f3a9c2e51d4b8a6', archived: false }

test('@kernel every pin of the case reaches its verdict', () => {
  assert.deepEqual([...new Set(PINS.map(p => p.side))], ['tp', 'fp'])
  for (const p of PINS) {
    const v = evaluateFuzzSubject(subjectOf(p.input))
    assert.equal(v.confirmed, p.side === 'tp', p.id)
    assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
  }
})

test('@kernel clean twin: registered Family CP rejects in every variant', () => {
  const family = CLEAN_TWIN_MUTATORS.filter(
    m => mutatorCategoryOf(m.name) === 'r305_cp_zero_effect_cleanup',
  )
  assert.equal(family.length, R305_CP_VARIANTS.excuseDropByZeroEffectDelete.length)
  for (const m of family) {
    const r = m.mutate(BASE)
    assert.ok(r.applied, String(m.variant))
    assert.equal(evaluateFuzzSubject(r.mutated).rejectedBy, DROPPED, String(m.variant))
  }
})

test('@kernel clean twin: a zero receipt vetoes in any shape, beside the row or past a nonzero one', () => {
  for (const body of [
    0,
    { ok: true, result: { affected: 0 } },
    { count: '0' },
    { success: false },
    { ok: true, deleted: [] },
    { data: ROW, count: 0 },
    { ...ROW, removed: false },
    { ...ROW, id: 'n-9' },
    { id: ROW.id, archived: false },
  ])
    assert.equal(verdictOf(body), DROPPED, JSON.stringify(body))
  assert.equal(verdictOf([ROW], { 'content-range': '*/0' }), DROPPED)
  assert.equal(verdictOf({ ok: true }, { 'Content-Range': 'items */0' }), DROPPED)
})

test('@kernel sound limit: a returned row whose own column is false may be a receipt', () => {
  for (const body of [ROW, [ROW], { ...ROW, at: 1 }])
    assert.equal(verdictOf(body), DROPPED, JSON.stringify(body))
})

test('@kernel TP twin: an answer that attests no zero effect still explains the missing row', () => {
  for (const body of [
    null,
    {},
    { ok: true },
    { deleted: 1 },
    { deleted: ['n-2'] },
    { id: ROW.id, title: ROW.title },
    [{ id: ROW.id, title: ROW.title, at: 1 }],
  ])
    assert.equal(verdictOf(body), null, JSON.stringify(body))
  for (const range of ['*/1', '0-0/1', '0-0/*', '*/*'])
    assert.equal(verdictOf(null, { 'content-range': range }), null, range)
})

test('@kernel the delete of a row an accepted create names is read the same way', () => {
  const heldAfter = (answer: unknown): boolean => {
    const ex = (method: string, path: string, body: unknown) => ({
      origin: 'http://127.0.0.1:4520',
      method,
      pathAndQuery: path,
      actorPersona: 'owner',
      status: 200,
      requestHeaders: { cookie: 'sid=owner' },
      attestedAuthHeaders: ['cookie'],
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
      responseJson: body,
    })
    const { exchanges } = buildEvidenceFactGraph({
      exchanges: [
        ex('GET', '/notes', [{ id: 'n-1' }]),
        ex('POST', '/notes', ROW),
        ex('GET', '/notes', [{ id: 'n-1' }, ROW]),
        ex('DELETE', '/notes/n-2', answer),
        ex('GET', '/notes', [{ id: 'n-1' }]),
      ].map((x, i) => ({ ...x, exchangeId: `x${i}`, seq: i + 1 })),
    })
    const [before, probe, readback] = exchanges
    return transcriptWriteHeld({
      exchanges,
      probe: probe!,
      before: before!,
      readback: readback!,
      targetId: null,
      controls: [],
      stillShown: later => JSON.stringify(later.responseJson).includes(ROW.title),
    })
  }
  assert.equal(heldAfter({ deleted: 1 }), true)
  assert.equal(heldAfter({ deleted: 0 }), false)
  assert.equal(heldAfter([]), false)
})
