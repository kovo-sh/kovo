// @kernel
/**
 * C60-1FILE-PROTOCOL-STATE-HELPERS (<1s, $0): `protocol-state-helpers.ts` reads host sequence / order and request
 * bodies only through sealed `EvidenceView`s.
 *   - Sequence: `targetOf` / `armsDistinct` / `windowMutation` identity checks use the sealed completion-seq relation
 *     (an unsequenced, negative or repeated seq fails closed; aliases stay `missing_transcript`).
 *   - Order: `windowMutation` places an uncited write by host `[sentOrder, doneOrder]` stamps when consistently stamped
 *     (a write in flight across a boundary arm straddles in); an unplaced entry straddles in (QA-A66FA24EF n2);
 *     `spanPrecedes` never orders a straddling, half-stamped or mixed-stamp pair. Wholly unstamped arms keep seq order.
 *   - Bodies: raw wire text wins over the folded `requestJson` record; a repeated JSON / form key is unobserved (never
 *     a twin, never credits a restricted field); presence scans still read the raw text.
 * The rejecting corpus case `r305-c60-protocol-state-helpers-ev-straddle-fp` (and its evPins) is run here.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as H from '../src/server/kernel/oracles/protocol-state-helpers.ts'
import { evaluateProtocolStateOracle } from '../src/server/kernel/oracles/protocol-state.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-protocol-state-helpers-ev-straddle-fp'
const HELPERS = 'src/server/kernel/oracles/protocol-state-helpers.ts'

type Rec = H.ProtocolExchange & Record<string, unknown>
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: Record<string, unknown>
}
const corpus = JSON.parse(
  readFileSync(join(ROOT, 'tests/parity/corpus', `${CASE_ID}.json`), 'utf8'),
) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] }; evPins: Pin[] }

const ex = (id: string, seq: unknown, over: Record<string, unknown> = {}): Rec =>
  ({
    exchangeId: id,
    seq,
    origin: 'https://app.example.test',
    method: 'GET',
    pathAndQuery: '/api/v1/items',
    status: 200,
    ...over,
  }) as Rec
const stamped = (id: string, seq: number, sent: number | null, done: number | null, over = {}) =>
  ex(id, seq, { sentOrder: sent, doneOrder: done, ...over })
const write = (id: string, seq: number, over: Record<string, unknown> = {}) =>
  ex(id, seq, { method: 'PATCH', requestJson: { bio: 'x' }, ...over })
const JSON_CT = { 'content-type': 'application/json' }
const FORM_CT = { 'content-type': 'application/x-www-form-urlencoded' }

describe('C60 protocol-state-helpers corpus pins (@kernel)', () => {
  it('ships rejecting straddle / raw-wire FP pins with confirming clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes(HELPERS))
    assert.deepEqual([...new Set(corpus.evPins.map(p => p.side))].sort(), ['fp', 'tp'])
    for (const p of corpus.evPins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

describe('sealed host sequence (@kernel)', () => {
  it('targetOf admits only a non-negative safe-integer seq, independent of the envelope', () => {
    for (const seq of [0, 7]) assert.ok(H.targetOf(ex('a', seq)))
    assert.ok(H.targetOf(ex('a', 3, { status: null })))
    for (const seq of [-1, 1.5, Number.NaN, '3', undefined, Number.MAX_SAFE_INTEGER + 1])
      assert.equal(H.targetOf(ex('a', seq)), null, String(seq))
  })

  it('armsDistinct fails closed on a repeated id, a repeated seq or an unsequenced arm', () => {
    assert.equal(H.armsDistinct([ex('a', 1), ex('b', 2), ex('c', 3)]), true)
    assert.equal(H.armsDistinct([ex('a', 1), ex('b', 1)]), false)
    assert.equal(H.armsDistinct([ex('a', 1), ex('a', 2)]), false)
    assert.equal(H.armsDistinct([ex('a', 1), ex('b', undefined)]), false)
    // Stamps never make two equal completion seqs distinct.
    assert.equal(H.armsDistinct([stamped('a', 1, 2, 3), stamped('b', 1, 4, 5)]), false)
  })
})

describe('windowMutation through sealed ledgers (@kernel)', () => {
  const s = ex('s', 1)
  const e = ex('e', 5)
  const run = (transcript: unknown, timed = false, cited: Rec[] = [s, e], a = s, b = e) =>
    H.windowMutation(transcript, cited, a, b, timed)

  it('unstamped arms keep the completion-seq window', () => {
    const inside = write('w', 3)
    assert.equal(run([s, inside, e]), inside)
    assert.equal(run([s, e, write('w', 7)]), null)
    assert.equal(run([s, e, write('w', 7)], true), 'missing_transcript')
    assert.equal(run([s, e, ex('r', 3)]), null)
  })

  it('a consistently stamped write in flight across a boundary arm straddles in', () => {
    const [ss, se] = [stamped('s', 1, 2, 3), stamped('e', 5, 10, 11)]
    const straddle = write('w', 7, { sentOrder: 10, doneOrder: 12 })
    assert.equal(run([ss, se, straddle], false, [ss, se], ss, se), straddle)
    const early = write('w', 0, { sentOrder: 1, doneOrder: 3 })
    assert.equal(run([early, ss, se], false, [ss, se], ss, se), early)
    const after = write('w', 7, { sentOrder: 12, doneOrder: 13 })
    assert.equal(run([ss, se, after], false, [ss, se], ss, se), null)
  })

  it('an unplaced (mixed / half-stamped) write straddles in (QA-A66FA24EF n2: never cleared by completion seq)', () => {
    const [ss, se] = [stamped('s', 1, 2, 3), stamped('e', 5, 10, 11)]
    const late = write('w', 7)
    assert.equal(run([ss, se, late], false, [ss, se], ss, se), late)
    const half = write('w', 3, { sentOrder: 4, doneOrder: null })
    assert.equal(run([ss, half, se], false, [ss, se], ss, se), half)
  })

  it('aliases, repeats and malformed entries fail closed; cited arms are skipped', () => {
    assert.equal(run([s, e]), null)
    assert.equal(run({}), 'missing_transcript')
    assert.equal(run([s, e, write('s', 9)]), 'missing_transcript')
    assert.equal(run([s, e, write('x', 5)]), 'missing_transcript')
    assert.equal(run([s, e, write('x', 8), write('y', 8)]), 'missing_transcript')
    assert.equal(run([s, e, ex('x', 8), ex('x', 9)]), 'missing_transcript')
    assert.equal(run([s, e, ex('x', -2)]), 'missing_transcript')
    assert.equal(run([s, e, null]), 'missing_transcript')
  })
})

describe('spanPrecedes over sealed host order (@kernel)', () => {
  it('unstamped pairs keep seq order; stamped pairs need done < sent', () => {
    assert.equal(H.spanPrecedes(ex('a', 1), ex('b', 2)), true)
    assert.equal(H.spanPrecedes(ex('b', 2), ex('a', 1)), false)
    assert.equal(H.spanPrecedes(stamped('a', 1, 2, 3), stamped('b', 2, 4, 5)), true)
    assert.equal(H.spanPrecedes(stamped('a', 1, 2, 5), stamped('b', 2, 4, 6)), false)
  })

  it('a half-stamped or mixed-stamp pair never precedes', () => {
    assert.equal(H.spanPrecedes(stamped('a', 1, 2, null), stamped('b', 2, 4, 5)), false)
    assert.equal(H.spanPrecedes(stamped('a', 1, 2, 3), ex('b', 2)), false)
    assert.equal(H.spanPrecedes(null, ex('b', 2)), false)
  })

  it('wall-clock spans still bind once either arm is spanned', () => {
    const a = ex('a', 1, { startedAtMs: 0, endedAtMs: 10 })
    assert.equal(H.spanPrecedes(a, ex('b', 2, { startedAtMs: 10, endedAtMs: 20 })), true)
    assert.equal(H.spanPrecedes(a, ex('b', 2, { startedAtMs: 5, endedAtMs: 20 })), false)
    assert.equal(H.spanPrecedes(a, ex('b', 2)), false)
  })
})

describe('sealed request bodies: raw wire over the folded record (@kernel)', () => {
  const post = (id: string, over: Record<string, unknown>) =>
    write(id, 1, { requestHeaders: JSON_CT, ...over })
  const dup = '{"role":"user","role":"admin"}'

  it('sameRequest compares raw wire bodies; a repeated JSON key is never a twin', () => {
    const rec = { role: 'admin' }
    const a = post('a', { requestJson: rec, requestBody: '{"role":"admin","name":"m"}' })
    const b = post('b', { requestJson: rec, requestBody: '{"name":"m","role":"admin"}' })
    assert.equal(H.sameRequest(a, b), true)
    assert.equal(
      H.sameRequest(a, post('c', { requestJson: rec, requestBody: '{"role":"user"}' })),
      false,
    )
    const d1 = post('d1', { requestJson: rec, requestBody: dup })
    assert.equal(H.sameRequest(d1, post('d2', { requestJson: rec, requestBody: dup })), false)
    assert.equal(
      H.sameRequest(post('r1', { requestJson: rec }), post('r2', { requestJson: rec })),
      true,
    )
  })

  it('requestText / requestTextModulo never equate or credit an unobserved body', () => {
    const d1 = post('d1', { requestBody: dup })
    const d2 = post('d2', { requestBody: dup })
    assert.notEqual(H.requestText(d1), H.requestText(d2))
    assert.equal(H.requestTextModulo(d1, 'admin'), null)
    assert.notEqual(
      H.requestTextModulo(post('o', { requestBody: '{"role":"admin"}' }), 'admin'),
      null,
    )
  })

  it('requestCarries scans the raw text (two readings included), never a record the wire lacks', () => {
    assert.equal(H.requestCarries(post('a', { requestBody: dup }), 'admin'), true)
    assert.equal(H.requestCarries(post('b', { requestJson: { role: 'admin' } }), 'admin'), true)
    const lying = post('c', { requestJson: { role: 'admin' }, requestBody: '{"role":"user"}' })
    assert.equal(H.requestCarries(lying, 'admin'), false)
  })

  it('probeBodyGap credits one raw reading (JSON or single-Content-Type form) only', () => {
    const wp = ['role']
    assert.equal(
      H.probeBodyGap(post('j', { requestBody: '{"role":"admin"}' }), wp, 'admin', false),
      null,
    )
    assert.equal(
      H.probeBodyGap(post('r', { requestJson: { role: 'admin' } }), wp, 'admin', false),
      null,
    )
    const form = write('f', 1, { requestHeaders: FORM_CT, requestBody: 'role=admin&name=m' })
    assert.equal(H.probeBodyGap(form, wp, 'admin', false), null)
    const missing = 'probe_missing_restricted_field'
    // QA-365D135ED: a repeated-key (unobserved) body is missing evidence, never an observed absence.
    const unobserved = 'probe_restricted_field_unobserved'
    const formDup = write('g', 1, { requestHeaders: FORM_CT, requestBody: 'role=user&role=admin' })
    assert.equal(H.probeBodyGap(formDup, wp, 'admin', false), unobserved)
    assert.equal(
      H.probeBodyGap(
        post('d', { requestJson: { role: 'admin' }, requestBody: dup }),
        wp,
        'admin',
        false,
      ),
      unobserved,
    )
    const lying = post('l', { requestJson: { role: 'admin' }, requestBody: '{"role":"user"}' })
    assert.equal(H.probeBodyGap(lying, wp, 'admin', false), missing)
  })

  it('readbackEchoes and twinSignature see raw-wire body differences the record hides', () => {
    const rec = { q: 1 }
    const before = ex('b', 1, { requestJson: rec, requestBody: '{"q":1}' })
    const after = ex('a', 2, { requestJson: rec, requestBody: '{"q":1,"v":"admin"}' })
    assert.equal(H.readbackEchoes(after, before, 'zzz'), true)
    assert.equal(
      H.readbackEchoes(ex('a', 2, { requestJson: rec, requestBody: '{"q":1}' }), before, 'zzz'),
      false,
    )
    assert.notEqual(
      H.twinSignature([before]),
      H.twinSignature([{ ...after, principalId: before.principalId }]),
    )
  })
})

describe('R3-05 review: decoded JSON scalar bodies keep their identity (@kernel)', () => {
  const REVIEW_ID = 'r305-c60-psh-review-json-scalar-body-echo-fp'
  const review = JSON.parse(
    readFileSync(join(ROOT, 'tests/parity/corpus', `${REVIEW_ID}.json`), 'utf8'),
  ) as { side: string; expected: { confirmed: boolean }; evPins: Pin[] }
  const body = (id: string, raw?: string) =>
    ex(id, 1, { method: 'POST', ...(raw === undefined ? {} : { requestBody: raw }) })

  it('a JSON string-literal readback body is an echo source, never the body-less twin', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    for (const p of review.evPins) {
      const v = evaluateProtocolStateOracle(p as never)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('distinct scalar bodies, a scalar body and none, and null and none never compare equal', () => {
    assert.equal(H.sameRequest(body('a', '"alice"'), body('b', '"bob"')), false)
    assert.equal(H.sameRequest(body('a'), body('b', '"bob"')), false)
    assert.equal(H.sameRequest(body('a'), body('b', 'null')), false)
    assert.equal(H.readbackEchoes(body('a', '"admin"'), body('b'), 'admin'), true)
    assert.notEqual(H.requestText(body('a', '"x"')), H.requestText(body('a', '"y"')))
    assert.equal(H.sameRequest(body('a', '"same"'), body('b', ' "same" ')), true)
    assert.equal(H.sameRequest(body('a', '{"x":1,"y":2}'), body('b', '{"y":2,"x":1}')), true)
    assert.equal(H.requestTextModulo(body('a', '"tok-123"'), 'tok-123') !== null, true)
  })
})
