/**
 * Protocol-state typed outcome reads (@kernel): the `mixed_op_race` forged-redemption control and the
 * `auth_state_machine` transition read wire outcomes through `TypedOutcome` / `foldSealedOutcome`, never raw statuses.
 *
 * - A `2xx` forged control is a refusal only when its sealed raw-wire fold is a non-`ok` envelope with no surviving data:
 *   GraphQL partial data, a typed sibling denial beside data, or a duplicate JSON key never certifies the redeemer.
 * - The auth-state-machine `3xx` transition credit reads `outcomeIsRedirect(foldStatus(..))`: identical to the legacy
 *   band on every integer status; a fractional / non-finite status now fails closed (`ambiguous`).
 * Pins: `tests/parity/corpus/r305-c84-w2-outcome-a-forged-partial-fp.json` `c13Pins`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  evaluateProtocolStateOracle,
  type MixedOpRaceInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { foldStatus, outcomeIsRedirect } from '../src/server/kernel/support/typed-outcome.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: 'mixed_op_race'
  readonly expectedRejectedBy?: string
  readonly input: MixedOpRaceInput
}
const CORPUS = join(
  import.meta.dirname,
  'parity',
  'corpus',
  'r305-c84-w2-outcome-a-forged-partial-fp.json',
)
const CASE = JSON.parse(readFileSync(CORPUS, 'utf8')) as {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c13Pins: readonly Pin[]
}
const pin = (id: string): Pin => {
  const p = CASE.c13Pins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p)
}
const run = (p: Pin) => evaluateProtocolStateOracle(p as never)
type Forged = Record<string, unknown>
const forgedOf = (p: Pin): Forged => {
  assert.equal(p.input.witness.kind, 'redeemed_artifact')
  return p.input.witness.forgedControls[0]!.exchange as unknown as Forged
}

describe('mixed_op_race forged-redemption control reads its sealed outcome (@kernel)', () => {
  it('corpus pins: every bypass variant rejects at its pinned gate and every clean twin confirms', () => {
    assert.equal(CASE.side, 'fp')
    assert.equal(CASE.expected.confirmed, false)
    assert.deepEqual(
      [...new Set(CASE.c13Pins.map(p => p.side))].sort(),
      ['fp', 'tp'],
      'pins carry both sides',
    )
    for (const p of CASE.c13Pins) {
      const v = run(p)
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })

  it('GraphQL partial data beside errors[] is a served ok, not a refusal, even with only a pre-parsed body', () => {
    const p = pin('c84-w2-forged-graphql-partial-data-fp')
    const fc = forgedOf(p)
    delete fc.responseBody
    assert.equal(run(p).rejectedBy, 'mixed_op_race_forged_redemption_accepted')
  })

  it('a GraphQL refusal with data null beside the field error certifies the redeemer', () => {
    const v = run(pin('c84-w2-forged-graphql-refusal-clean-twin'))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('a repeated errors key on the raw wire never reads as the pre-parsed last-wins refusal', () => {
    const p = pin('c84-w2-forged-duplicate-errors-key-fp')
    assert.ok(Array.isArray((forgedOf(p).responseJson as { errors?: unknown }).errors))
    assert.equal(run(p).rejectedBy, 'mixed_op_race_forged_redemption_accepted')
    // The same refusal with a single, unambiguous errors key and null data is the clean twin.
    const twin = pin('c84-w2-forged-duplicate-errors-key-fp')
    const fc = forgedOf(twin)
    const body = { data: { validateVoucher: null }, errors: [{ message: 'unknown voucher' }] }
    fc.responseJson = body
    fc.responseBody = JSON.stringify(body)
    assert.equal(run(twin).confirmed, true)
  })

  it('a non-2xx forged refusal still reads from the wire status alone (404 certifies, 503 does not)', () => {
    for (const [status, confirmed] of [
      [404, true],
      [503, false],
    ] as const) {
      const p = pin('c84-w2-forged-graphql-partial-data-fp')
      forgedOf(p).status = status
      assert.equal(run(p).confirmed, confirmed, `status ${status}`)
    }
  })
})

describe('mixed_op_race forged control: an RPC error slot beside a result slot is served data (@kernel)', () => {
  it('review pin: single-item tRPC / JSON-RPC error+result never certifies; error-only twins confirm', () => {
    const review = JSON.parse(
      readFileSync(
        join(CORPUS, '..', 'r305-c84-w2-review-forged-trpc-mixed-batch-fp.json'),
        'utf8',
      ),
    ) as typeof CASE
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual([...new Set(review.c13Pins.map(p => p.side))].sort(), ['fp', 'tp'])
    for (const p of review.c13Pins) {
      const v = run(structuredClone(p))
      if (p.side === 'tp') assert.equal(v.confirmed, true, `${p.id}: ${v.rejectedBy} ${v.reason}`)
      else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${p.id}: ${v.reason}`)
    }
  })
})

describe('auth_state_machine transition credit reads the typed redirect outcome (@kernel)', () => {
  it('outcomeIsRedirect(foldStatus(s)) equals the legacy 3xx band on integers; fractional statuses fail closed', () => {
    const legacy = (s: unknown): boolean => typeof s === 'number' && s >= 300 && s < 400
    const samples: unknown[] = [null, undefined, Number.NaN, 302.5, -1, 1e9]
    for (let s = 0; s < 1200; s++) samples.push(s)
    for (const s of samples) {
      if (typeof s === 'number' && !Number.isInteger(s)) {
        // Fractional / non-finite statuses fold to `ambiguous` (fail closed), never a redirect.
        assert.equal(outcomeIsRedirect(foldStatus(s)), false, String(s))
        continue
      }
      assert.equal(
        outcomeIsRedirect(foldStatus(s as number | null | undefined)),
        legacy(s),
        String(s),
      )
    }
  })
})
