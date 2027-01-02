/**
 * @kernel R3-05 review of 51a2c0827c: an idempotency key may sit in a wrapper member (`idempotency: { key }`) or in the
 * query, and a response body may attest the replay. A later write an earlier request's key, or its own response, shows to
 * be a replay explains no lost value; the same write under a fresh key still does.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'

type Exchange = Record<string, unknown> & { readonly exchangeId: string }
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly expectedRejectedBy?: string
  readonly input: { readonly transcript: readonly Exchange[] } & Record<string, unknown>
}
const CASE = 'r305-protocol-state-nested-idempotency-key-replay-51a2c0827cd2-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8')) as {
    readonly r305Pins: readonly Pin[]
  }
).r305Pins

const verdict = (pin: Pin, patch: (x: Exchange) => object = x => x) =>
  evaluateFuzzSubject({
    kind: 'oracle_input',
    oracle: pin.oracle,
    input: { ...pin.input, transcript: pin.input.transcript.map(patch) },
  })

for (const pin of pins)
  test(`@kernel ${pin.side} twin: ${pin.id}`, () => {
    assert.deepEqual(verdict(pin), {
      confirmed: pin.side === 'tp',
      rejectedBy: pin.expectedRejectedBy ?? null,
    })
  })

test('@kernel TP twin: a response body that echoes the fresh key, or denies a replay, keeps the finding', () => {
  const responseBody = JSON.stringify({
    ok: true,
    idempotency: { key: 'restore-1', replayed: false },
  })
  const tp = pins.find(p => p.side === 'tp')!
  const echoed = verdict(tp, x => (x.exchangeId === 'kovo_cr_retry' ? { ...x, responseBody } : x))
  assert.deepEqual(echoed, { confirmed: true, rejectedBy: null })
})
