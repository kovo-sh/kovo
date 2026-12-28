/**
 * @kernel R3-05 review of ea05a36028: an API may take its idempotency key as a request body member. A later write under
 * a body key an earlier request already carried was answered from the store, so it explains no lost value; the same write
 * under a fresh body key still does. An unread earlier body may have carried the key.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { evaluateFuzzSubject } from '../scripts/lib/clean-twin-fuzz-shards.mts'

type Exchange = Record<string, unknown> & { readonly exchangeId: string }
interface Pin {
  readonly side: 'fp' | 'tp'
  readonly oracle: string
  readonly input: { readonly transcript: readonly Exchange[] } & Record<string, unknown>
}
const CASE = 'r305-protocol-state-body-idempotency-key-replay-ea05a3602884-fp'
const pins = (
  JSON.parse(readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8')) as {
    readonly r305Pins: readonly Pin[]
  }
).r305Pins
const pinOf = (side: Pin['side']): Pin => pins.find(p => p.side === side)!
const REJECTED = {
  confirmed: false,
  rejectedBy: 'authority_twin_mass_assign_restricted_not_persisted',
}
const CONFIRMED = { confirmed: true, rejectedBy: null }

/** The pin's verdict once `patch` rewrote its recorded transcript entries. */
const verdict = (pin: Pin, patch: (x: Exchange) => object = x => x) =>
  evaluateFuzzSubject({
    kind: 'oracle_input',
    oracle: pin.oracle,
    input: { ...pin.input, transcript: pin.input.transcript.map(patch) },
  })
const sending =
  (body: (key: string) => object) =>
  (x: Exchange): object => {
    const sent = x.requestJson as { idempotency_key?: string; role?: string } | undefined
    if (sent?.idempotency_key === undefined) return x
    return { ...x, requestJson: { role: sent.role, ...body(sent.idempotency_key) } }
  }

test('@kernel clean twin: a write replayed under its old body key explains no lost value', () => {
  assert.deepEqual(verdict(pinOf('fp')), REJECTED)
  const nested = sending(key => ({ meta: { idempotencyKey: key } }))
  assert.deepEqual(verdict(pinOf('fp'), nested), REJECTED)
})

test('@kernel clean twin: a key moved from the header to the body, or an unread earlier body, is still one', () => {
  const setup = (over: object) => (x: Exchange) =>
    x.exchangeId === 'kovo_cr_setup' ? { ...x, ...over } : x
  const inHeader = {
    requestJson: { role: 'user' },
    requestHeaders: { 'Idempotency-Key': 'setup-1' },
  }
  assert.deepEqual(verdict(pinOf('fp'), setup(inHeader)), REJECTED)
  const twoReadings = '{"idempotency_key":"restore-1","idempotency_key":"setup-1"}'
  const unread = { requestJson: undefined, requestBody: twoReadings }
  assert.deepEqual(verdict(pinOf('tp'), setup(unread)), REJECTED)
})

test('@kernel TP twin: the same write under a fresh body key explains the change', () => {
  assert.deepEqual(verdict(pinOf('tp')), CONFIRMED)
  const nested = sending(key => ({ meta: { idempotencyKey: key } }))
  assert.deepEqual(verdict(pinOf('tp'), nested), CONFIRMED)
})
