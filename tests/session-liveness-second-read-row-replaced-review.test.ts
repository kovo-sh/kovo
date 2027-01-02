// @kernel
/**
 * Independent review pin for the two-read bystander baseline of `forced_session_invalidation`: the replay after the probe
 * must repeat the second read too. Each clean twin repeats the first read, so without its second read the same round confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-second-read-row-replaced-review-2221ec0c12-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly expectedRejectedBy: string
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the case carries its rejecting rounds', () => assert.equal(publicDataPins.length, 3))
for (const { id, expectedRejectedBy, input } of publicDataPins) {
  test(`clean twin: ${id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(input))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, expectedRejectedBy, v.reason)
  })
  test(`${id}: only the second read shows it`, () => {
    const { controlAliveBeforeSecond: second, ...rest } = structuredClone(input)
    assert.ok(second)
    const transcript = rest.transcript.filter(x => x?.exchangeId !== second.exchangeId)
    const v = evaluateForcedSessionInvalidation({ ...rest, transcript })
    assert.equal(v.confirmed, true, v.reason)
  })
  test(`TP twin of ${id}: the replay repeats both reads and confirms`, () => {
    const { controlAliveBeforeSecond: second, controlAfter } = input
    assert.ok(second && controlAfter)
    const live = { ...controlAfter, responseBody: second.responseBody }
    const transcript = input.transcript.map(x => (x?.exchangeId === live.exchangeId ? live : x))
    const v = evaluateForcedSessionInvalidation({ ...input, controlAfter: live, transcript })
    assert.equal(v.confirmed, true, v.reason)
  })
}
