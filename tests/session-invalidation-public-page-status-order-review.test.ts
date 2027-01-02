// @kernel
/**
 * Independent review pin for `forced_session_invalidation`: a later page is excused as public only when its status and raw
 * body are the anonymous ones too. Each clean twin confirms once the owner's page is made equal to the anonymous one.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { ProtocolReadArm } from '../src/server/kernel/oracles/protocol-state.ts'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-public-page-status-order-review-a71dac3a63-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly expectedRejectedBy: string | null
    readonly input: ForcedSessionInvalidationInput
  }[]
}

test('the case pins both sides of the boundary', () =>
  assert.deepEqual(
    publicDataPins.map(p => p.side),
    ['fp', 'fp', 'fp', 'tp'],
  ))
for (const { id, side, expectedRejectedBy, input } of publicDataPins) {
  test(`${side}: ${id}`, () => {
    const v = evaluateForcedSessionInvalidation(structuredClone(input))
    assert.equal(v.confirmed, side === 'tp', v.reason)
    assert.equal(v.rejectedBy ?? null, expectedRejectedBy, v.reason)
  })
  test(`TP twin: ${id} with equal pages confirms`, () => {
    const transcript = input.transcript as readonly ProtocolReadArm[]
    const { status, responseBody } = transcript.at(-1)! as Required<ProtocolReadArm>
    const equal = transcript.map((x, i) =>
      i === transcript.length - 2 ? { ...x, status, responseBody } : x,
    )
    const v = evaluateForcedSessionInvalidation({ ...input, transcript: equal })
    assert.equal(v.confirmed, true, v.reason)
  })
}
