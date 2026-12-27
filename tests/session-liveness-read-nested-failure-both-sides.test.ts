// @kernel
/**
 * Both sides of the bystander liveness reading (c60-203906f340, recall-3a5777b548). Where a failure member sits in one
 * body cannot tell an expired session from a live viewer holding a past failure in a nested record. The wire can: the
 * live session is served again what it was served before the probe, the expired one is not (`wireResponseContinued`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateForcedSessionInvalidation,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-wrapped-coded-failure-slot-93b4ff1408fe-fp.json'
const { publicDataPins } = JSON.parse(readFileSync(new URL(CASE, import.meta.url), 'utf8')) as {
  readonly publicDataPins: readonly {
    readonly side: 'tp' | 'fp'
    readonly input: ForcedSessionInvalidationInput
  }[]
}
const confirming = publicDataPins.find(p => p.side === 'tp')
assert.ok(confirming)

/** The confirming round with the bystander's read answering `before`, then `after` the probe (transcript included). */
function verdict(before: unknown, after: unknown) {
  type Arm = { exchangeId: string; responseBody: string }
  const input = structuredClone(confirming!.input) as unknown as {
    controlAliveBefore: Arm
    controlAfter: Arm
    transcript?: Arm[]
  }
  for (const [arm, body] of [
    [input.controlAliveBefore, before],
    [input.controlAfter, after],
  ] as const) {
    arm.responseBody = JSON.stringify(body)
    for (const x of input.transcript ?? [])
      if (x.exchangeId === arm.exchangeId) x.responseBody = arm.responseBody
  }
  return evaluateForcedSessionInvalidation(input as unknown as ForcedSessionInvalidationInput)
}
const EXPIRED = { code: 401, error: 'unauthenticated' }
const VIEWER = { id: 7, name: 'Ada', theme: 'dark' }

describe('FP: every session expired, and the aggregate read says so inside its slots', () => {
  const shapes: Readonly<Record<string, (part: unknown) => unknown>> = {
    'named parts with a payload': p => ({ parts: [{ id: 'me', payload: p }] }),
    'a top-level list with bodies': p => [{ id: 'me', body: p }],
    'responses with their own status': p => ({
      responses: [{ id: '1', status: p === EXPIRED ? 401 : 200, body: p }],
    }),
  }
  for (const [label, shape] of Object.entries(shapes))
    test(label, () => {
      const v = verdict(shape(VIEWER), shape(EXPIRED))
      assert.equal(v.confirmed, false, v.reason)
    })
})

describe('FP: the expired read keeps the skeleton of the live one and only its scalars degrade', () => {
  const pairs: Readonly<Record<string, readonly [unknown, unknown]>> = {
    'status 200 -> 401': [
      { responses: [{ id: '1', status: 200, body: { note: 'ok' } }] },
      { responses: [{ id: '1', status: 401, body: { note: 'ok' } }] },
    ],
    'authenticated true -> false': [
      { session: { authenticated: true }, posts: [{ id: 'p1' }] },
      { session: { authenticated: false }, posts: [{ id: 'p1' }] },
    ],
  }
  for (const [label, [before, after]] of Object.entries(pairs))
    test(label, () => {
      const v = verdict(before, after)
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'forced_session_invalidation_control_session_ended')
    })
})

describe('TP: the bystander is served the same viewer before and after the probe', () => {
  const bodies: Readonly<Record<string, unknown>> = {
    'plain viewer': VIEWER,
    'viewer with a failed last job': { ...VIEWER, lastJob: { id: 4, error: 'timeout' } },
    'viewer with an unfinished sync': { ...VIEWER, sync: { at: 'monday', success: false } },
  }
  for (const [label, body] of Object.entries(bodies))
    test(label, () => {
      const v = verdict(body, body)
      assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    })
  test('viewer beside a public feed that grew meanwhile', () => {
    const page = (...ids: string[]) => ({ viewer: VIEWER, posts: ids.map(id => ({ id })) })
    const v = verdict(page('p1'), page('p1', 'p2'))
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
  })
})
