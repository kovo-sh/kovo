// @kernel
/**
 * Both sides of the liveness reading (c60-203906f340, recall-3a5777b548, pmr-94f11c24bb37). Where a failure member sits in
 * one body cannot tell an expired session from a live viewer holding a past failure in a nested record, so no read credits
 * a failure wrapped in a record. A failure inside a list row reads as that row's data; there the bystander must also be
 * served again what it was served before the probe (`wireResponseContinued`).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  evaluateCredentialRotation,
  evaluateForcedSessionInvalidation,
  type CredentialRotationInput,
  type ForcedSessionInvalidationInput,
} from '../src/server/kernel/oracles/protocol-state-reauth.ts'

const CASE = './parity/corpus/r305-fsi-wrapped-coded-failure-slot-93b4ff1408fe-fp.json'
const { publicDataPins, rotationReadbackPins } = JSON.parse(
  readFileSync(new URL(CASE, import.meta.url), 'utf8'),
) as {
  readonly publicDataPins: readonly {
    readonly side: 'tp' | 'fp'
    readonly input: ForcedSessionInvalidationInput
  }[]
  readonly rotationReadbackPins: readonly {
    readonly side: 'tp' | 'fp'
    readonly input: CredentialRotationInput
  }[]
}
const confirming = publicDataPins.find(p => p.side === 'tp')
const confirmingRotation = rotationReadbackPins.find(p => p.side === 'tp')
assert.ok(confirming && confirmingRotation)

/** `input` with each named arm answering its body (transcript included). */
function answering<I>(input: I, bodies: Readonly<Record<string, unknown>>): I {
  type Arm = { exchangeId: string; responseBody: string }
  const copy = structuredClone(input) as I & Record<string, Arm> & { transcript?: Arm[] }
  for (const [name, body] of Object.entries(bodies)) {
    const arm = copy[name] as Arm
    arm.responseBody = JSON.stringify(body)
    for (const x of copy.transcript ?? [])
      if (x.exchangeId === arm.exchangeId) x.responseBody = arm.responseBody
  }
  return copy
}
/** The confirming round with the bystander's read answering `before`, then `after` the probe. */
const verdict = (before: unknown, after: unknown) =>
  evaluateForcedSessionInvalidation(
    answering(confirming.input, { controlAliveBefore: before, controlAfter: after }),
  )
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
      assert.equal(v.rejectedBy, 'forced_session_invalidation_control_response_changed')
    })
})

/** Every read judged on one body, and the reject code of its oracle when that body is no served read. */
const UNARY: Readonly<
  Record<string, readonly [string, (body: unknown) => ReturnType<typeof verdict>]>
> = {
  'credential_rotation newSessionReadback': [
    'step_up_bypass_new_session_unattested',
    body =>
      evaluateCredentialRotation(answering(confirmingRotation.input, { newSessionReadback: body })),
  ],
  'forced_session_invalidation victimAliveBefore': [
    'forced_session_invalidation_victim_not_alive_before',
    body =>
      evaluateForcedSessionInvalidation(answering(confirming.input, { victimAliveBefore: body })),
  ],
  'forced_session_invalidation bystander, unchanged by the probe': [
    'forced_session_invalidation_control_not_alive_before',
    body => verdict(body, body),
  ],
}
for (const [arm, [code, judge]] of Object.entries(UNARY))
  describe(`one body: ${arm}`, () => {
    const expired: Readonly<Record<string, unknown>> = {
      'wrapped failure': { data: EXPIRED },
      'wrapped failure beside empty members': {
        data: { status: 'error', error: 'unauthenticated' },
        errors: null,
      },
      'failure two wrappers down': { ok: true, result: { data: EXPIRED } },
      'every keyed part failed': { feed: EXPIRED, jobs: EXPIRED },
      'one failed viewer part beside a served part': { viewer: EXPIRED, posts: [{ id: 'p1' }] },
      'one failed viewer part beside a scalar': { requestId: 'r1', viewer: EXPIRED },
      'viewer with a failed last job': { ...VIEWER, lastJob: { id: 4, error: 'timeout' } },
      'viewer with an unfinished sync': { ...VIEWER, sync: { at: 'monday', success: false } },
      'wrapped viewer with a failed last job': {
        data: { ...VIEWER, lastJob: { id: 4, error: 'timeout' } },
        errors: null,
      },
    }
    for (const [label, body] of Object.entries(expired))
      test(`FP: ${label}`, () => {
        const v = judge(body)
        assert.equal(v.confirmed, false, v.reason)
        assert.equal(v.rejectedBy, code, v.reason)
      })
    const live: Readonly<Record<string, unknown>> = {
      'plain viewer': VIEWER,
      'wrapped viewer': { data: VIEWER, errors: null },
      'every keyed part served': { feed: { unread: 3 }, jobs: { open: 1 } },
      'a list with one failed row': {
        deliveries: [
          { id: 1, error: 'timeout' },
          { id: 2, error: null },
        ],
      },
    }
    for (const [label, body] of Object.entries(live))
      test(`TP: ${label}`, () => {
        const v = judge(body)
        assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
      })
  })

describe('TP: the bystander is served the same viewer before and after the probe', () => {
  const bodies: Readonly<Record<string, unknown>> = {
    'plain viewer': VIEWER,
    'keyed parts': { feed: { unread: 3 }, jobs: { open: 1 } },
    'a list with one failed row': {
      deliveries: [
        { id: 1, error: 'timeout' },
        { id: 2, error: null },
      ],
    },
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
