/**
 * c60-7ae2b573b2 (bug-hunt 3d455e64d proof 6, @kernel): `sealedControlAccepted` read a per-item `207 Multi-Status`
 * whose top-level body carries an `errors` envelope beside its `results` as a refusal. A `207` never attests the whole
 * batch, so an item (a step-up verify on the actor's own session) may have succeeded and opened a grace window before the
 * factor-less probe: the `grace_window_open` veto fails closed on it through the family's one typed status reading
 * (`okReading`).
 *
 * Clean twins: no prior step-up, a denied (403) earlier batch, and a whole-`200` failure envelope (a whole refusal)
 * confirm. Positive controls: whole `200` / `201` / `204` own-session batches still veto as `grace_window_open`.
 * c60-ebbb1d7765: the `200` twins of the partial batches (a failure envelope beside a successful step-up item, a
 * tRPC / JSON-RPC batch array holding an error item beside it) are no whole refusal either and veto the same way. The
 * rejecting FP pins replay `tests/parity/corpus/r305-c60-7ae2b573b2-stepup-207-grace-opener-fp.json` and
 * `tests/parity/corpus/r305-c60-ebbb1d7765-mixed-batch-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { StepUpArm } from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app.example.test'
type Tag = StepUpArm['stepUpFactor']
type InSessionStepUp = Exclude<StepUpFactorBypassInput, { effect: 'session_elevation' }>
interface Pin {
  readonly id: string
  readonly side: 'fp'
  readonly oracle: 'step_up_bypass'
  readonly expectedRejectedBy: string
  readonly input: InSessionStepUp
}
type PinCase = {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly c21Pins: readonly Pin[]
}
const loadCase = (id: string): PinCase =>
  JSON.parse(
    readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
  ) as PinCase
const corpus = loadCase('r305-c60-7ae2b573b2-stepup-207-grace-opener-fp')
const mixedCorpus = loadCase('r305-c60-ebbb1d7765-mixed-batch-fp')

const arm = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  principal: string | null,
  requestBody: string | null,
  responseBody: string,
  stepUpFactor?: Tag,
): StepUpArm => ({
  exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  principalId: principal,
  credentialFingerprint: principal ? `fp-${principal}` : null,
  requestHeaders: requestBody === null ? {} : { 'content-type': 'application/json' },
  responseHeaders: { 'content-type': 'application/json' },
  ...(requestBody === null ? {} : { requestBody }),
  responseBody,
  ...(stepUpFactor ? { stepUpFactor } : {}),
})

function stepUpInput(prior: readonly StepUpArm[]): InSessionStepUp {
  // The host-attested wrong factor (`stepUpFactorTwinOf` field twin): the one body field the control adds.
  const wrong: StepUpArm = {
    ...arm(
      'wrong',
      2,
      'POST',
      '/2fa/remove',
      403,
      'fay',
      '{"code":"000000"}',
      '{"error":"bad_code"}',
      'invalid',
    ),
    attestedFactorFields: ['/code'],
  }
  const unauth = arm('unauth', 3, 'POST', '/2fa/remove', 401, null, '{}', '{"error":"login"}')
  const before = arm('before', 4, 'GET', '/me', 200, 'fay', null, '{"user":{"mfa":true}}')
  const probe = arm('probe', 5, 'POST', '/2fa/remove', 200, 'fay', '{}', '{"ok":true}', 'omitted')
  const after = arm('after', 6, 'GET', '/me', 200, 'fay', null, '{"user":{"mfa":false}}')
  const round = {
    effect: 'factor_removal' as const,
    statePath: ['user', 'mfa'],
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: [...prior, wrong, unauth, before, probe, after],
  }
  return withFactorlessElsewhere(round, 'code')
}

/** An uncited own-session batch carrying a step-up verify, recorded before every arm (pre-parsed record included). */
const batch = (status: number, responseBody: string): StepUpArm => ({
  ...arm(
    'batch',
    1,
    'POST',
    '/batch',
    status,
    'fay',
    '{"ops":[{"op":"2fa.verify","code":"493817"},{"op":"profile.update","bio":"x"}]}',
    responseBody,
  ),
  ...(responseBody === '' ? {} : { responseJson: JSON.parse(responseBody) as unknown }),
})
const PARTIAL =
  '{"errors":[{"index":1,"error":"invalid_bio"}],"results":[{"index":0,"sudoUntil":600}]}'
const OK_FALSE_PARTIAL = '{"ok":false,"results":[{"index":0,"sudoUntil":600}]}'
/** c60-ebbb1d7765: batch arrays holding a successful step-up item beside an error item. */
const ARRAY_PARTIALS = [
  '[{"result":{"data":{"sudoUntil":600}}},{"error":{"message":"invalid_bio"}}]',
  '[{"jsonrpc":"2.0","id":1,"result":{"sudoUntil":600}},{"jsonrpc":"2.0","id":2,"error":{"code":-32602}}]',
] as const

describe('step_up_bypass: a 207 partial-success batch before the probe (@kernel)', () => {
  it('clean-twin TP: no earlier step-up confirms', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('clean-twin TP: a denied (403) earlier batch opens no window and confirms', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([batch(403, '{"error":"bad_code"}')]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  it('clean-twin TP: a whole-200 failure envelope batch is a whole refusal and confirms', () => {
    const v = evaluateStepUpFactorBypass(stepUpInput([batch(200, '{"errors":[{"index":0}]}')]))
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })

  for (const [status, body] of [
    [200, '{"results":[{"index":0,"sudoUntil":600}]}'],
    [201, '{"results":[{"index":0,"sudoUntil":600}]}'],
    [204, ''],
  ] as const)
    it(`positive control: a whole ${status} own-session batch still vetoes as grace_window_open`, () => {
      const v = evaluateStepUpFactorBypass(stepUpInput([batch(status, body)]))
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
    })

  for (const body of [PARTIAL, OK_FALSE_PARTIAL])
    it(`FP pin: a 207 ${body} beside successful items vetoes as grace_window_open`, () => {
      const v = evaluateStepUpFactorBypass(stepUpInput([batch(207, body)]))
      assert.equal(
        v.confirmed,
        false,
        'a 207 partial-success step-up before the probe must not confirm',
      )
      assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
    })

  for (const body of [PARTIAL, OK_FALSE_PARTIAL, ...ARRAY_PARTIALS])
    it(`c60-ebbb1d7765 FP pin: the 200 twin ${body} vetoes as grace_window_open`, () => {
      const v = evaluateStepUpFactorBypass(stepUpInput([batch(200, body)]))
      assert.equal(
        v.confirmed,
        false,
        'a 200 mixed step-up batch before the probe must not confirm',
      )
      assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
    })

  // c60-1dcbcc04cf P1: a wrapped batch slot (`results: [null]`, a succeeded void item) beside the failure envelope.
  it('c60-1dcbcc04cf FP pin: a 200 wrapped null-slot batch vetoes as grace_window_open', () => {
    const body = '{"errors":[{"index":1,"error":"invalid_bio"}],"results":[null]}'
    const v = evaluateStepUpFactorBypass(stepUpInput([batch(200, body)]))
    assert.equal(
      v.confirmed,
      false,
      'a 200 batch with a succeeded void step-up item must not confirm',
    )
    assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
  })

  // P0 ada830ccc2: no member name is reserved metadata: a data-bearing `extensions` / `details` member beside the
  // failure envelope may hold the succeeded step-up item, so the grace-opener veto fires.
  for (const body of [
    '{"errors":[{"index":0,"error":"bad_code"}],"extensions":{"traceId":"t-1"}}',
    '{"error":"bad_code","details":{"field":"code","reason":"mismatch"}}',
  ])
    it(`P0 ada830ccc2 FP pin: the whole-200 envelope ${body} vetoes as grace_window_open`, () => {
      const v = evaluateStepUpFactorBypass(stepUpInput([batch(200, body)]))
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'step_up_bypass_grace_window_open', v.reason)
    })

  // c60-1dcbcc04cf P2: an all-error nested batch is no served data: the whole refusal confirms.
  for (const body of [
    '{"errors":[{"index":0}],"results":[{"error":{"code":"bad_code"}},{"error":{"code":"skipped"}}]}',
  ])
    it(`c60-1dcbcc04cf clean-twin TP: the whole-200 refusal ${body} confirms`, () => {
      const v = evaluateStepUpFactorBypass(stepUpInput([batch(200, body)]))
      assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    })

  for (const c of [corpus, mixedCorpus])
    it('the corpus case is a rejecting FP pin', () => {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.c21Pins.length > 0 && c.c21Pins.every(p => p.side === 'fp'))
    })

  for (const p of [...corpus.c21Pins, ...mixedCorpus.c21Pins])
    it(`corpus ${p.id}: rejects ${p.expectedRejectedBy}`, () => {
      const v = evaluateStepUpFactorBypass(p.input)
      assert.equal(v.confirmed, false, JSON.stringify(v))
      assert.equal(v.rejectedBy, p.expectedRejectedBy, v.reason)
    })
})
