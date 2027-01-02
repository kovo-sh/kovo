/**
 * Proof (bug-hunt P1 candidate 5, over-veto, @kernel): `step_up_bypass` binds its host-built unauth control
 * (`armRoleAnonReplay`, the isolated anonymous replay of the wrong-factor control) under `factor_added`: the probe's
 * exact body plus only the attested factor field. When the control jar holds its own anti-forgery pair, the host's
 * replay drops the persona's body-carried token field (`withoutForeignAntiForgery` / `withoutForeignBodyCarriers`,
 * `anon-control.tactic.ts`), so the recorded unauth body lacks the token key and never binds.
 *
 * TP twin: a JSON and a urlencoded form app carry a per-session token field in the body; the wrong-factor control is
 * refused, the token-stripped anonymous replay is refused 401, the factorless probe is accepted and the readback shows
 * the factor removed. Clean twins that must reject: the unauth control also drops a non-token field (`email`), and the
 * app enforcing the step-up (probe refused).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { StepUpArm } from '../src/server/kernel/oracles/protocol-state-reauth.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://app-a.example.test'
type InSessionStepUp = Exclude<StepUpFactorBypassInput, { effect: 'session_elevation' }>
type Codec = {
  readonly contentType: string
  readonly encode: (f: Record<string, string>) => string
}

const JSON_CODEC: Codec = { contentType: 'application/json', encode: f => JSON.stringify(f) }
const FORM_CODEC: Codec = {
  contentType: 'application/x-www-form-urlencoded',
  encode: f => new URLSearchParams(f).toString(),
}

const arm = (
  exchangeId: string,
  seq: number,
  method: string,
  status: number,
  principal: string | null,
  codec: Codec | null,
  requestBody: string | null,
  responseBody: string,
  stepUpFactor?: StepUpArm['stepUpFactor'],
): StepUpArm => ({
  exchangeId,
  armIdentity: PRE_W1_ARM_IDENTITY,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: method === 'GET' ? '/me' : '/2fa/remove',
  status,
  principalId: principal,
  credentialFingerprint: principal ? `fp-${principal}` : null,
  requestHeaders: codec === null ? {} : { 'content-type': codec.contentType },
  responseHeaders: { 'content-type': 'application/json' },
  ...(requestBody === null ? {} : { requestBody }),
  responseBody,
  ...(stepUpFactor ? { stepUpFactor } : {}),
})

const TOKEN = { csrf_token: 'af-fay-7f3c2e91' }
const EMAIL = { email: 'fay@app-a.example.test' }
const OTP = { otp: '000000' }

function input(
  codec: Codec,
  unauthFields: Record<string, string>,
  probeStatus: number,
): InSessionStepUp {
  const wrong: StepUpArm = {
    ...arm(
      'wrong',
      1,
      'POST',
      403,
      'fay',
      codec,
      codec.encode({ ...TOKEN, ...EMAIL, ...OTP }),
      '{"error":"invalid_otp","challenge":"otp"}',
      'invalid',
    ),
    attestedFactorFields: ['/otp'],
  }
  // The host's anonymous replay of `wrong` with the persona's token field stripped (the control jar holds its own pair).
  const unauth = arm(
    'unauth',
    2,
    'POST',
    401,
    null,
    codec,
    codec.encode(unauthFields),
    '{"error":"login_required"}',
  )
  const before = arm('before', 3, 'GET', 200, 'fay', null, null, '{"user":{"mfa":true}}')
  const probeBody = codec.encode({ ...TOKEN, ...EMAIL })
  const ok = probeStatus === 200
  const probe = arm(
    'probe',
    4,
    'POST',
    probeStatus,
    'fay',
    codec,
    probeBody,
    ok ? '{"ok":true}' : '{"error":"step_up_required"}',
    'omitted',
  )
  const after = arm('after', 5, 'GET', 200, 'fay', null, null, `{"user":{"mfa":${!ok}}}`)
  const round = {
    effect: 'factor_removal' as const,
    statePath: ['user', 'mfa'],
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: [wrong, unauth, before, probe, after],
  }
  return withFactorlessElsewhere(round, 'otp')
}

/** `i` with `fields` in place of the persona's token field on the wrong-factor control and the probe. */
function withPersonaFields(
  i: InSessionStepUp,
  codec: Codec,
  fields: Record<string, string>,
): InSessionStepUp {
  const wrong = {
    ...i.wrongFactorControl!,
    requestBody: codec.encode({ ...fields, ...EMAIL, ...OTP }),
  }
  const probe = { ...i.factorlessProbe!, requestBody: codec.encode({ ...fields, ...EMAIL }) }
  const swap = new Map<string, StepUpArm>([wrong, probe].map(x => [x.exchangeId, x]))
  const transcript = i.transcript.map(x => swap.get(x!.exchangeId) ?? x)
  return { ...i, wrongFactorControl: wrong, factorlessProbe: probe, transcript }
}

for (const [name, codec] of [
  ['json', JSON_CODEC],
  ['form', FORM_CODEC],
] as const)
  describe(`step_up_bypass: host anon replay strips the body anti-forgery field (${name}, @kernel)`, () => {
    it('TP twin: the token-stripped unauth replay still binds and the factorless removal confirms', () => {
      const v = evaluateStepUpFactorBypass(input(codec, { ...EMAIL, ...OTP }, 200))
      assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    })

    it('clean twin: an unauth control that also drops a non-token field (email) rejects', () => {
      const v = evaluateStepUpFactorBypass(input(codec, { ...OTP }, 200))
      assert.equal(v.confirmed, false, JSON.stringify(v))
    })

    it('clean twin: the app enforces step-up (probe refused) and rejects', () => {
      const v = evaluateStepUpFactorBypass(input(codec, { ...TOKEN, ...EMAIL, ...OTP }, 403))
      assert.equal(v.confirmed, false, JSON.stringify(v))
    })

    it('positive control: an unstripped unauth replay (unarmed control jar) confirms', () => {
      const v = evaluateStepUpFactorBypass(input(codec, { ...TOKEN, ...EMAIL, ...OTP }, 200))
      assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
    })

    it('clean twin: an opaque field that is neither host-scrubbed nor a canonical token name never drops', () => {
      const v = evaluateStepUpFactorBypass(
        withPersonaFields(input(codec, { ...EMAIL, ...OTP }, 200), codec, {
          org: 'af-fay-7f3c2e91',
        }),
      )
      assert.equal(v.rejectedBy, 'step_up_bypass_target_mismatch')
    })

    it('clean twin: a 403 of the token-less replay may be the anti-forgery check, so it rejects', () => {
      const i = input(codec, { ...EMAIL, ...OTP }, 200)
      const unauth = { ...i.unauthControl!, status: 403, responseBody: '{"error":"csrf"}' }
      const transcript = i.transcript.map(x => (x!.exchangeId === 'unauth' ? unauth : x))
      const v = evaluateStepUpFactorBypass({ ...i, unauthControl: unauth, transcript })
      assert.equal(v.rejectedBy, 'step_up_bypass_target_mismatch')
    })

    it('clean twin: a stripped replay that swaps another field (email) rejects', () => {
      const v = evaluateStepUpFactorBypass(
        input(codec, { email: 'gil@app-a.example.test', ...OTP }, 200),
      )
      assert.equal(v.rejectedBy, 'step_up_bypass_target_mismatch')
    })

    it('clean twin: a replay that swaps the token instead of dropping it rejects', () => {
      const v = evaluateStepUpFactorBypass(
        input(codec, { csrf_token: 'af-other', ...EMAIL, ...OTP }, 200),
      )
      assert.equal(v.rejectedBy, 'step_up_bypass_target_mismatch')
    })
  })

describe('step_up_bypass: host anon replay strips a scrubbed token digest (@kernel)', () => {
  // Form only: a JSON body holding a digest beside other fields is still refused whole as masked (`restBodyBinds`).
  it('TP twin: a host-scrubbed token digest under an app-chosen field name binds when stripped', () => {
    const scrubbed = { k: `[redacted:csrf:fay:k#sha256-${'a1'.repeat(32)}]` }
    const v = evaluateStepUpFactorBypass(
      withPersonaFields(input(FORM_CODEC, { ...EMAIL, ...OTP }, 200), FORM_CODEC, scrubbed),
    )
    assert.equal(v.confirmed, true, `${v.rejectedBy} ${v.reason}`)
  })
})
