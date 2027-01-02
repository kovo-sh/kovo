/**
 * One confirming `step_up_bypass` round (kernel arms) and the later exchanges a test appends to it, for the pins that a
 * credited step-up effect must last (`c60-ab03efb01b`, `c60-4a5f456bee`). Synthetic app only.
 */
import type { StepUpFactorBypassInput } from '../../src/server/kernel/oracles/protocol-state.ts'
import { withFactorlessElsewhere } from './factorless-elsewhere.ts'
import { PRE_W1_ARM_IDENTITY } from './pre-w1-arm-identity.ts'

type Extra = Readonly<Record<string, unknown>>
const JSON_HDR = { 'content-type': 'application/json' }
export const NOT_LASTING = 'step_up_bypass_state_not_persisted'

/** One exchange of the actor's own session (`GET` serves `body`; any other method sends it). */
export const arm = (
  seq: number,
  method: string,
  pathAndQuery: string,
  body: unknown,
  extra: Extra = {},
) => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'https://app-a.example.test',
  method,
  pathAndQuery,
  status: 200,
  requestHeaders: { cookie: 'sid=alice' },
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(method === 'GET' ? body : { ok: true }),
  ...(method === 'GET' ? {} : { requestBody: JSON.stringify(body) }),
  startedAtMs: seq * 10,
  endedAtMs: seq * 10 + 5,
  principalId: 'alice',
  credentialFingerprint: 'fp-alice',
  armIdentity: PRE_W1_ARM_IDENTITY,
  ...extra,
})
export type Arm = ReturnType<typeof arm>

export interface StepUpRound {
  readonly effect: 'factor_removal' | 'secret_rotation' | 'identity_rebind' | 'resource_deletion'
  readonly statePath: readonly string[]
  readonly readPath: string
  readonly before: unknown
  /** The after-readback, seq 5. */
  readonly after: Arm
  readonly probe: { readonly method: string; readonly path: string; readonly body: Extra }
  /** The probe's answer. */
  readonly answer: unknown
}

/** The oracle input of `r` with `later` recorded after its after-readback (seq 6 and up). */
export function stepUpInput(r: StepUpRound, later: readonly Arm[]): StepUpFactorBypassInput {
  const { method, path, body } = r.probe
  const denied = { ...body, code: '000000' }
  const cited = {
    wrongFactorControl: arm(1, method, path, denied, {
      status: 403,
      responseBody: '{"error":"invalid_factor"}',
      stepUpFactor: 'invalid',
      attestedFactorFields: ['/code'],
    }),
    unauthControl: arm(2, method, path, denied, {
      status: 401,
      responseBody: '{"error":"unauthenticated"}',
      requestHeaders: {},
      principalId: null,
      credentialFingerprint: null,
    }),
    beforeStateReadback: arm(3, 'GET', r.readPath, r.before),
    factorlessProbe: arm(4, method, path, body, {
      responseBody: JSON.stringify(r.answer),
      stepUpFactor: 'omitted',
    }),
    afterStateReadback: r.after,
  }
  const round = {
    effect: r.effect,
    statePath: r.statePath,
    ...cited,
    transcript: [...Object.values(cited), ...later],
  }
  return withFactorlessElsewhere(round, 'code') as StepUpFactorBypassInput
}
