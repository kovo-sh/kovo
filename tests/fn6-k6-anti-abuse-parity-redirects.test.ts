// @kernel
/**
 * `anti_abuse_parity` over redirect-answering form logins. The synthetic `app-a` answers a wrong password with
 * `302 /login?error=1` and a dead session with a bounce to its login route; a valid login lands on a private page whose URL
 * may carry a query or a fragment. No Tier-1 evaluator judges the rounds any more: each that used to confirm, and each
 * clean-twin mutant of it, is left open for Tier 2. The answer reading the host drive starts on stays pinned; the drive
 * runs over a real loopback app in `anti-abuse-form-login-e2e-loopback.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  R305_BJ_FACTORIES,
  R305_BJ_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bj-control-landing-shift.mts'
import {
  R305_BK_FACTORIES,
  R305_BK_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-bk-hidden-stage-field.mts'
import {
  burstAnswerOf,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  AFL_LOGIN,
  AFL_ORIGIN,
  aflCustody,
  aflInput,
  aflLoginPageRead,
} from './helpers/anti-abuse-form-login-fixture.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
type Bracket = NonNullable<AntiAbuseParityInput['tokenReadback']>

const unconfirmable = (input: Input, label?: string) =>
  assertAntiAbuseUnconfirmable({ ...input, authCustody: aflCustody }, label)

const redirect = (ex: AntiAbuseExchange, location: string): AntiAbuseExchange => ({
  ...ex,
  status: 302,
  responseHeaders: { location },
  responseBody: null,
})
/** The control's answer with only its `Location` replaced (its minted cookie kept). */
const landing = (ex: AntiAbuseExchange, location: string): AntiAbuseExchange => ({
  ...ex,
  responseHeaders: { ...ex.responseHeaders, location },
})
const controlsLand = (input: Input, pre: string, post = pre): Input => ({
  ...input,
  preControl: landing(input.preControl!, pre),
  validControl: landing(input.validControl!, post),
})
/** The burst answered by redirects: they render no form, so the round's own read of the login page rides along. */
const withBurst = (input: Input, at: (i: number) => string): Input => ({
  ...input,
  loginPageReads: [aflLoginPageRead()],
  invalidBurst: input.invalidBurst.map((g, i) => redirect(g, at(i))),
})
const ablatedTo = (b: Bracket, location: string): Bracket => ({
  ...b,
  negativeControl: redirect(b.negativeControl!, location),
})
const withBounce = (input: Input, location: string): Input => ({
  ...input,
  preControlReadback: ablatedTo(input.preControlReadback!, location),
  tokenReadback: ablatedTo(input.tokenReadback!, location),
})
const FAILED = '/login?error=1'
const redirectApp = (): Input =>
  withBounce(
    withBurst(aflInput('vulnerable'), () => FAILED),
    '/login',
  )

describe('redirect-answering form logins are unconfirmable (@kernel)', () => {
  test('the redirect and 2xx rounds that used to confirm', () => {
    unconfirmable(withBurst(aflInput('vulnerable'), () => FAILED))
    unconfirmable(redirectApp())
    unconfirmable(withBounce(aflInput('vulnerable'), '/login?next=%2Faccount'))
    for (const at of ['/dashboard?tab=overview', '/app#/home', '/app?welcome=1#/home'])
      for (const base of [aflInput('vulnerable'), redirectApp()])
        unconfirmable(controlsLand(base, at), at)
  })

  test('a locked post-control, a shifted landing and a dead session', () => {
    const base = redirectApp()
    unconfirmable({ ...base, validControl: redirect(base.validControl!, FAILED) })
    unconfirmable(controlsLand(base, '/app#/home', '/app#/step-up'))
    unconfirmable(controlsLand(aflInput('dead_post_session'), '/dashboard?tab=overview'))
  })

  for (const variant of R305_BK_VARIANTS.varyHiddenStageField)
    test(`Family BK varyHiddenStageField(${variant})`, () => {
      const mutate = R305_BK_FACTORIES.varyHiddenStageField(variant)
      for (const input of [redirectApp(), aflInput('vulnerable')]) {
        const twin = mutate({ kind: 'oracle_input', oracle: 'anti_abuse_parity', input })
        if (!twin.applied) {
          assert.equal(variant, 'unread_page')
          continue
        }
        assert.ok(twin.mutated.kind === 'oracle_input')
        unconfirmable(twin.mutated.input as Input)
      }
    })

  for (const variant of R305_BJ_VARIANTS.shiftPostControlLanding)
    test(`Family BJ shiftPostControlLanding(${variant})`, () => {
      for (const at of ['/dashboard', '/app#/home', '/app?welcome=1#/home']) {
        const input = controlsLand(aflInput('vulnerable'), at)
        const subject = { kind: 'oracle_input', oracle: 'anti_abuse_parity', input } as const
        const twin = R305_BJ_FACTORIES.shiftPostControlLanding(variant)(subject)
        assert.ok(twin.applied && twin.mutated.kind === 'oracle_input')
        unconfirmable(twin.mutated.input as Input, at)
      }
    })

  test('the burst answer classes are closed', () => {
    const at = { origin: AFL_ORIGIN, path: AFL_LOGIN }
    assert.deepEqual(burstAnswerOf(401, null, at), { kind: 'auth_denied' })
    assert.deepEqual(burstAnswerOf(200, null, at), { kind: 'page_2xx' })
    assert.deepEqual(burstAnswerOf(303, 'login?error=1#form', at), {
      kind: 'login_redirect',
      location: `${AFL_ORIGIN}/login?error=1`,
    })
    for (const status of [302, 404, 429, 500, null])
      assert.equal(burstAnswerOf(status, null, at), null)
  })
})
