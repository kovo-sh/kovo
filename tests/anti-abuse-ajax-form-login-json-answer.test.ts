// @kernel
/**
 * `anti_abuse_parity` over an AJAX form login: the page at `/sign-in` renders a form that names no route, its script posts
 * it urlencoded to `POST /login`, and a wrong password answers `200` JSON. No Tier-1 evaluator judges the round any more:
 * the vulnerable app that used to confirm and every clean twin are left open for the Tier-2 policy review.
 */
import { describe, test } from 'node:test'
import type {
  AntiAbuseExchange,
  AntiAbuseParityInput,
} from '../src/server/verify/coding-prove/oracles/anti-abuse-parity.variant.ts'
import {
  aflCustody,
  aflInput,
  aflLoginPageRead,
  type AflMutation,
} from './helpers/anti-abuse-form-login-fixture.ts'
import { assertAntiAbuseUnconfirmable } from './helpers/anti-abuse-negative-control.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
const unconfirmable = (input: Input) =>
  assertAntiAbuseUnconfirmable({ ...input, authCustody: aflCustody })

const PASSWORD = '<input type="password" name="password">'
const STAGE = '<input type="hidden" name="flow" value="open">'
/** The script-driven sign-in page, read before the pre-control. */
const signInPage = (
  controls = PASSWORD,
  attributes = '',
  over: Partial<AntiAbuseExchange> = {},
): AntiAbuseExchange =>
  aflLoginPageRead('', {
    pathAndQuery: '/sign-in?next=%2Fapp',
    responseBody: `<form id="signin"${attributes}><input name="username">${controls}<button>Go</button></form>`,
    ...over,
  })
/** The urlencoded round, each guess answered `200` JSON. */
const ajaxLogin = (page: AntiAbuseExchange | null, mutation: AflMutation = 'vulnerable'): Input => {
  const base = aflInput(mutation)
  return {
    ...base,
    loginPageReads: page ? [page] : [],
    invalidBurst: base.invalidBurst.map(g => ({
      ...g,
      responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
      responseBody: '{"ok":false}',
    })),
  }
}
/** Every arm submits `flow`; the guesses vary it alone, beside the valid password. */
const hiddenGuess = (input: Input): Input => {
  const send = (ex: AntiAbuseExchange, flow: string): AntiAbuseExchange => ({
    ...ex,
    requestBody: `${String(input.validControl!.requestBody)}&flow=${flow}`,
  })
  return {
    ...input,
    preControl: send(input.preControl!, 'open'),
    validControl: send(input.validControl!, 'open'),
    invalidBurst: input.invalidBurst.map((g, i) => send(g, `stale-${i}`)),
  }
}

describe('AJAX form login answered 200 JSON is unconfirmable (@kernel)', () => {
  test('the vulnerable rounds that used to confirm', () => {
    for (const attributes of ['', ' action=""', ' action="#"', ' action="/sign-in?next=%2Fapp"'])
      unconfirmable(ajaxLogin(signInPage(PASSWORD, attributes)))
    unconfirmable(ajaxLogin(aflLoginPageRead()))
    unconfirmable(ajaxLogin(signInPage(PASSWORD + STAGE)))
  })

  test('guesses varying only a hidden stage field, its page read or not', () => {
    for (const page of [signInPage(PASSWORD + STAGE), signInPage(), aflLoginPageRead(STAGE), null])
      unconfirmable(hiddenGuess(ajaxLogin(page)))
  })

  test('the locked and the fresh-but-dead session clean twins', () => {
    for (const twin of ['locked', 'dead_post_session'] as const)
      unconfirmable(ajaxLogin(signInPage(), twin))
  })
})
