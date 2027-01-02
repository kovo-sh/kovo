// @kernel
/**
 * `anti_abuse_parity` over an AJAX form login: the page at `/sign-in` renders a form that names no route, its script posts
 * it urlencoded to `POST /login`, and a wrong password answers `200` JSON. The sealed page read shows the guessed field is
 * the form's password input, so the vulnerable app confirms. Each clean twin is one wire change from it, first of all the
 * burst refused on a hidden stage field before the credential check.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
  type AntiAbuseParityInput,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'
import {
  aflCustody,
  aflInput,
  aflLoginPageRead,
  type AflMutation,
} from './helpers/anti-abuse-form-login-fixture.ts'

type Input = Omit<AntiAbuseParityInput, 'authCustody'>
const run = (input: Input) => evaluateAntiAbuseParity({ ...input, authCustody: aflCustody })
const confirms = (input: Input) => {
  const v = run(input)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence.wireProvenSessionCarrier, 'sid')
}
const rejects = (input: Input, code = 'anti_abuse_preauth_stage_unproven') => {
  const v = run(input)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, code, v.reason)
}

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

describe('AJAX form login: urlencoded guesses answered 200 JSON (@kernel)', () => {
  test('TP twin: a page form that submits to its own page and takes the guessed password confirms', () => {
    for (const attributes of ['', ' action=""', ' action="#"', ' action="/sign-in?next=%2Fapp"'])
      confirms(ajaxLogin(signInPage(PASSWORD, attributes)))
  })

  test('TP twin: a form that natively submits to the login route, or an unsent hidden field, confirms', () => {
    confirms(ajaxLogin(aflLoginPageRead()))
    confirms(ajaxLogin(signInPage(PASSWORD + STAGE)))
  })

  test('FP guard: guesses varying only a hidden stage field reject, its page read or not', () => {
    for (const page of [signInPage(PASSWORD + STAGE), signInPage(), aflLoginPageRead(STAGE), null])
      rejects(hiddenGuess(ajaxLogin(page)))
  })

  test('FP guard: a guessed field the page also declares hidden rejects', () => {
    const other = '</form><form action="/api"><input type="hidden" name="password">'
    rejects(ajaxLogin(signInPage(PASSWORD + other)))
  })

  test('FP guard: a guessed field that is no password input rejects', () => {
    for (const control of [
      '<input name="password">',
      '<button name="password">Go</button>',
      `<template>${PASSWORD}</template>`,
    ])
      rejects(ajaxLogin(signInPage(control)))
  })

  test('FP guard: an unrelated own-page form whose password input shares the stage field name rejects', () => {
    for (const others of ['', '<input name="username">'])
      rejects(
        hiddenGuess(
          ajaxLogin(
            signInPage('', '', {
              pathAndQuery: '/vault',
              responseBody: `<form>${others}<input type="password" name="flow"></form>`,
            }),
          ),
        ),
      )
  })

  test('FP guard: without a sealed, complete, earlier read of such a form the gate fails closed', () => {
    for (const page of [
      null,
      signInPage(PASSWORD, ' action="/newsletter"'),
      signInPage(PASSWORD, ' action="/sign-in?step=2"'),
      signInPage(PASSWORD, ' action="https://app-b.example.test/sign-in"'),
      signInPage(PASSWORD, '', { status: 404 }),
      signInPage(PASSWORD, '', { origin: 'https://app-b.example.test' }),
      signInPage(PASSWORD, '', { seq: 40, timestampMs: 1_797_800_060_000 }),
      signInPage(PASSWORD, '', {
        responseHeaders: { 'content-type': 'text/html', 'x-kovo-truncated': 'true' },
      }),
    ])
      rejects(ajaxLogin(page))
  })

  test('FP guard: an own-page form vouches for no burst answered in HTML', () => {
    const base = ajaxLogin(signInPage())
    const invalidBurst = base.invalidBurst.map(g => ({
      ...g,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<p>Try again.</p>',
    }))
    rejects({ ...base, invalidBurst })
  })

  test('FP guard: the locked and the fresh-but-dead session clean twins still reject', () => {
    rejects(ajaxLogin(signInPage(), 'locked'), 'anti_abuse_control_twin_mismatch')
    rejects(ajaxLogin(signInPage(), 'dead_post_session'), 'anti_abuse_carrier_not_session')
  })
})
