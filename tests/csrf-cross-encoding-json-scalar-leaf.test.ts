// @kernel
/**
 * recall-5fc3893cf9 (Rung 1, <1s, $0, unmocked): the cross-encoding CSRF pairing (a cross-site form probe beside the
 * app's own JSON write and its anonymous replay) reads a flat JSON object's number / boolean / null leaves. The accepted
 * same-origin control (`csrf_valid`) binds keys and arity only, so a free leaf's JSON type never decides the verdict;
 * the unauth replay (`canary_leaves`) binds a number leaf by its verbatim wire numeral against the form text, and a
 * `true` / `false` / `null` literal (no form text reading), another numeral spelling or a nested leaf never binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  sameTargetExceptValue,
  type ControlVariation,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const CANARY = 'kovo-canary-1'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const JSON_TYPE = { 'content-type': 'application/json' }
const planes = (requestHeaders: Record<string, string>, body: string): SealedRequestPlanes => ({
  origin: 'https://app-a.test',
  method: 'POST',
  pathAndQuery: '/api/profile',
  headers: { requestHeaders, attestedAuthHeaders: [] },
  body,
  armIdentity: PRE_W1_ARM_IDENTITY,
})
const form = (body: string) => planes(FORM, body)
const json = (body: string) => planes(JSON_TYPE, body)
const CSRF_VALID: ControlVariation = { kind: 'csrf_valid_control' }
const replayOf = (valid: string): ControlVariation => ({
  kind: 'denied_control',
  principal: 'same',
  body: { kind: 'canary_leaves', canary: CANARY, replayOf: valid },
})

describe('cross-encoding CSRF pairing over JSON scalar leaves', () => {
  it('the accepted JSON control binds keys only: a free number / boolean / null leaf never decides', () => {
    const probe = form(`bio=${CANARY}&qty=2&public=true&tag=`)
    for (const valid of [
      '{"bio":"ctrl","qty":"2","public":"true","tag":""}',
      '{"bio":"ctrl","qty":2,"public":true,"tag":null}',
      '{"bio":"ctrl","qty":7.5,"public":false,"tag":null,"_csrf":"tok-1"}',
    ])
      assert.equal(sameTargetExceptValue(probe, json(valid), CSRF_VALID), true, valid)
    for (const valid of [
      '{"bio":"ctrl","qty":2,"public":true}',
      '{"bio":"ctrl","qty":{"n":2},"public":true,"tag":null}',
      '{"bio":"ctrl","qty":[2],"public":true,"tag":null}',
    ])
      assert.equal(sameTargetExceptValue(probe, json(valid), CSRF_VALID), false, valid)
  })

  it('the anonymous replay binds a number leaf by its verbatim wire numeral, never another value or literal', () => {
    const probe = form(`bio=${CANARY}&qty=2`)
    const valid = '{"bio":"ctrl","qty":2,"_csrf":"tok-1"}'
    assert.equal(sameTargetExceptValue(probe, json(valid), replayOf(valid)), true)
    // The all-string twin binds exactly as before.
    const svalid = '{"bio":"ctrl","qty":"2","_csrf":"tok-1"}'
    assert.equal(sameTargetExceptValue(probe, json(svalid), replayOf(svalid)), true)
    for (const body of [
      '{"bio":"ctrl","qty":3,"_csrf":"tok-1"}',
      '{"bio":"ctrl","qty":2.0,"_csrf":"tok-1"}',
      '{"bio":"ctrl","qty":2e0,"_csrf":"tok-1"}',
      '{"bio":"ctrl","qty":{"n":2},"_csrf":"tok-1"}',
    ])
      assert.equal(sameTargetExceptValue(probe, json(body), replayOf(body)), false, body)
    // A non-replayed addition with a number leaf still never binds.
    assert.equal(
      sameTargetExceptValue(probe, json('{"bio":"ctrl","qty":2,"role":1}'), replayOf(valid)),
      false,
    )
  })

  it('a true / false / null literal has no form text reading under a value-binding relation', () => {
    for (const [probeBody, body] of [
      [`bio=${CANARY}&public=true`, '{"bio":"ctrl","public":true}'],
      [`bio=${CANARY}&public=false`, '{"bio":"ctrl","public":false}'],
      [`bio=${CANARY}&tag=null`, '{"bio":"ctrl","tag":null}'],
      [`bio=${CANARY}&tag=`, '{"bio":"ctrl","tag":null}'],
    ] as const)
      assert.equal(
        sameTargetExceptValue(form(probeBody), json(body), replayOf(body)),
        false,
        `${probeBody} ${body}`,
      )
  })
})
