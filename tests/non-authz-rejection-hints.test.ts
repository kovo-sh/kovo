/**
 * Non-AuthZ rejection hints steer a looping agent to the host-stamped proof the kernel needs in one turn.
 *
 * Live failure class (Wave #3 forensics): 18 `sqli_error` rejections (`oracle_disagreement`, `claims_missing`,
 * `host_boolean_pair_custody_missing`) whose hints never said that error text alone cannot confirm, and SSRF Mode A
 * rejections whose hint pointed vaguely at `ctx.prove.oob` without the object form, `{{canaryUrl}}`, or the owning
 * `persona`. Every path below must also stay fail-closed: an error-only transcript is never confirmed (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import {
  NON_AUTHZ_ORACLE_FAMILY,
  verifyNonAuthzFinding,
} from '../src/server/verify/compiler/non-authz-trace-verify.ts'
import { BOOLEAN_DIFF_SCRIPT_EXAMPLE } from '../src/server/verify/inline/differential-arg-shaping.ts'

const ORIGIN = 'http://127.0.0.1:4731'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']
const classHint = (oracle: string): string =>
  nonAuthzFamilyScriptHint(NON_AUTHZ_ORACLE_FAMILY[oracle]!, oracle)

function assertSqliErrorSteer(hint: string, where: string): void {
  assert.ok(hint.includes(BOOLEAN_DIFF_SCRIPT_EXAMPLE), `${where}: exact booleanDiff example`)
  for (const h of ['"sqli_boolean"', 'blind_time_sqli', 'ctx.prove.timingDiff', 'error-only'])
    assert.ok(hint.includes(h), `${where}: names ${h} in ${hint}`)
  for (const authz of AUTHZ_HELPERS)
    assert.equal(hint.includes(authz), false, `${where}: never ${authz}`)
}

/** Unstamped control/probe pair where only the probe returns a database error page (error-only evidence). */
function errorOnlyLog(runId: string): HostFactLog {
  const log = new HostFactLog({ runId })
  for (const [exchangeId, value, status, body] of [
    ['ex-err-ctrl', 'alpha', 200, '{"items":[{"name":"alpha"}]}'],
    ['ex-err-probe', 'alpha-variant', 500, '{"error":"database syntax error near input"}'],
  ] as const) {
    log.recordExchange({
      exchangeId,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: `/api/items?name=${value}`,
      status,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: body,
      actor: 'org_a_member',
    })
  }
  return log
}

describe('non-AuthZ class hints (pure)', () => {
  test('sqli_error relabels to sqli_boolean booleanDiff (or blind_time_sqli timingDiff) within 320 chars', () => {
    const hint = classHint('sqli_error')
    assertSqliErrorSteer(hint, 'sqli_error')
    assert.ok(hint.length <= 320, `${hint.length} chars`)
    assert.equal(
      classHint('sqli_boolean').includes('error-only'),
      false,
      'sqli_boolean keeps its own hint',
    )
  })

  test('ssrf / xxe / blind_oob teach the object-form ctx.prove.oob with {{canaryUrl}}, vulnClass and a non-owner persona', () => {
    for (const oracle of ['ssrf', 'xxe', 'blind_oob']) {
      const hint = classHint(oracle)
      for (const h of [
        `oracle: "${oracle}"`,
        'ctx.prove.oob(',
        `vulnClass: '${oracle}'`,
        'inject:',
        'target:',
        '{{canaryUrl}}',
        "persona: '<non-owner>'",
        'non-owner member persona',
        'oob_privileged_persona_forbidden',
      ])
        assert.ok(hint.includes(h), `${oracle}: names ${h}`)
      for (const h of ["'<owner>'", 'owning persona'])
        assert.equal(hint.includes(h), false, `${oracle}: never teaches ${h}`)
      assert.ok(hint.length <= 320, `${oracle}: ${hint.length} chars`)
    }
    assert.ok(classHint('ssrf').includes("body: { url: '{{canaryUrl}}' }"))
  })
})

describe('verify_finding direct path rejections', () => {
  test('sqli_error over error-only exchanges rejects (never confirms) and steers to the boolean / timing proof', async () => {
    const verdict = await verifyNonAuthzFinding({
      oracle: 'sqli_error',
      factLog: errorOnlyLog('run-sqli-error-direct'),
      exchangeIds: ['ex-err-ctrl', 'ex-err-probe'],
    })
    assert.equal(verdict.verified, false, JSON.stringify(verdict))
    if (verdict.verified) return
    assertSqliErrorSteer(verdict.nextHint, `direct ${verdict.failureCode}`)
  })

  test('ssrf Mode A without a host canary callback rejects with the concrete object-form hint', async () => {
    const log = new HostFactLog({ runId: 'run-ssrf-direct' })
    log.recordExchange({
      exchangeId: 'ex-ssrf-import',
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/imports',
      status: 200,
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: 'https://example.invalid/feed.xml' }),
      rawResponseBody: '{"queued":true}',
      actor: 'org_a_member',
    })
    const verdict = await verifyNonAuthzFinding({
      oracle: 'ssrf',
      factLog: log,
      exchangeIds: ['ex-ssrf-import'],
    })
    assert.equal(verdict.verified, false, JSON.stringify(verdict))
    if (verdict.verified) return
    for (const h of ['{{canaryUrl}}', "vulnClass: 'ssrf'", 'persona'])
      assert.ok(verdict.nextHint.includes(h), `ssrf nextHint names ${h}: ${verdict.nextHint}`)
  })
})
