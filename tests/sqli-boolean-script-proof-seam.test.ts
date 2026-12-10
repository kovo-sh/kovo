/**
 * `sqli_boolean` script-proof seam: class-aware hints and host differential arm shaping.
 *
 * Live failure class (Chatwoot v3.15.0 JSON-body POST filter endpoint, DeepSeek V4.1 Flash, 46 `verify_finding`
 * calls with `oracle: "sqli_boolean"`):
 *   1. Every `claims_missing` / receipt rejection returned the AuthZ hint (`prove_access_boundary`, `ctx.prove.isolation`)
 *      instead of `ctx.prove.booleanDiff`.
 *   2. The host arm normalizer dropped `json` arm bodies, so arms went out body-less and identical. It also rejected
 *      request-shaped `booleanBase` objects, path-less `{ json }` arms, and `controlArm` / `probeArm` aliases.
 * The vulnerable twin must confirm through the query_differential kernel and the clean twin must reject (0 FP). Probe values
 * are the host-minted boolean pair placeholders (`{{boolBase}}` / `{{boolTrue}}` / `{{boolFalse}}`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BOOLEAN_DIFF_EXAMPLE_ARGS } from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  canonicalArmRequest,
  validateBooleanDiffArgs,
} from '../src/server/verify/inline/prove-arg-schemas.ts'
import { normalizeArmTarget } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'org_a_member'
const FILTER = '/api/v1/accounts/1/contacts/filter'

/** The filter body with `value` as the single filter value (the one parameter the arms differ on). */
const filterBody = (value: string) => ({
  payload: [
    { attribute_key: 'name', filter_operator: 'equal_to', values: [value], query_operator: null },
  ],
})

describe('prove.booleanDiff strict canonical intake and diagnostics', () => {
  test('unknown fields name the field, the canonical fields and the canonical example', () => {
    const out = validateBooleanDiffArgs(
      { persona: PERSONA, leafPath: 'payload.0.values.0', controlArm: 'arm-handle' },
      'http://127.0.0.1:1',
    )
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.equal(out.code, 'invalid_prove_args')
    assert.ok(out.message.includes('"leafPath"'), out.message)
    assert.ok(out.message.includes('canonical fields: mode, control, variant'), out.message)
    assert.ok(out.canonicalExample.includes('ctx.prove.booleanDiff'))
  })

  test('arm aliases, request wrappers, request-shaped booleanBase and bare JSON-body arms are rejected', () => {
    const shapes: Record<string, unknown>[] = [
      { method: 'POST', path: FILTER, control: filterBody('a'), variant: filterBody('b') },
      {
        booleanBase: { persona: PERSONA, method: 'POST', path: FILTER },
        control: { json: filterBody('a') },
        variant: { json: filterBody('b') },
      },
      { path: FILTER, trueArm: { json: filterBody('a') }, falseArm: { json: filterBody('b') } },
      {
        request: { persona: PERSONA, method: 'POST', url: FILTER },
        control: { json: filterBody('a') },
        variant: { json: filterBody('b') },
      },
      {
        control: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
        },
        variant: {
          request: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('b') },
        },
      },
      {
        control: { persona: PERSONA, method: 'POST', path: FILTER, json: filterBody('a') },
        variant: { persona: PERSONA, method: 'POST', path: FILTER, jsonBody: filterBody('b') },
      },
    ]
    for (const [i, shape] of shapes.entries()) {
      const out = validateBooleanDiffArgs(shape, 'http://127.0.0.1:1')
      assert.equal(out.ok, false, `shape ${i}`)
      if (!out.ok) assert.equal(out.code, 'invalid_prove_args', `shape ${i}`)
    }
  })

  test('shared top-level request and full arms validate into identical POST arms with JSON bodies', () => {
    const full = (v: string) => ({
      persona: PERSONA,
      method: 'POST',
      path: FILTER,
      json: filterBody(v),
    })
    for (const shape of [
      {
        method: 'POST',
        path: FILTER,
        persona: PERSONA,
        booleanBase: '10',
        control: { json: filterBody('{{boolTrue}}') },
        variant: { json: filterBody('{{boolFalse}}') },
      },
      { booleanBase: '10', control: full('{{boolTrue}}'), variant: full('{{boolFalse}}') },
    ]) {
      const out = validateBooleanDiffArgs(shape, 'http://127.0.0.1:1')
      if (!out.ok) assert.fail(out.message)
      for (const arm of [out.canonical.control, out.canonical.variant]) {
        const n = normalizeArmTarget('http://127.0.0.1:1', canonicalArmRequest(arm))
        assert.equal(n.method, 'POST')
        assert.equal(n.path, FILTER)
        assert.equal(n.persona, PERSONA)
        assert.equal((n.headers as Record<string, string>)['content-type'], 'application/json')
      }
      assert.equal(out.canonical.differingParam, 'body:payload[0].values[0]')
    }
    assert.equal(
      validateBooleanDiffArgs({ ...BOOLEAN_DIFF_EXAMPLE_ARGS }, 'http://127.0.0.1:1').ok,
      true,
    )
  })

  test('path-less arms without a shared route fail with the accepted target keys and the received key names', () => {
    assert.throws(
      () => normalizeArmTarget(undefined, { json: filterBody('a') }),
      (e: Error) =>
        e.message.startsWith('HTTP target requires a path/URL string or object') &&
        e.message.includes('url|path') &&
        e.message.includes('got object keys [json]'),
    )
  })
})
