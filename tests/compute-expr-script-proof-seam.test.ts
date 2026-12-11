/**
 * `compute_expr` (`ssti` / `cmdi` / `code_eval`) script-proof seam: class-aware hints, host injection arm shaping, and
 * host-minted expression custody over the real verify RPC seam.
 *
 * Live failure class (XWiki template-rendering endpoint, DeepSeek V4.1 Flash, `verify_finding` with `oracle: "ssti"`):
 *   1. Rejections taught the AuthZ helpers or an opaque "Adjust the ssti script reproducer" sentence instead of the
 *      exact `ctx.prove.injection` call.
 *   2. `ctx.prove.injection` dropped shared top-level route/method/persona fields, object `query` arms, and bare-object
 *      arms, and a probe without `{{expr}}` silently fell through to the generic impact check ("No failing probe arm").
 * The vulnerable twin must confirm; literal-rendering, raw-echo, empty-control, missing-placeholder, unstamped and
 * HTTP-500 cases must reject (0 FP). The probe is a bounded host-minted `a*b` arithmetic canary inside the twin's own
 * toy `[[ ]]` delimiters; no response or reason may carry a host-minted product or operand.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { nonAuthzFamilyScriptHint } from '../src/server/verify/compiler/non-authz-script-hints.ts'
import {
  INJECTION_EXAMPLE_ARGS,
  INJECTION_SCRIPT_EXAMPLE,
} from '../src/server/verify/inline/differential-arg-shaping.ts'
import {
  canonicalArmRequest,
  validateInjectionArgs,
} from '../src/server/verify/inline/prove-arg-schemas.ts'
import {
  checkArmIdentityParity,
  normalizeArmTarget,
  paramMapFromArmArgs,
} from '../src/server/verify/inline/verify-prove-handlers-shared.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const PERSONA = 'org_a_member'
const RENDER = '/xwiki/bin/view/Main/Render'
const BATCH = '/xwiki/rest/render-batch'
const AUTHZ_HELPERS = ['prove_access_boundary', 'ctx.prove.isolation', 'controlPersona']
const ORIGIN = 'http://127.0.0.1:9'

describe('compute_expr hints never teach an AuthZ helper', () => {
  test('ssti / cmdi / code_eval render the exact ctx.prove.injection example (<= 320 chars)', () => {
    for (const cls of ['ssti', 'cmdi', 'code_eval']) {
      const hint = nonAuthzFamilyScriptHint('compute_expr', cls)
      assert.ok(
        hint.includes(INJECTION_SCRIPT_EXAMPLE),
        `${cls}: renders the exact injection example`,
      )
      assert.ok(hint.includes(`oracle: "${cls}"`) && hint.includes(`vulnClass: '${cls}'`), cls)
      for (const h of ['{{expr}}', 'benign literal', 'a*b'])
        assert.ok(hint.includes(h), `${cls}: names ${h}`)
      for (const authz of AUTHZ_HELPERS)
        assert.equal(hint.includes(authz), false, `${cls}: never ${authz}`)
      assert.ok(hint.length <= 320, `${cls}: ${hint.length} chars`)
    }
  })
})

describe('prove.injection strict canonical intake', () => {
  const canonical = (args: Record<string, unknown>) => {
    const out = validateInjectionArgs(args, ORIGIN)
    if (!out.ok) assert.fail(out.message)
    return {
      control: normalizeArmTarget(ORIGIN, canonicalArmRequest(out.canonical.control)),
      probe: normalizeArmTarget(ORIGIN, canonicalArmRequest(out.canonical.probe)),
    }
  }

  test('shared top-level GET request + query arms validate into one differing slot', () => {
    for (const args of [
      {
        method: 'GET',
        path: RENDER,
        persona: PERSONA,
        control: { query: { lang: 'en', text: 'kovo' } },
        probe: { query: { lang: 'en', text: 'P' } },
      },
      {
        control: { path: RENDER, persona: PERSONA, query: { lang: 'en', text: 'kovo' } },
        probe: { path: `${RENDER}?lang=en`, persona: PERSONA, query: { text: 'P' } },
      },
    ]) {
      const { control, probe } = canonical(args)
      assert.equal(control.method, 'GET')
      assert.equal(control.persona, PERSONA)
      assert.equal(probe.persona, PERSONA)
      const parity = checkArmIdentityParity(ORIGIN, control, probe)
      assert.deepEqual(parity, { ok: true, differingParam: 'text' })
      assert.equal(paramMapFromArmArgs(control).text, 'kovo')
      assert.equal(paramMapFromArmArgs(probe).lang, 'en')
    }
  })

  test('obsolete arm / route / persona aliases and bare-body arms fail with invalid_prove_args', () => {
    for (const args of [
      { url: RENDER, control: { query: { text: 'kovo' } }, probe: { query: { text: 'P' } } },
      {
        path: RENDER,
        as: PERSONA,
        control: { query: { text: 'kovo' } },
        probe: { query: { text: 'P' } },
      },
      { path: RENDER, controlArm: { query: { text: 'kovo' } }, probe: { query: { text: 'P' } } },
      { method: 'POST', path: BATCH, controlBody: { text: 'kovo' }, probeBody: { text: 'P' } },
      { method: 'POST', path: BATCH, control: { text: 'kovo' }, probe: { text: 'P' } },
    ]) {
      const out = validateInjectionArgs(args, ORIGIN)
      assert.equal(out.ok, false, JSON.stringify(Object.keys(args)))
      if (out.ok) continue
      assert.equal(out.code, 'invalid_prove_args')
      assert.ok(out.message.includes('canonical fields'), out.message)
    }
  })

  test('POST JSON arms keep the shared route and differ on one body slot', () => {
    const { control, probe } = canonical({
      method: 'POST',
      path: BATCH,
      persona: PERSONA,
      control: { json: { text: 'kovo' } },
      probe: { json: { text: 'P' } },
    })
    assert.equal(control.method, 'POST')
    assert.equal(control.path, BATCH)
    assert.deepEqual(JSON.parse(String(control.body)), { text: 'kovo' })
    assert.deepEqual(checkArmIdentityParity(ORIGIN, control, probe), {
      ok: true,
      differingParam: 'body:text',
    })
  })

  test('JSON-array bodies flatten to body:[i] slots like the host request-param extractor', () => {
    const { control, probe } = canonical({
      method: 'POST',
      path: BATCH,
      persona: PERSONA,
      control: { json: [{ text: 'kovo', lang: 'en' }] },
      probe: { json: [{ text: 'P', lang: 'en' }] },
    })
    assert.deepEqual(paramMapFromArmArgs(control), {
      'body:[0].text': 'kovo',
      'body:[0].lang': 'en',
    })
    assert.deepEqual(checkArmIdentityParity(ORIGIN, control, probe), {
      ok: true,
      differingParam: 'body:[0].text',
    })
  })

  test('object query values are URL-encoded and appended (nested documents JSON-encoded)', () => {
    const arm = normalizeArmTarget(ORIGIN, {
      path: '/s?page=1',
      query: { q: 'a b&c', tag: ['x', 2], skip: { nested: 1 } },
    })
    assert.equal(arm.path, '/s?page=1&q=a+b%26c&tag=x&tag=2&skip=%7B%22nested%22%3A1%7D')
    assert.equal(normalizeArmTarget(ORIGIN, { path: '/s', query: 'raw-string-ignored' }).path, '/s')
  })

  test('unknown fields name the canonical fields and carry the canonical example', () => {
    const out = validateInjectionArgs({ method: 'GET', path: RENDER, payload: 'x' }, ORIGIN)
    assert.equal(out.ok, false)
    if (out.ok) return
    assert.ok(out.message.includes('"payload"'), out.message)
    assert.ok(out.message.includes('control, probe'), out.message)
    assert.ok(out.canonicalExample.includes('ctx.prove.injection'))
  })

  test('the documented example validates into one-slot GET arms with the host {{expr}} placeholder', () => {
    assert.ok(INJECTION_SCRIPT_EXAMPLE.includes('{{expr}}'))
    const { control, probe } = canonical({ ...INJECTION_EXAMPLE_ARGS })
    assert.equal(checkArmIdentityParity(ORIGIN, control, probe).ok, true)
    assert.ok(decodeURIComponent(String(probe.path)).includes('{{expr}}'))
  })
})
