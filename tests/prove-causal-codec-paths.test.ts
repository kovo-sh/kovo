/**
 * C95-S1C contract: `prove-causal-codec-paths.ts` derives the kernel's positional `entityPath` / `fieldPath` from
 * host-sealed documents by structure and typed value only, failing closed on non-positional documents, typed
 * coercion, ambiguity and unchanged baselines; derived paths drive the untouched kernel end to end.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  evaluateTypedStateDelta,
  type HostDeltaMint,
} from '../src/server/kernel/causal/delta-witness.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
} from '../src/server/kernel/causal/entity-binding.ts'
import { decodeHtmlFormDocument } from '../src/server/kernel/causal/html-form-document.ts'
import {
  probeBodyCodecOf,
  readFormBodyField,
} from '../src/server/kernel/causal/form-request-body.ts'
import {
  deriveEntityPath,
  toCodecDocument,
  type SealedCodecResponse,
} from '../src/server/verify/coding-prove/prove-causal-codec-paths.ts'
import { deriveDeltaFieldPath } from '../src/server/verify/coding-prove/prove-transition-target-derivation.ts'

const JSON_CT = { 'Content-Type': 'application/json; charset=utf-8' }
const sealed = (text: string, over: Partial<SealedCodecResponse> = {}): SealedCodecResponse => ({
  status: 200,
  headers: JSON_CT,
  body: { kind: 'complete', text },
  ...over,
})
const json = (root: unknown): CodecDocument => ({ kind: 'json', root })
const key = (k: string) => ({ kind: 'key', key: k }) as const
const idx = (i: number) => ({ kind: 'index', index: i }) as const

// 32-symbol alphabet x 26 symbols = 130 credited bits in one round (above the 128-bit bar).
const ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'
const MINT_VALUE = 'qk7m2zx4ab3cdefg5hijnoprst'
const STRING_MINT: HostDeltaMint = {
  kind: 'string',
  mintId: 'm1',
  alphabet: ALPHABET,
  length: 26,
  value: MINT_VALUE,
}

describe('toCodecDocument', () => {
  it('decodes only complete, lossless 2xx JSON', () => {
    assert.deepEqual(toCodecDocument(sealed('{"a":{"b":1}}')), json({ a: { b: 1 } }))
    assert.equal(
      toCodecDocument(sealed('{"a":1}', { headers: { 'content-type': 'application/vnd.x+json' } }))
        .kind,
      'json',
    )
  })

  it('fails closed on redirect, HTML text, truncation, unobserved and ambiguous JSON', () => {
    // c111 W1-A: a 3xx (PRG flash redirect) collapses into the one fail-closed `unobserved` arm.
    assert.equal(toCodecDocument(sealed('{}', { status: 302 })).kind, 'unobserved')
    assert.equal(toCodecDocument(sealed('{"id":5}', { status: 303 })).kind, 'unobserved')
    // CT6: HTML page text has no codec position (only named form controls do).
    assert.deepEqual(
      toCodecDocument(sealed('<p>5</p>', { headers: { 'content-type': 'text/html' } })),
      { kind: 'html_form', base: null, forms: [], controls: [] },
    )
    assert.equal(
      toCodecDocument(
        sealed('<input name="id" value="5">', {
          status: 302,
          headers: { 'content-type': 'text/html' },
        }),
      ).kind,
      'unobserved',
    )
    assert.equal(
      toCodecDocument(sealed('<p>5</p>', { headers: { 'content-type': 'application/xhtml+xml' } }))
        .kind,
      'unobserved',
    )
    assert.equal(
      toCodecDocument(sealed('{"a":1}', { body: { kind: 'truncated' } })).kind,
      'unobserved',
    )
    assert.equal(
      toCodecDocument(sealed('{"a":1}', { body: { kind: 'unobserved' } })).kind,
      'unobserved',
    )
    assert.equal(toCodecDocument(sealed('{"a":{"b":1}')).kind, 'unobserved')
    assert.equal(toCodecDocument(sealed('{"a":1,"a":2}')).kind, 'unobserved')
    assert.equal(toCodecDocument(sealed('{"a":1.00000000000000000001}')).kind, 'unobserved')
    assert.equal(
      toCodecDocument(sealed('{"a":1}', { headers: { 'content-type': 'text/plain' } })).kind,
      'unobserved',
    )
    assert.equal(toCodecDocument(sealed('{"a":1}', { status: 403 })).kind, 'unobserved')
  })
})

describe('deriveEntityPath', () => {
  it('derives a nested handle path that the kernel binds', () => {
    const create = toCodecDocument(sealed('{"data":{"item":{"id":42,"n":"x"}}}'))
    const res = deriveEntityPath(create, { kind: 'number', value: 42 }, [])
    assert.ok(res.ok)
    assert.deepEqual(res.entityPath, [key('data'), key('item'), key('id')])
    const bound = bindCreatedEntity(create, res.entityPath)
    assert.ok(bound.ok)
    assert.deepEqual(bound.binding.handle, { kind: 'number', value: 42 })
    assert.ok(entityBoundAt(bound.binding, json({ data: { item: { id: 42 } } })).ok)
  })

  it('rejects non-positional create and readback documents', () => {
    const h = { kind: 'number', value: 5 } as const
    for (const kind of ['html_document', 'redirect', 'unobserved'] as const) {
      assert.deepEqual(deriveEntityPath({ kind }, h, []), { ok: false, reason: 'non_positional' })
      assert.deepEqual(deriveEntityPath(json({ id: 5 }), h, [{ kind }]), {
        ok: false,
        reason: 'non_positional',
      })
    }
  })

  it('never coerces string vs number and never returns the root', () => {
    assert.deepEqual(deriveEntityPath(json({ id: '42' }), { kind: 'number', value: 42 }, []), {
      ok: false,
      reason: 'not_found',
    })
    assert.deepEqual(deriveEntityPath(json({ id: 42 }), { kind: 'string', value: '42' }, []), {
      ok: false,
      reason: 'not_found',
    })
    assert.deepEqual(deriveEntityPath(json(42), { kind: 'number', value: 42 }, []), {
      ok: false,
      reason: 'not_found',
    })
    assert.deepEqual(deriveEntityPath(json({ id: 1.5 }), { kind: 'number', value: 1.5 }, []), {
      ok: false,
      reason: 'handle_not_identifier',
    })
  })

  it('rejects duplicate handles unless readback position disambiguates', () => {
    const create = json({ a: 42, b: 42 })
    const h = { kind: 'number', value: 42 } as const
    assert.deepEqual(deriveEntityPath(create, h, []), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
    assert.deepEqual(deriveEntityPath(create, h, [json({ a: 42, b: 7 })]), {
      ok: true,
      entityPath: [key('a')],
    })
    assert.deepEqual(deriveEntityPath(create, h, [json({ a: 42, b: 42 }), json({ a: 1, b: 42 })]), {
      ok: true,
      entityPath: [key('b')],
    })
    assert.deepEqual(deriveEntityPath(create, h, [json({ a: 42, b: 42 })]), {
      ok: false,
      reason: 'ambiguous_entity_path',
    })
    assert.deepEqual(deriveEntityPath(create, h, [json({ a: '42', b: 1 })]), {
      ok: false,
      reason: 'not_found',
    })
  })

  it('addresses array positions and fails closed on aliased object references', () => {
    assert.deepEqual(
      deriveEntityPath(json({ rows: [{ v: 1 }, { v: 'h' }] }), { kind: 'string', value: 'h' }, []),
      {
        ok: true,
        entityPath: [key('rows'), idx(1), key('v')],
      },
    )
    const shared = { id: 9 }
    assert.deepEqual(
      deriveEntityPath(json({ a: shared, b: shared }), { kind: 'number', value: 9 }, []),
      {
        ok: false,
        reason: 'non_positional',
      },
    )
    const cyclic: Record<string, unknown> = { id: 9 }
    cyclic.self = cyclic
    assert.deepEqual(deriveEntityPath(json(cyclic), { kind: 'number', value: 9 }, []), {
      ok: false,
      reason: 'non_positional',
    })
  })
})

describe('deriveDeltaFieldPath', () => {
  const create = json({ data: { item: { id: 42, note: 'old' } } })
  const baseline = json({ data: { item: { id: 42, note: 'old' } } })
  const readback = json({ data: { item: { id: 42, note: MINT_VALUE } } })

  it('derives the mutated field path the kernel confirms end to end', () => {
    const entity = deriveEntityPath(create, { kind: 'number', value: 42 }, [baseline, readback])
    assert.ok(entity.ok)
    const field = deriveDeltaFieldPath(baseline, readback, STRING_MINT)
    assert.ok(field.ok)
    assert.deepEqual(field.fieldPath, [key('data'), key('item'), key('note')])
    const verdict = evaluateTypedStateDelta({
      createResponse: create,
      entityPath: entity.entityPath,
      fieldPath: field.fieldPath,
      hostMints: [STRING_MINT],
      rounds: [{ mintId: 'm1', baseline, readback }],
    })
    assert.ok(verdict.ok, JSON.stringify(verdict))
  })

  it('matches integer and date mints with the kernel typing', () => {
    const int: HostDeltaMint = {
      kind: 'integer',
      mintId: 'i',
      min: '0',
      max: '1000000',
      value: '734512',
    }
    assert.deepEqual(deriveDeltaFieldPath(json({ q: 1 }), json({ q: 734512 }), int), {
      ok: true,
      fieldPath: [key('q')],
    })
    assert.deepEqual(deriveDeltaFieldPath(json({ q: 1 }), json({ q: '734512' }), int), {
      ok: true,
      fieldPath: [key('q')],
    })
    const date: HostDeltaMint = {
      kind: 'date',
      mintId: 'd',
      minDay: 0,
      maxDay: 40000,
      value: 19000,
    }
    assert.deepEqual(
      deriveDeltaFieldPath(json({ d: '2000-01-01' }), json({ d: '2022-01-08T00:00:00Z' }), date),
      {
        ok: true,
        fieldPath: [key('d')],
      },
    )
    assert.deepEqual(deriveDeltaFieldPath(json({ d: 'x' }), json({ d: 19000 }), date), {
      ok: false,
      reason: 'mint_not_found',
    })
  })

  it('rejects unchanged, ambiguous, absent-baseline and non-positional documents', () => {
    assert.deepEqual(deriveDeltaFieldPath(readback, readback, STRING_MINT), {
      ok: false,
      reason: 'unchanged_from_baseline',
    })
    assert.deepEqual(
      deriveDeltaFieldPath(baseline, json({ a: MINT_VALUE, b: MINT_VALUE }), STRING_MINT),
      {
        ok: false,
        reason: 'ambiguous_field_path',
      },
    )
    assert.deepEqual(deriveDeltaFieldPath(json({}), json({ note: MINT_VALUE }), STRING_MINT), {
      ok: false,
      reason: 'baseline_field_unread',
    })
    assert.deepEqual(deriveDeltaFieldPath(baseline, baseline, STRING_MINT), {
      ok: false,
      reason: 'mint_not_found',
    })
    for (const kind of ['html_document', 'redirect', 'unobserved'] as const) {
      assert.deepEqual(deriveDeltaFieldPath({ kind }, readback, STRING_MINT), {
        ok: false,
        reason: 'non_positional',
      })
      assert.deepEqual(deriveDeltaFieldPath(baseline, { kind }, STRING_MINT), {
        ok: false,
        reason: 'non_positional',
      })
    }
    const toggle: HostDeltaMint = { kind: 'boolean', mintId: 'b', value: true }
    assert.deepEqual(deriveDeltaFieldPath(json({ f: false }), json({ f: true }), toggle), {
      ok: false,
      reason: 'small_domain_deferred',
    })
  })

  it('never derives the root as a field path', () => {
    assert.deepEqual(deriveDeltaFieldPath(json('old'), json(MINT_VALUE), STRING_MINT), {
      ok: false,
      reason: 'mint_not_found',
    })
  })
})

describe('decodeHtmlFormDocument (W3C form controls over the shared WHATWG codec, fail closed)', () => {
  const html = (text: string) => decodeHtmlFormDocument(text)
  const A = '["GET","/a"]'
  const B = '["GET","/b"]'
  const at = (doc: CodecDocument, form: string, name: string) =>
    readCodecPath(doc, [key(form), key(name)])
  const bool = (v: boolean) => ({ ok: true, leaf: { kind: 'boolean', value: v } })
  const value = (v: string) => ({ ok: true, leaf: { kind: 'string', value: v } })
  const missing = { ok: false, reason: 'path_missing' }
  const ambiguous = { ok: false, reason: 'ambiguous_form_control' }

  it('reads each submitted control at [form key, name]; orphans and unsubmitted controls have no path', () => {
    const doc = html(
      '<input name="q" value="top"><FORM action="/a"><input name=a value=1><textarea name="note">\nhi &amp; bye</textarea>' +
        '<input type="checkbox" name="c1" checked><input type="checkbox" name="c2" value="x">' +
        '<select name="s"><option value="1">One</option><option value="2">Two</option></select>' +
        '<input type="submit" name="go" value="Save"><input name="off" value="z" disabled></form>' +
        '<form action="/b"><select name="m" multiple><option value="a" selected><option value="b"></select></form>',
    )
    assert.deepEqual(readCodecPath(doc, [key('q')]), missing)
    assert.deepEqual(at(doc, A, 'a'), value('1'))
    assert.deepEqual(at(doc, A, 'note'), value('hi & bye'))
    // Gap 2A W1: a checkbox reads its `{off, on}` state; an unchecked box is an explicit `off`, never a dropped key.
    assert.deepEqual(at(doc, A, 'c1'), bool(true))
    assert.deepEqual(at(doc, A, 'c2'), bool(false))
    assert.deepEqual(at(doc, A, 's'), value('1'))
    assert.deepEqual(at(doc, A, 'go'), missing)
    assert.deepEqual(at(doc, A, 'off'), missing)
    assert.deepEqual(at(doc, B, 'm'), value('a'))
    assert.deepEqual(at(doc, B, 'a'), missing)
  })

  it('never reads markup inside comments, raw-text bodies or template content as a control', () => {
    const doc = html(
      '<form action="/a"><!-- <input name="a" value="x"> --><script>var s = "<input name=a value=y>"</script>' +
        '<template><input name="a" value="t"></template><input name="a" value="z"></form>',
    )
    assert.deepEqual(at(doc, A, 'a'), value('z'))
  })

  it('a repeated name, an option label or an inexact spelling is ambiguous, never first- or last-wins', () => {
    const doc = html(
      '<form action="/a"><input name="a" value="1"><input name="a" value="1"><input name="b" value="&copy;">' +
        '<input name="c" value="&#99;"><input type="radio" name="r" value="x" checked>' +
        '<input type="radio" name="r" value="y" checked><input name="d" value="&#x80;">' +
        '<select name="s"><option selected>Label</option></select></form>',
    )
    for (const name of ['a', 'b', 'r', 'd', 's'])
      assert.deepEqual(at(doc, A, name), ambiguous, name)
    assert.deepEqual(at(doc, A, 'c'), value('c'))
  })

  it('makes the whole page non-positional on shapes the form plane cannot place', () => {
    for (const text of [
      '<form></form><input name="a" form="f2">',
      '<form><svg><input name="a"></svg></form>',
      '<form><select name="s" size="3"><option value="1"></select></form>',
      '<form><select name="s"><option selected value="1"><option selected value="2"></select></form>',
      '<form><select name="s"><optgroup disabled><option value="1"></optgroup></select></form>',
      '<form><fieldset disabled><input name="a"></fieldset></form>',
      '<form><input name="&bogus;"></form>',
      '<base href="/x/"><base href="/y/"><form method="post"><input name="a" value="1"></form>',
    ])
      assert.deepEqual(html(text), { kind: 'html_document' }, text)
  })
})

describe('form request-body codecs (anti-smuggling)', () => {
  it('names the codec from the sealed content type', () => {
    assert.deepEqual(probeBodyCodecOf(''), { kind: 'json' })
    assert.deepEqual(probeBodyCodecOf('application/json'), { kind: 'json' })
    assert.deepEqual(probeBodyCodecOf('Application/X-WWW-Form-Urlencoded; charset=UTF-8'), {
      kind: 'form_urlencoded',
    })
    assert.deepEqual(probeBodyCodecOf('multipart/form-data; boundary="ab c"'), {
      kind: 'multipart_form',
      boundary: 'ab c',
    })
    assert.equal(probeBodyCodecOf('multipart/form-data'), null)
    assert.equal(probeBodyCodecOf('multipart/form-data; boundary=a; boundary=b'), null)
  })

  it('reads an exact single urlencoded key and fails closed on repeats, case variants and bad escapes', () => {
    const form = { kind: 'form_urlencoded' } as const
    assert.deepEqual(readFormBodyField(form, 'a=1&status=on+hold', 'status'), {
      ok: true,
      value: 'on hold',
    })
    for (const text of ['status=open&status=closed', 'STATUS=open&status=closed', 'Status=closed'])
      assert.deepEqual(readFormBodyField(form, text, 'status'), {
        ok: false,
        reason: 'field_repeated',
      })
    assert.deepEqual(readFormBodyField(form, 'a=1', 'status'), {
      ok: false,
      reason: 'field_absent',
    })
    assert.deepEqual(readFormBodyField(form, 'status=%zz', 'status'), {
      ok: false,
      reason: 'body_undecodable',
    })
  })

  it('reads multipart text parts and refuses file parts at the field', () => {
    const mp = { kind: 'multipart_form', boundary: 'B' } as const
    const part = (headers: string, v: string) => `--B\r\n${headers}\r\n\r\n${v}\r\n`
    const ok = `${part('Content-Disposition: form-data; name="status"', 'closed')}--B--`
    assert.deepEqual(readFormBodyField(mp, ok, 'status'), { ok: true, value: 'closed' })
    const file = `${part('Content-Disposition: form-data; name="status"; filename="a.txt"', 'closed')}--B--`
    assert.deepEqual(readFormBodyField(mp, file, 'status'), {
      ok: false,
      reason: 'body_undecodable',
    })
    const noName = `${part('Content-Disposition: form-data', 'closed')}--B--`
    assert.deepEqual(readFormBodyField(mp, noName, 'status'), {
      ok: false,
      reason: 'body_undecodable',
    })
  })
})
