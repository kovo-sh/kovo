/**
 * C60-1FILE-BOOLEAN-DIFFERENTIAL: boolean-differential request bodies are read only through a sealed EvidenceView.
 *
 * Defensive QA verification only (benign canary predicates, clean-twin pins). Each arm's body is the wire text (raw text
 * wins over a pre-parsed record; a record-only arm seals as its JSON encoding) plus its one JSON reading. A body the
 * view cannot show whole (a lossy record) or whose JSON repeats a key (the folded record hides a reading) never binds a
 * value and never forms a request-shape twin. A canonically encoded JSON body shapes by its reading whether it arrived
 * as raw text or as a record (lossless). The oracle compares no host order: arms are sealed one at a time, so a missing
 * status or host stamp never decides a verdict.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  type BooleanDifferentialArm,
  verifyBooleanTriangleBinding,
} from '../src/server/proof-kernel/boolean-differential.ts'

const BASE = '7'
const TRUE_ARM = '7 AND 734=734'
const FALSE_ARM = '7 AND 734=743'
const VALUES = [BASE, TRUE_ARM, FALSE_ARM] as const

const arm = (planes: Partial<BooleanDifferentialArm>): BooleanDifferentialArm => ({
  status: 200,
  method: 'POST',
  pathAndQuery: '/api/items/lookup',
  requestHeaders: { 'content-type': 'application/json' },
  ...planes,
})
const triangle = (mk: (v: string) => BooleanDifferentialArm, param = 'q') =>
  verifyBooleanTriangleBinding({
    baseline: mk(BASE),
    armA: mk(TRUE_ARM),
    armB: mk(FALSE_ARM),
    param,
  })
const bound = (r: ReturnType<typeof verifyBooleanTriangleBinding>) => {
  assert.equal(r.ok, true, r.reason)
  assert.equal(r.baseValue, BASE)
  assert.equal(r.trueArm, 'armA')
}

describe('C60 boolean differential: sealed request bodies', () => {
  it('preserved TP: a pre-parsed JSON record binds the injected leaf', () => {
    bound(triangle(v => arm({ requestJson: { q: v, limit: 10 } })))
  })

  it('lossless: canonical raw JSON text binds exactly like its record (and a JSON string record)', () => {
    bound(triangle(v => arm({ requestBody: JSON.stringify({ q: v, limit: 10 }) })))
    bound(triangle(v => arm({ requestJson: JSON.stringify({ q: v, limit: 10 }) })))
  })

  it('rejects a raw body repeating the injected key even when the folded record agrees (dual plane)', () => {
    // The first copy keeps the base in every arm (a first-wins server never reads the predicate); last-wins folds it.
    const dup = (v: string) => `{"q":"${BASE}","q":"${v}","limit":10}`
    const r = triangle(v => arm({ requestBody: dup(v), requestJson: { q: v, limit: 10 } }))
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
    for (const planes of [
      (v: string) => ({ requestBody: dup(v) }),
      (v: string) => ({ requestJson: dup(v) }),
    ]) {
      const only = triangle(v => arm(planes(v)))
      assert.equal(only.ok, false)
      assert.equal(only.code, 'shape')
    }
    // A repeated non-param key is the same defect: the body has no single reading.
    const side = triangle(v => arm({ requestBody: `{"q":"${v}","role":"a","role":"b"}` }))
    assert.equal(side.ok, false)
    assert.equal(side.code, 'shape')
  })

  it('rejects an indexed JSON leaf inside a body that repeats a key', () => {
    const r = triangle(
      v => arm({ requestBody: `{"f":[{"v":["${v}"]}],"f":[{"v":["${v}"]}]}` }),
      'f[0].v[0]',
    )
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
    bound(triangle(v => arm({ requestBody: JSON.stringify({ f: [{ v: [v] }] }) }), 'f[0].v[0]'))
  })

  it('a lossy record (no wire text) never binds and never throws', () => {
    const r = triangle(v => arm({ requestJson: { q: v, n: 10n } }))
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
  })

  it('raw text wins over a disagreeing record: the wire value binds, the record is never read', () => {
    bound(
      triangle(v => arm({ requestBody: JSON.stringify({ q: v }), requestJson: { q: 'decoy' } })),
    )
  })

  it('non-canonical raw JSON shapes verbatim (fail closed) unless an indexed leaf masks it', () => {
    const r = triangle(v => arm({ requestBody: `{ "q": "${v}" }` }))
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
    bound(triangle(v => arm({ requestBody: `{ "f": [ "${v}" ] }` }), 'f[0]'))
  })

  it('R3-05: non-canonical JSON text is never form-split, so an embedded `&q=` string cannot mask an extra arm field', () => {
    // A form split keys `q` at the benign fragment and masks every later byte, hiding the false arm's extra field.
    const raw = (v: string, extra: string) => `{"note": "&q=", "q": "${v}"${extra}}`
    for (const withRecord of [true, false]) {
      const mk = (v: string, extra: boolean) =>
        arm({
          requestBody: raw(v, extra ? ', "scope": "archived"' : ''),
          ...(withRecord
            ? { requestJson: { note: '&q=', q: v, ...(extra ? { scope: 'archived' } : {}) } }
            : {}),
        })
      const r = verifyBooleanTriangleBinding({
        baseline: mk(BASE, false),
        armA: mk(TRUE_ARM, false),
        armB: mk(FALSE_ARM, true),
        param: 'q',
      })
      assert.equal(r.ok, false, `withRecord=${withRecord}`)
      assert.equal(r.code, 'shape')
    }
  })

  it('R3-05: a malformed-bracket query param never masks a same-named body leaf or XML tag', () => {
    // Extraction binds only the query value for such a name, so the shape must not hide a differing body field either.
    const enc = encodeURIComponent
    for (const param of ['filter[01].id', 'x.id[01]', 'x[01]']) {
      const leaf = param.split('.').pop()!
      const xml = (f: string) => ({ requestBody: `<r><${param}>${f}</${param}></r>` })
      // A JSON key spelling the whole bracket name is a decoy extraction refuses outright (it fails closed earlier).
      const jsonCode = leaf === param ? 'base_binding' : 'shape'
      const bodies: Array<[(f: string) => Partial<BooleanDifferentialArm>, string]> = [
        [f => ({ requestBody: JSON.stringify({ [leaf]: f }) }), jsonCode],
        [f => ({ requestJson: { [leaf]: f } }), jsonCode],
        [xml, 'shape'],
      ]
      const at = (v: string, body: Partial<BooleanDifferentialArm>) =>
        arm({ pathAndQuery: `/api/items/lookup?${enc(param)}=${enc(v)}`, ...body })
      for (const [body, code] of bodies) {
        const r = verifyBooleanTriangleBinding({
          baseline: at(BASE, body('own')),
          armA: at(TRUE_ARM, body('own')),
          armB: at(FALSE_ARM, body('archived')),
          param,
        })
        assert.equal(r.ok, false, `${param} ${JSON.stringify(body('f'))}`)
        assert.equal(r.code, code)
      }
      // The clean twin (identical body in every arm) still binds the query value.
      const twinBody =
        leaf === param ? xml('own') : { requestBody: JSON.stringify({ [leaf]: 'own' }) }
      bound(triangle(v => at(v, twinBody), param))
    }
  })

  it('preserved TPs: form and XML bodies, and a query param with no body', () => {
    const enc = encodeURIComponent
    bound(triangle(v => arm({ requestBody: `q=${enc(v)}&limit=10`, requestHeaders: null })))
    bound(triangle(v => arm({ requestBody: `<req><q>${v}</q><limit>10</limit></req>` })))
    bound(
      triangle(v =>
        arm({ method: 'GET', pathAndQuery: `/api/items?q=${enc(v)}`, requestHeaders: null }),
      ),
    )
  })

  it('no host order decides: a status-less arm still reads its body; arms differing elsewhere still fail shape', () => {
    bound(triangle(v => arm({ status: v === FALSE_ARM ? null : 200, requestJson: { q: v } })))
    const r = verifyBooleanTriangleBinding({
      baseline: arm({ requestJson: { q: VALUES[0], limit: 10 } }),
      armA: arm({ requestJson: { q: VALUES[1], limit: 10 } }),
      armB: arm({ requestBody: JSON.stringify({ q: VALUES[2], limit: 11 }) }),
      param: 'q',
    })
    assert.equal(r.ok, false)
    assert.equal(r.code, 'shape')
  })
})
