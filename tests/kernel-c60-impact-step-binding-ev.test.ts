/**
 * C60 1-file slice: `impact-step-binding.ts` binds an ImpactStep object / operation only on the request as the wire
 * carried it (the seal's custody text: raw text wins over the pre-parsed `requestJson` record). A raw body repeating a
 * JSON key, a record that lost wire identity (integer past 2^53), or a target that is not one lossless query (repeated
 * key, second `?`, undecodable escape) has no single reading and binds nothing, exactly as
 * `EvidenceView.decodedOperation` reads it. Each rejecting case has a clean twin that still binds.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  boundReadbackPair,
  sameImpactTarget,
  type BindingStep,
} from '../src/server/kernel/invariants/impact-step-binding.ts'

const step = (s: Partial<BindingStep> & { readonly pathAndQuery: string }): BindingStep => ({
  method: 'POST',
  status: 200,
  actor: { handle: 'member_a' },
  requestHeaders: { 'content-type': 'application/json' },
  ...s,
})
const target = '/api/orders/o1/confirm'

describe('@kernel C60 sameImpactTarget reads wire custody text', () => {
  it('keeps the clean twins binding: same record, reordered raw keys, raw text beside its record', () => {
    const rec = step({ pathAndQuery: target, requestJson: { memo: 'm1', line: 'l1' } })
    assert.equal(
      sameImpactTarget(
        rec,
        step({ pathAndQuery: target, requestJson: { line: 'l1', memo: 'm1' } }),
      ),
      true,
    )
    const raw = step({ pathAndQuery: target, requestBody: '{ "line": "l1",  "memo": "m1" }' })
    assert.equal(sameImpactTarget(rec, raw), true)
    const both = step({
      pathAndQuery: target,
      requestBody: '{"memo":"m1","line":"l1"}',
      requestJson: { memo: 'm1', line: 'l1' },
    })
    assert.equal(sameImpactTarget(both, rec), true)
  })

  it('rejects a raw body repeating a key even when its requestJson fold matches the other step', () => {
    const folded = step({
      pathAndQuery: target,
      requestBody: '{"memo":"m1","line":"l9","line":"l1"}',
      requestJson: { memo: 'm1', line: 'l1' },
    })
    const probe = step({ pathAndQuery: target, requestJson: { memo: 'm1', line: 'l1' } })
    assert.equal(sameImpactTarget(folded, probe), false)
    assert.equal(sameImpactTarget(probe, folded), false)
    assert.equal(
      sameImpactTarget(folded, folded),
      false,
      'a contradicted request never binds, even to itself',
    )
  })

  it('rejects a record past exact double identity; identical raw integer text binds byte-exact', () => {
    const big = (n: number) => step({ pathAndQuery: target, requestJson: { line: n } })
    assert.equal(sameImpactTarget(big(2 ** 53), big(2 ** 53)), false, 'a lossy record is unread')
    const raw = (t: string) => step({ pathAndQuery: target, requestBody: `{"line":${t}}` })
    assert.equal(sameImpactTarget(raw('9007199254740993'), raw('9007199254740992')), false)
    assert.equal(sameImpactTarget(raw('9007199254740993'), raw('9007199254740993')), true)
    assert.equal(
      sameImpactTarget(raw('1.50'), raw('1.5')),
      false,
      'a reshaped number binds byte-exact only',
    )
  })

  it('rejects a target with no single query reading; the single-key twin binds', () => {
    const at = (pathAndQuery: string) => step({ method: 'GET', pathAndQuery, requestHeaders: {} })
    assert.equal(sameImpactTarget(at('/api/orders?id=o1'), at('/api/orders?id=o1')), true)
    assert.equal(
      sameImpactTarget(at('/api/orders?id=o1&id=o2'), at('/api/orders?id=o1&id=o2')),
      false,
    )
    assert.equal(sameImpactTarget(at('/api/orders?id=o1?x=1'), at('/api/orders?id=o1?x=1')), false)
    assert.equal(
      sameImpactTarget(at('/api/orders?id=%E0%A4%A'), at('/api/orders?id=%E0%A4%A')),
      false,
    )
  })

  it('binds a non-JSON body byte-exact', () => {
    const form = (b: string) =>
      step({
        pathAndQuery: target,
        requestBody: b,
        requestHeaders: { 'content-type': 'text/plain' },
      })
    assert.equal(sameImpactTarget(form('memo=m1'), form('memo=m1')), true)
    assert.equal(sameImpactTarget(form('memo=m1'), form('memo=m2')), false)
  })
})

describe('@kernel C60 boundReadbackPair fails closed on a contradicted baseline', () => {
  it('pairs no readback whose only same-target baseline repeats a query key', () => {
    const read = (id: string, pathAndQuery: string) =>
      Object.assign(step({ method: 'GET', pathAndQuery, requestHeaders: {} }), { id })
    const probe = Object.assign(step({ pathAndQuery: target, requestJson: { memo: 'm1' } }), {
      id: 'prb',
    })
    const opts = { probeIsDelete: false, anyBaseline: () => false }
    const clean = [read('before', '/api/orders?id=o1'), probe, read('after', '/api/orders?id=o1')]
    assert.equal(
      boundReadbackPair(clean, [clean[0]!, clean[2]!], clean[1]!, opts).after?.id,
      'after',
    )
    const dup = [
      read('before', '/api/orders?id=o1&id=o2'),
      probe,
      read('after', '/api/orders?id=o1&id=o2'),
    ]
    assert.equal(boundReadbackPair(dup, [dup[0]!, dup[2]!], dup[1]!, opts).after, null)
  })
})
