/**
 * `#fragment` admission denial: a direct URL carrying a `#fragment` is denied with the actionable
 * `url_fragment_forbidden` code and message, never the misleading "outside the current assignment scope" scope denial.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'

const LAB = 'http://127.0.0.1:3000'
const FRAGMENT_REASON =
  'HTTP wire paths must not include a #fragment; pass protocol operations in headers/body.'

describe('admission: #fragment URLs', () => {
  const engine = new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } })
  const grant = { canRead: (o: string) => o === LAB, allowLocalLab: true, tier: 3 as const }

  it('denies a direct #fragment URL with url_fragment_forbidden and an actionable message', () => {
    const dec = engine.admit(
      { kind: 'http', origin: LAB, method: 'POST', pathAndQuery: '/graphql#foo' },
      grant,
    )
    assert.equal(dec.allowed, false)
    assert.equal(dec.reasonCode, 'url_fragment_forbidden')
    assert.equal(dec.matchedRule, 'admission.denied.url_fragment_forbidden')
    assert.equal(dec.reason, FRAGMENT_REASON)
    assert.ok(!dec.reason.includes('outside the current assignment scope'))
  })

  it('keeps fragment-free in-scope paths admitted and scope denials unchanged', () => {
    const ok = engine.admit(
      { kind: 'http', origin: LAB, method: 'GET', pathAndQuery: '/graphql' },
      grant,
    )
    assert.equal(ok.allowed, true, ok.reason)
    const oos = engine.admit(
      { kind: 'http', origin: 'http://127.0.0.1:1', method: 'GET', pathAndQuery: '/x#foo' },
      grant,
    )
    assert.equal(oos.allowed, false)
    assert.equal(
      oos.reasonCode,
      'out_of_scope',
      'a genuine scope denial still wins over the fragment',
    )
  })
})
