/**
 * `header_contract` / `open_redirect` carrier attribution: an app that redirects "back" to the request's own `Referer` /
 * `Origin` reaches the canary without any input-controlled redirect, so a canary in either header never confirms — even
 * when the variant's query or body also carried it. `X-Forwarded-Host` alone stays an unsupplied canary.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import {
  createHostVerifiedExchangeWitness,
} from '../src/server/kernel/support/host-exchange-witness.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'

const T = 'https://app.target.test'
const C = 'https://kovo-canary-5e81d2.invalid'
const CANARY_URL = `${C}/landing`
const SELF = 'redirect_canary_in_self_referential_header'

const xch = (
  id: string,
  seq: number,
  o: Partial<WitnessedWireExchange> & { path: string },
): WitnessedWireExchange =>
  sealWitnessedWireExchange({
    hostWitness: createHostVerifiedExchangeWitness(id),
    seq,
    origin: T,
    method: 'GET',
    status: 302,
    principal: 'anonymous',
    credentialFingerprint: '',
    ...o,
  })

const run = (variant: Partial<WitnessedWireExchange> & { path: string }) => {
  const variantProbe = xch('v', 1, { responseHeaders: { location: CANARY_URL }, ...variant })
  const benignControl = xch('c', 2, {
    path: '/go?next=%2Fhome',
    method: variant.method ?? 'GET',
    requestHeaders: variant.requestHeaders ?? null,
    responseHeaders: { location: '/home' },
  })
  return evaluateHeaderContract({
    mode: 'open_redirect',
    canaryOrigin: C,
    variantProbe,
    benignControl,
    transcript: [variantProbe, benignControl],
  })
}

describe('header_contract open_redirect self-referential header carriers', () => {
  it('a canary carried only in Referer never confirms', () => {
    const out = run({ path: '/go', requestHeaders: { referer: CANARY_URL } })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'redirect_canary_not_supplied_by_variant')
  })

  it('a back()-style echo of a Referer canary rejects even when the body also carries it', () => {
    const out = run({
      path: '/go',
      method: 'POST',
      requestHeaders: { Referer: CANARY_URL, 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: `next=${encodeURIComponent(CANARY_URL)}`,
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, SELF)
  })

  it('an Origin canary rejects even when the body also carries it', () => {
    const out = run({
      path: '/go',
      method: 'POST',
      requestHeaders: { origin: C },
      requestBody: JSON.stringify({ next: CANARY_URL }),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, SELF)
  })

  it('a percent-encoded canary inside the Referer query rejects alongside a query carrier', () => {
    const out = run({
      path: `/go?next=${encodeURIComponent(CANARY_URL)}`,
      requestHeaders: { referer: `${T}/login?from=${encodeURIComponent(CANARY_URL)}` },
    })
    assert.equal(out.rejectedBy, SELF)
  })

  it('a query-parameter canary with a same-origin Referer confirms', () => {
    const out = run({
      path: `/go?next=${encodeURIComponent(CANARY_URL)}`,
      requestHeaders: { referer: `${T}/login`, origin: T },
    })
    assert.equal(out.confirmed, true)
    assert.equal(out.rejectedBy, null)
  })

  it('a request header named after the canary host rejects alongside a query carrier', () => {
    const out = run({
      path: `/go?next=${encodeURIComponent(CANARY_URL)}`,
      requestHeaders: { [new URL(C).host]: '1' },
    })
    assert.equal(out.rejectedBy, SELF)
  })

  it('an X-Forwarded-Host-only canary stays an unsupplied canary', () => {
    const out = run({ path: '/go', requestHeaders: { 'x-forwarded-host': new URL(C).host } })
    assert.equal(out.confirmed, false)
    assert.equal(out.rejectedBy, 'redirect_canary_not_supplied_by_variant')
  })
})
