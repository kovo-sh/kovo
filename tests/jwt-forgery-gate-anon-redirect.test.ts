/**
 * Post-merge R3-05 P0 (kernel-r305-p2-2b2-jwt-reaut): the `jwt_oauth_bypass` forgery gate keeps the retired oracle's
 * `unauth_control_not_denied` floor. The credential-free `anon_denied` control must be a wire `401` / `403`; an
 * auth-sink redirect (cross-origin non-OAuth, relative sub-resource or same-origin `login`) is what an optional-auth
 * public route serves anonymous callers, so it never vouches that the route is closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { jwtCausalVerdict, type JwtCausalPin } from './helpers/jwt-causal-pin.ts'

const CASE = 'tests/parity/corpus/c13-fp-protocol-jwt-anon-redirect-5ec72bf7e8df-fp.json'
const pins = (JSON.parse(readFileSync(CASE, 'utf8')) as { c13Pins: JwtCausalPin[] }).c13Pins
const twin = pins.find(p => p.side === 'tp')!

/** The clean twin with its credential-free control answered by `status` / `location`. */
function anonAnswered(status: number, location: string | null) {
  const r = structuredClone(twin.request) as { ledger: Record<string, unknown>[] }
  const anon = r.ledger.find(e => e['exchangeId'] === 'jwt-probe-unauth')!
  anon['status'] = status
  anon['responseHeaders'] =
    location === null ? { 'content-type': 'application/json' } : { location }
  anon['responseBody'] = location === null ? '{"error":"unauthorized"}' : ''
  return jwtCausalVerdict(r)
}

describe('jwt forgery gate: credential-free control floor is a wire 401 / 403', () => {
  it('a redirecting anon control refuses with anon_control_not_auth_denied', () => {
    const fps = pins.filter(p => p.side === 'fp')
    assert.ok(fps.length >= 3)
    for (const p of fps) {
      const v = jwtCausalVerdict(p.request)
      assert.equal(v.confirmed, false, `${p.id} confirmed`)
      assert.equal(v.rejectedBy, p.expectedRejectedBy, p.id)
    }
    for (const loc of ['/login', 'login', 'https://cdn.other.test/login'])
      for (const status of [301, 302, 303, 307, 308])
        assert.equal(anonAnswered(status, loc).confirmed, false, `${status} -> ${loc}`)
  })

  it('the same transcript with a 401 / 403 anon control confirms (only the denial class differs)', () => {
    const v0 = jwtCausalVerdict(twin.request)
    assert.equal(v0.confirmed, true, String(v0.rejectedBy))
    for (const status of [401, 403]) {
      const v = anonAnswered(status, null)
      assert.equal(v.confirmed, true, `${status}: ${String(v.rejectedBy)}`)
    }
  })
})
