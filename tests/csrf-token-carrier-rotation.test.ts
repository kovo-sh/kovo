/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-carrier custody pins for `csrfTokenStateOf`: a valid token the target rotated
 * for the probe's persona is `valid` in ANY header / query / body carrier (an app may read several carriers), never
 * `missing` (0 FP); a probe that truly drops or corrupts the token stays `missing` / `mismatched` (recall).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [OLD, ROTATED, CANARY] = ['csrf_3f9a1c07d2b4e8a6', 'csrf_b71e40c9a2d35f18', 'cnry_5e0d2a']

const ex = (
  seq: number,
  o: { headers?: Record<string, string>; body?: unknown; path?: string; responseJson?: unknown },
) => {
  const path = o.path ?? '/api/notes'
  const q = path.indexOf('?')
  return {
    exchangeId: `ex-${seq}`,
    seq,
    method: o.body === undefined ? 'GET' : 'POST',
    pathAndQuery: path,
    query: q < 0 ? {} : Object.fromEntries(new URLSearchParams(path.slice(q + 1))),
    requestHeaders: { cookie: 'sid=s1', ...o.headers },
    requestJson: o.body,
    status: 200,
    responseHeaders: {},
    responseBody: JSON.stringify(o.responseJson ?? {}),
    responseJson: o.responseJson ?? {},
    actorPersona: 'alice',
    // Broker-attested csrf:'omit' hop: only the script's own carriers ride the wire.
    wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
  }
}

/** `/me` issues OLD, the control presents it in `x-csrf-token`, a refresh rotates it to ROTATED, then the probe. */
function stateOf(probe: ReturnType<typeof ex>) {
  const me = ex(1, { path: '/api/me', responseJson: { csrfToken: OLD } })
  const control = ex(2, { headers: { 'x-csrf-token': OLD }, body: { text: 'hello' } })
  const refresh = ex(3, {
    path: '/api/auth/refresh',
    body: {},
    responseJson: { csrfToken: ROTATED },
  })
  const read = ex(4, { responseJson: { notes: [{ text: 'hello' }] } })
  const after = ex(6, { responseJson: { notes: [{ text: 'hello' }, { text: CANARY }] } })
  const state = { exchanges: [me, control, refresh, read, probe, after] }
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: state as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [read, after] as never,
  })
}

describe('csrfTokenStateOf: a rotated token in another carrier', () => {
  it('labels a rotated token sent in a body field or query parameter valid, never missing', () => {
    assert.equal(stateOf(ex(5, { body: { text: CANARY, _csrf: ROTATED } })), 'valid')
    assert.equal(stateOf(ex(5, { body: { text: CANARY, meta: { t: ROTATED } } })), 'valid')
    assert.equal(
      stateOf(ex(5, { path: `/api/notes?t=${ROTATED}`, body: { text: CANARY } })),
      'valid',
    )
    assert.equal(
      stateOf(ex(5, { headers: { 'x-xsrf': ROTATED }, body: { text: CANARY } })),
      'valid',
    )
  })

  it('still labels a probe that drops or corrupts the token missing / mismatched', () => {
    assert.equal(stateOf(ex(5, { body: { text: CANARY } })), 'missing')
    assert.equal(
      stateOf(ex(5, { body: { text: CANARY, _csrf: 'csrf_never_issued_00' } })),
      'missing',
    )
    assert.equal(
      stateOf(
        ex(5, { headers: { 'x-csrf-token': 'csrf_never_issued_00' }, body: { text: CANARY } }),
      ),
      'mismatched',
    )
    assert.equal(
      stateOf(ex(5, { body: { text: `${CANARY}` }, headers: { 'x-trace': 'hello' } })),
      'missing',
    )
  })
})
