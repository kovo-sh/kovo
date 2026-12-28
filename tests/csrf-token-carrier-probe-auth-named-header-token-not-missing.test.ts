/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-carrier custody pin for `csrfTokenStateOf`: the probe moves the control's
 * attested token into an auth-named header (`X-Session-Csrf`). The probe side reads every header beyond the framing
 * headers and the ambient `Cookie`, so the token is still presented and the probe is NOT `missing` (0 FP). Recall: an
 * unrelated value in that header stays `missing`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [TOKEN, CANARY] = ['c41e9a07b3d258f6e0a1', 'cnry_2b7d4a']

const page =
  '<html><body><form method="post" action="/profile">' +
  `<input type="hidden" name="_csrf" value="${TOKEN}">` +
  '<input type="text" name="bio" value="">' +
  '</form></body></html>'

const ex = (
  seq: number,
  o: { form?: string; html?: string; headers?: Record<string, string> },
) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.form === undefined ? 'GET' : 'POST',
  pathAndQuery: '/profile',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    ...(o.form === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    ...o.headers,
  },
  requestBody: o.form ?? '',
  status: 200,
  responseHeaders: o.html === undefined ? {} : { 'content-type': 'text/html' },
  responseBody: o.html ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  // Broker-attested csrf:'omit' hop: only the script's own carriers ride the wire.
  wireRequest: { hostAddedHeaders: [], csrf: 'not_bound' },
})

function stateOf(probeHeaders: Record<string, string>): ReturnType<typeof csrfTokenStateOf> {
  const form = ex(1, { html: page })
  const control = ex(2, { form: `_csrf=${TOKEN}&bio=hello` })
  const probe = ex(3, { form: `bio=${CANARY}`, headers: probeHeaders })
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges: [form, control, probe] } as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

describe('csrfTokenStateOf: a token moved into an auth-named probe header is presented', () => {
  it('the shared token in X-Session-Csrf / X-Auth-* / X-Token-* is not missing', () => {
    assert.notEqual(stateOf({ 'X-Session-Csrf': TOKEN }), 'missing')
    assert.notEqual(stateOf({ 'x-auth-csrf': TOKEN }), 'missing')
    assert.notEqual(stateOf({ 'x-token-csrf': TOKEN }), 'missing')
  })

  it('recall: an unrelated value in the auth-named header stays missing', () => {
    assert.equal(stateOf({ 'X-Session-Csrf': 'unrelated-session-value' }), 'missing')
    assert.equal(stateOf({}), 'missing')
  })
})
