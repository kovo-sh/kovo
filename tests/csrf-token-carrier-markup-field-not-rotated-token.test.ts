/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-carrier custody pins for `csrfTokenStateOf` on a server-rendered form: a
 * probe-only form field whose value equals some other rendered markup attribute (a submit button value, the form's
 * method) is NOT a rotated token, so a token-less probe stays `missing` (recall). Clean twins: a token re-rendered in
 * the same hidden field (a rotated token) is `valid` in any carrier, and the control's carrier is honoured (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [TOKEN, ROTATED, CANARY] = ['f3a91c07d2b4e8a6b1c2', '9b71e40c9a2d35f18e0d', 'cnry_5e0d2a']

const page = (token: string): string =>
  '<html><body><form method="post" action="/profile">' +
  `<input type="hidden" name="_csrf" value="${token}">` +
  '<input type="text" name="bio" value="">' +
  '<button type="submit" name="op" value="save">Save</button>' +
  '</form></body></html>'

const ex = (seq: number, o: { form?: string; html?: string; path?: string }) => ({
  exchangeId: `ex-${seq}`,
  seq,
  method: o.form === undefined ? 'GET' : 'POST',
  pathAndQuery: o.path ?? '/profile',
  query: {},
  requestHeaders: {
    cookie: 'sid=s1',
    ...(o.form === undefined ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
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

/** GET renders the form with TOKEN, the control posts it, a re-render rotates it to ROTATED, then the probe. */
function stateOf(probeForm: string): ReturnType<typeof csrfTokenStateOf> {
  const form = ex(1, { html: page(TOKEN) })
  const control = ex(2, { form: `_csrf=${TOKEN}&bio=hello` })
  const rerender = ex(3, { html: page(ROTATED) })
  const probe = ex(4, { form: probeForm })
  const state = { exchanges: [form, control, rerender, probe] }
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: state as never,
    control: control as never,
    probe: probe as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

describe('csrfTokenStateOf: a rendered non-token markup value is not a rotated token', () => {
  it('labels a token-less probe carrying a submit-button or method-override value missing', () => {
    assert.equal(stateOf(`bio=${CANARY}&op=save`), 'missing')
    assert.equal(stateOf(`bio=${CANARY}&_method=post`), 'missing')
    assert.equal(stateOf(`bio=${CANARY}&target=%2Fprofile`), 'missing')
  })

  it('clean twin: the token re-rendered in the same hidden field is valid in any carrier', () => {
    assert.equal(stateOf(`_csrf=${ROTATED}&bio=${CANARY}`), 'valid')
    assert.equal(stateOf(`token=${ROTATED}&bio=${CANARY}&op=save`), 'valid')
    assert.equal(stateOf(`_csrf=${TOKEN}&bio=${CANARY}`), 'valid')
    assert.equal(stateOf(`x=${TOKEN}&bio=${CANARY}`), 'valid')
  })

  it('still labels a corrupted token in the control carrier mismatched', () => {
    assert.equal(stateOf(`_csrf=00000000000000000000&bio=${CANARY}`), 'mismatched')
  })
})
