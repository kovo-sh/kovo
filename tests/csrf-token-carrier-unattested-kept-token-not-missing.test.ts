/**
 * Rung-1 (<5s, $0) `csrf_bypass` token-carrier custody pin for `csrfTokenStateOf`: the target renders its real token
 * T in an inline script (never attested) beside a hidden-input nonce D (attested). A probe that drops D but keeps T
 * still presents a value the control presented, so it is NOT `missing` (0 FP on the clean twin that checks T). Recall:
 * a probe dropping both stays `missing`.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'

const [TOKEN, NONCE, CANARY] = ['a7c3e91f04b2d86c5e1a', '5d2b8f60e19c47a3b0f2', 'cnry_8f1c3e']

const page =
  '<html><head><script>window.csrfToken = "' +
  TOKEN +
  '"</script></head><body><form method="post" action="/profile">' +
  `<input type="hidden" name="nonce" value="${NONCE}">` +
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
  const control = ex(2, { form: `nonce=${NONCE}&bio=hello`, headers: { 'x-csrf-token': TOKEN } })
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

describe('csrfTokenStateOf: a probe keeping an unattested control value is not missing', () => {
  it('drops the attested nonce but keeps the inline-script token: not missing', () => {
    assert.notEqual(stateOf({ 'x-csrf-token': TOKEN }), 'missing')
    assert.notEqual(stateOf({ 'x-requested-token': TOKEN }), 'missing')
  })

  it('recall: a probe dropping both the nonce and the token stays missing', () => {
    assert.equal(stateOf({}), 'missing')
  })
})
