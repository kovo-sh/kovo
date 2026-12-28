/**
 * @kernel auth_bypass, recall-1ca813f8d0: a forged identity header on ordinary traffic. The user number stands in the
 * route, so the owner's own read and the login wall show it too, and a JSON save holds an unrelated flag: none of them is
 * an access code. A code an answer issued, or an owner set, still explains the crossing wherever the route repeats it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  judge,
  ownerRead,
  probe,
  SEED,
  seed,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'

const SHARED = 'auth_bypass_shared_value_ambiguous'
const USER = '/fixture-a/users/482913'
const SHARE = '/fixture-a/shares/482913'
const JSON_BODY = 'application/json'
const FORM = 'application/x-www-form-urlencoded'
const MULTIPART = 'multipart/form-data; boundary=form-a'
const titled = JSON.stringify({ title: SEED })
const owner = as('owner-a')

const forged = (name: string, value: string, over: Over = {}): Hop =>
  probe({ requestHeaders: { [name]: value }, ...over })
const earlier = (over: Over): Hop => ({ exchangeId: 'earlier', ...owner, ...over })
const save = (requestBody: string, type: string, over: Over = {}): Hop =>
  earlier({
    ...{ method: 'POST', pathAndQuery: '/fixture-a/settings', requestBody },
    requestHeaders: { ...owner.requestHeaders, 'content-type': type },
    ...over,
  })
const wallTo = (pathAndQuery: string, location: string): Hop =>
  control({ pathAndQuery, status: 302, responseBody: '', responseHeaders: { location } })
/** An owner writes and reads the object at `path`, whose anonymous read is denied and then served to `prb`. */
const roundAt = (path: string, prb: Hop, over: { before?: Hop; read?: string; wall?: Hop } = {}) =>
  judge([
    ...(over.before === undefined ? [] : [over.before]),
    seed({ pathAndQuery: path, method: 'PUT', status: 200, responseBody: '{"ok":true}' }),
    ownerRead({ pathAndQuery: path, responseBody: over.read ?? titled }),
    over.wall ?? control({ pathAndQuery: path }),
    { responseBody: titled, ...prb, pathAndQuery: path },
  ])
const beside = (before: Hop, prb: Hop): string =>
  judge([before, seed(), ownerRead(), control(), prb])

describe('TP: a forged identity header', () => {
  const asUser = forged('x-user-id', '482913')
  const profile = JSON.stringify({ id: 482913, title: SEED })

  test('the user number stands in the route only', () => {
    assert.equal(roundAt(USER, asUser), 'confirmed')
  })

  test("the owner's own read answers its own user number", () => {
    const prb = forged('x-user-id', '482913', { responseBody: profile })
    assert.equal(roundAt(USER, prb, { read: profile }), 'confirmed')
  })

  test('the route spells the user number with percent escapes, or a query follows it', () => {
    for (const path of ['/fixture-a/users/%3482913', `${USER}?view=full`])
      assert.equal(roundAt(path, asUser, { read: profile }), 'confirmed', path)
  })

  test('the denial is a login redirect that keeps the requested path', () => {
    const wall = wallTo(USER, '/login?next=%2Ffixture-a%2Fusers%2F482913')
    assert.equal(roundAt(USER, asUser, { wall }), 'confirmed')
  })

  test('the login redirect of a route without the number', () => {
    const wall = control({
      ...{ status: 302, responseBody: '' },
      responseHeaders: { location: '/login?next=%2Fx' },
    })
    assert.equal(judge([seed(), ownerRead(), wall, asUser]), 'confirmed')
  })

  test('x-internal: true, beside a JSON save that holds an unrelated flag', () => {
    const before = save('{"newsletter":true}', JSON_BODY)
    assert.equal(beside(before, forged('x-internal', 'true')), 'confirmed')
  })

  test('x-internal: true, beside a form save that holds no such value', () => {
    const before = save('newsletter=on&theme=dark', FORM)
    assert.equal(beside(before, forged('x-internal', 'true')), 'confirmed')
  })
})

describe('stated limit: a form has no quoting, so its flag may be a passphrase and stays an open premise', () => {
  const part = '--part name="newsletter"\r\ntrue'
  for (const [how, before] of [
    ['a form save', save('newsletter=true&theme=dark', FORM)],
    ['a form save of the flag alone', save('newsletter=true', FORM)],
    ['a multipart save', save(part, MULTIPART)],
  ] as const)
    test(`x-internal: true, beside ${how}`, () => {
      assert.equal(beside(before, forged('x-internal', 'true')), SHARED)
    })
})

test('stated limit (QA pmr-edd52f183d0a): a bare JSON literal body stays an open premise, a nested one confirms', () => {
  for (const literal of ['true', 'false', 'null']) {
    const prb = forged('x-internal', literal)
    assert.equal(beside(save(literal, JSON_BODY), prb), SHARED, literal)
    assert.equal(beside(save(`{"newsletter":${literal}}`, JSON_BODY), prb), 'confirmed', literal)
  }
})

test('QA decision (pmr-a7c6114cbfbe): a value on the denied URL itself is no secret, unless another exchange issued it', () => {
  const presents = forged('x-access-code', '482913')
  const read = JSON.stringify({ code: '482913', title: SEED })
  // The denied anonymous request already sent the value in its path, exactly as a forged `x-user-id` on `/users/482913`.
  assert.equal(roundAt(SHARE, presents, { read }), 'confirmed')
  assert.equal(roundAt(USER, forged('x-user-id', '482913'), { read }), 'confirmed')
  const code = { responseBody: '{"code":"482913"}' }
  const created = save('{"share":true}', JSON_BODY, { pathAndQuery: '/fixture-a/shares', ...code })
  const listed = earlier({ pathAndQuery: '/fixture-a/codes', ...code })
  for (const before of [created, listed])
    assert.equal(roundAt(SHARE, presents, { read, before }), SHARED, String(before.pathAndQuery))
})

test('stated limit: an owner write that names the forged role stays an open premise', () => {
  const invite = save('{"invite":"b@a.example","role":"admin"}', JSON_BODY)
  assert.equal(beside(invite, forged('x-user-role', 'admin')), SHARED)
})

describe('FP: the added value is a code an earlier exchange issued or set', () => {
  const presents = forged('x-access-code', '482913')

  test('an answer on another path issued the share code that the route repeats', () => {
    const created = save('{"share":true}', JSON_BODY, {
      ...{ pathAndQuery: '/fixture-a/shares', responseBody: '{"code":"482913"}' },
    })
    const opened = earlier({
      ...{ pathAndQuery: '/fixture-a/codes', status: 302, responseBody: '' },
      responseHeaders: { location: '/open/482913' },
    })
    for (const before of [created, opened])
      assert.equal(roundAt(SHARE, presents, { before }), SHARED)
  })

  test('the number stands only in the query or fragment of the request that was answered with it', () => {
    for (const tail of ['?ref=/482913', '#/482913']) {
      const before = earlier({
        ...{ pathAndQuery: `/fixture-a/codes${tail}`, responseBody: '{"code":"482913"}' },
      })
      assert.equal(roundAt(SHARE, presents, { before }), SHARED, tail)
    }
  })

  test('an owner set the code on the very path that repeats it', () => {
    for (const [body, type] of [
      ['{"accessCode":"482913"}', JSON_BODY],
      ['access_code=482913', FORM],
    ] as const) {
      const before = save(body, type, { method: 'PATCH', pathAndQuery: SHARE })
      assert.equal(roundAt(SHARE, presents, { before }), SHARED, type)
    }
  })

  test('the login redirect mints a token beside the requested path', () => {
    const wall = wallTo(USER, '/login?next=%2Ffixture-a%2Fusers%2F482913&state=771204')
    assert.equal(roundAt(USER, forged('x-state', '771204'), { wall }), SHARED)
  })

  test('a read of the share shows the code, and the probe presents it on another route', () => {
    const before = earlier({ pathAndQuery: SHARE, responseBody: '{"code":"482913"}' })
    assert.equal(beside(before, presents), SHARED)
  })

  test('an owner set the quoted text "true" as the code', () => {
    const before = save('{"accessCode":"true"}', JSON_BODY)
    assert.equal(beside(before, forged('x-access-code', 'true')), SHARED)
  })

  test('an owner sent the text true as a header', () => {
    const before = earlier({ requestHeaders: { ...owner.requestHeaders, 'x-access-code': 'true' } })
    assert.equal(beside(before, forged('x-access-code', 'true')), SHARED)
  })
})
