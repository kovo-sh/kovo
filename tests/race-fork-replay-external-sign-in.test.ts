/**
 * Rung-1 (<5s, real 127.0.0.1 apps, no internal mocks) pins of external sign-ins (`anon.loginAs({ label, steps })`) in a
 * whole-round race replay (`prove-race-pass-sign-ins.ts`): each fork issues its own random session, so each pass signs
 * the same label in again on its own fork.
 *   - a session cookie or a captured non-bearer header token, before the race or in its setup, confirms; the atomic
 *     clean twin never does;
 *   - a label re-signed with other steps refuses: two twins never race as two accounts under one persona id;
 *   - a second sign-in of one label inside one run of the script is a session of its own, the same one on each fork.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { proveVoucherRace, racePayment } from './helpers/voucher-race-app.ts'

const COOKIE = `{ kind: 'set_cookie' }`
const TOKEN = `{ kind: 'json_leaf', path: ['ticket'], carrier: { kind: 'header', name: 'x-session' } }`
const signIn = (capture: string, url = `'/api/login'`): string =>
  `await kovo.users.anon.loginAs({ label: 'shop', steps: [
    { request: { method: 'POST', url: ${url}, body: '{}' }, capture: ${capture} }] })`
const ORDER = `(await (await user.fetch('/orders', { method: 'POST', json: {} })).json()).id`

const before = (login: string): string => `
  const user = ${login}
  await kovo.setup(async () => ({ id: ${ORDER} }))${racePayment('user')}`
const inSetup = (login: string): string => `
  await kovo.setup(async () => { const user = ${login}; return { user, id: ${ORDER} } })${racePayment('s.user')}`

describe('an external sign-in is replayed on each race fork', () => {
  for (const [name, script] of [
    ['a session cookie before the race', before(signIn(COOKIE))],
    ['a header token before the race', before(signIn(TOKEN))],
    ['a session cookie in the setup', inSetup(signIn(COOKIE))],
  ] as const)
    for (const twin of ['vulnerable', 'clean'] as const)
      it(`${name}: the ${twin} twin`, async t => {
        const { out, live, logs, counters, dump } = await proveVoucherRace(t, twin, script)
        assert.equal(out.confirmed, twin === 'vulnerable', dump)
        if (twin === 'clean')
          assert.equal(out.reasonCode, 'serial_twin_race_parallel_within_limit', dump)
        assert.ok((counters['coding_prove.race_twin.sign_in_rewound'] ?? 0) > 0, dump)
        assert.ok(
          logs.every(log => log.some(h => h.startsWith('POST /api/login'))),
          dump,
        )
        assert.ok(!logs.flat().some(h => h.endsWith(' 401')), dump)
        assert.deepEqual(live, [], 'the live target sees no request')
      })

  it('a label re-signed with other steps refuses', async t => {
    const url = `'/api/login?n=' + (globalThis.n = (globalThis.n ?? 0) + 1)`
    const { out, dump } = await proveVoucherRace(t, 'vulnerable', before(signIn(COOKIE, url)))
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /re-signed in with other steps/)
  })

  for (const twin of ['vulnerable', 'clean'] as const)
    it(`one label signed in twice in one run of the script: the ${twin} twin`, async t => {
      const script = `${signIn(COOKIE)}\n${before(signIn(COOKIE))}`
      const { out, counters, dump } = await proveVoucherRace(t, twin, script)
      assert.equal(out.confirmed, twin === 'vulnerable', dump)
      if (twin === 'clean')
        assert.equal(out.reasonCode, 'serial_twin_race_parallel_within_limit', dump)
      assert.ok((counters['coding_prove.auth_handshake.label_disambiguated'] ?? 0) > 1, dump)
      assert.doesNotMatch(dump, /already registered|other steps/)
    })

  it('a reused label whose second sign-in changes steps between forks refuses', async t => {
    const url = `'/api/login?n=' + (globalThis.n = (globalThis.n ?? 0) + 1)`
    const script = `${signIn(COOKIE)}\n${before(signIn(COOKIE, url))}`
    const { out, dump } = await proveVoucherRace(t, 'vulnerable', script)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /shop#2 re-signed in with other steps/)
  })
})
