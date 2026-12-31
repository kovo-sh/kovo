/**
 * Which token of an account reaches the data address of a lab (its Firestore), checked by somebody who did not write the rule. Counted is
 * what arrives at servers of this test. A test marked `expectFailure` shows a point that does not hold today; it fails by itself once
 * the point holds. The addresses of the project: `lab-data-address-review-registration.test.ts`. With a real lab:
 * `lab-data-address-review-docker.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LabGateway } from '../src/domain.ts'
import { gatewayTokenOf } from '../src/server/boundary/custody/lab-gateway.ts'
import {
  addByHand,
  askedWith,
  AUDIENCE,
  dataAddressLab,
  gatewayAt,
  idToken,
  inAnHour,
  jwt,
  todayFails,
} from './helpers/lab-data-address-review.ts'

const NOTHING = { authorization: null, cookie: null }
const bearer = (token: string) => ({ authorization: `Bearer ${token}`, cookie: null })
const DAYS = 24 * 3600
const SESSION = [{ name: 'sid', value: 'Tk7qVx7Lm2Rz9Wb4Yc' }]

describe('what the rule sends', () => {
  test("each account's own token arrives, nobody's request has none, and no cookie of the same host comes along", async t => {
    const lab = await dataAddressLab(t)
    const [ada, bob] = [idToken('ada'), idToken('bob')]
    await lab.byPage('ada', { stored: { auth: ada }, cookies: SESSION })
    await lab.byPage('bob', { stored: { auth: bob } })
    for (const who of ['ada', 'bob', null]) await lab.ask(who, lab.data.origin)
    assert.deepEqual(askedWith(lab.data.got), [bearer(ada), bearer(bob), NOTHING])
    await lab.ask('ada', lab.app.origin)
    assert.match(askedWith(lab.app.got)[0]?.cookie ?? '', /sid=/)
  })

  test("an account whose page keeps its token sends it to no other lab's data address", async t => {
    const lab = await dataAddressLab(t)
    const token = idToken('ada')
    const at = [...lab.usual, lab.other.origin]
    await addByHand(lab.projectId, lab.other.origin)
    await lab.byPage('ada', { stored: { auth: token } }, at)
    await lab.ask('ada', lab.data.origin)
    await assert.rejects(lab.ask('ada', lab.other.origin), { name: 'BrokerDenied' })
    assert.deepEqual(askedWith(lab.data.got), [bearer(token)])
    assert.deepEqual(lab.other.got, [])
  })

  test(
    "an account that a script signs in sends its token to no other lab's data address",
    todayFails(
      "a script's bearer goes to every address of the account, whatever its audience says (`frameForSessionOrigin` without a " +
        'bundle, vault-bundle.ts); so it was before the branch',
      'it arrived at the other lab',
    ),
    async t => {
      const lab = await dataAddressLab(t)
      await addByHand(lab.projectId, lab.other.origin)
      await lab.byScript('ada', { access_token: idToken('ada') }, [...lab.usual, lab.other.origin])
      await lab.ask('ada', lab.other.origin)
      assert.deepEqual(askedWith(lab.other.got), [NOTHING], 'it arrived at the other lab')
    },
  )

  test('without a token of the project nothing leaves for the data address, whichever way the account was added', async t => {
    const lab = await dataAddressLab(t)
    const foreign = (sub: string) => idToken(sub, { aud: 'app-b' })
    lab.byHand('pasted-cookie', 'cookie', 'sid=Wb4YcTk7qVx7Lm2Rz9')
    lab.byHand('pasted-token', 'bearer', foreign('pasted'))
    lab.byHand('opaque', 'bearer', 'pX7vQ2mKz9RbT4wLc8NdY1sHf6JgA3eU')
    await lab.byScript('script', { access_token: foreign('script') })
    const token = foreign('page')
    await lab.byPage('page', { stored: { auth: token }, cookies: SESSION, sends: [token] })
    const accounts = ['pasted-cookie', 'pasted-token', 'opaque', 'script', 'page']
    for (const who of accounts) {
      await assert.rejects(lab.ask(who, lab.data.origin), { name: 'BrokerDenied' }, who)
      await lab.ask(who, lab.app.origin)
    }
    assert.deepEqual(lab.data.got, [], 'not even a request without a token')
    const atApp = askedWith(lab.app.got)
    assert.equal(atApp.length, accounts.length)
    assert.ok(atApp.every(({ authorization, cookie }) => authorization ?? cookie))
  })
})

describe('tokens that are not of exactly this audience, or no token of a user', () => {
  const ANY =
    '`isIssuedFor` (custody/lab-gateway.ts) reads the audience alone, and finds it in a list too'
  const LONGEST =
    '`gatewayTokenOf` (custody/lab-gateway.ts) takes the token that lasts longest of all with this audience, whatever it is'
  const cases: [string, string, string][] = [
    [
      'one with other audiences beside it in a list',
      jwt({ aud: [AUDIENCE, 'https://other.example.test'], sub: 'ada' }),
      ANY,
    ],
    [
      'one of an OpenID provider whose client has the name of the project',
      jwt({ iss: 'https://idp.example.test/', aud: AUDIENCE, sub: 'ada', nonce: 'n-1' }),
      ANY,
    ],
    [
      'a session cookie of Firebase',
      jwt({
        ...{ iss: `https://session.firebase.google.com/${AUDIENCE}`, aud: AUDIENCE, sub: 'ada' },
        exp: inAnHour() + 5 * DAYS,
      }),
      LONGEST,
    ],
    [
      'a renewal token',
      jwt({ aud: AUDIENCE, sub: 'ada', typ: 'Refresh', exp: inAnHour() + 30 * DAYS }),
      LONGEST,
    ],
  ]
  for (const [what, token, reason] of cases) {
    test(
      `${what} does not arrive when it was pasted`,
      todayFails(reason, 'it arrived'),
      async t => {
        const lab = await dataAddressLab(t)
        lab.byHand('ada', 'bearer', token)
        await lab.ask('ada', lab.data.origin).catch(() => null)
        const arrived = askedWith(lab.data.got).some(({ authorization }) => authorization !== null)
        assert.ok(!arrived, 'it arrived')
      },
    )
    // What a scan loses: the account asks with a token that Firestore refuses, though the page holds the right one.
    if (reason === LONGEST)
      test(
        `${what} in the page does not take the place of the account's ID token`,
        todayFails(reason, 'the other one arrived'),
        async t => {
          const lab = await dataAddressLab(t)
          const own = idToken('ada')
          await lab.byPage('ada', { stored: { auth: JSON.stringify({ own, more: token }) } })
          await lab.ask('ada', lab.data.origin)
          assert.deepEqual(askedWith(lab.data.got), [bearer(own)], 'the other one arrived')
        },
      )
  }
})

describe('whose token it is', () => {
  test(
    "the token of somebody else that the page also holds does not go out as the account's",
    todayFails(
      '`gatewayTokenOf` (custody/lab-gateway.ts) never compares the `sub` with that of the token the account signs in with',
      "the guest's arrived",
    ),
    async t => {
      const lab = await dataAddressLab(t)
      const own = idToken('ada')
      const guest = idToken('guest', { exp: inAnHour() + 60 })
      await lab.byPage('ada', { stored: { auth: own, preview: guest }, sends: [own] })
      await lab.ask('ada', lab.data.origin)
      await lab.ask('ada', lab.app.origin)
      assert.deepEqual(askedWith(lab.app.got), [bearer(own)], 'the app gets the right one')
      assert.deepEqual(askedWith(lab.data.got), [bearer(own)], "the guest's arrived")
    },
  )

  const gateway: LabGateway = gatewayAt('http://app-a-firestore:8080')
  const picked = (...seen: string[]) => {
    const found = gatewayTokenOf(gateway, ['http://app-a-firestore:8080'], seen)
    return found.kind === 'bound' ? found.token : assert.fail(found.kind)
  }
  test('after a renewal the new token goes, also when both end in the same second', () => {
    const exp = inAnHour()
    const [old, same, later] = [
      idToken('ada', { exp }),
      idToken('ada', { exp }),
      idToken('ada', { exp: exp + 3300 }),
    ]
    assert.equal(picked(old, same), same)
    assert.equal(picked(old, later), later)
    assert.equal(picked(later, old), later, 'an old one that is still in the storage')
  })
  test(
    'after a renewal the new token goes, also when it ends before the old one',
    todayFails(
      '`gatewayTokenOf` compares ends, not `iat`; the tokens the page ever sent stay in `interceptedBearers`',
      'the old one goes on',
    ),
    () => {
      const now = inAnHour() - 3600
      const old = idToken('ada', { iat: now, exp: now + 7200 })
      const renewed = idToken('ada', { iat: now + 600, exp: now + 4200 })
      assert.equal(picked(old, renewed), renewed, 'the old one goes on')
    },
  )
})
