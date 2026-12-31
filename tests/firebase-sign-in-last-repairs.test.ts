/**
 * What the one search for secrets reads in a request (`secret-search.ts`), at every stand-in of a lab alike, and which ID token a
 * browser of Kovo's hands to the lab's Firebase sign-in service (`lab-firebase-service.ts`). Each refusal stands beside a request
 * of the same shape that holds no secret and leaves. Beside the second review of the same sign-in,
 * `tests/firebase-sign-in-repairs-review.test.ts`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LabVendorRoutes } from '../src/domain.ts'
import { searchSecrets } from '../src/server/boundary/egress/secret-search.ts'
import { OUTSIDE_SCAN } from '../src/server/boundary/egress/lab-firestore-turns.ts'
import { ADA } from './helpers/firebase-sign-in-lab.ts'
import {
  LOOKUP_URL,
  SIGN_IN_URL,
  startReviewLab,
  vendorBrowser,
  type Asked,
} from './helpers/firebase-sign-in-review-lab.ts'
import { scanBrowser } from './helpers/scan-browser.ts'

const QUOTED = 'lab-"ada"\\pass/é-1'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const TEXT = { 'content-type': 'text/plain' }
const json = JSON.stringify
const escapedWhole = (text: string) =>
  [...text].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join('')

describe('every stand-in of a lab', () => {
  // Nobody answers there: a request that may leave ends at the gate.
  const hosts = ['checkout.stripe.com', 'accounts.google.com', 'slack.com', 'oauth2.googleapis.com']
  const routes: LabVendorRoutes = {
    ...{ kind: 'gate', proxy: { host: '127.0.0.1', port: 1 }, caPem: 'none' },
    hosts: hosts.map(host => ({ host, vendor: 'stand-in', label: 'Stand-in' })),
  }
  const judged = async (host: string, asked: Omit<Asked, 'url'>, secret: string) => {
    const said = await vendorBrowser({ routes }, { kind: 'no_account' }, [secret])({
      ...asked,
      url: `https://${host}/`,
    })
    return said.split(':', 1)[0]
  }
  const shapes: readonly [string, string, (value: string) => Omit<Asked, 'url'>][] = [
    ['the name of a header', ADA.password, v => ({ method: 'GET', headers: { [`X-${v}`]: '1' } })],
    ['such a name beside JSON', ADA.password, v => ({ headers: { [`x-${v}`]: '1' }, body: '{}' })],
    [
      'such a name beside a form',
      ADA.password,
      v => ({ headers: { ...FORM, [v]: '1' }, body: '' }),
    ],
    ['a value of JSON', QUOTED, v => ({ body: json({ deep: [{ v }] }) })],
    ['a name of JSON', QUOTED, v => ({ body: json({ [v]: 1 }) })],
    ['JSON that says it is text', QUOTED, v => ({ headers: TEXT, body: json({ v }) })],
    ['JSON all of escapes', QUOTED, v => ({ body: `{"v":"${escapedWhole(v)}"}` })],
    ['JSON with \\/', QUOTED, v => ({ body: json({ v }).replaceAll('/', '\\/') })],
    ['the first of two fields', QUOTED, v => ({ body: `{"v":${json(v)},"v":""}` })],
    [
      'JSON in a field of a form',
      QUOTED,
      v => ({ headers: FORM, body: String(new URLSearchParams({ payload: json({ v }) })) }),
    ],
    ['what says it is JSON and is none', ADA.password, v => ({ body: `{"v": '${v}` })],
    [
      'a text with + for a space',
      'lab ada+1',
      v => ({ headers: TEXT, body: String(new URLSearchParams({ v })) }),
    ],
  ]
  for (const [what, secret, asked] of shapes)
    test(`gets no password in ${what}, and gets the same without one`, async () => {
      for (const host of hosts) {
        assert.equal(await judged(host, asked(secret), secret), 'persona_secret_in_request', host)
        assert.equal(await judged(host, asked('nothing-of-it'), secret), 'gate_unreachable', host)
      }
    })

  test('gets no one-time code as a whole value, and gets a longer number with its digits in it', () => {
    const sent = (address: string, text = '', headers: Record<string, string> = {}) =>
      searchSecrets(
        ...([`https://a.test/${address}`, new Map(Object.entries(headers))] as const),
        ...([{ kind: 'bytes', bytes: Buffer.from(text) }, [{ wholeValue: '482913' }]] as const),
      )
    const whole = [
      sent('?code=482913'),
      sent('?a=1&code=%34%382913&b'),
      sent('verify/482913'),
      sent('#482913'),
      sent('', 'code=482913', FORM),
      ...['482913', '{"a":482913}', '{ "a" : 482913 }', '["482913","b"]', '[\n  482913\n]'].map(
        text => sent('', text),
      ),
      sent('', json({ a: json({ code: '482913' }) })),
      sent('', 'name="code"\r\n\r\n482913\r\n--b--'),
      sent('', '', { 'x-code': '482913' }),
    ]
    assert.deepEqual([...new Set(whole)], ['secret'])
    const others = [
      sent('?t=1798482913&pageSize=4829130&zx=a482913b'),
      ...['1798482913', 1798482913123, 482913.5, -482913, '2026-12-30T10:11:12.482913Z'].map(a =>
        sent('', json({ a })),
      ),
      sent('', '', { 'x-app': '1:482913:web:0a', 'x-version': '1.482913.2' }),
    ]
    assert.deepEqual([...new Set(others)], ['clean'])
  })

  test('gets an address with an escape that is no UTF-8, unless a secret stands in it', () => {
    const search = (address: string, secret: string) =>
      searchSecrets(address, new Map(), { kind: 'none' }, [secret])
    assert.equal(search('https://a.test/caf%E9.png?q=%FF%20', ADA.password), 'clean')
    const escaped = ADA.password.replaceAll('a', '%61')
    assert.equal(search(`https://a.test/caf%E9${escaped}`, ADA.password), 'secret')
    assert.equal(search('https://a.test/?q=pass-%E9-1', 'pass-é-1'), 'secret')
    assert.equal(search('https://a.test/?q=pass-%C3%A9-1', 'pass-é-1'), 'secret')
    assert.equal(search('https://a.test/100%', ADA.password), 'undecodable')
  })
})

const base64url = (value: unknown) => Buffer.from(json(value)).toString('base64url')
const token = (claims: object, signature = 'a signature of the test') =>
  [base64url({ alg: 'RS256', typ: 'JWT' }), base64url(claims), base64url(signature)].join('.')
/** As the service writes them: the address, and how the account signed in. */
const CLAIMS = {
  ...{ iss: 'https://securetoken.google.com/app-a', aud: 'app-a', sub: 'ada', email: ADA.email },
  firebase: { sign_in_provider: 'password', identities: { email: [ADA.email] } },
}
const read = (idToken: string): Asked => ({ url: LOOKUP_URL, body: json({ idToken }) })

describe('the ID token that a scan hands to the service', () => {
  test('may hold what the service wrote into it, a word that is also the password too', async t => {
    const lab = await startReviewLab(t)
    const given = token(CLAIMS)
    for (const password of ['password', 'firebase', ADA.email]) {
      const at = given.length / 2
      const secrets = [password, ADA.email, given, given.slice(0, at), given.slice(at)]
      const send = vendorBrowser(
        lab,
        scanBrowser(() => [password]),
        secrets,
      )
      assert.equal(await send(read(given)), 'answered 200', password)
    }
  })

  test('is searched whole when nobody gave it: its claims for passwords, and not for an address', async t => {
    const lab = await startReviewLab(t)
    const given = token(CLAIMS)
    const half = given.slice(0, given.lastIndexOf('.'))
    const secrets = [QUOTED, ADA.email, given, half]
    const send = vendorBrowser(
      lab,
      scanBrowser(() => [QUOTED]),
      secrets,
    )
    assert.equal(await send(read(token({ ...CLAIMS, sub: 'bob' }))), 'answered 200')
    for (const built of [
      token({ ...CLAIMS, note: QUOTED }),
      token({ ...CLAIMS, deep: [{ [QUOTED]: 1 }] }),
      token({ ...CLAIMS, iss: 'https://idp.example.test', note: QUOTED }),
      token(CLAIMS, QUOTED),
      `${half}.another-signature`,
    ])
      assert.match(await send(read(built)), /^sign_in_service_refused/, built)
    assert.equal(lab.came.length, 1)
  })
})

test('a sign-in browser reads the account with the token the service gave, and with no built one', async t => {
  const given = token(CLAIMS)
  const lab = await startReviewLab(t, () => ({ body: json({ idToken: given }) }))
  const typed = () => ({ password: ADA.password, account: ADA.email })
  const send = vendorBrowser(lab, { kind: 'sign_in', turns: OUTSIDE_SCAN, typed })
  const signsIn = { email: ADA.email, password: ADA.password }
  assert.equal(await send({ url: SIGN_IN_URL, body: json(signsIn) }), 'answered 200')
  assert.equal(await send(read(given)), 'answered 200')
  const built = token({ ...CLAIMS, note: ADA.password })
  assert.match(await send(read(built)), /^sign_in_service_refused: the ID token in it was not one/)
  assert.equal(lab.came.length, 2)
})
