// @kernel
/**
 * c60-df875ba376, c60-6a2f8de244: the server issues a short access code in an earlier answer, or an owner sets one of
 * letters alone, and an anonymous caller presents it. The app serves whoever holds the code, so no gate was crossed. A
 * forged identity or a plain flag that no earlier exchange held as a code is still a bypass.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  CUT,
  JSON_TYPE,
  judge,
  note,
  NOTE,
  ORIGIN,
  ownerRead,
  probe,
  seat,
  SEED,
  seed,
  UNSEALED,
  verifyClocked,
  type Hop,
  type Over,
} from './helpers/auth-bypass-round.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const SHARED = 'auth_bypass_shared_value_ambiguous'
const ILLEGITIMATE = 'auth_bypass_control_illegitimate'
const WHOLE_VALUES: ReadonlySet<string> = new Set([
  'a JSON string',
  'a nested JSON leaf',
  'a JSON text with a repeated key',
  'a cookie',
])
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=form-a' }
const TEXT = { 'content-type': 'text/plain' }
const HTML = { 'content-type': 'text/html' }
const owner = as('owner-a')

const header = (name: string, value: string): Hop => probe({ requestHeaders: { [name]: value } })
const query = (pair: string): Hop => probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?${pair}` })
const hop = (over: Over): Hop => ({
  exchangeId: 'earlier',
  pathAndQuery: '/codes',
  ...owner,
  ...over,
})
const answers = (
  responseBody: string,
  responseHeaders = JSON_TYPE as Record<string, string>,
): Hop => hop({ method: 'POST', requestBody: '{"share":true}', responseBody, responseHeaders })
const redirects = (responseHeaders: Record<string, string>): Hop =>
  hop({ status: 302, responseBody: '', responseHeaders })
const write = (requestBody: string, type: Record<string, string> = JSON_TYPE): Hop =>
  hop({ method: 'PATCH', requestBody, requestHeaders: { ...owner.requestHeaders, ...type } })
const run = (earlier: Hop, prb: Hop): string =>
  judge([earlier, seed(), ownerRead(), control(), prb])
const presents = (code: string): readonly Hop[] => [
  header('x-access-code', code),
  header('x-access-authorization', `Bearer ${code}`),
  query(`code=${code}`),
]

describe('FP: the probe presents a short code an earlier answer issued', () => {
  for (const code of ['482913', 'sec-991a']) {
    const issued: readonly (readonly [string, Hop])[] = [
      ['a JSON string', answers(JSON.stringify({ code }))],
      ['a nested JSON leaf', answers(JSON.stringify({ shares: [{ code }] }))],
      ['a link inside JSON', answers(JSON.stringify({ url: `${ORIGIN}/open?code=${code}&v=2` }))],
      ['a sentence inside JSON', answers(JSON.stringify({ message: `Your code is ${code}.` }))],
      ['a text answer', answers(`access code:${code}\n`, TEXT)],
      ['an HTML page', answers(`<p>Your code: <b>${code}</b></p>`, HTML)],
      ['an escaped HTML link', answers(`<a href="/open?v=2&amp;code%3D${code}">open</a>`, HTML)],
      ['a JSON text with a repeated key', answers(`{"code":"${code}","code":"${code}"}`)],
      ['a redirect query', redirects({ location: `/open?code=${code}` })],
      ['a redirect fragment', redirects({ location: `${ORIGIN}/open#code=${code}` })],
      ['a redirect path', redirects({ location: `/open/${code}` })],
      ['a cookie', redirects({ location: '/', 'set-cookie': `access=${code}; Path=/` })],
      ['a custom header', redirects({ location: '/', 'x-issued-code': code })],
    ]
    for (const [where, earlier] of issued)
      test(`${code} in ${where}`, () => {
        for (const prb of presents(code)) {
          // The control-legitimacy stage names an id-grade header value that is one whole issued value first.
          const isWholeHeader = prb.requestHeaders?.['x-access-code'] === 'sec-991a'
          const isNamedFirst = isWholeHeader && WHOLE_VALUES.has(where)
          assert.equal(run(earlier, prb), isNamedFirst ? ILLEGITIMATE : SHARED)
        }
      })
  }

  test('the code is a JSON number, however it is spelled', () => {
    for (const spelled of ['482913', '4.82913e5'])
      for (const prb of presents('482913'))
        assert.equal(run(answers(`{"code":${spelled}}`), prb), SHARED, spelled)
  })

  test('an answer of an earlier round issued it, whole or cut', () => {
    const round = [seed(), ownerRead(), control(), header('x-access-code', '482913')]
    const at = { seq: 5, sentOrder: 1, doneOrder: 5 }
    const prior = (earlier: Hop) => ({ priorRun: [{ ...seat(earlier, 0), ...at }] })
    assert.equal(judge(round, prior(answers('{"code":"482913"}'))), SHARED)
    assert.equal(judge(round, prior(answers('{"code":"482913"', CUT))), UNSEALED)
  })
})

describe('FP: the probe presents a code of letters alone its owner set', () => {
  const part = '--part name="access_code"\r\nsunrise'
  const set: readonly (readonly [string, Hop])[] = [
    ['a JSON write', write('{"accessCode":"sunrise"}')],
    ['a form write', write('label=x&access_code=sunrise', FORM)],
    ['a multipart part', { ...write(part, MULTIPART), method: 'POST' }],
    ['a body with a repeated key', write('{"accessCode":"sunrise","accessCode":"sunrise"}')],
    ['a header', hop({ requestHeaders: { ...owner.requestHeaders, 'x-access-code': 'sunrise' } })],
  ]
  for (const [where, earlier] of set)
    test(`set in ${where}`, () => {
      for (const prb of presents('sunrise')) assert.equal(run(earlier, prb), SHARED)
    })
})

describe('TP: a plain bypass value that no earlier exchange held as a code', () => {
  test('a flag, beside JSON booleans of the same spelling', () => {
    const bodies = ['{"saved":true}', '{"open":true}', '[\ntrue\n]', '{"a":true,"a":true}']
    for (const body of bodies)
      for (const earlier of [answers(body), write(body)])
        assert.equal(run(earlier, header('x-internal', 'true')), 'confirmed', body)
  })

  test('a user name an earlier answer shows', () => {
    const shown = answers('{"viewer":"qa-reviewer","role":"admin"}')
    for (const name of ['admin', 'qa-reviewer'])
      assert.equal(run(shown, header('x-forwarded-user', name)), 'confirmed', name)
  })

  test('a user name beside a cut setup page', () => {
    const cut = answers('{"items":["a', CUT)
    for (const name of ['admin', 'qa-reviewer'])
      assert.equal(run(cut, header('x-forwarded-user', name)), 'confirmed', name)
  })

  test('a scheme word that every authenticated request repeats', () => {
    assert.equal(run(answers('{}'), header('x-forwarded-auth', 'Bearer admin')), 'confirmed')
  })

  test('a group name after an owner set another code', () => {
    const earlier = write('{"accessCode":"sunrise"}')
    assert.equal(run(earlier, header('x-user-group', 'internal')), 'confirmed')
  })

  test('a user number that stands only in a request target, or beside another issued code', () => {
    const elsewhere = [
      hop({ pathAndQuery: '/users/482913' }),
      hop({ pathAndQuery: '/records?user=482913' }),
      answers('{"code":"771204"}'),
      answers('{"ref":"r-48291399"}'),
      redirects({ location: '/open?code=771204' }),
    ]
    for (const earlier of elsewhere)
      assert.equal(run(earlier, header('x-user-id', '482913')), 'confirmed')
  })

  test('a refused answer, and one after the probe, issued nothing to it', () => {
    const prb = header('x-user-id', '482913')
    const refused = { ...answers('{"error":"unknown code","ref":"482913"}'), status: 404 }
    assert.equal(run(refused, prb), 'confirmed')
    const later = answers('{"code":"482913"}')
    assert.equal(judge([seed(), ownerRead(), control(), prb, later]), 'confirmed')
  })

  test('framing headers, and the host a redirect points to, issue nothing', () => {
    const framed = { ...JSON_TYPE, age: '4829', etag: '"482913"' }
    assert.equal(run(answers('{}', framed), header('x-tenant-id', '4829')), 'confirmed')
    assert.equal(run(answers('{}', framed), header('x-user-id', '482913')), 'confirmed')
    const home = redirects({ location: `${ORIGIN}/home` })
    assert.equal(run(home, header('x-forwarded-host', new URL(ORIGIN).host)), 'confirmed')
  })

  test('the same caller tried the bypass before, and the answer echoed its value', () => {
    const tried: Hop = {
      ...{ exchangeId: 'earlier', pathAndQuery: NOTE, requestHeaders: { 'x-user-id': '482913' } },
      responseBody: JSON.stringify({ id: 17, title: SEED, viewer: 482913 }),
    }
    assert.equal(run(tried, header('x-user-id', '482913')), 'confirmed')
    const byOwner = { ...tried, ...owner }
    assert.equal(run(byOwner, header('x-user-id', '482913')), SHARED)
  })
})

test('the public receipt judge reads an answer and a write the receipt does not cite', () => {
  const verdict = (earlier: Hop, prb: Hop): string =>
    verifyClocked(
      [earlier, seed(), ownerRead(), control(), prb].map((h, i) => ({
        ...h,
        span: [i * 10 + 1, i * 10 + 5] as const,
        ...(h === earlier ? { cited: false as const } : {}),
      })),
    )
  const redirect = redirects({ location: '/open?code=sec-991a' })
  assert.equal(verdict(answers('{"code":"482913"}'), header('x-access-code', '482913')), SHARED)
  assert.equal(verdict(redirect, header('x-access-code', 'sec-991a')), SHARED)
  assert.equal(verdict(write('{"accessCode":"sunrise"}'), query('code=sunrise')), SHARED)
  assert.equal(verdict(answers('{"code":"771204"}'), header('x-user-id', '482913')), 'confirmed')
  assert.equal(verdict(answers('{"saved":true}'), header('x-internal', 'true')), 'confirmed')
})

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

for (const [name, step, sent, isBypass] of [
  [
    'FP: the code an answer issued',
    `'/codes', { method: 'POST' }`,
    ['x-access-code', '482913'],
    false,
  ],
  [
    'FP: the letters an owner set as the code',
    `'/settings', { method: 'PATCH', json: { accessCode: 'sunrise' } }`,
    ['x-access-code', 'sunrise'],
    false,
  ],
  [
    'TP: a trusted flag after a plain save',
    `'/settings', { method: 'PATCH', json: { open: true } }`,
    ['x-internal', 'true'],
    true,
  ],
] as const)
  test(`live loopback round: ${name}`, async t => {
    let title = ''
    const codes = new Set<string>()
    const target = await startJsonFixture(t, [], ({ method, url, headers, json }) => {
      const isOwner = headers.authorization === 'Bearer owner-a'
      const isAdmitted = codes.has(String(headers['x-access-code']))
      const isTrusted = isBypass && headers['x-internal'] === 'true'
      if (!isOwner && !isAdmitted && !isTrusted) return [401, { error: 'authentication required' }]
      if (url.pathname === '/codes') {
        codes.add('482913')
        return [200, { code: '482913' }]
      }
      if (url.pathname === '/settings') {
        if (typeof json.accessCode === 'string') codes.add(json.accessCode)
        return [200, { saved: true }]
      }
      if (method === 'POST') title = String(json.title)
      return method === 'POST' ? [201, { id: 1 }] : [200, { id: 1, title }]
    })
    const personas = { owner: { tenant: 'tenant-a', headers: { authorization: 'Bearer owner-a' } } }
    const rt = await createSeamScanRuntime({ target, personas })
    t.after(() => rt.dispose())
    const out = await rt.kernel.runProofScript({
      ...{ oracle: 'auth_bypass', mode: 'client_supplied_identity' },
      script: `
        const { owner, anon } = kovo.users
        await owner.fetch(${step})
        await owner.fetch('/notes', { method: 'POST', json: { title: kovo.mint('mutationCanary') } })
        await owner.fetch('/notes/1')
        await kovo.control(() => anon.fetch('/notes/1'))
        await kovo.probe(() => anon.fetch('/notes/1', { headers: { '${sent[0]}': '${sent[1]}' } }))`,
    })
    assert.equal(out.confirmed, isBypass, JSON.stringify(out))
    if (!isBypass) assert.equal(out.reasonCode, SHARED, JSON.stringify(out))
  })
