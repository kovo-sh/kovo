// @kernel
/**
 * c60-e14dca7b6f: an owner sets an access code on a record, and an anonymous caller presents it in a header or as a short
 * query value. The app serves whoever holds the code, so the caller crossed no gate. A forged identity header whose user or
 * tenant number stands only in a path, a read query or a longer value is still a bypass.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  as,
  control,
  JSON_TYPE,
  judge,
  note,
  NOTE,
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
import { CAUSAL_PROOF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/causal-proof.ts'

const OWN = 'auth_bypass_own_credential'
const SHARED = 'auth_bypass_shared_value_ambiguous'
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }
const MULTIPART = { 'content-type': 'multipart/form-data; boundary=form-a' }
const owner = as('owner-a')

const header = (name: string, value: string): Hop => probe({ requestHeaders: { [name]: value } })
const query = (pair: string): Hop => probe({ requestHeaders: {}, pathAndQuery: `${NOTE}?${pair}` })
const hop = (over: Over): Hop => ({ exchangeId: 'earlier', ...owner, ...over })
const write = (body: string, type: Record<string, string> = JSON_TYPE, over: Over = {}): Hop =>
  hop({
    ...{ method: 'PATCH', pathAndQuery: NOTE, requestBody: body },
    requestHeaders: { ...owner.requestHeaders, ...type },
    ...over,
  })
const sets = (code: string | number): Hop => write(JSON.stringify({ accessCode: code }))
const run = (earlier: readonly Hop[], prb: Hop): string =>
  judge([...earlier, seed(), ownerRead(), control(), prb])

describe('TP: a forged value no earlier write set', () => {
  const forged = [
    header('x-user-id', '482913'),
    header('x-tenant-id', '10042'),
    header('x-user-id', 'usr-482913ab'),
  ]
  const elsewhere: readonly (readonly [string, Hop])[] = [
    ['a read path', hop({ pathAndQuery: '/users/482913/records/10042/usr-482913ab' })],
    [
      'a write path',
      write('{"title":"plain"}', JSON_TYPE, {
        ...{ method: 'POST', pathAndQuery: '/users/482913/records/10042/usr-482913ab' },
      }),
    ],
    [
      'a read query',
      hop({ pathAndQuery: '/records?user=482913&tenant=10042&account=usr-482913ab' }),
    ],
    ['a longer body value', write('{"a":"own-48291399","b":"t-100421","c":"xusr-482913abc"}')],
    [
      'a longer header',
      hop({ requestHeaders: { ...owner.requestHeaders, 'x-trace': 'r-48291399' } }),
    ],
  ]
  for (const [where, earlier] of elsewhere)
    test(`its number stands only in ${where}`, () => {
      for (const prb of forged) assert.equal(run([earlier], prb), 'confirmed')
    })

  test('a short query value stands only in a read query', () => {
    const read = hop({ pathAndQuery: '/records?tenant=10042' })
    assert.equal(run([read], query('tenant=10042')), 'confirmed')
  })

  test('a plain name or flag that no earlier write or header holds as a string', () => {
    const others = [sets('sunrise'), write('{"group":"internal-audit","internal":true}')]
    for (const earlier of others) {
      assert.equal(run([earlier], header('x-user-group', 'internal')), 'confirmed')
      assert.equal(run([earlier], query('group=internal')), 'confirmed')
      assert.equal(run([earlier], header('x-forwarded-user', 'admin')), 'confirmed')
      assert.equal(run([earlier], header('x-internal', 'true')), 'confirmed')
    }
  })

  test('the same caller tried the header before, on another read or on this one', () => {
    const requestHeaders = { 'x-user-id': '482913' }
    for (const pathAndQuery of ['/fixture-a/reports', NOTE]) {
      const tried: Hop = { exchangeId: 'earlier', pathAndQuery, requestHeaders }
      assert.equal(run([tried], header('x-user-id', '482913')), 'confirmed', pathAndQuery)
    }
  })

  test('the write that holds the number came after the probe', () => {
    const v = judge([seed(), ownerRead(), control(), header('x-user-id', '482913'), sets('482913')])
    assert.equal(v, 'confirmed')
  })
})

describe('FP: the probe presents a code its owner set', () => {
  for (const code of ['482913', 'sec-991a']) {
    const presented: readonly (readonly [string, Hop])[] = [
      ['a header', header('x-access-code', code)],
      ['a token of a header', header('x-access-authorization', `Bearer ${code}`)],
      ['a query value', query(`code=${code}`)],
    ]
    const part = `--part name="access_code"\r\n${code}`
    const envelope =
      `--form-a\r\ncontent-disposition: form-data; name="access_code"\r\n\r\n${code}\r\n` +
      '--form-a--\r\n'
    const written: readonly (readonly [string, Hop])[] = [
      ['a JSON write', sets(code)],
      ['a nested JSON leaf', write(JSON.stringify({ share: [{ code }] }))],
      ['a form write', write(`label=x&access_code=${code}`, FORM)],
      ['a multipart text part', write(part, MULTIPART, { method: 'POST' })],
      ['a multipart envelope', write(envelope, MULTIPART, { method: 'POST' })],
      ['a JSON part list', write(JSON.stringify([{ name: 'code', value: code }]), MULTIPART)],
      ['a header', hop({ requestHeaders: { ...owner.requestHeaders, 'x-access-code': code } })],
      ['a cookie', hop({ requestHeaders: { ...owner.requestHeaders, cookie: `access=${code}` } })],
      [
        "a header of the owner's read of the same record",
        hop({
          ...{ pathAndQuery: NOTE, responseBody: note(SEED) },
          requestHeaders: { ...owner.requestHeaders, 'x-access-code': code },
        }),
      ],
    ]
    for (const [where, earlier] of written)
      test(`${code} set in ${where}`, () => {
        for (const [how, prb] of presented) {
          // An id-grade query value a request body already sent is refused earlier, as the prober's own credential.
          const isReplayed = code === 'sec-991a' && how === 'a query value' && !!earlier.requestBody
          assert.equal(run([earlier], prb), isReplayed ? OWN : SHARED, how)
        }
      })
  }

  test('an anonymous bearer or cookie credential is refused before its value is read', () => {
    for (const prb of [header('authorization', 'Bearer 482913'), header('cookie', 'access=482913')])
      assert.equal(run([sets('482913')], prb), 'auth_bypass_control_illegitimate')
  })

  test('the code is a JSON number, or stands in a body with a repeated key', () => {
    const prb = header('x-access-code', '482913')
    assert.equal(run([sets(482913)], prb), SHARED)
    assert.equal(run([write('{"accessCode":"482913","accessCode":"482913"}')], prb), SHARED)
  })

  test('the code was sent in an earlier round, or by a read that got no answer', () => {
    const at = { seq: 5, sentOrder: 1, doneOrder: 5 }
    const round = [seed(), ownerRead(), control(), header('x-access-code', '482913')]
    const requestHeaders = { ...owner.requestHeaders, 'x-access-code': '482913' }
    const dropped = hop({ requestHeaders, status: null, responseBody: '' })
    for (const earlier of [sets('482913'), dropped])
      assert.equal(judge(round, { priorRun: [{ ...seat(earlier, 0), ...at }] }), SHARED)
  })
})

describe('FP: clean twins the wire cannot tell from a forged identity number', () => {
  test('a plain name an earlier write set, which equals a code of letters alone', () => {
    const named = write('{"group":"internal"}')
    assert.equal(run([named], header('x-user-group', 'internal')), SHARED)
    assert.equal(run([named], query('group=internal')), SHARED)
  })

  test('two owners each set a code, and the caller presents either in the access-code header', () => {
    const other = write('{"accessCode":"917204"}', JSON_TYPE, {
      ...as('owner-b'),
      ...{ exchangeId: 'earlier-b', pathAndQuery: '/fixture-a/notes/18' },
    })
    for (const code of ['482913', '917204'])
      assert.equal(
        judge([
          sets('482913'),
          other,
          seed(),
          ownerRead(),
          control(),
          header('x-access-code', code),
        ]),
        SHARED,
      )
  })

  test('an anonymous caller sets the ticket pin itself, in a body or a header, and presents it', () => {
    const patch = { exchangeId: 'earlier', method: 'PATCH', pathAndQuery: '/tickets/1' }
    const pin = { 'x-ticket-pin': '482913' }
    const inBody: Hop = { ...patch, requestHeaders: JSON_TYPE, requestBody: '{"pin":"482913"}' }
    const inHeader: Hop = {
      ...patch,
      requestHeaders: { ...JSON_TYPE, ...pin },
      requestBody: '{"open":true}',
    }
    for (const earlier of [inBody, inHeader])
      assert.equal(run([earlier], header('x-ticket-pin', '482913')), SHARED)
  })

  test("stated limit: an identity header the owner's client also sends stays out of Tier 1", () => {
    for (const name of ['x-tenant-id', 'x-user-id']) {
      const sent = hop({ requestHeaders: { ...owner.requestHeaders, [name]: '482913' } })
      for (const earlier of [sent, sets('482913')])
        assert.equal(run([earlier], header(name, '482913')), SHARED, name)
    }
  })

  test('the refusal is an open premise for policy review; a replayed own credential is not', () => {
    const { kernel } = CAUSAL_PROOF_REJECT_CODES
    assert.equal(kernel[SHARED], 'premise_gap')
    assert.equal(kernel[OWN], 'flash_suppliable')
  })
})

describe('an earlier upload with a part the host only hashed', () => {
  const upload = (text: string): string =>
    `--part name="access_code"\r\n${text}\r\n--part name="logo"; filename="logo.png"; ` +
    `type="image/png"\r\n[binary sha256:${'5d'.repeat(32)} bytes:2048]`
  const after = (prb: Hop, text: string): string => {
    const body = upload(text)
    const sent = write(body, MULTIPART, { method: 'POST', pathAndQuery: '/fixture-a/branding' })
    return judge([seed(), ownerRead(), control(), prb], {
      priorRun: [{ ...seat(sent, 0), seq: 5, sentOrder: 1, doneOrder: 5 }],
      keptRequests: new Map([['earlier', body]]),
    })
  }
  const codes = [header('x-access-code', '482913'), query('code=482913')]
  test('FP: its text part set the code, or its hashed part may have', () => {
    for (const prb of codes) {
      assert.equal(after(prb, '482913'), UNSEALED)
      assert.equal(after(prb, 'other'), UNSEALED)
    }
  })
  test('TP: it explains no plain name', () => {
    assert.equal(after(header('x-user-group', 'internal'), 'other'), 'confirmed')
  })
})

test('the public receipt judge reads a write the receipt does not cite', () => {
  const verdict = (earlier: Hop, prb: Hop): string =>
    verifyClocked(
      [earlier, seed(), ownerRead(), control(), prb].map((h, i) => ({
        ...h,
        span: [i * 10 + 1, i * 10 + 5] as const,
        ...(h === earlier ? { cited: false as const } : {}),
      })),
    )
  assert.equal(verdict(sets('482913'), header('x-access-code', '482913')), SHARED)
  assert.equal(verdict(sets('771204'), header('x-user-id', '482913')), 'confirmed')
})
