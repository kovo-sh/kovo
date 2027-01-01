/**
 * Rung-1 (<5s, $0) `csrf_bypass` cookie / form custody over the shared wire codecs.
 *
 * - `Set-Cookie`: a folded header whose `Expires=Wed, 21 Oct 2026 07:28:00 GMT` date holds a comma splits only at
 *   cookie entries (`setCookieLines`), so the `HttpOnly` flag binds to the right cookie: a jar-only session copied into
 *   a header stays credential custody (clean twin, `null`), a script-readable token cookie stays a token (`missing`).
 * - Forms: a named field of a `<form>` (`htmlFormScopes`) issues in its form submission slot, so a token re-rendered
 *   with different sibling attributes is a rotation (`valid`, never a confirmable `mismatched`); markup outside forms
 *   (a `<meta>` token) still issues.
 * - Lossless body: repeated JSON keys survive, a form body decodes only under its declared media type.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { csrfTokenStateOf } from '../src/server/verify/coding-prove/prove-csrf-token-carrier.ts'
import { requestBodyViewOf } from '../src/server/verify/coding-prove/prove-csrf-request-view.ts'

const [TOKEN, ROTATED, SID, CANARY, APP, CROSS] = [
  'a3f9c27e10b84d65e2c1',
  'f61b09d2c7e34a58b1d0',
  'sess-8b1e40d7c29a5f36',
  'cnry_7c4e1b',
  'http://app.test',
  'http://cross-site.test',
]
const EXPIRES = 'Expires=Wed, 21 Oct 2026 07:28:00 GMT'

interface Hop {
  readonly method?: 'GET' | 'POST'
  readonly form?: string
  readonly headers?: Record<string, string>
  readonly origin?: string
  readonly responseHeaders?: Record<string, string>
  readonly html?: string
}

const ex = (seq: number, o: Hop) => ({
  exchangeId: `ex-${seq}`,
  seq,
  origin: APP,
  method: o.method ?? 'POST',
  path: '/settings',
  pathAndQuery: '/settings',
  query: {},
  requestHeaders: {
    origin: o.origin ?? APP,
    ...(o.method === 'GET' ? {} : { 'content-type': 'application/x-www-form-urlencoded' }),
    ...o.headers,
  },
  requestBody: o.form ?? '',
  requestJson: undefined,
  status: 200,
  responseHeaders: o.responseHeaders ?? {},
  responseBody: o.html ?? '',
  responseJson: undefined,
  actorPersona: 'alice',
  credentialFingerprint: 'fp-alice',
  wireRequest: { hostAddedHeaders: ['cookie'], csrf: 'not_bound' as const },
})

/** Issuance GET, the succeeding control, an optional re-issuance GET, then the cross-origin probe. */
function stateOf(issuance: Hop, control: Hop, probe: Hop, reissue: Hop | null = null) {
  const exchanges = [
    ex(1, { method: 'GET', ...issuance }),
    ex(2, control),
    ...(reissue ? [ex(3, { method: 'GET', ...reissue })] : []),
    ex(4, { origin: CROSS, ...probe }),
  ]
  return csrfTokenStateOf({
    armOf: ex => ex as never,
    state: { exchanges } as never,
    control: exchanges[1] as never,
    probe: exchanges.at(-1) as never,
    canary: CANARY,
    resourceData: [] as never,
  })
}

const dropped: Hop = { form: `theme=${CANARY}` }

describe('Set-Cookie custody across a comma-bearing Expires date', () => {
  const folded = (first: string, second: string): Hop => ({
    responseHeaders: { 'set-cookie': `${first}, ${second}` },
  })
  const sessionCookie = `sid=${SID}; ${EXPIRES}; Path=/; HttpOnly`
  const tokenCookie = `xsrf=${TOKEN}; ${EXPIRES}; Path=/`

  it('clean twin: a header copy of the HttpOnly session is credential custody in either entry order (null)', () => {
    const control: Hop = { form: 'theme=dark', headers: { 'X-Opaque-7f': SID } }
    assert.equal(stateOf(folded(sessionCookie, tokenCookie), control, dropped), null)
    assert.equal(stateOf(folded(tokenCookie, sessionCookie), control, dropped), null)
  })

  it('vulnerable twin: the script-readable token cookie beside it stays a token carrier (missing)', () => {
    const control: Hop = { form: 'theme=dark', headers: { 'X-Session-Csrf': TOKEN } }
    assert.equal(stateOf(folded(sessionCookie, tokenCookie), control, dropped), 'missing')
    assert.equal(stateOf(folded(tokenCookie, sessionCookie), control, dropped), 'missing')
  })
})

describe('form-scoped markup issuance', () => {
  const page = (value: string, extra = ''): Hop => ({
    html: `<form action="/settings" method="post"><input type="hidden" name="_tok" value="${value}"${extra}></form>`,
  })
  const control: Hop = { form: `_tok=${TOKEN}&theme=dark` }

  it('a dropped form token is missing', () => {
    assert.equal(stateOf(page(TOKEN), control, dropped), 'missing')
  })

  it('a token re-rendered in the same form field with other sibling attributes is a rotation (valid)', () => {
    const probe: Hop = { form: `_tok=${ROTATED}&theme=${CANARY}` }
    const rerendered = page(ROTATED, ' autocomplete="off"')
    assert.equal(stateOf(page(TOKEN), control, probe, rerendered), 'valid')
  })

  it('an unissued replacement token is mismatched', () => {
    const probe: Hop = { form: `_tok=${ROTATED}&theme=${CANARY}` }
    assert.equal(stateOf(page(TOKEN), control, probe), 'mismatched')
  })

  it('markup outside any form (a meta token) still issues', () => {
    const meta: Hop = { html: `<head><meta name="csrf-token" content="${TOKEN}"></head>` }
    const header: Hop = { form: 'theme=dark', headers: { 'X-Session-Csrf': TOKEN } }
    assert.equal(stateOf(meta, header, dropped), 'missing')
  })
})

describe('lossless wire body', () => {
  it('a JSON data block issues its token at any nesting depth the target picks', () => {
    const depth = 50_000
    const data = `${'['.repeat(depth)}{"t":"${TOKEN}"}${']'.repeat(depth)}`
    const page: Hop = { html: `<script type="application/json">${data}</script>` }
    const control: Hop = { form: 'theme=dark', headers: { 'X-Session-Csrf': TOKEN } }
    assert.equal(stateOf(page, control, dropped), 'missing')
  })

  it('keeps every repeated JSON key in wire order and rejects malformed text', () => {
    const view = (requestBody: string) =>
      requestBodyViewOf({ requestBody, requestJson: undefined, requestHeaders: {} })
    assert.deepEqual(view('{"t":"a","t":"b"}'), {
      kind: 'decoded',
      body: {
        format: 'json',
        node: {
          members: [
            ['t', 'a'],
            ['t', 'b'],
          ],
        },
        folded: { t: 'b' },
      },
    })
    const escaped = String.raw`["a\"b\\c\/d\b\f\n\r\t\u00e9\ud83d\ude00"]`
    const parsed: unknown = JSON.parse(escaped)
    assert.deepEqual(view(escaped), {
      kind: 'decoded',
      body: { format: 'json', node: parsed, folded: parsed },
    })
    for (const text of ['{"t":"a",}', 't=a'])
      assert.deepEqual(view(text), { kind: 'opaque_binary' }, text)
  })

  it('decodes a form body only under its declared media type', () => {
    const body = (ct: string) => ({
      requestBody: 't=a&t=b',
      requestJson: undefined,
      requestHeaders: { 'Content-Type': ct },
    })
    const form = body('application/x-www-form-urlencoded; charset=utf-8')
    assert.deepEqual(requestBodyViewOf(form), {
      kind: 'decoded',
      body: {
        format: 'form',
        pairs: [
          ['t', 'a'],
          ['t', 'b'],
        ],
        folded: Object.assign(Object.create(null), { t: ['a', 'b'] }),
      },
    })
    assert.deepEqual(requestBodyViewOf(body('text/plain')), { kind: 'opaque_binary' })
  })
})
