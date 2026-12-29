// @kernel @fixes recall-29dfe20bd8
/**
 * Which parts of an anonymous HTML page count as showing a record. A short value (at most four letters and digits) turns
 * up by chance in a stylesheet or a `lang`, so there it shows nothing, unless the stylesheet prints it as a string. A long
 * value counts wherever it stands.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import {
  plainGetServesNoneOf,
  type AnsweredExchange,
} from '../src/server/protocol/plain-get-value-match.ts'

const KEY = 'sk_live_0123456789abcdef0123'
const JSON_CT = { 'content-type': 'application/json' }

const answered = (
  req: AnsweredExchange['req'],
  contentType: string,
  body: string,
  replies: readonly unknown[],
): AnsweredExchange => ({
  op: decodeProtocolRequest(req),
  req,
  res: { status: 200, headers: { 'content-type': contentType }, body },
  isWhole2xx: true,
  replies,
})

/** Whether the page is read as showing nothing of a record that holds these fields. */
const showsNothing = (page: string, record: object): boolean => {
  const reply = { data: { invoice: record } }
  const query = `{ invoice { ${Object.keys(record).join(' ')} } }`
  const probe = answered(
    { method: 'POST', path: '/graphql', headers: JSON_CT, body: JSON.stringify({ query }) },
    'application/json',
    JSON.stringify(reply),
    [reply],
  )
  const anon = answered({ method: 'GET', path: '/graphql', headers: {} }, 'text/html', page, [])
  return plainGetServesNoneOf(anon, probe)
}
const page = (body: string, html = '<html>'): string =>
  `<!doctype html>${html}<head><title>IDE</title></head><body>${body}</body></html>`

describe('stylesheets and the document language beside a served record', () => {
  for (const [name, shown, record] of [
    [
      'a style tag with attributes',
      page('<STYLE media="all" nonce=ab>p{top:0}</Style >'),
      { v: 0 },
    ],
    ['a media range', page('<style>@media (width < 100px) { p { top: 1px } }</style>'), { v: 100 }],
    ['an unquoted language', page('', '<html lang=en class="page">'), { v: 'en' }],
    ['a regional language', page('', '<html LANG="en-US">'), { v: 'en-US' }],
    [
      'a sheet with a comment and a font name',
      page(`<style>/* don't */ p{top:0;font-family:'Open Sans'} /* "0" */</style>`),
      { v: 0 },
    ],
    ['a body language', page('<div lang="fr">Bonjour</div>'), { v: 'fr' }],
  ] as const)
    it(`TP twin: ${name} shows nothing`, () => assert.equal(showsNothing(shown, record), true))

  for (const [name, body] of [
    ['an unclosed style', `<style>p{top:0} ${KEY}`],
    ['a style only a comment opens', `<!-- <style> --><td>${KEY}</td><!-- </style> -->`],
    ['a style only a script spells', `<script>a="<style>";b="${KEY}";c="</style>"</script>`],
    ['a style only a textarea holds', `<textarea><style>${KEY}</style></textarea>`],
    ['a style only an attribute spells', `<p title="<style>">${KEY}</p><p title="</style>"></p>`],
    ['markup that breaks out of a drawing', `<svg><style><p>${KEY}</p></style></svg>`],
    ['text beside a style', `<style>p{top:0}</style><td>${KEY}</td>`],
    ['an attribute of a style', `<style title="${KEY}">p{top:0}</style>`],
    ['another attribute beside lang', `<p lang="en" data-lang="${KEY}"></p>`],
  ] as const)
    it(`clean twin: ${name} hides no record`, () =>
      assert.equal(showsNothing(page(body), { v: KEY }), false))

  for (const [name, body, v] of [
    ['a long value the stylesheet prints', `<style>p::after{content:"${KEY}"}</style>`, KEY],
    ['a long value the stylesheet names', '<style>p{color:#1a2b3c}</style>', '#1a2b3c'],
    ['a long value in a language', `<p lang="${KEY}"></p>`, KEY],
    ['a short value the stylesheet prints', '<style>p::after{content:"Due $44.00"}</style>', 4400],
    [
      'a short value printed past a comment and an escape',
      `<style>/* don't */ p::after{content:'it\\'s 44'}</style>`,
      44,
    ],
  ] as const)
    it(`clean twin: ${name} is shown`, () => assert.equal(showsNothing(page(body), { v }), false))

  it('clean twin: a language the page shows elsewhere is shown', () => {
    for (const body of ['<td>en</td>', '<a hreflang="en">x</a>', '<script>l="en"</script>'])
      assert.equal(showsNothing(page(body, '<html lang="en">'), { v: 'en' }), false, body)
  })
})
