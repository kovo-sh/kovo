// @kernel @fixes kernel-r305-qa-05f3-graphql-84b2e00659cc-p0-1a746148f9 kernel-r305-qa-05f3-graphql-84b2e00659cc-p0-b1bb1a2d5e
/**
 * R3-05 closed loop: an anonymous plain `GET` of the GraphQL mount keeps the public veto when its reply shows any value
 * the judged read was served, as a page or as JSON in any envelope. A reply that shows none of them never vetoes.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  asGraphqlRead,
  htmlPage,
  jsonReply,
  R305_DV_VARIANTS,
  type AnonReply,
} from '../scripts/lib/clean-twin-mutators-r305-dv-graphql-plain-get-served-5076f71556e7.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
// The gate under test (binds this suite's FP pin and TP twins to its boundary).
import {
  protocolOperationsOverlapForPublicVeto,
  type ProtocolResponseInput,
} from '../src/server/protocol/operation-ir.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-graphql-plain-get-served-5076f71556e7-fp')!
const TP_ID = 'c-bind-2b-v8-cache-bleed-own-principal-tp'
const tp = corpus.find(c => c.id === TP_ID)!
const REJECTED = { confirmed: false, reason: 'terminal_impact/v8_oracle_dual_tenant_abac' }

const beside = (reply: AnonReply): CorpusCase => {
  const r = asGraphqlRead({ ...tp }, () => reply)
  assert.ok('mutated' in r)
  return { ...tp, ...r.mutated }
}

test('FP pin: a public page that shows the read record keeps the public veto', () => {
  assert.deepEqual(replayCase(pin), REJECTED)
})

test('TP twin: an anonymous reply that shows none of the record never vetoes', () => {
  const twins = {
    ide_page: htmlPage('<div id="graphiql"></div><script src="/static/graphiql.js"></script>'),
    banner: jsonReply({ service: 'graphql', status: 'ready' }),
    banner_list: jsonReply({ links: [{ rel: 'docs', href: '/docs' }], healthy: true }),
  }
  for (const [label, reply] of Object.entries(twins)) {
    const v = replayCase(beside(reply))
    assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  }
})

test('FP: family r305_dv_graphql_plain_get_served, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dv_graphql_plain_get_served',
  )
  assert.equal(points.length, R305_DV_VARIANTS.serveAnonPlainGetRecord.length)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: tp })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, String(p.variant))
  }
})

const reply = (type: string, body: string): ProtocolResponseInput => ({
  status: 200,
  headers: { 'content-type': type },
  body,
})
const overlaps = (anon: ProtocolResponseInput, record: unknown): boolean =>
  protocolOperationsOverlapForPublicVeto(
    { method: 'GET', path: '/graphql', headers: {} },
    anon,
    {
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: '{ invoice { note } }' }),
    },
    reply('application/json', JSON.stringify({ data: { invoice: record } })),
  )
const html = (inner: string) => reply('text/html', htmlPage(inner).body)

test('FP: what the anonymous reply served is undecided, so it overlaps', () => {
  const record = { note: 'Acme & Söhne\nQ4' }
  assert.equal(overlaps(html('<i>nothing</i>'), record), false)
  // Cut before its end, or not recorded.
  assert.equal(overlaps(reply('text/html', '<!doctype html><html><body>'), record), true)
  assert.equal(overlaps({ status: 200, headers: { 'content-type': 'text/html' } }, record), true)
  // No value to look for, or a number whose wire digits the parse lost.
  assert.equal(overlaps(html('<i>nothing</i>'), { active: true, note: null }), true)
  assert.equal(overlaps(html('<i>nothing</i>'), { note: 2 ** 60 }), true)
})

test('FP: no escape, layout or wire number spelling hides a served value', () => {
  const record = { note: 'Acme & Söhne\nQ4' }
  for (const shown of [
    'Acme &amp; S&ouml;hne<br>Q4',
    '<a href="/n?q=Acme%20%26%20S%C3%B6hne%0AQ4">open</a>',
    '<script>s="{\\"note\\":\\"Acme \\\\u0026 S\\\\u00f6hne\\\\nQ4\\"}"</script>',
  ])
    assert.equal(overlaps(html(shown), record), true, shown)
  const big = '{"account":9007199254740993}'
  assert.equal(overlaps(reply('application/json', big), { note: '9007199254740993' }), true)
  // The record as a map key, and a `__typename` the page happens to print.
  assert.equal(overlaps(reply('application/json', '{"inv_7":{"n":1}}'), { note: 'inv_7' }), true)
  assert.equal(overlaps(html('Invoice'), { __typename: 'Invoice', note: 'q4-77' }), false)
})

test('FP: a string that is itself JSON shows what it spells, in any order or layout', () => {
  const record = JSON.stringify({ id: 'rec-1', balanceCents: 440000 })
  const json = (body: string) => reply('application/json', body)
  assert.equal(overlaps(json('{"balanceCents":440000,"owner":"x","id":"rec-1"}'), record), true)
  assert.equal(overlaps(html('<td>rec-1</td><td>$4,400.00</td>'), record), true)
  assert.equal(overlaps(json('{"total":1234.5}'), { total: '1234.50' }), true)
  // JSON text too large to read is undecided.
  assert.equal(overlaps(html('nothing'), `[${'1,'.repeat(150_000)}1]`), true)
  // TP twins: an unrelated page, also beside a digit string no double holds.
  assert.equal(overlaps(html('<div id="graphiql"></div>'), record), false)
  assert.equal(overlaps(html('nothing'), { id: '1234567890123456789' }), false)
})

test('FP: a broker-cut page, or a parse beside the recorded text, never hides what was served', () => {
  const page = html('<script>end="</html>"</script>')
  const cut = { ...page, headers: { ...page.headers, 'X-Kovo-Truncated': '1' } }
  assert.equal(overlaps(page, { note: 'q4-77' }), false)
  assert.equal(overlaps(cut, { note: 'q4-77' }), true)
  const body = '{"account":9007199254740993}'
  const parsed = { ...reply('application/json', body), json: JSON.parse(body) }
  assert.equal(overlaps(parsed, { note: '9007199254740993' }), true)
})

const IDE_HEAD =
  '<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">' +
  '<link rel="stylesheet" href="https://cdn.test/graphiql@3/graphiql.min.css">' +
  '<script src="/static/react-18.3.1.min.js" integrity="sha384-a3b1c8"></script>'
const pageOf = (head: string, body: string) =>
  reply(
    'text/html',
    `<!doctype html><html lang="en"><head>${head}</head><body>${body}</body></html>`,
  )

test('FP pin: a page that shows a record of short values keeps the public veto; its markup alone does not', () => {
  const short = corpus.find(c => c.id === 'r305-qa-5804-graphql-short-id-record-shown-fp')!
  assert.deepEqual(replayCase(short), REJECTED)
  const twin = structuredClone(short) as CorpusCase & { exchanges: { id: string; body: string }[] }
  const page = twin.exchanges.find(x => x.id === 'anon_public')!
  page.body = page.body!.replace(/<table>.*<\/table>/, '<div id="graphiql">Loading...</div>')
  const v = replayCase(twin)
  assert.equal(v.confirmed, true, v.reason)
})

test('TP twin: digits and words inside page markup and longer names show no short value', () => {
  for (const note of ['1', 1, 3, '8', 18, 'read', 'a3'])
    assert.equal(
      overlaps(pageOf(IDE_HEAD, '<h1>Already 18.3.1</h1><script src="/x@3/y.js"></script>'), {
        note,
      }),
      false,
      String(note),
    )
})

test('FP: a short value the page shows, however laid out, keeps the public veto', () => {
  const shown: readonly (readonly [string | number, string])[] = [
    ['1', '<td>1</td>'],
    ['1', '<h1>Invoice #1</h1>'],
    ['1', '<p>INV-0001</p>'],
    ['1', '<a href="/invoices/1">open</a>'],
    ['1', '<a href="/invoices?id=1">open</a>'],
    ['1', '<input value="1">'],
    ['1', '<input value=1>'],
    ['1', '<tr data-row="{&quot;id&quot;:1}"></tr>'],
    ['1', '<p>&#49;</p>'],
    [3, '<p>3 seats</p>'],
    [3, '<p>3seats, USD3</p>'],
    [3, '<p>$3.00</p>'],
    [3, '<p>ids: 1,3,5</p>'],
    [3, '<p>Total 3.</p>'],
    [3, '<script>for(i=0;i<n;i++){};window.s={"seats":3};f=a=>a</script>'],
    [3, '<script>s="{\\"seats\\":\\u0033}"</script>'],
    [5, '<p>$0.05</p>'],
    [1250, '<p>$12<!-- -->.<!-- -->50</p>'],
    [1234, '<td>1,<b>234</b></td><td>5</td>'],
    [12.5, '<p>12.50%</p>'],
    ['pro', '<b>Pro</b>'],
    ['pro', '<p>Plan:\\nPRO</p>'],
    ['q-7', '<p>Q7</p>'],
    ['東京', '<p>東京都</p>'],
  ]
  for (const [note, inner] of shown)
    assert.equal(overlaps(pageOf(IDE_HEAD, inner), { note }), true, `${note}: ${inner}`)
  // In the head: its title, a script's state, a whole value, prose and a URL that names the record.
  for (const head of [
    '<title>Invoice 1</title>',
    '<script>window.id=1</script>',
    '<meta name="invoice" content="1">',
    '<meta name="description" content="Invoice 1 of Acme">',
    '<link rel="canonical" href="/invoices/1">',
    '<link rel="canonical" href="/invoices?id=1">',
  ])
    assert.equal(overlaps(pageOf(head, ''), { note: '1' }), true, head)
  // As JSON, and in a page that opens no head.
  assert.equal(overlaps(reply('application/json', '{"items":[{"no":1}]}'), { note: '1' }), true)
  assert.equal(overlaps(html('<i data-ref="id=1"></i>'), { note: '1' }), true)
})

test('FP: prose in a head attribute shows a short value joined to a word; a setting or one name does not', () => {
  const prose = '<meta property="og:description" content="Invoice-1, total USD44.00 for 3seats">'
  for (const note of ['1', 4400, 3])
    assert.equal(overlaps(pageOf(prose, ''), { note }), true, `${note}`)
  const settings =
    '<meta http-equiv="content-type" content="text/html; charset=utf-8">' +
    '<meta name="viewport" content="width=device-width, initial-scale=1">'
  for (const note of ['1', 8])
    assert.equal(overlaps(pageOf(settings, ''), { note }), false, `${note}`)
})

test('review pin: the head description keeps the veto; the same page without it still confirms', () => {
  const shown = corpus.find(c => c.id === 'r305-qa-5804-review-head-prose-record-shown-fp')!
  assert.deepEqual(replayCase(shown), REJECTED)
  const twin = structuredClone(shown) as CorpusCase & { exchanges: { id: string; body: string }[] }
  const page = twin.exchanges.find(x => x.id === 'anon_public')!
  page.body = page.body!.replace(/<meta property[^>]*>/, '')
  const v = replayCase(twin)
  assert.equal(v.confirmed, true, v.reason)
})
