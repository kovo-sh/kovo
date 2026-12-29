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
