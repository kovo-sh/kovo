// @kernel @fixes pmr-8de424c90ccf
/**
 * R3-05 closed loop: a head value of one word that tells about the page (`content="Export-1"`) shows a short value, so
 * the anonymous page keeps the public veto. Settings, charsets, hashes and file names in the head still show none.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DV_HEAD_SINGLE_TOKEN_VARIANTS } from '../scripts/lib/clean-twin-mutators-r305-dv-graphql-head-single-token-8de424c90ccf.mts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
// The gate under test (binds this suite's FP pin and TP twin to its boundary).
import { protocolOperationsOverlapForPublicVeto } from '../src/server/protocol/operation-ir.ts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(c => c.id === 'r305-graphql-head-single-token-8de424c90ccf-fp')!
const titlePin = corpus.find(c => c.id === 'r305-review-head-link-title-token-fp')!
const tp = corpus.find(c => c.id === 'r305-qa-5804-review-head-settings-only-tp')!
const REJECTED = { confirmed: false, reason: 'terminal_impact/v8_oracle_dual_tenant_abac' }

test('FP pin: a record shown only in one-word meta contents keeps the public veto', () => {
  assert.deepEqual(replayCase(pin), REJECTED)
})

test('FP pin: a record shown only in the one-word title of a head link keeps the public veto', () => {
  assert.deepEqual(replayCase(titlePin), REJECTED)
})

test('TP twin: the same page whose head holds only settings and file names still confirms', () => {
  const v = replayCase(tp)
  assert.equal(v.confirmed, true, v.reason)
})

test('FP: family r305_dv_graphql_head_single_token, every mutant of a confirming case rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_dv_graphql_head_single_token',
  )
  assert.equal(points.length, R305_DV_HEAD_SINGLE_TOKEN_VARIANTS.showRecordInHeadToken.length)
  for (const p of points) {
    const r = p.mutate({ kind: 'oracle_input', oracle: 'composite_receipt', input: tp })
    assert.ok(r.applied && r.mutated.kind === 'oracle_input', String(p.variant))
    assert.deepEqual(replayCase(r.mutated.input as CorpusCase), REJECTED, String(p.variant))
  }
})

const overlaps = (head: string, note: string | number): boolean =>
  protocolOperationsOverlapForPublicVeto(
    { method: 'GET', path: '/graphql', headers: {} },
    {
      status: 200,
      headers: { 'content-type': 'text/html' },
      body: `<!doctype html><html lang="en"><head>${head}</head><body></body></html>`,
    },
    {
      method: 'POST',
      path: '/graphql',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ query: '{ invoice { note } }' }),
    },
    {
      status: 200,
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ data: { invoice: { note } } }),
    },
  )

test('FP: one word of a meta content or of the canonical address shows the short value it ends or opens', () => {
  const shown: readonly (readonly [string | number, string])[] = [
    ['1', '<meta property="og:title" content="Export-1">'],
    ['1', "<META PROPERTY='og:title' CONTENT = 'Export_1'>"],
    ['1', '<meta content=Export-1 name=title>'],
    ['1', '<meta property="og:title" content="Export&#45;1">'],
    [4400, '<meta property="og:price" content="USD44.00">'],
    [44, '<meta property="og:price" content="44USD">'],
    ['1', '<meta property="og:title" content="Export-1,lang=en">'],
    ['1', '<meta property="og:url" content="https://app.test/view?ref=export-1">'],
    ['1', '<link rel="canonical" href="/exports/export-1">'],
    ['1', '<link href="/view?ref=export-1" rel="Canonical">'],
    ['1', '<link rel="alternate" type="application/json" title="Export-1" href="/feed">'],
  ]
  for (const [note, head] of shown) assert.equal(overlaps(head, note), true, `${note}: ${head}`)
})

test('TP twin: settings, a charset, a hash and the files a page loads show no short value', () => {
  const markup: readonly (readonly [string | number, string])[] = [
    ['8', '<meta charset="utf-8">'],
    ['8', '<meta http-equiv="content-type" content="text/html;charset=utf-8">'],
    ['1', '<meta name="viewport" content="width=device-width,initial-scale=1">'],
    ['1', '<meta name="viewport" content="initial-scale=1">'],
    ['a3', '<script src="/x.js" integrity="sha384-a3b1c8"></script>'],
    [3, '<link rel="stylesheet" href="/static/graphiql-3.min.css">'],
    [4, '<script type="module" src="/assets/index-4f3a.js"></script>'],
    [32, '<link rel="icon" sizes="32x32" href="/favicon-32x32.png">'],
  ]
  for (const [note, head] of markup) assert.equal(overlaps(head, note), false, `${note}: ${head}`)
})
