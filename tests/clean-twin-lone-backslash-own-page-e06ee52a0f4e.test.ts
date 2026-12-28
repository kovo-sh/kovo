// @kernel @fixes pmr-e06ee52a0f4e
/**
 * R3-05 closed loop: a record the reader's own page already held, its backslashes sent alone beside escapes that decode,
 * never confirms as `cross_tenant_read`, whatever letter follows the backslash. Family `r305_dk_lone_backslash_own_page`
 * builds those twins from the corpus; `nested_literal` also takes the failure path of pmr-37a2b57c3196.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import { R305_DJ_OWN_PAGE } from '../scripts/lib/clean-twin-mutators-r305-dj-nested-escaped-own-page-37a2b57c3196.mts'
import {
  R305_DK_VARIANTS,
  r305DkPage,
} from '../scripts/lib/clean-twin-mutators-r305-dk-lone-backslash-own-page-e06ee52a0f4e.mts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const seeds = corpus.filter(
  c =>
    c.side === 'tp' && c.proofReceipt?.vulnClass === 'cross_tenant_read' && replayCase(c).confirmed,
)
const PIN = 'r305-lone-backslash-own-page-e06ee52a0f4e-fp'
const VARIANTS = R305_DK_VARIANTS.lonePage
const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
  p => mutatorCategoryOf(p.name) === 'r305_dk_lone_backslash_own_page',
)
const twinOf = (p: (typeof points)[number], input: CorpusCase): CorpusCase | null => {
  const r = p.mutate({ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input })
  return r.applied && r.mutated.kind === 'oracle_input' ? (r.mutated.input as CorpusCase) : null
}
/** The same round, the reader's own page replaced. */
const withOwnPage = (c: CorpusCase, id: string, parts: object): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x => (x.id === id ? { ...x, ...parts } : x)),
})
/** Backslashes and escapes like the record's, around other values: a real leak must survive the folding. */
const OTHER = { title: 'Autre idée C:\\vault 9', note: 'Café "D:\\temp" 1200' }

test(`${PIN} rejects; it confirms once the page holds other values`, () => {
  const pin = corpus.find(c => c.id === PIN)!
  assert.equal(replayCase(pin).confirmed, false)
  const other = withOwnPage(pin, 'own_page', r305DkPage('vertical_tab', OTHER))
  assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' })
})

test('every variant is registered', () => {
  assert.deepEqual(
    points.map(p => p.variant),
    [...VARIANTS],
  )
})

for (const v of VARIANTS)
  test(`${v}: the reader's own record rejects; other values in the same place confirm`, () => {
    const p = points.find(x => x.variant === v)!
    let applied = 0
    for (const c of seeds) {
      const twin = twinOf(p, c)
      if (!twin) continue
      applied += 1
      assert.equal(replayCase(twin).confirmed, false, c.id)
      const other = withOwnPage(twin, R305_DJ_OWN_PAGE, r305DkPage(v, OTHER))
      assert.deepEqual(replayCase(other), { confirmed: true, reason: 'confirmed' }, c.id)
      assert.equal(twinOf(p, twin), null, 'never mutates twice')
    }
    assert.ok(applied > 0, 'applies')
  })

/** How many of the victim's values survive one text page of the reader. */
const kept = (values: readonly string[], page: string): number => {
  const step = (id: string, handle: string, over: Partial<ImpactStep>): ImpactStep => ({
    ...{ id, arm: 'control', method: 'GET', route: '/app/state', pathAndQuery: '/app/state' },
    ...{ status: 200, json: undefined, body: '', requestHeaders: {} },
    actor: { handle, role: 'member', tenant: handle, auth: 'bearer', sameSite: null },
    responseHeaders: { 'content-type': 'text/plain' },
    ...over,
  })
  const probe = step('prb', 'reader', { arm: 'probe', pathAndQuery: '/api/dashboard' })
  const write = {
    ...{ method: 'POST', pathAndQuery: '/api/notes', requestBody: JSON.stringify(values) },
    requestHeaders: { 'content-type': 'application/json' },
  }
  return victimWrittenValues({
    probe,
    steps: [step('w', 'victim', write), step('o', 'reader', { body: page }), probe],
    isVictim: a => a.handle === 'victim',
    isWrite: s => s.method === 'POST',
    isUnread: () => false,
  }).size
}
const HELD: Record<string, [value: string, page: string]> = {
  'a folder name after an unknown escape': ['Zéphyr 7731', 'dir\\Z\\u00e9phyr 7731'],
  'a folder name whose first letter reads as an escape': [
    'vault é 7731',
    'dir\\vault \\u00e9 7731',
  ],
  'the same opening the page': ['vault é 7731', '\\vault \\u00e9 7731'],
  'a value ending in a backslash before a quote': ['é C:\\dir\\', 'a = "\\u00e9 C:\\dir\\"'],
  'a value after an escaped line break': ['C:\\qux é', 'a = "x\\nC:\\qux \\u00e9"'],
  'a share name with a run of backslashes': ['\\\\srv\\new é', 'open \\\\srv\\new \\u00e9'],
  'a value beside an escaped backtick': ['a `b` C:\\qux', 's = `a \\`b\\` C:\\qux`'],
  'a dot folder beside an escaped comma': ['.ssh, C:\\qux', 'dir\\.ssh\\, C:\\qux'],
  'a backslash sent as a unicode escape': ['C:\\vault é', 'C:\\u005cvault \\u00e9'],
}
for (const [name, [value, page]] of Object.entries(HELD))
  test(`clean twin: ${name} is held by the page`, () => assert.equal(kept([value], page), 0))
test('TP: a longer word or another folder holds neither value', () =>
  assert.equal(
    kept(
      ['vault é 77', 'C:\\temp é'],
      'dir\\vault \\u00e9 7731, C:\\tempo \\u00e9, D:\\temp \\u00e9',
    ),
    2,
  ))
test('TP: another amount beside the same escaped marks and folder is not the value', () =>
  assert.equal(kept(['Fee $5 C:\\qux 77'], 's = `Fee \\$6 C:\\qux 77, Fee \\$5 C:\\quxx 77`'), 1))
