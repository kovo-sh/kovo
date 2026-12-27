// @kernel @fixes kernel-r305-qa-auth-bypass-g-6e0b5d127267-p0-fcc8cac738
/**
 * R3-05 closed loop: a public answer that nests escape layers (rendered HTML inside a JSON string) still shows the value,
 * so a header-gated export of that public value never confirms `auth_bypass`. Family `r305_co_auth_bypass_composed_escape`
 * builds that clean twin, one variant per nesting.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'
import {
  mutatorCategoryOf,
  PARAMETERIZED_MUTATOR_VARIANTS,
} from '../scripts/lib/clean-twin-mutator.mts'
import {
  PUBLIC_PAGE_ID,
  R305_CO_VARIANTS,
} from '../scripts/lib/clean-twin-mutators-r305-co-auth-bypass-composed-escape-7660bb0f9957.mts'
import { PROOF_RECEIPT_ORACLE } from '../scripts/lib/clean-twin-mutators-r305-r-mailbox-label.mts'
import { proofReceiptEntries } from '../scripts/lib/corpus-entry-builder.mts'
import { loadCorpus, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { verifyAuthBypassReceipt } from '../src/server/kernel/receipts/auth-bypass-receipt.ts'
import { control, judge, ownerRead, probe, seed, UNPROVEN } from './helpers/auth-bypass-round.ts'
import {
  judgeRecordedAuthBypass,
  type AuthBypassPinCase,
} from './helpers/parity-auth-bypass-pin.ts'

const ORIGIN = 'https://app-a.example.test'
const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const pin = corpus.find(
  c => c.id === 'r305-auth-bypass-composed-escape-public-page-7660bb0f9957-fp',
)!

const settle = (c: unknown): string => {
  const v = judgeRecordedAuthBypass(c as AuthBypassPinCase, ORIGIN)
  return v.confirmed ? 'confirmed' : v.rejectedBy
}
function receipt(c: CorpusCase): string {
  const entries = proofReceiptEntries(c)
  const { method, pathAndQuery } = c.exchanges.find(x => x.arm === 'probe')!
  const v = verifyAuthBypassReceipt(
    {
      ...{ vulnClass: 'auth_bypass', claimedDelta: 'x' },
      exchangeIds: entries.map(e => e.exchangeId),
      target: { origin: entries[0]!.origin!, method, pathAndQuery },
    },
    entries,
    of => new Map(of.map(e => [e, entries.indexOf(e) + 1])),
  )
  return v.confirmed ? 'confirmed' : String(v.evidence?.rejectedBy)
}
/** The case with its public page showing another account in the same spelling. */
const otherAccount = (c: CorpusCase, pageId: string): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(x =>
    x.id === pageId ? { ...x, body: x.body!.replaceAll('7f3a91c2', '55d0e8b4') } : x,
  ),
})

test('FP pin: a public JSON answer carries the exported title as rendered HTML', () => {
  assert.equal(settle(pin), UNPROVEN)
  assert.equal(receipt(pin), UNPROVEN)
})

test('TP twin: the same page about another account confirms', () => {
  assert.equal(settle(otherAccount(pin, 'public_feed')), 'confirmed')
  assert.equal(receipt(otherAccount(pin, 'public_feed')), 'confirmed')
})

test('FP pin and TP twin: a public answer carries the exported title only inside a form-encoded share link', () => {
  const link = corpus.find(c => c.id === 'r305-auth-bypass-public-share-link-1a0b97286008-fp')!
  assert.equal(settle(link), UNPROVEN)
  assert.equal(receipt(link), UNPROVEN)
  assert.equal(settle(otherAccount(link, 'public_feed')), 'confirmed')
  assert.equal(receipt(otherAccount(link, 'public_feed')), 'confirmed')
})

test('FP: family r305_co_auth_bypass_composed_escape, every mutant of a confirming round rejects', () => {
  const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
    p => mutatorCategoryOf(p.name) === 'r305_co_auth_bypass_composed_escape',
  )
  assert.equal(points.length, R305_CO_VARIANTS.showValueUnderNestedEscapes.length)
  const isolated = new Set<string>()
  for (const c of corpus.filter(x => x.side === 'tp'))
    for (const p of points) {
      const r = p.mutate({ kind: 'oracle_input', oracle: PROOF_RECEIPT_ORACLE, input: c })
      if (!r.applied || settle(c) !== 'confirmed') continue
      assert.ok(r.mutated.kind === 'oracle_input')
      const mutant = r.mutated.input as CorpusCase
      const label = `${c.id} ${String(p.variant)}`
      assert.notEqual(settle(mutant), 'confirmed', label)
      assert.notEqual(receipt(mutant), 'confirmed', label)
      // Only the account on the page differs, so reading it through its layers is what rejects.
      if (settle(otherAccount(mutant, PUBLIC_PAGE_ID)) === 'confirmed') isolated.add(label)
    }
  for (const v of R305_CO_VARIANTS.showValueUnderNestedEscapes)
    assert.ok(isolated.has(`auth-bypass-wire-content-owner-seeded-read-tp ${v}`), v)
})

/** The verdict on an owner's `value` beside an anonymous page served as `responseBody`. */
const beside = (value: string, responseBody: string): string => {
  const json = { responseBody: JSON.stringify({ title: value }) }
  return judge([
    seed({ requestBody: JSON.stringify({ title: value }) }),
    ownerRead(json),
    { exchangeId: 'open', pathAndQuery: '/fixture-a/about', responseBody },
    control(),
    probe(json),
  ])
}

test('FP: a value that itself holds an escape is found before a further layer rewrites it', () => {
  const value = String.raw`C:\new &amp; "old" acct-7f3a91c2`
  const inJson = JSON.stringify({ t: value })
  const inHtml = inJson.replaceAll('&', '&amp;').replaceAll('"', '&quot;')
  for (const page of [inJson, inHtml, JSON.stringify({ t: inHtml })])
    assert.equal(beside(value, page), UNPROVEN, page)
})

test('a page nested past the depth ceiling may show anything; one inside it that shows no value confirms', () => {
  const nested = (layers: number): string => `<p>&${'amp;'.repeat(layers)} other</p>`
  assert.equal(beside('ledger-7f3a91c2', nested(16)), 'confirmed')
  assert.equal(beside('ledger-7f3a91c2', nested(17)), UNPROVEN)
  // Linear in the page: undoing one layer at a time to the end would take a quarter of a million passes.
  assert.equal(beside('ledger-7f3a91c2', nested(250_000)), UNPROVEN)
  assert.equal(beside('ledger-7f3a91c2', `\\${'u005c'.repeat(200_000)}`), UNPROVEN)
})
