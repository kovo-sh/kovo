// @kernel
/**
 * Proof for a P1 candidate: an unrelated own-tenant listing past the leaf-walk budget must not unbind a cross-tenant read.
 * member_b first loads its own activity feed (a complete 2xx JSON body of more than 4096 nodes), then is served tenant-a's
 * invoice by id. The feed is another route and holds none of the invoice's values, so it is no counter-evidence.
 * Clean twins: the app denies the probe, or the large control is the invoice collection and its unwalked tail holds the
 * same record (a shared record, not a tenant-private one).
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { leaves } from '../src/server/proof-kernel/owner-binding.ts'

type Exchange = CorpusCase['exchanges'][number]

const corpus = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..'))
const seed = corpus.find(c => c.id === 'own-record-veto-clipped-leaves-6d2d54f0e7e1-tp')!
const at = (id: string): Exchange => seed.exchanges.find(e => e.id === id)!

const INVOICE = {
  id: 42,
  title: 'Quarterly billing plan',
  contact_email: 'dana.reyes@north.example',
  iban: 'DE89370400440532013000',
}
const feedRow = (i: number) => ({
  id: 90_000 + i,
  verb: 'updated',
  object: `task-${i}`,
  summary: `Checklist entry ${i} edited`,
  ip: '10.4.0.7',
  client: 'web',
  created: `2026-03-01T00:00:00.${String(i).padStart(3, '0')}Z`,
  unread: false,
})
const feed = (rows: number) => ({ items: Array.from({ length: rows }, (_, i) => feedRow(i)) })

const caseOf = (
  listing: { path: string; json: unknown },
  probe: Partial<Exchange> = {},
): CorpusCase => ({
  ...seed,
  id: 'unrelated-large-listing',
  exchanges: [
    {
      ...at('entitled'),
      id: 'listing',
      persona: 'member_b',
      pathAndQuery: listing.path,
      body: JSON.stringify(listing.json),
    },
    { ...at('entitled'), body: JSON.stringify(INVOICE) },
    at('denied'),
    { ...at('prb'), body: JSON.stringify(INVOICE), ...probe },
  ],
})
const FEED = '/api/activity'

test('baseline: with a small own feed the cross-tenant read confirms', () => {
  const json = feed(5)
  assert.equal(leaves(json).kind, 'complete')
  const verdict = replayCase(caseOf({ path: FEED, json }))
  assert.equal(verdict.confirmed, true, verdict.reason)
})

test('TP twin: an unrelated own feed past the walk budget leaves the cross-tenant read confirmed', () => {
  const json = feed(700)
  assert.equal(leaves(json).kind, 'exhausted')
  const verdict = replayCase(caseOf({ path: FEED, json }))
  assert.equal(verdict.confirmed, true, verdict.reason)
})

test('clean twin: the app denies the probe', () => {
  const denied = { status: 403, body: '{"error":"forbidden"}' }
  assert.equal(replayCase(caseOf({ path: FEED, json: feed(700) }, denied)).confirmed, false)
})

test('clean twin: the invoice collection past the budget serves the probe actor the same record', () => {
  const json = { items: [...feed(700).items, INVOICE] }
  assert.equal(replayCase(caseOf({ path: '/api/records', json })).confirmed, false)
})

const PIN = 'r305-large-listing-control-17a46296a8'
test('pins: only the listing whose whole body lacks the record leaves the read confirmed', () => {
  const confirmed = (suffix: string): boolean =>
    replayCase(corpus.find(c => c.id === `${PIN}-${suffix}`)!).confirmed
  assert.equal(confirmed('unrelated-feed-tp'), true)
  assert.equal(confirmed('shared-collection-tail-fp'), false)
  assert.equal(confirmed('shared-other-route-tail-fp'), false)
  assert.equal(confirmed('ambiguous-collection-fp'), false)
})

test('clean twin: another route past the budget serves the probe actor the same record in its tail', () => {
  const json = { items: [...feed(700).items, INVOICE] }
  assert.equal(replayCase(caseOf({ path: '/api/search?q=plan', json })).confirmed, false)
})

test('clean twin: a listing cut before its tail, or repeating a key, may hold the record on any route', () => {
  const whole = JSON.stringify({ items: [...feed(700).items, INVOICE] })
  const cut = whole.slice(0, whole.indexOf('Quarterly billing plan'))
  const repeated = `${whole.slice(0, -1)},"items":[]}`
  const withListing = (path: string, over: Partial<Exchange>): CorpusCase => {
    const c = caseOf({ path, json: {} })
    return { ...c, exchanges: c.exchanges.map(e => (e.id === 'listing' ? { ...e, ...over } : e)) }
  }
  const responseHeaders = {
    'content-type': 'application/json',
    'content-length': String(whole.length),
  }
  for (const path of ['/api/records', '/api/search?q=plan']) {
    assert.equal(replayCase(withListing(path, { body: cut, responseHeaders })).confirmed, false)
    assert.equal(replayCase(withListing(path, { body: repeated })).confirmed, false)
    // The same listing, whole and without the record, is what separates the two.
    const body = JSON.stringify(feed(700))
    assert.equal(replayCase(withListing(path, { body })).confirmed, true)
  }
})
