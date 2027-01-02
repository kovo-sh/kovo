// @kernel
/**
 * Every kind of answer before the probe that shows a record proves it older than an anonymous PRG create, so its delete
 * explains no dropped row. On a server-rendered list no answer does: a link names no row (an accepted sound limit).
 * Same app as `prg-older-record-shown-elsewhere.test.ts`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { prgRounds } from './helpers/prg-html-round.ts'

const { html: base, json: jsonRound } = prgRounds()
type Exchange = CorpusCase['exchanges'][number]

/** The server-rendered round (record 41 is created, shown and deleted), with one more owner exchange before the probe. */
const confirms = (extra: Partial<Exchange>): boolean => {
  const read = base.exchanges.find(x => x.id === 'before')!
  const exchanges = base.exchanges.flatMap(x =>
    x.id === 'ctl' ? [x, { ...read, id: 'before_extra', ...extra }] : [x],
  )
  return replayCase({ ...base, exchanges }).confirmed
}
const json = (value: unknown): Partial<Exchange> => ({
  ...{ pathAndQuery: '/api/contacts', mediaType: 'application/json' },
  ...{ responseHeaders: { 'content-type': 'application/json' }, body: JSON.stringify(value) },
})
const page = (body: string): Partial<Exchange> => ({ pathAndQuery: '/app/dashboard', body })
const redirect = (location: string): Partial<Exchange> => ({
  ...{ pathAndQuery: '/app/latest', status: 302, body: '' },
  responseHeaders: { location, 'content-type': 'text/html' },
})

test('FP: an answer before the probe shows record 41', () => {
  for (const [label, extra] of Object.entries({
    'a page elsewhere': page('<a href="contacts/41">Grace</a>'),
    'unbalanced markup': page('<ul><li><a href="/app/contacts/41/edit">Grace</a>'),
    'a link base': page('<base href="/app/contacts/"><a href="41">Grace</a>'),
    'a form': page('<form action="/app/contacts/41/archive"></form>'),
    'a JSON record': json({ items: [{ id: 41, name: 'Grace' }] }),
    'a JSON link': json({ url: '/app/contacts/41' }),
    'a JSON fragment': json({ html: '<a href="/app/contacts/41">Grace</a>' }),
    'a redirect': redirect('/app/contacts/41'),
    'a page below it': { pathAndQuery: '/app/contacts/41/edit', body: '<h1>Edit</h1>' },
  }))
    assert.equal(confirms(extra), false, label)
})

test('sound limit: a page names no row, whatever the earlier answers show; a JSON list confirms', () => {
  assert.equal(replayCase(jsonRound).confirmed, true, 'TP twin')
  for (const [label, extra] of Object.entries({
    'not found': { pathAndQuery: '/app/contacts/41', status: 404, body: '<h1>Not found</h1>' },
    'a longer id': page('<a href="/app/contacts/410">Lin</a>'),
    'another collection': page('<a href="/app/invoices/41">Invoice</a>'),
    'a plain number': page('<p>41 contacts</p><input value="41">'),
    'another JSON record': json({ items: [{ id: 40, count: 41 }] }),
    'another redirect': redirect('/app/contacts/39'),
  }))
    assert.equal(confirms(extra), false, label)
})
