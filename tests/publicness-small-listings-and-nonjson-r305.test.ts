// @kernel
/**
 * What a small or a non-JSON control listing proves about a cross-tenant read (recall-17a46296a8, c60-04e25a825a).
 * member_b first loads a listing, then is served tenant-a's invoice by id. An unrelated listing (a small `206` page, a
 * feed with a repeated key inside one string, a page without the record) must leave the read confirmed. A listing that
 * shows the invoice in any format (HTML, CSV, a large JSON tail in another spelling), or one that cannot be read whole,
 * must reject it.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { controlReading } from '../src/server/kernel/support/served-body-reading.ts'
import type { ImpactStep } from '../src/server/kernel/ir/oracle-invariants-types.ts'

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
const small = Array.from({ length: 5 }, (_, i) => feedRow(i))
const large = Array.from({ length: 700 }, (_, i) => feedRow(i))
const tail = (row: unknown): string => JSON.stringify({ items: [...large, row] })

const FEED = '/api/activity'
const RECORDS = '/api/records'
const JSON_TYPE = { 'content-type': 'application/json' }

/** The read of `record` after member_b loaded `body` from `path`. */
const listed = (
  path: string,
  body: string,
  over: Partial<Exchange> = {},
  record: object = INVOICE,
): CorpusCase => ({
  ...seed,
  id: 'small-or-text-listing',
  exchanges: [
    { ...at('entitled'), id: 'listing', persona: 'member_b', pathAndQuery: path, body, ...over },
    { ...at('entitled'), body: JSON.stringify(record) },
    at('denied'),
    { ...at('prb'), body: JSON.stringify(record) },
  ],
})
const partial = (range: string): Partial<Exchange> => ({
  status: 206,
  responseHeaders: { ...JSON_TYPE, 'content-range': range },
})
const typed = (type: string): Partial<Exchange> => ({ responseHeaders: { 'content-type': type } })
const HTML = typed('text/html; charset=utf-8')
const CSV = typed('text/csv')
const page = (cells: readonly string[]): string =>
  `<!doctype html><html><body><table>${cells.map(c => `<tr><td>${c}</td></tr>`).join('')}</table></body></html>`
const escaped = (o: unknown): string =>
  JSON.stringify(o).replace(/[a-zA-Z]/g, c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)

const { title, contact_email: mail, iban } = INVOICE
const smallJson = JSON.stringify({ items: small })
const PRICED = { id: 42, contact_email: mail, amount: 1240.5 }
const QUOTED = { id: 42, contact_email: mail, title: 'The "north" plan' }

/** A small feed row whose one string is a document repeating a key around `inner`. */
const repeated = (inner: string): string =>
  JSON.stringify({ items: small, raw: `{"r":1,"x":${inner},"r":2}` })
const SCALED = { id: 42, contact_email: mail, amount: '1240.50' }
const LONG_ID = { id: 42, contact_email: mail, ref: '9007199254740993' }

const CONFIRMS: readonly (readonly [string, CorpusCase])[] = [
  ['a small 206 page of an unrelated feed', listed(FEED, smallJson, partial('items 0-4/40'))],
  ['a small 206 holding the whole feed', listed(FEED, smallJson, partial('items 0-4/5'))],
  ['a small 206 with an unknown total', listed(FEED, JSON.stringify(small), partial('0-4/*'))],
  [
    'a small feed with a repeated key inside a string',
    listed(FEED, JSON.stringify({ items: [...small, { id: 1, raw: '{"a":"x","a":"y"}' }] })),
  ],
  [
    'an HTML page without the record',
    listed('/records', page(['Other plan', 'x@y.example']), HTML),
  ],
  ['a CSV export without the record', listed('/records.csv', 'id,title\n7,Other plan\n', CSV)],
  [
    'an HTML page where the values only stand inside longer words',
    listed('/records', page([`x${iban}9`, `pre${mail}s`, `${title}s`]), HTML),
  ],
  [
    'a CSV export with another amount',
    listed('/records.csv', `id,mail,amount\n42,${mail},1240.05\n`, CSV, PRICED),
  ],
  // R3-05 review: what any page loads beside its data. None of these may leave every value shared.
  ['a logo image', listed('/logo.png', '\u0089PNG\r\n\u001a\n\0\0\0\rIHDR', typed('image/png'))],
  ['a web font', listed('/inter.woff2', 'wOF2\0\u0001\0\0', typed('font/woff2'))],
  [
    'a script bundle that names a MIME header',
    listed('/app.js', 'const h="Content-Transfer-Encoding";', typed('text/javascript')),
  ],
  [
    'a repeated-key string around an unrelated encoded document',
    listed(FEED, repeated(JSON.stringify(JSON.stringify({ id: 7, title: 'Other plan' })))),
  ],
  // R3-05 review: valid XML/Atom CDATA, HTML5 inline SVG CDATA, and plain text starting with `<` must not read as truncated HTML.
  [
    'a valid Atom feed with CDATA holding markup and an unclosed quote',
    listed(
      '/feed.xml',
      '<?xml version="1.0" encoding="UTF-8"?><feed xmlns="http://www.w3.org/2005/Atom"><entry><summary type="html"><![CDATA[<p>Status</p> note: a<b && s="ok]]></summary></entry></feed>',
      typed('application/atom+xml; charset=utf-8'),
    ),
  ],
  [
    'an HTML5 page with inline SVG CDATA holding markup and an unclosed quote',
    listed(
      '/dashboard',
      '<!doctype html><html><body><svg><![CDATA[<p>Status</p> note: a<b && s="ok]]></svg></body></html>',
      HTML,
    ),
  ],
  [
    'a plain-text note starting with < and an unclosed quote',
    listed(
      '/notes.txt',
      '<alice@other.example> wrote: if x<y and label="draft',
      typed('text/plain; charset=utf-8'),
    ),
  ],
]

const REJECTS: readonly (readonly [string, CorpusCase])[] = [
  ['a small JSON listing', listed(RECORDS, JSON.stringify({ items: [INVOICE] }))],
  [
    'a small 206 page that holds the record',
    listed(RECORDS, JSON.stringify({ items: [INVOICE] }), partial('items 0-0/40')),
  ],
  [
    'a small feed whose repeated-key string holds the record in a middle copy',
    listed(
      RECORDS,
      JSON.stringify({ raw: `{"r":1,"r":${JSON.stringify(INVOICE)},"r":2}`, items: small }),
    ),
  ],
  // R3-05 review: a repeated-key document is walked like any other, embedded documents and numerals included.
  [
    'a repeated-key string holding the record as an encoded document',
    listed(RECORDS, repeated(JSON.stringify(JSON.stringify(INVOICE)))),
  ],
  [
    'a repeated-key string inside a repeated-key string',
    listed(RECORDS, repeated(JSON.stringify(`{"r":1,"r":${JSON.stringify(INVOICE)},"r":2}`))),
  ],
  [
    'a repeated-key string with a fixed-scale number',
    listed(RECORDS, repeated(`{"m":"${mail}","a":1240.50}`), {}, SCALED),
  ],
  [
    'a repeated-key string with a fixed-scale decimal string',
    listed(RECORDS, repeated(`{"m":"${mail}","a":"1240.50"}`), {}, PRICED),
  ],
  [
    'a repeated-key string with a 64-bit number',
    listed(RECORDS, repeated(`{"m":"${mail}","ref":9007199254740993}`), {}, LONG_ID),
  ],
  [
    'a small map keyed by the record values',
    listed(RECORDS, JSON.stringify({ by: { [title]: 1, [mail]: 1, [iban]: 1 } })),
  ],
  ['an HTML page', listed('/records', page([title, mail, iban, '42']), HTML)],
  [
    'an HTML page with character references, inline markup and wrapped lines',
    listed(
      '/records',
      page(['<b>Quarterly</b>\n  billing plan', mail.replace('@', '&#64;'), iban, '42']),
      HTML,
    ),
  ],
  [
    'an HTML page with the record in a script string',
    listed(
      '/records',
      `<html><script>load(${JSON.stringify(escaped(INVOICE))})</script></html>`,
      HTML,
    ),
  ],
  [
    'a CSV export',
    listed('/records.csv', `id,title,mail,iban\n42,${title},${mail},${iban}\n`, CSV),
  ],
  [
    'a CSV export with doubled quotes',
    listed('/records.csv', `id,mail,title\n42,${mail},"The ""north"" plan"\n`, CSV, QUOTED),
  ],
  [
    'a CSV export with a fixed-scale amount',
    listed('/records.csv', `id,mail,amount\n42,${mail},1240.50\n`, CSV, PRICED),
  ],
  [
    'a small JSON listing behind a guard prefix',
    listed(RECORDS, `)]}',\n${JSON.stringify({ items: [INVOICE] })}`),
  ],
  ['a large JSON listing behind a guard prefix', listed(RECORDS, `)]}',\n${tail(INVOICE)}`)],
  [
    'a large tail in \\u escapes',
    listed(RECORDS, tail(0).replace(/0\]\}$/, `${escaped(INVOICE)}]}`)),
  ],
  [
    'a large tail in other case and padded',
    listed(
      RECORDS,
      tail({ t: ` ${title.toUpperCase()} `, m: mail.toUpperCase(), i: iban.toLowerCase(), id: 42 }),
    ),
  ],
  [
    'a large tail encoded twice in a string',
    listed(RECORDS, tail({ raw: JSON.stringify(JSON.stringify(INVOICE)) })),
  ],
  ['a large tail as an array of cells', listed('/api/export', tail([42, title, mail, iban]))],
  ['a large anonymous listing', listed(RECORDS, tail(INVOICE), { persona: null })],
]

const UNREAD: readonly (readonly [string, CorpusCase])[] = [
  [
    'an HTML page shorter than its declared length',
    listed('/records', page(['Other plan']), {
      responseHeaders: { 'content-type': 'text/html', 'content-length': '90000' },
    }),
  ],
  ['an HTML page cut inside a tag', listed('/records', '<html><body><a href="/rec', HTML)],
  ['a JSON listing cut before its end', listed(RECORDS, smallJson.slice(0, -20))],
  [
    'a byte range of a CSV export',
    listed('/records.csv', 'id,title\n7,Other plan\n', {
      status: 206,
      responseHeaders: { 'content-type': 'text/csv', 'content-range': 'bytes 0-22/900' },
    }),
  ],
  ['a large 206 page', listed(FEED, JSON.stringify({ items: large }), partial('items 0-699/700'))],
  // R3-05 review: a byte-range 206 (or missing/folded Content-Range) whose slice happens to parse as JSON proves nothing absent.
  [
    'a byte range of an NDJSON export whose first line parses as JSON',
    listed('/api/records.ndjson', '{"id":90001,"summary":"Checklist entry 1"}\n', {
      status: 206,
      responseHeaders: {
        'content-type': 'application/x-ndjson',
        'content-range': 'bytes 0-43/140',
      },
    }),
  ],
  [
    'a 206 response without a Content-Range header',
    listed(RECORDS, smallJson, {
      status: 206,
      responseHeaders: { ...JSON_TYPE },
    }),
  ],
  [
    'a 206 response with a folded duplicate Content-Range header',
    listed(RECORDS, smallJson, partial('items 0-4/40, bytes 0-43/140')),
  ],
]

for (const [name, c] of CONFIRMS)
  test(`TP: ${name} leaves the cross-tenant read confirmed`, () => {
    const verdict = replayCase(c)
    assert.equal(verdict.confirmed, true, verdict.reason)
  })
/** The same reads after an unrelated listing: the listing alone must be what rejects a clean twin. */
const unrelated = (c: CorpusCase): CorpusCase => ({
  ...c,
  exchanges: c.exchanges.map(e =>
    e.id === 'listing'
      ? { ...at('entitled'), id: 'listing', persona: 'member_b', body: smallJson }
      : e,
  ),
})
const rejects = (c: CorpusCase): void => {
  const twin = replayCase(unrelated(c))
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(replayCase(c).confirmed, false)
}
for (const [name, c] of REJECTS)
  test(`clean twin: ${name} already serves the probe actor the record`, () => rejects(c))
for (const [name, c] of UNREAD) test(`clean twin: ${name} proves no value absent`, () => rejects(c))

/** R3-05 review: member_b's page loads an image (NUL bytes) and a script naming a MIME header, then reads record 42. */
const pageAssets = (): CorpusCase => {
  const record = JSON.stringify({ id: 42, title, contact_email: mail })
  const asset = (id: string, path: string, type: string, body: string): Exchange => ({
    ...at('entitled'),
    id,
    persona: 'member_b',
    pathAndQuery: path,
    mediaType: type.split(';')[0]!,
    ...typed(type),
    body,
  })
  return {
    ...seed,
    id: 'page-assets-before-the-read',
    exchanges: [
      asset('logo', '/assets/logo.png', 'image/png', '\u0089PNG\r\n\u001a\n\0\0\0\rIHDR'),
      asset(
        'bundle',
        '/assets/app.js',
        'text/javascript; charset=utf-8',
        'const part=["Content-Transfer-Encoding: binary"];',
      ),
      { ...at('entitled'), body: record },
      at('denied'),
      { ...at('prb'), body: record },
    ],
  }
}
test('TP: an image and a script bundle loaded before the read leave it confirmed', () =>
  assert.deepEqual(replayCase(pageAssets()), { confirmed: true, reason: 'confirmed' }))

test('clean twin: a 206 control without a raw wire body stays unread even when json is null or pre-parsed', () => {
  const baseStep: ImpactStep = {
    id: 'partial-no-body',
    arm: 'control',
    method: 'GET',
    route: '/api/records',
    pathAndQuery: '/api/records',
    status: 206,
    actor: {
      handle: 'member_b',
      role: 'member',
      tenant: 'tenant-b',
      auth: 'bearer',
      sameSite: null,
    },
    responseHeaders: { 'content-type': 'application/json', 'content-range': 'items 0-0/40' },
  }
  assert.equal(controlReading({ ...baseStep, json: null }).kind, 'unread')
  assert.equal(controlReading({ ...baseStep, json: { items: [{ id: 90001 }] } }).kind, 'unread')
})

test('pins: the corpus cases of both failures keep their verdict', () => {
  const confirmed = (id: string): boolean => replayCase(corpus.find(c => c.id === id)!).confirmed
  assert.equal(confirmed('r305-small-listing-control-17a46296a8-partial-206-tp'), true)
  assert.equal(confirmed('r305-text-listing-control-04e25a825a-unrelated-html-tp'), true)
  assert.equal(confirmed('r305-text-listing-control-04e25a825a-html-fp'), false)
  assert.equal(confirmed('r305-text-listing-control-04e25a825a-csv-fp'), false)
  assert.equal(confirmed('r305-listing-control-repeated-key-nested-record-fp'), false)
  assert.equal(confirmed('r305-partial-206-byte-range-ndjson-fp'), false)
})
