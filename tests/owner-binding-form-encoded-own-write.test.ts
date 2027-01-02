/**
 * Clean twin: the reader wrote the same record itself, and its dashboard serves its own record back. The reader's write
 * proves the values are shared, whatever encoding carried it. Sent as JSON it already vetoes; as a form it must too.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { victimWrittenValues } from '../src/server/proof-kernel/owner-binding.ts'

type Exchange = CorpusCase['exchanges'][number]
const pin = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..')).find(
  c => c.id === 'r305-peer-control-unread-body-shared-value-43911dc22f-fp',
)!
const at = (id: string): Exchange => pin.exchanges.find(e => e.id === id)!
const PATH = '/api/dashboard'
const RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const JSON_TYPE = { 'content-type': 'application/json' }
const FORM_TYPE = { 'content-type': 'application/x-www-form-urlencoded' }

const victimWrite: Exchange = {
  ...at('entitled'),
  id: 'write',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  requestJson: RECORD,
  requestHeaders: JSON_TYPE,
  body: '{"ok":true}',
}
const readerWrite = (over: Partial<Exchange>): Exchange => ({
  ...at('peer'),
  id: 'own_write',
  method: 'POST',
  pathAndQuery: '/api/notes',
  status: 201,
  body: '{"ok":true}',
  ...over,
})
const confirmed = (setup: readonly Exchange[]): boolean =>
  replayCase({
    ...pin,
    proofReceipt: { ...pin.proofReceipt, targetPathAndQuery: PATH },
    exchanges: [
      ...setup,
      {
        ...at('entitled'),
        pathAndQuery: PATH,
        body: JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' }),
      },
      { ...at('denied'), pathAndQuery: PATH },
      { ...at('prb'), pathAndQuery: PATH, body: JSON.stringify(RECORD) },
    ],
  }).confirmed

test('control: a reader write of other values leaves the real leak confirmed', () => {
  assert.equal(
    confirmed([
      victimWrite,
      readerWrite({ requestJson: { title: 'Other plan' }, requestHeaders: JSON_TYPE }),
    ]),
    true,
  )
})
test('clean twin: the reader wrote the record as JSON', () => {
  assert.equal(
    confirmed([victimWrite, readerWrite({ requestJson: RECORD, requestHeaders: JSON_TYPE })]),
    false,
  )
})
const stepOf = (id: string, handle: string, over: Partial<ImpactStep>): ImpactStep => ({
  id,
  arm: 'control',
  method: 'POST',
  route: '/api/notes',
  pathAndQuery: '/api/notes',
  status: 201,
  actor: { handle, role: 'member', tenant: handle, auth: 'bearer', sameSite: null },
  json: { ok: true },
  body: '{"ok":true}',
  requestHeaders: {},
  responseHeaders: JSON_TYPE,
  ...over,
})
const written = (own: Partial<ImpactStep>): number => {
  const probe = stepOf('prb', 'reader', {
    arm: 'probe',
    method: 'GET',
    status: 200,
    pathAndQuery: PATH,
    route: PATH,
    json: RECORD,
    body: JSON.stringify(RECORD),
  })
  return victimWrittenValues({
    probe,
    steps: [
      stepOf('w', 'victim', { requestBody: JSON.stringify(RECORD), requestHeaders: JSON_TYPE }),
      stepOf('own', 'reader', own),
      probe,
    ],
    isVictim: a => a.handle === 'victim',
    isWrite: s => s.method === 'POST',
    isUnread: () => false,
  }).size
}
test('control: values the reader never sent stay victim-written', () => {
  assert.equal(written({ requestBody: 'title=Other+plan', requestHeaders: FORM_TYPE }), 2)
})
for (const [name, text] of Object.entries({
  plain: `title=${RECORD.title}&note=${RECORD.note}`,
  'plus encoded': new URLSearchParams(RECORD).toString(),
  'percent encoded': Object.entries(RECORD)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('&'),
}))
  test(`clean twin: the reader wrote the record as a form (${name})`, () => {
    assert.equal(written({ requestBody: text, requestHeaders: FORM_TYPE }), 0)
  })
for (const [name, query] of Object.entries({
  'plus encoded': new URLSearchParams(RECORD).toString(),
  'percent encoded': Object.entries(RECORD)
    .map(([k, v]) => `${k}=${encodeURIComponent(v)}`)
    .join('&'),
}))
  test(`clean twin: the reader wrote the record in a query string (${name})`, () => {
    assert.equal(
      confirmed([victimWrite, readerWrite({ pathAndQuery: `/api/notes?${query}` })]),
      false,
    )
  })
test('control: other values in a query string leave the real leak confirmed', () => {
  assert.equal(
    confirmed([victimWrite, readerWrite({ pathAndQuery: '/api/notes?title=Other+plan' })]),
    true,
  )
})

/** Each carrier, filled with the record (its values are shared) or with other values (it was read whole and hides none). */
type Note = typeof RECORD
const OTHER: Note = { title: 'Other plan 9', note: 'Heron budget 1200' }
const typed = (type: string, requestBody: string): Partial<ImpactStep> => ({
  requestBody,
  requestHeaders: { 'content-type': type },
})
const served = (type: string, body: string): Partial<ImpactStep> => ({
  method: 'GET',
  status: 200,
  json: undefined,
  body,
  responseHeaders: { 'content-type': type },
})
const part = (head: string, body: string): string =>
  `--b1\r\nContent-Disposition: form-data; ${head}\r\n\r\n${body}\r\n`
const typedPart = (head: string, type: string, body: string): string =>
  part(`${head}\r\nContent-Type: ${type}`, body)
const MULTIPART = 'multipart/form-data; boundary=b1'
const entities = (v: string): string => v.replaceAll(' ', '&#32;')
const escaped = (v: string): string => v.replaceAll(' ', '\\u0020')
const query = (q: string): Partial<ImpactStep> => ({
  pathAndQuery: `/api/notes?${q}`,
  requestHeaders: {},
})
const formOf = (n: Note): string => new URLSearchParams(n).toString()

const CARRIERS: Record<string, (n: Note) => Partial<ImpactStep>> = {
  'form, repeated key': n =>
    typed(
      FORM_TYPE['content-type'],
      `title=x&title=${encodeURIComponent(n.title)}&note=${encodeURIComponent(n.note)}`,
    ),
  'form, semicolon separated': n => typed(FORM_TYPE['content-type'], formOf(n).replace('&', ';')),
  'form, JSON field': n =>
    typed(
      FORM_TYPE['content-type'],
      new URLSearchParams({ payload: JSON.stringify(n) }).toString(),
    ),
  'form, declared length': n => ({
    requestBody: formOf(n),
    requestHeaders: { ...FORM_TYPE, 'content-length': String(formOf(n).length) },
  }),
  'form, bracketed keys': n =>
    typed(
      FORM_TYPE['content-type'],
      `[0][title]=${encodeURIComponent(n.title)}&[0][note]=${encodeURIComponent(n.note)}`,
    ),
  'form, no declared type': n => ({ requestBody: formOf(n), requestHeaders: {} }),
  'query, repeated key': n =>
    query(`title=x&title=${encodeURIComponent(n.title)}&note=${encodeURIComponent(n.note)}`),
  'query, JSON input': n => query(`input=${encodeURIComponent(JSON.stringify(n))}`),
  'path segments': n => ({
    pathAndQuery: `/api/notes/${encodeURIComponent(n.title)}/${encodeURIComponent(n.note)}`,
  }),
  'matrix parameters': n => ({
    pathAndQuery: `/api/notes;title=${encodeURIComponent(n.title)};note=${encodeURIComponent(n.note)}`,
  }),
  fragment: n => ({
    pathAndQuery: `/api/notes/${encodeURIComponent(n.title)}#${encodeURIComponent(n.note)}`,
  }),
  'JSON, escaped spaces': n => typed('application/json', escaped(JSON.stringify(n))),
  'multipart text parts': n =>
    typed(MULTIPART, `${part('name="title"', n.title)}${part('name="note"', n.note)}--b1--\r\n`),
  'multipart, one list field': n =>
    typed(MULTIPART, `${part('name="n"', `${n.title}; ${n.note}`)}--b1--\r\n`),
  'multipart, URL field': n =>
    typed(
      MULTIPART,
      `${part('name="n"', `https://n.example/?t=${n.title}&n=${n.note}`)}--b1--\r\n`,
    ),
  'multipart, encoded URL field': n =>
    typed(MULTIPART, `${part('name="n"', `https://n.example/?${formOf(n)}`)}--b1--\r\n`),
  'multipart, list in a file name': n =>
    typed(MULTIPART, `${part(`name="f"; filename="${n.title}; ${n.note}"`, 'x')}--b1--\r\n`),
  'form, one list field': n =>
    typed(FORM_TYPE['content-type'], `n=${encodeURIComponent(`${n.title}; ${n.note}`)}`),
  'query, encoded URL field': n =>
    query(`next=${encodeURIComponent(`https://n.example/?${formOf(n)}`)}`),
  'JSON, one list field': n =>
    typed('application/json', JSON.stringify({ entry: `${n.title}; ${n.note}` })),
  'JSON, encoded URL field': n =>
    typed('application/json', JSON.stringify({ next: `https://n.example/?${formOf(n)}` })),
  'JSON, escaped JSON field': n =>
    typed('application/json', JSON.stringify({ payload: escaped(JSON.stringify(n)) })),
  'JSON response, one list field': n => ({
    method: 'GET',
    status: 200,
    json: { text: `${n.title}; ${n.note}` },
    body: JSON.stringify({ text: `${n.title}; ${n.note}` }),
  }),
  'multipart JSON part, one list field': n =>
    typed(
      MULTIPART,
      `${typedPart('name="n"', 'application/json', JSON.stringify([`${n.title}; ${n.note}`]))}--b1--\r\n`,
    ),
  'NDJSON, one list field': n =>
    typed('application/x-ndjson', `${JSON.stringify({ entry: `${n.title}; ${n.note}` })}\n`),
  'path segment holding a list': n => ({
    pathAndQuery: `/api/notes/${encodeURIComponent(`${n.title}, ${n.note}`)}`,
  }),
  'plain text, encoded URL': n => typed('text/plain', `Saved https://n.example/?${formOf(n)}`),
  'HTML response, encoded link': n =>
    served('text/html', `<a href="/new?${formOf(n).replace('&', '&amp;')}">again</a>`),
  'JSON, values as keys': n =>
    typed('application/json', JSON.stringify({ [n.title]: 1, [n.note]: 2 })),
  'multipart JSON part': n =>
    typed(
      MULTIPART,
      `${typedPart('name="n"', 'application/json', escaped(JSON.stringify(n)))}--b1--\r\n`,
    ),
  'multipart untyped JSON part': n =>
    typed(MULTIPART, `${part('name="n"', escaped(JSON.stringify(n)))}--b1--\r\n`),
  'multipart file name and text file': n =>
    typed(
      MULTIPART,
      `${typedPart(`name="f"; filename="${n.title}"`, 'text/csv', `id,note\n1,${n.note}\n`)}--b1--\r\n`,
    ),
  'XML, entity encoded': n =>
    typed(
      'application/xml',
      `<n><title>${entities(n.title)}</title><note v="${entities(n.note)}">a &amp; b</note></n>`,
    ),
  'XML, inline markup': n =>
    typed(
      'text/xml',
      `<n><p><b>${n.title.split(' ')[0]}</b>${n.title.slice(n.title.indexOf(' '))}</p><p>${n.note}</p></n>`,
    ),
  'plain text request': n => typed('text/plain', `Saved: ${n.title}, ${n.note}.`),
  'NDJSON request': n => typed('application/x-ndjson', `${escaped(JSON.stringify(n))}\n`),
  'HTML response, entities': n =>
    served('text/html', `<p>${entities(n.title)}</p><p>${entities(n.note)}</p>`),
  'HTML response, inline markup': n =>
    served(
      'text/html',
      `<p><b>${n.title.split(' ')[0]}</b>${n.title.slice(n.title.indexOf(' '))}</p><p>${n.note}</p>`,
    ),
  'HTML response, form inputs': n =>
    served(
      'text/html; charset=utf-8',
      `<input value="${n.title}"><input value="${entities(n.note)}">`,
    ),
  'HTML response, JSON script': n =>
    served('text/html', `<script type="application/json">${escaped(JSON.stringify(n))}</script>`),
  'XML response': n =>
    served('application/xml', `<n><t>${entities(n.title)}</t><t>${entities(n.note)}</t></n>`),
  'event stream response': n =>
    served('text/event-stream', `data: ${escaped(JSON.stringify(n))}\n\n`),
  'text response': n => served('text/plain', `${n.title}\n${n.note}\n`),
  'JSON scalar responses': n => ({
    ...served('application/json', JSON.stringify(n.title)),
    json: n.title,
    pathAndQuery: `/n/${encodeURIComponent(n.note)}`,
  }),
}
for (const [name, carrier] of Object.entries(CARRIERS)) {
  test(`clean twin: the reader's own record (${name})`, () => {
    assert.equal(written(carrier(RECORD)), 0)
  })
  test(`TP: other values the reader carried leave the record victim-written (${name})`, () => {
    assert.equal(written(carrier(OTHER)), 2)
  })
}

/** Bodies that hold none of the record in the open, but could not be read whole: any value may have been there. */
const FORM = FORM_TYPE['content-type']
const DIGEST = `[binary sha256:${'a'.repeat(64)} bytes:512]`
const UNREAD: Record<string, Partial<ImpactStep>> = {
  'form, invalid UTF-8 escape': typed(FORM, 'title=%FF'),
  'form, cut escape': typed(FORM, 'title=Other%2'),
  'form, cut by its declared length': {
    requestBody: 'title=Other',
    requestHeaders: { ...FORM_TYPE, 'content-length': '64' },
  },
  'NDJSON, cut after a whole record': {
    requestBody: '{"a":1}\n',
    requestHeaders: { 'content-type': 'application/x-ndjson', 'content-length': '64' },
  },
  'form, malformed declared length': {
    requestBody: 'title=Other',
    requestHeaders: { ...FORM_TYPE, 'content-length': '1x' },
  },
  'form, broker cut mark': {
    requestBody: 'title=Other',
    requestHeaders: { ...FORM_TYPE, 'X-Kovo-Truncated': '' },
  },
  'form, content coding': {
    requestBody: 'title=Other',
    requestHeaders: { ...FORM_TYPE, 'content-encoding': 'gzip' },
  },
  'form, JSON field repeating a key': typed(
    FORM,
    `payload=${encodeURIComponent('{"a":"x","a":"y"}')}`,
  ),
  'query, invalid UTF-8 escape': query('title=%FF'),
  'query, second question mark': query('next=/a?title=Other'),
  'path, invalid UTF-8 escape': { pathAndQuery: '/api/%FF' },
  'JSON, cut': typed('application/json', '{"title":"Oth'),
  'JSON, cut under a form type': typed(FORM, '{"title":"Oth'),
  'JSON, repeated key': typed('application/json', '{"title":"a","title":"b"}'),
  'multipart, unclosed': typed(MULTIPART, part('name="title"', 'Other')),
  'multipart, digest-only file': typed(
    MULTIPART,
    `${typedPart('name="f"; filename="a.bin"', 'application/octet-stream', DIGEST)}--b1--\r\n`,
  ),
  'multipart, binary part': typed(
    MULTIPART,
    `${typedPart('name="f"; filename="a.png"', 'image/png', 'PNG')}--b1--\r\n`,
  ),
  'multipart, transfer-encoded part': typed(
    MULTIPART,
    `${part('name="t"\r\nContent-Transfer-Encoding: base64', 'T3RoZXI=')}--b1--\r\n`,
  ),
  'XML, DTD entity': typed('application/xml', '<!DOCTYPE n [<!ENTITY t "Other">]><n>&t;</n>'),
  'XML, DTD entity with no declared type': {
    requestBody: '<!DOCTYPE n [<!ENTITY t "Other">]><n>&t;</n>',
    requestHeaders: {},
  },
  'XML, malformed': typed('application/xml', '<n><title>Other</n>'),
  'digest-only body': typed('application/octet-stream', DIGEST),
  'unknown media type': typed('application/x-protobuf', 'abc'),
  'HTML response cut inside a tag': served('text/html', '<p>Other</p><input value="Oth'),
  'binary response': served('image/png', 'PNG'),
  'digest-only response': served('application/pdf', DIGEST),
  'blank response with a declared length': {
    ...served('text/plain', ''),
    responseHeaders: { 'content-length': '900' },
  },
}
for (const [name, own] of Object.entries(UNREAD))
  test(`fail closed: an unread reader exchange leaves no victim-written value (${name})`, () => {
    assert.equal(written(own), 0)
  })

/** Exchanges with no content to read, or prose that only looks like another grammar, never fail closed. */
const READABLE: Record<string, Partial<ImpactStep>> = {
  'HEAD with the resource length': {
    ...served('text/html', ''),
    method: 'HEAD',
    responseHeaders: { 'content-length': '900' },
  },
  '204': { status: 204, json: undefined, body: '', responseHeaders: {} },
  '304': { ...served('text/html', ''), status: 304, responseHeaders: { 'content-length': '900' } },
  'bracketed prose in a form field': typed(FORM, 'title=%5Bdraft%5D+plan'),
  'a page of very many text runs': served(
    'text/html',
    Array.from({ length: 40_000 }, (_, i) => `<p>a+${i}</p>`).join(''),
  ),
  'a value inside a longer word': served('text/html', `<p>x${RECORD.title}9</p>`),
  'a re-rendered JSON record beside its sent length': {
    requestJson: { title: 'Other' },
    requestHeaders: { ...JSON_TYPE, 'content-length': '20' },
  },
}
for (const [name, own] of Object.entries(READABLE))
  test(`TP: a whole reader exchange keeps the victim-written values (${name})`, () => {
    assert.equal(written(own), 2)
  })
