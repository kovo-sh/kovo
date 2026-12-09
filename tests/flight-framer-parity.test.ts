/**
 * L3 #2: ONE Flight row framer. `readFlightRows` (core/http/next-flight.ts) is the only framer; the trace-witness
 * leaf walker (`extractFlightAwareJsonLeaves` / `parseJsonOrFlight`) and the codec (`decodeNextFlightPayload`) must
 * agree with it on length-prefixed `T` rows carrying embedded newlines, `E` error rows, binary typed-array rows,
 * CRLF framing, id-less `:HL` hints, and the shared body ceiling (a 100K body is never partially walked).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  decodeNextFlightPayload,
  isFlightMediaType,
  readFlightRows,
} from '../src/server/core/http/next-flight.ts'
import {
  extractFlightAwareJsonLeaves,
  parseJsonOrFlight,
} from '../src/server/verify/compiler/trace-witness-modes.ts'
import { projectRscFlightProps } from '../src/server/verify/inline/rsc-flight-projection.ts'

const FLIGHT = Object.freeze({ 'Content-Type': 'text/x-component; charset=utf-8' })
const ENVELOPE = '0:{"a":"$@1","f":"","b":"dev"}\n'

/** A length-prefixed `T` text row (`<id>:T<hex utf-8 byte length>,<text>`). */
const tRow = (id: string, text: string): string =>
  `${id}:T${Buffer.byteLength(text, 'utf8').toString(16)},${text}`

const leafKeys = (raw: string, hdrs: Readonly<Record<string, string>> | null = FLIGHT): string[] =>
  [...extractFlightAwareJsonLeaves(raw, hdrs).leaves.keys()].sort()

test('framer: a T row with embedded newlines is one text row; a row-shaped line inside it is never a JSON row', () => {
  const text = 'line one\n9:{"shadow":"not-a-row"}\nline three'
  const body = `${ENVELOPE}1:{"id":"rec_1","note":"$2"}\n${tRow('2', text)}\n`
  const read = readFlightRows(body)
  assert.equal(read.truncated, false)
  assert.equal(read.unframed, 0)
  assert.deepEqual(
    read.rows.map(r => r.id),
    ['0', '1', '2'],
  )
  assert.equal(read.rows[2]!.text, text)
  // Codec and witness walker both see the T text as one value and never a `shadow` row.
  assert.deepEqual(decodeNextFlightPayload(body), { id: 'rec_1', note: text })
  assert.deepEqual(leafKeys(body), ['/id', '/note'])
  // The untyped sniff reads the same frames (the old line sniff rejected the T row's inner lines).
  assert.deepEqual(leafKeys(body, null), ['/id', '/note'])
})

test('framer: a multi-byte T row consumes exact UTF-8 bytes, then framing resumes', () => {
  const text = 'naïve — ünïcödé\nrow'
  const body = `${ENVELOPE}1:{"id":"rec_2","label":"$3"}\n${tRow('3', text)}4:{"extra":"tail"}\n`
  const read = readFlightRows(body)
  assert.deepEqual(
    read.rows.map(r => r.id),
    ['0', '1', '3', '4'],
  )
  assert.equal(read.rows[2]!.text, text)
  assert.deepEqual(leafKeys(body), ['/extra', '/id', '/label'])
})

test('framer: E rows, binary typed-array rows, CRLF, and :HL hints agree across framer, codec, and walker', () => {
  const crlf = `${ENVELOPE.replace('\n', '\r\n')}1:{"id":"rec_3"}\r\n`
  const crlfRead = readFlightRows(crlf)
  assert.deepEqual(
    crlfRead.rows.map(r => r.payload.endsWith('\r')),
    [false, false],
  )
  assert.deepEqual(decodeNextFlightPayload(crlf), { id: 'rec_3' })
  assert.deepEqual(leafKeys(crlf), ['/id'])

  const hinted = `:HL["/_next/static/css/app.css","style"]\n${ENVELOPE}1:{"id":"rec_4"}\n`
  const hintedRead = readFlightRows(hinted)
  assert.equal(hintedRead.unframed, 0, 'id-less hint rows are framed, not unframed')
  assert.deepEqual(
    hintedRead.rows.map(r => r.id),
    ['0', '1'],
  )
  assert.deepEqual(leafKeys(hinted, null), ['/id'])

  // `A` typed-array row: exactly 4 raw bytes, no newline terminator inside the chunk.
  const binary = `${ENVELOPE}2:A4,\u0001\n\u0002\u0003\n1:{"id":"rec_5"}\n`
  const binRead = readFlightRows(binary)
  assert.deepEqual(
    binRead.rows.map(r => [r.id, r.payload]),
    [
      ['0', '{"a":"$@1","f":"","b":"dev"}'],
      ['2', 'A'],
      ['1', '{"id":"rec_5"}'],
    ],
  )
  assert.deepEqual(decodeNextFlightPayload(binary), { id: 'rec_5' })
  assert.deepEqual(leafKeys(binary), ['/id'])

  const errored = `${ENVELOPE}1:E{"digest":"NEXT_HTTP_ERROR_FALLBACK;403"}\n`
  assert.equal(readFlightRows(errored).rows[1]!.payload.startsWith('E{'), true)
  assert.equal(decodeNextFlightPayload(errored), undefined, 'an error row never decodes as data')
  assert.equal(parseJsonOrFlight(errored, FLIGHT), undefined)
  assert.deepEqual(leafKeys(errored), [])
})

test('framer: a cut length-prefixed chunk and unframed text fail closed for every consumer', () => {
  const cut = `${ENVELOPE}1:{"id":"rec_6","note":"$2"}\n2:T40,too short`
  assert.equal(readFlightRows(cut).truncated, true)
  assert.equal(decodeNextFlightPayload(cut), undefined)
  assert.deepEqual(leafKeys(cut), [])

  const prose = '0:{"id":"rec_7"}\nnot a flight row\n'
  assert.equal(readFlightRows(prose).unframed, 1)
  assert.equal(
    parseJsonOrFlight(prose, null),
    undefined,
    'untyped prose with a row-shaped first line is not Flight',
  )
})

test('framer: one shared body ceiling - a 100K stream is truncated, never partially walked or projected', () => {
  const filler = Array.from(
    { length: 2_000 },
    (_, i) => `${(i + 2).toString(16)}:{"pad":"${'x'.repeat(40)}"}`,
  ).join('\n')
  const big = `${ENVELOPE}1:{"id":"rec_8"}\n${filler}\n`
  assert.ok(big.length > 100_000)
  const read = readFlightRows(big)
  assert.deepEqual([read.truncated, read.rows.length], [true, 0])
  assert.equal(decodeNextFlightPayload(big), undefined)
  assert.equal(parseJsonOrFlight(big, FLIGHT), undefined)
  assert.deepEqual(leafKeys(big), [], 'the walker never reads rows past the codec ceiling')
  assert.equal(projectRscFlightProps(FLIGHT, big), undefined)
})

test('framer: the shared media-type rule ignores parameters and case, and rejects look-alikes', () => {
  assert.equal(isFlightMediaType(FLIGHT), true)
  assert.equal(isFlightMediaType({ 'CONTENT-TYPE': 'Text/X-Component' }), true)
  assert.equal(isFlightMediaType({ 'content-type': 'text/x-component-v2' }), false)
  assert.equal(isFlightMediaType({ 'content-type': 'application/json' }), false)
  assert.equal(isFlightMediaType(null), false)
})
