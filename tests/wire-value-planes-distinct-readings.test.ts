/**
 * The distinct value plane (`distinctValuePlanes`) lists each value once, but never loses one: on every page it carries
 * exactly the values `exchangeValuePlanes` carries. A JSON leaf is listed without its character-reference readings, so
 * an equal raw text node or attribute after it must still be decoded (pmr-46a14b751e95); so is a decoded reading of an
 * earlier HTML leaf (kernel-r305-fix-causal-authz-f2f5c18cfee9-p0-b8a6a7531c). Synthetic names only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  distinctValuePlanes,
  exchangeValuePlanes,
  type WireSidePlanes,
} from '../src/server/kernel/causal/wire-value-planes.ts'
import { sealFactCustodyView } from '../src/server/kernel/evidence-view/custody-view.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import {
  ACTOR,
  assertConfirmed,
  PK,
  reasonOf,
  settle,
  wire,
  type Raw,
} from './helpers/dj-dbop-bracket.ts'

interface PriorPagePin {
  readonly exchanges: readonly { readonly id: string; readonly body: string }[]
  readonly dbRowReadPriorPagePin: {
    readonly page: string
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  }
}
const readPin = (id: string): PriorPagePin =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
const sharedPageOf = (pin: PriorPagePin): string =>
  pin.exchanges.find(e => e.id === pin.dbRowReadPriorPagePin.page)!.body
const leafPin = readPin('r305-wire-planes-json-leaf-escaped-key-46a14b751e95-fp')
const fieldNamePin = readPin('r305-wire-planes-json-key-escaped-field-name-review-fp')
const decodedReadingPin = readPin('r305-wire-planes-decoded-reading-escaped-key-1a32e7926662-fp')
const sharedPage = sharedPageOf(leafPin)

const page = (body: string): Raw => ({
  ...wire(ACTOR, 'GET', '/shared', 200),
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
})
const escaped = (v: string): string => v.replaceAll('-', '&#45;').replaceAll('a', '&#x61;')
/** A JSON data island whose one leaf is `leaf`, its ampersands as JSON unicode escapes (script-safe serialization). */
const island = (leaf: string): string =>
  `<script type="application/json">${JSON.stringify({ ref: leaf }).replaceAll('&', '\\u0026')}</script>`
/** The same island with `name` as its one object key. */
const keyIsland = (name: string): string =>
  `<script type="application/json">${JSON.stringify({ [name]: true }).replaceAll('&', '\\u0026')}</script>`

describe('a prior actor page that names the judged row vetoes the DB row read', () => {
  test('rejecting pin: the escaped key after an equal JSON leaf', () => {
    const { expected } = leafPin.dbRowReadPriorPagePin
    const r = settle({ prior: [page(sharedPage)] })
    assert.equal(r.confirmed, expected.confirmed)
    assert.equal(reasonOf(r), expected.reason)
  })

  test('rejecting pin: the escaped form field name after an equal JSON object key', () => {
    const { expected } = fieldNamePin.dbRowReadPriorPagePin
    const r = settle({ prior: [page(sharedPageOf(fieldNamePin))] })
    assert.equal(r.confirmed, expected.confirmed)
    assert.equal(reasonOf(r), expected.reason)
  })

  test('rejecting pin: the escaped key after an equal decoded reading of an earlier leaf', () => {
    const { expected } = decodedReadingPin.dbRowReadPriorPagePin
    const r = settle({ prior: [page(sharedPageOf(decodedReadingPin))] })
    assert.equal(r.confirmed, expected.confirmed)
    assert.equal(reasonOf(r), expected.reason)
  })

  test('noisy TP: the same page shapes naming an unrelated key still confirm', () => {
    const other = escaped('6e0b9d2c-5f3a-4d1e-8c7b-4a9f2e6d1c5b')
    assert.ok(sharedPage.includes(escaped(PK)))
    assertConfirmed({ prior: [page(`${island(other)}<p>${other}</p><a href="/r/${other}">x</a>`)] })
    assertConfirmed({ prior: [page(`${keyIsland(other)}<input name="${other}">`)] })
    const twice = other.replaceAll('&', '&amp;')
    const thrice = twice.replaceAll('&', '&amp;')
    assertConfirmed({ prior: [page(`<p>${thrice}</p><a title="${twice}">open</a>`)] })
  })
})

describe('the distinct plane carries exactly the values of the full plane', () => {
  const key = escaped(PK)
  const twice = key.replaceAll('&', '&amp;')
  const thrice = twice.replaceAll('&', '&amp;')
  const PARTS: Readonly<Record<string, string>> = {
    island: island(key),
    islandTwice: island(twice),
    keyIsland: keyIsland(key),
    text: `<p>${key}</p>`,
    textTwice: `<p>${twice}</p>`,
    textThrice: `<p>${thrice}</p>`,
    attribute: `<a href="${key}">open</a>`,
    fieldName: `<input name="${key}" value="${twice}">`,
    comment: `<!--${key}-->`,
    script: `<script>${key}</script>`,
    jsonText: `<p>{"ref":"x-1"}</p>`,
    jsonIsland: `<script type="application/json">{"ref":"x-1"}</script>`,
  }
  const carried = (side: WireSidePlanes): readonly string[] =>
    [...new Set(side.values.map(v => JSON.stringify([v.plane, v.role, v.value])))].sort()

  test('for every ordered pair of value-bearing constructs', () => {
    for (const [a, first] of Object.entries(PARTS))
      for (const [b, second] of Object.entries(PARTS)) {
        const raw = page(`${first}${second}`)
        const stamps = { exchangeId: 'page', seq: 1, sentOrder: 1, doneOrder: 2 }
        const { exchanges } = buildEvidenceFactGraph({
          exchanges: [{ origin: 'https://app.example.test', ...raw, ...stamps }],
        })
        const [fact] = exchanges
        const view = sealFactCustodyView(exchanges)
        assert.ok(fact && view, `${a} then ${b}`)
        const full = exchangeValuePlanes(view, fact).response
        const distinct = distinctValuePlanes(view, fact).response
        assert.equal(distinct.kind, full.kind)
        assert.deepEqual(carried(distinct), carried(full), `${a} then ${b}`)
      }
  })
})
