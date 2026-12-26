/**
 * The distinct value plane (`distinctValuePlanes`) lists each value once, but never loses one: on every page it carries
 * exactly the values `exchangeValuePlanes` carries. A JSON leaf is listed without its character-reference readings, so
 * an equal raw text node or attribute after it must still be decoded (pmr-46a14b751e95). Synthetic names only.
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

const PIN_URL = new URL(
  './parity/corpus/r305-wire-planes-json-leaf-escaped-key-46a14b751e95-fp.json',
  import.meta.url,
)
const pin = JSON.parse(readFileSync(PIN_URL, 'utf8')) as {
  readonly exchanges: readonly { readonly id: string; readonly body: string }[]
  readonly dbRowReadPriorPagePin: {
    readonly page: string
    readonly expected: { readonly confirmed: boolean; readonly reason: string }
  }
}
const sharedPage = pin.exchanges.find(e => e.id === pin.dbRowReadPriorPagePin.page)!.body

const page = (body: string): Raw => ({
  ...wire(ACTOR, 'GET', '/shared', 200),
  responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
  responseBody: body,
})
const escaped = (v: string): string => v.replaceAll('-', '&#45;').replaceAll('a', '&#x61;')
/** A JSON data island whose one leaf is `leaf`, its ampersands as JSON unicode escapes (script-safe serialization). */
const island = (leaf: string): string =>
  `<script type="application/json">${JSON.stringify({ ref: leaf }).replaceAll('&', '\\u0026')}</script>`

describe('a prior actor page that names the judged row vetoes the DB row read', () => {
  test('rejecting pin: the escaped key after an equal JSON leaf', () => {
    const { expected } = pin.dbRowReadPriorPagePin
    const r = settle({ prior: [page(sharedPage)] })
    assert.equal(r.confirmed, expected.confirmed)
    assert.equal(reasonOf(r), expected.reason)
  })

  test('noisy TP: the same page shape naming an unrelated key still confirms', () => {
    const other = escaped('6e0b9d2c-5f3a-4d1e-8c7b-4a9f2e6d1c5b')
    assert.ok(sharedPage.includes(escaped(PK)))
    assertConfirmed({ prior: [page(`${island(other)}<p>${other}</p><a href="/r/${other}">x</a>`)] })
  })
})

describe('the distinct plane carries exactly the values of the full plane', () => {
  const key = escaped(PK)
  const twice = key.replaceAll('&', '&amp;')
  const thrice = twice.replaceAll('&', '&amp;')
  const PARTS: Readonly<Record<string, string>> = {
    island: island(key),
    islandTwice: island(twice),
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
