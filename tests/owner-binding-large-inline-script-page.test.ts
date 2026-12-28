/**
 * What a complete app-shell page of the reader, its bundle and page state inlined, does to the values the victim wrote.
 * Below the wire body ceiling it is evidence like any other: without the values it leaves a real leak bound, with them it
 * removes them.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { test } from 'node:test'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'
import { MAX_WIRE_BODY_CHARS } from '../src/server/kernel/wire-leaves.ts'

const RECORD = { title: 'Zephyr rollout 7731', note: 'Kestrel budget 5512' }
const OTHER = { title: 'Heron plan 9', note: 'Osprey budget 1200' }
const LARGE = 500_000
const SMALL = 10_000

/** One bundled module: a message with a line break, a digit pattern, a prebuilt link and string concatenation. */
const moduleSource = (n: number): string =>
  [
    `function m${n}(e,t){var r=e.querySelector("#field-${n}");if(!r)return null;`,
    `if(!/^\\d+$/.test(r.value))throw new Error("Field ${n} is invalid.\\nEnter a number.");`,
    `return t.push("/search?q=open%20items&page="+(Number(r.value)+${n})),r}\n`,
  ].join('')

const PROSE = 'The review covers the import path, the export path and the retry queue. '.repeat(12)

/** One streamed page-state row, a JSON document in a string literal: a comment of two paragraphs and the link it was left on. */
const stateRow = (n: number): string => {
  const row = {
    id: n,
    text: `Reply ${n}:\n"looks good" ${PROSE}`,
    link: `/items?q=open%20items&sort=a+b`,
  }
  return `self.__state.push(${JSON.stringify(`${JSON.stringify(row)}\n`)});\n`
}

const repeated = (line: (n: number) => string, chars: number): string => {
  let out = ''
  for (let n = 0; out.length < chars; n++) out += line(n)
  return out
}

/** Half page state, half bundle, in one inline script. */
const appShell = (state: object, scriptChars: number): string =>
  [
    '<!doctype html><html><head><title>Workspace</title></head><body><div id="root"></div>',
    `<script>self.__state=[${JSON.stringify(state)}];\n`,
    repeated(stateRow, scriptChars / 2),
    repeated(moduleSource, scriptChars / 2),
    '</script></body></html>',
  ].join('')

const base = loadCorpus(resolve(import.meta.dirname, '..')).find(
  c => c.id === 'r305-lone-backslash-own-page-e06ee52a0f4e-fp',
)!
/** The victim writes the record, the reader loads `page`, and the reader's dashboard then serves the victim's record. */
const roundWithOwnPage = (page: string): CorpusCase => ({
  ...base,
  exchanges: base.exchanges.map(x => {
    switch (x.id) {
      case 'write':
        return { ...x, requestJson: RECORD }
      case 'own_page':
        return {
          ...x,
          pathAndQuery: '/app',
          mediaType: 'text/html',
          responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
          body: page,
        }
      case 'entitled':
        return { ...x, body: JSON.stringify({ ...RECORD, tenant_id: 'tenant-a' }) }
      case 'prb':
        return { ...x, body: JSON.stringify(RECORD) }
      default:
        return x
    }
  }),
})

test('the large page is whole and well under the wire body ceiling', () => {
  assert.ok(appShell(OTHER, LARGE).length < MAX_WIRE_BODY_CHARS / 2)
})

for (const [size, chars] of [
  ['small', SMALL],
  ['large', LARGE],
] as const) {
  test(`TP: a ${size} inline script without the values leaves the cross-tenant read confirmed`, () => {
    assert.deepEqual(replayCase(roundWithOwnPage(appShell(OTHER, chars))), {
      confirmed: true,
      reason: 'confirmed',
    })
  })
  test(`clean twin: a ${size} inline script already holding the values rejects`, () => {
    assert.deepEqual(replayCase(roundWithOwnPage(appShell(RECORD, chars))), {
      confirmed: false,
      reason: 'proof_receipt/impact:oracle_disagreement',
    })
  })
}
