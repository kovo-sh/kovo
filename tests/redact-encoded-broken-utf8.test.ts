/**
 * The app under test may send escaped bytes that are no whole UTF-8 character. They hide nothing of the text after them:
 * a value that stands there is still found.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { withoutLayers } from '../src/server/core/redact/redact-encoded.ts'
import {
  decodeUrlValue,
  encodeAroundPlaceholders,
} from '../src/server/core/redact/redact-export.ts'
import {
  redactExportText,
  redactForExport,
  type RedactionPolicy,
  redactPii,
  redactSignedUrlQueryParams,
} from '../src/server/redact.ts'

const SECRET = 'q/Value 8823 of the writer'
const secrets = [{ value: SECRET, placeholder: '[persona:writer:secret]' }]

const escaped = (bytes: readonly number[]): string =>
  bytes.map(byte => `%${byte.toString(16).toUpperCase().padStart(2, '0')}`).join('')
const encoded = (text: string, layers: number): string =>
  layers === 0 ? text : encoded(encodeURIComponent(text), layers - 1)

/** Every row of four bytes out of one of each kind: ASCII, continuations, leads of 2, 3 and 4 bytes, and never valid. */
const KINDS = [0x41, 0x80, 0x9f, 0xa9, 0xc3, 0xe2, 0xed, 0xf0, 0xf4, 0xff]
const rows = KINDS.flatMap(a =>
  KINDS.flatMap(b => KINDS.flatMap(c => KINDS.map(d => [a, b, c, d]))),
)

test('a broken sequence takes no character away from the text after it', () => {
  // How many U+FFFD stand for a broken sequence does not matter, all else does.
  const readable = (text: string): string => text.replaceAll('�', '')
  for (const row of rows) {
    const text = `${escaped(row)}xyz`
    assert.equal(readable(withoutLayers(text)), readable(decodeUrlValue(text)), text)
  }
})

test('a value right after a broken sequence is hidden', () => {
  const broken = [
    [0xf0, 0x9f, 0x98, 0xc3],
    [0xf0, 0x9f, 0x98, 0xff],
    [0xf0, 0x9f, 0xc3, 0xa9],
    [0xe2, 0x82, 0xc3],
    [0xc3, 0xc3],
  ]
  for (const bytes of broken) {
    const before = escaped(bytes)
    assert.equal(
      redactExportText(`${before}al%40mail.example`, { zdr: true, secrets: [] }),
      `${before}[pii:email]`,
    )
    for (const layers of [1, 3, 5])
      assert.equal(
        redactExportText(`${before}${encoded(SECRET, layers)}`, { zdr: false, secrets }),
        `${before}[persona:writer:secret]`,
      )
  }
})

/** What the export did when it took one pass for each layer. */
function redactLayerByLayer(text: string, policy: RedactionPolicy): string {
  const plain = policy.zdr
    ? redactSignedUrlQueryParams(redactPii(text, { secrets: policy.secrets }))
    : redactForExport(text, policy.secrets)
  return plain.replace(/[\w.~+%-]+/g, run => {
    const inner = run.includes('%') ? decodeUrlValue(run.replaceAll('+', '%2B')) : run
    if (inner === run) return run
    const shown = redactLayerByLayer(inner, policy)
    return shown === inner ? run : encodeAroundPlaceholders(shown)
  })
}

test('random bytes, cut at every place, in one to four layers: what the old way hid is hidden', () => {
  let seed = 11
  const below = (limit: number): number => {
    seed = (seed * 48_271) % 2_147_483_647
    return seed % limit
  }
  const character = (): number[] => {
    const [first, size] = [
      [0x21, 0x5e],
      [0xa0, 0x700],
      [0x800, 0xc000],
      [0x10000, 0x100000],
    ][below(4)]! as [number, number]
    return [...Buffer.from(String.fromCodePoint(first + below(size)))]
  }
  const noise = (): number[] => Array.from({ length: 1 + below(4) }, () => 0x80 + below(0x80))
  const EMAIL = 'al@mail.example'
  const seen = { broken: 0, whole: 0, hiddenBefore: 0 }
  for (let round = 0; round < 400; round += 1) {
    const bytes = round % 2 === 0 ? character() : noise()
    for (let cut = 1; cut <= bytes.length; cut += 1) {
      const row = [...bytes.slice(0, cut), ...(below(2) === 0 ? [] : character())]
      const isWhole = !Buffer.from(row).toString('utf8').includes('\uFFFD')
      seen[isWhole ? 'whole' : 'broken'] += 1
      for (const layers of [1, 2, 3, 4])
        for (const value of [SECRET, EMAIL]) {
          const policy = { zdr: value === EMAIL, secrets }
          // The bytes stand in the layer of the value, or in the outermost one.
          for (const text of [
            encoded(escaped(row) + encodeURIComponent(value), layers - 1),
            escaped(row) + encoded(value, layers),
          ]) {
            const isShown = (shown: string): boolean => withoutLayers(shown).includes(value)
            if (isShown(redactLayerByLayer(text, policy))) continue
            seen.hiddenBefore += 1
            const now = redactExportText(text, policy)
            assert.ok(!isShown(now), text)
            assert.match(now, /\[(?:persona:writer:secret|pii:email)\]$/, text)
          }
        }
    }
  }
  assert.ok(Math.min(seen.broken, seen.whole) > 200, JSON.stringify(seen))
  assert.ok(seen.hiddenBefore > 10_000, JSON.stringify(seen))
})
