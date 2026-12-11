/**
 * Per-pin FP signature directory (`tests/parity/pin-signatures/<case-id>.json`): one file per pinned
 * rejecting corpus case, so disjoint kernel review lanes add/update pins without contending on one shared file.
 * The verdict/signature replay itself lives in tests/kernel-parity-pin.test.ts; this guard pins the layout.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'

const PARITY_DIR = join(resolve(dirname(fileURLToPath(import.meta.url)), '..'), 'tests', 'parity')
const PIN_DIR = join(PARITY_DIR, 'pin-signatures')
const CORPUS_DIR = join(PARITY_DIR, 'corpus')

interface CorpusCase {
  id: string
  side: string
  expected: { confirmed: boolean }
  paths: { composite?: boolean; proofReceipt?: boolean }
  proofReceipt?: unknown
}

const jsonFiles = (dir: string): string[] =>
  readdirSync(dir)
    .filter(f => f.endsWith('.json'))
    .sort()
const readJson = (path: string): unknown => JSON.parse(readFileSync(path, 'utf8'))

test('pin-signatures: the legacy monolithic signature map is gone', () => {
  assert.equal(existsSync(join(PARITY_DIR, 'kernel-parity-pin-fp-signatures.json')), false)
  assert.deepEqual(
    readdirSync(PIN_DIR).filter(f => !f.endsWith('.json')),
    [],
    'only <case-id>.json files belong here',
  )
})

test('pin-signatures: every file is a canonical { id, signature } pin named after its case id', () => {
  const files = jsonFiles(PIN_DIR)
  assert.ok(files.length >= 1278, `FP signature pins shrank to ${files.length}`)
  for (const f of files) {
    const text = readFileSync(join(PIN_DIR, f), 'utf8')
    const pin = JSON.parse(text) as { id?: unknown; signature?: unknown }
    assert.deepEqual(
      Object.keys(pin),
      ['id', 'signature'],
      `${f}: pin must hold exactly { id, signature }`,
    )
    assert.equal(`${String(pin.id)}.json`, f, `${f}: id must equal the file name`)
    assert.ok(
      typeof pin.signature === 'string' && /^[^/\s]+\/\S+$/.test(pin.signature),
      `${f}: malformed signature`,
    )
    assert.equal(
      text,
      `${JSON.stringify({ id: pin.id, signature: pin.signature }, null, 2)}\n`,
      `${f}: non-canonical bytes`,
    )
  }
})

test('pin-signatures: pins resolve to rejecting FP corpus cases, and every receipt-path FP case is pinned', () => {
  const corpus = new Map<string, CorpusCase>()
  for (const f of jsonFiles(CORPUS_DIR)) {
    const c = readJson(join(CORPUS_DIR, f)) as CorpusCase
    corpus.set(c.id, c)
  }
  const pinned = new Set(jsonFiles(PIN_DIR).map(f => f.slice(0, -'.json'.length)))
  for (const id of pinned) {
    const c = corpus.get(id)
    assert.ok(c, `pin ${id} has no tests/parity/corpus case (delete the stale pin)`)
    assert.ok(
      c.side === 'fp' && c.expected.confirmed === false,
      `pin ${id} is not a rejecting FP corpus case`,
    )
  }
  const unpinned = [...corpus.values()]
    .filter(c => c.side === 'fp' && (c.paths.composite || (c.paths.proofReceipt && c.proofReceipt)))
    .filter(c => !pinned.has(c.id))
    .map(c => c.id)
  assert.deepEqual(unpinned, [], 'rejecting FP cases without tests/parity/pin-signatures/<id>.json')
})
