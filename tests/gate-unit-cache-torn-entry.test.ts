/**
 * QA bug-hunt 6552abd0b (P1): a torn own entry (`<store>/<key>.json`) or kernel counterfactual entry
 * (`<store>/kernel-cf/<key>.json`) is a miss for that entry, never a throw out of `session.begin`.
 * Real traced unit roots over a synthetic checkout (`tests/helpers/gate-unit-tracer-fixture.ts`).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { entries, twin } from './helpers/gate-unit-tracer-fixture.ts'

const scratch = mkdtempSync(join(tmpdir(), 'gate-unit-torn-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const UNIT = `import { readFileSync } from 'node:fs'\nreadFileSync('fixture.json', 'utf8')\n`

test('torn own entry: the lookup misses (entry_unrecognized), the unit re-runs and re-records', () => {
  const t = twin(scratch, 'torn-own', UNIT, { 'fixture.json': '{"a":1}' })
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  const [entry] = entries(t)
  assert.ok(entry)
  // Negative control: the intact entry is a hit.
  assert.equal(t.run().would, 'hit')
  writeFileSync(join(t.cache, 'gate-unit-cache', entry), '{"v":')
  assert.deepEqual(t.run(), { would: 'miss', reason: 'entry_unrecognized' })
  // The re-run's PASS replaced the torn file.
  assert.equal(t.run().would, 'hit')
})

test('unreadable own entry (a directory at the entry path): a miss, never a throw', () => {
  const t = twin(scratch, 'dir-own', UNIT, { 'fixture.json': '{"a":1}' })
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  const [entry] = entries(t)
  assert.ok(entry)
  const path = join(t.cache, 'gate-unit-cache', entry)
  rmSync(path)
  mkdirSync(path)
  const s = t.session()
  const spec = { name: 'unit', argv: ['unit.mjs'], env: {}, tempRoots: [], inputs: [], runs: [] }
  assert.doesNotThrow(() => s.begin(spec))
})

test('torn kernel counterfactual entry: begin never throws and the own entry still decides', () => {
  const t = twin(scratch, 'torn-cf', UNIT, { 'fixture.json': '{"a":1}' })
  assert.deepEqual(t.run(), { would: 'miss', reason: 'no_entry' })
  const [entry] = entries(t)
  assert.ok(entry)
  mkdirSync(join(t.cache, 'gate-unit-cache', 'kernel-cf'), { recursive: true })
  writeFileSync(join(t.cache, 'gate-unit-cache', 'kernel-cf', entry), '{"v":')
  assert.equal(t.run().would, 'hit')
})
