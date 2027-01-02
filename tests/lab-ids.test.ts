/** The sealed ids of a lab: outside text is read or refused by name, and the value stays the text it was. */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { labForkIds, labRunIds, textOf } from '../src/server/core/ids/lab-ids.ts'
import { validateLabRunId } from '../src/server/runtime/lab/lab-proxy-relay.ts'

test('a well-formed id is read, and printed as it was spelled', () => {
  for (const text of [
    'run-1',
    'Run_a.b:c',
    '0f8fad5b-d9cb-469f-a165-70867728950e',
    'a'.repeat(128),
  ]) {
    const read = labRunIds.read(text)
    assert.ok(read.ok)
    assert.equal(textOf(read.value), text)
    assert.equal(JSON.stringify({ id: read.value }), JSON.stringify({ id: text }))
  }
  assert.equal(textOf(labForkIds.of('kovo_fork_aa11')), 'kovo_fork_aa11')
})

test('an empty or malformed id is refused by name', () => {
  for (const kind of [labRunIds, labForkIds])
    for (const raw of [
      '',
      ' ',
      '../target',
      '-a',
      'a b',
      'a\n',
      'a'.repeat(129),
      undefined,
      null,
      7,
    ]) {
      const read = kind.read(raw)
      assert.ok(!read.ok, String(raw))
      assert.equal(read.error.kind, 'malformed_lab_id')
      assert.throws(() => kind.of(raw), { message: read.error.message })
    }
  assert.throws(() => validateLabRunId(''), /^Error: Invalid lab run id "": must match/)
  assert.ok(!labForkIds.read('UPPER').ok, 'a fork id names a file of the proxy')
})

test('a new id carries its prefix and is never the same twice', () => {
  const [a, b] = [labForkIds.fresh('kovo-fork'), labForkIds.fresh('kovo-fork')]
  assert.match(textOf(a), /^kovo-fork-[0-9a-f]{16}$/)
  assert.notEqual(a, b)
})
