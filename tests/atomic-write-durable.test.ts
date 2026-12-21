/** atomic-write: whole-file and staged-directory publishes land complete, exclusive and with the exact mode. */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import {
  renameDurable,
  writeFileAtomic,
  writeFileDurable,
} from '../scripts/lib/atomic-write.mts'

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-atomic-write-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('writeFileAtomic replaces the file with the exact mode and leaves no temp file', t => {
  const dir = scratch(t)
  const file = join(dir, 'nested', 'state.json')
  writeFileAtomic(file, 'one\n')
  writeFileAtomic(file, 'two\n', 0o640)
  assert.equal(readFileSync(file, 'utf8'), 'two\n')
  assert.equal(statSync(file).mode & 0o777, 0o640)
  assert.deepEqual(readdirSync(join(dir, 'nested')), ['state.json'])
})

test('writeFileDurable is exclusive: it never overwrites an existing file', t => {
  const file = join(scratch(t), 'marker')
  writeFileDurable(file, '')
  assert.throws(() => writeFileDurable(file, 'x'), { code: 'EEXIST' })
  assert.equal(readFileSync(file, 'utf8'), '')
})

test('renameDurable publishes a staged directory whole, and refuses to replace a populated one', t => {
  const dir = scratch(t)
  const stage = join(dir, '.new')
  mkdirSync(stage)
  writeFileDurable(join(stage, 'holder.json'), '{}\n')
  renameDurable(stage, join(dir, 'k-1'))
  assert.deepEqual(readdirSync(join(dir, 'k-1')), ['holder.json'])
  const again = join(dir, '.again')
  mkdirSync(again)
  writeFileDurable(join(again, 'holder.json'), '{"other":1}\n')
  assert.throws(() => renameDurable(again, join(dir, 'k-1')), (err: NodeJS.ErrnoException) =>
    ['ENOTEMPTY', 'EEXIST'].includes(err.code ?? ''),
  )
  assert.equal(readFileSync(join(dir, 'k-1', 'holder.json'), 'utf8'), '{}\n')
})
