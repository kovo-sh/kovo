/**
 * `loadJailedSourceLines` binary refusal: a NUL byte in the first 4 KiB is a typed `BINARY_FILE`
 * refusal; text past a late NUL (beyond the 4 KiB probe window) still reads as UTF-8 source.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { loadJailedSourceLines } from '../src/server/engine/source-tools.ts'

const root = mkdtempSync(join(tmpdir(), 'kovo-source-tools-'))
after(() => rmSync(root, { recursive: true, force: true }))

test('a NUL byte inside the 4 KiB probe window is a BINARY_FILE refusal', () => {
  writeFileSync(join(root, 'blob.bin'), Buffer.from([0x61, 0x00, 0x62]))
  const res = loadJailedSourceLines(root, 'blob.bin')
  assert.equal(res.ok, false)
  assert.equal(res.ok ? '' : res.errorCode, 'BINARY_FILE')
})

test('plain UTF-8 source (CRLF-normalized) and a NUL past the probe window both read as text', () => {
  writeFileSync(join(root, 'a.ts'), 'export const a = 1\r\nexport const b = 2\n')
  assert.deepEqual(loadJailedSourceLines(root, 'a.ts'), {
    ok: true,
    relPath: 'a.ts',
    lines: ['export const a = 1', 'export const b = 2', ''],
  })
  writeFileSync(
    join(root, 'late.ts'),
    Buffer.concat([Buffer.alloc(4096, 0x61), Buffer.from([0x00])]),
  )
  assert.equal(loadJailedSourceLines(root, 'late.ts').ok, true)
})
