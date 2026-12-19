/**
 * appendCodexAttempt rewrites the exit-42 handoff through dispatch-worker's `writeHandoff` (temp file + rename), the
 * one handoff write path: the record is replaced as a new file (a concurrent reader sees the old or the new record,
 * never a torn one), and no temp file is left behind.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  linkSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { appendCodexAttempt } from '../scripts/lib/kovo-dispatch-escalation.mts'
import { HANDOFF_SCHEMA_VERSION } from '../scripts/lib/dispatch-outcome.mts'

test('a recorded Codex rung replaces the handoff by rename, never rewriting it in place', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-handoff-atomic-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const path = join(dir, '.kovo-handoff.json')
  const stop = {
    schemaVersion: HANDOFF_SCHEMA_VERSION,
    stopKind: 'safety_stop',
    safetyStops: 1,
    modelMismatch: 0,
  }
  const before = `${JSON.stringify(stop, null, 2)}\n`
  writeFileSync(path, before)
  // A second link to the old inode: an in-place write would change it too; a rename leaves it untouched.
  const reader = join(dir, 'reader-view.json')
  linkSync(path, reader)
  const ino = statSync(path).ino
  const attempt = { model: 'sol', exit: 42, reason: 'safety_stop', ts: '2026-12-17T00:00:00.000Z' }
  assert.deepEqual(appendCodexAttempt(path, attempt), { recorded: true })
  assert.notEqual(statSync(path).ino, ino, 'the handoff is a new file (temp + rename)')
  assert.equal(readFileSync(reader, 'utf8'), before, 'the old record was never rewritten in place')
  assert.deepEqual(JSON.parse(readFileSync(path, 'utf8')), { ...stop, codexAttempts: [attempt] })
  assert.deepEqual(
    readdirSync(dir).sort(),
    ['.kovo-handoff.json', 'reader-view.json'],
    'no temp file left',
  )
})
