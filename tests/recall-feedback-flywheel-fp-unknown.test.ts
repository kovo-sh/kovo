/**
 * QA ca421986d guard: the flywheel reports `zero_fp` only on positive decoy evidence. A cassette bundle with no
 * decoys (or decoys that replay `open`) leaves the FP status unknown: `FP_UNKNOWN`, exit 4, no scoreboard, and the
 * cursor never advances past the new verify result.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(REPO_ROOT, 'scripts', 'recall-feedback-flywheel.mts')

test('a bundle with no decoys is FP_UNKNOWN, not zero_fp: nothing written, cursor kept', async t => {
  const cache = mkdtempSync(join(tmpdir(), 'flywheel-fp-unknown-'))
  t.after(() => rmSync(cache, { recursive: true, force: true }))
  mkdirSync(join(cache, 'verify-results'))
  writeFileSync(join(cache, 'verify-results', 'r1.json'), JSON.stringify({ id: 'r1', fp: 0 }))
  const cassettes = join(cache, 'empty.jsonl')
  writeFileSync(cassettes, '')
  const registry = join(cache, 'registry')
  mkdirSync(registry)

  const r = await spawnAsync(
    t,
    process.execPath,
    [CLI, '--once', '--cache-dir', cache, '--cassettes', cassettes, '--registry', registry],
    { cwd: REPO_ROOT, signal: t.signal },
  )
  assert.equal(r.status, 4, r.stderr)
  assert.match(r.stderr, /^FP_UNKNOWN recall-feedback-flywheel: no_decoys /m)
  assert.equal(r.stdout, '')
  assert.ok(!existsSync(join(cache, 'flywheel-scoreboard.json')), 'no scoreboard on unknown FP')
  assert.ok(!existsSync(join(cache, 'flywheel-cursor.json')), 'cursor never advances on unknown FP')
})
