/**
 * Backend fast-gate slow-file ceiling: no fast-test file may creep past 25s of measured wall time without being split.
 *
 * `run-fast-tests.sh` kills a file at 55s; a file recorded at 30-50s on a quiet node trips that cap on a mere 1.2x CPU
 * squeeze. Keeping every file under 25s (under 20s is the split target) leaves a 2.2x+ margin. The weights read here
 * are the measured per-file medians in `scripts/fast-test-timings.json` (written only by
 * `fast-test-timings-refresh.mts` / the enqueue autofix), so a file that grows past the ceiling fails this guard on the
 * first refresh that records it: split it into `-part-<n>` siblings (quirk shards: `shard-partition.ts`).
 *
 * The UI tier (`tests/ui/`) runs real Chromium under its own longer per-file budgets and is out of scope.
 * `GRANDFATHERED_SLOW_FILES` is shrink-only: an entry must name a tracked file still above the ceiling (drop it the
 * moment the file is split), and new entries are not allowed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { resolve } from 'node:path'
import { test } from 'node:test'
import { readTimingsSeed, TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'

const SLOW_FILE_CEILING_MS = 25_000
const FAST_TEST_FILE_RE = /^tests\/.+\.test\.(ts|mts|mjs|js)$/
const UI_TIER_PREFIX = 'tests/ui/'

/** Shrink-only: tracked backend fast-test files allowed above the ceiling until split (file -> why it is not yet). */
const GRANDFATHERED_SLOW_FILES: Readonly<Record<string, string>> = Object.freeze({})

function trackedBackendFastTests(): Set<string> {
  const r = spawnSync('git', ['ls-files', '-z', '--', 'tests'], { encoding: 'utf8' })
  assert.equal(r.status, 0, `git ls-files failed: ${r.stderr}`)
  return new Set(
    r.stdout.split('\0').filter(f => FAST_TEST_FILE_RE.test(f) && !f.startsWith(UI_TIER_PREFIX)),
  )
}

test('no backend fast-test file is recorded above the 25s slow-file ceiling', () => {
  const tracked = trackedBackendFastTests()
  assert.ok(tracked.size > 0)
  const over = [...readTimingsSeed(resolve(TIMINGS_SEED_REL))]
    .filter(([file, ms]) => tracked.has(file) && ms > SLOW_FILE_CEILING_MS)
    .filter(([file]) => !Object.hasOwn(GRANDFATHERED_SLOW_FILES, file))
    .map(([file, ms]) => `${file} (${ms}ms)`)
  assert.deepEqual(
    over,
    [],
    `fast-test files above ${SLOW_FILE_CEILING_MS}ms: split each into balanced -part-<n> siblings ` +
      `(every case kept) so each runs well under 20s`,
  )
})

test('the grandfathered slow-file allowlist only shrinks (entries stay tracked and above the ceiling)', () => {
  const tracked = trackedBackendFastTests()
  const seed = readTimingsSeed(resolve(TIMINGS_SEED_REL))
  for (const [file, reason] of Object.entries(GRANDFATHERED_SLOW_FILES)) {
    assert.ok(reason.trim().length > 0, `${file}: a grandfathered entry needs a reason`)
    assert.ok(
      tracked.has(file),
      `${file}: grandfathered but no longer a tracked backend fast test; drop it`,
    )
    const ms = seed.get(file) ?? 0
    assert.ok(ms > SLOW_FILE_CEILING_MS, `${file}: now ${ms}ms, under the ceiling; drop the entry`)
  }
})
