import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { TIMINGS_SEED_REL } from '../scripts/lib/fast-test-timings-refresh.mts'

// The seed's one writer is its measured refresh (fast-test-timings-refresh.mts): no branch or merge batch re-syncs it,
// so a just-added test is unseeded (scheduled at the runtime estimate) and a just-deleted one may still be listed (never
// looked up). Coverage only steers scheduling (run-fast-tests.sh warns when it drops), never pass/fail.
const FAST_TEST_FILE_RE = /^tests\/.+\.test\.(ts|mts|mjs|js)$/
const SCRIPT = resolve('scripts/lib/fast-test-timings-refresh.mts')
const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))

function seedFiles(): Record<string, unknown> {
  const raw: unknown = JSON.parse(readFileSync(resolve(TIMINGS_SEED_REL), 'utf8'))
  assert.ok(raw && typeof raw === 'object', 'seed is a JSON object')
  const seed = raw as { version?: unknown; files?: unknown }
  assert.equal(seed.version, 1)
  assert.ok(seed.files && typeof seed.files === 'object', 'seed has a files map')
  return seed.files as Record<string, unknown>
}

test('timing seed schema: code-unit sorted keys, 100ms-granular weights', () => {
  const files = seedFiles()
  const keys = Object.keys(files)
  assert.ok(keys.length > 0)
  assert.deepEqual(
    keys,
    [...keys].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)),
  )
  for (const [file, ms] of Object.entries(files)) {
    assert.ok(FAST_TEST_FILE_RE.test(file), `${file} is a test file path`)
    assert.ok(
      typeof ms === 'number' && Number.isInteger(ms) && ms >= 100 && ms % 100 === 0,
      `${file}: ${String(ms)}`,
    )
  }
})

function runCli(args: string[], cwd: string) {
  return spawnSync(process.execPath, [SCRIPT, ...args], { cwd, encoding: 'utf8' })
}

test('refresh CLI --backfill adds only unseeded non-failed files, keeps weights, prunes deleted', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ftc-'))
  roots.push(root)
  mkdirSync(join(root, 'tests'))
  mkdirSync(join(root, 'scripts'))
  for (const f of ['a', 'b', 'c', 'z']) writeFileSync(join(root, 'tests', `${f}.test.ts`), '')
  const seedPath = join(root, TIMINGS_SEED_REL)
  writeFileSync(
    seedPath,
    JSON.stringify({ version: 1, files: { 'tests/gone.test.ts': 500, 'tests/z.test.ts': 700 } }),
  )
  // A scoped run with one failure: not a passing gate log, but its non-failed samples are usable.
  const log = join(root, 'run.log')
  writeFileSync(
    log,
    'Fast-test summary (3.0s): 3/4 files passed, 1 failed (5/6 cases passed)\n' +
      `GATE_FILE_MS ${JSON.stringify({
        'tests/b.test.ts': 1234,
        'tests/a.test.ts': 40,
        'tests/c.test.ts': 900,
        'tests/z.test.ts': 9000,
      })}\n` +
      '  FAIL tests/c.test.ts (1 unlisted / 2 cases, 900ms) — exit 1\n',
  )
  const r = runCli(['--backfill', '--log', log, '--repo', root], root)
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stdout, /2 measured, 1 kept, 1 pruned/)
  const text = readFileSync(seedPath, 'utf8')
  assert.deepEqual(JSON.parse(text), {
    version: 1,
    files: { 'tests/a.test.ts': 100, 'tests/b.test.ts': 1200, 'tests/z.test.ts': 700 },
  })
  assert.ok(text.endsWith('}\n'))
  // Idempotent: a second backfill from the same log is a no-op on the bytes.
  assert.equal(runCli(['--backfill', '--log', log, '--repo', root], root).status, 0)
  assert.equal(readFileSync(seedPath, 'utf8'), text)
})

test('refresh CLI --backfill fails closed without logs or usable samples', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ftc-'))
  roots.push(root)
  mkdirSync(join(root, 'scripts'))
  const noLog = runCli(['--backfill', '--repo', root], root)
  assert.equal(noLog.status, 1)
  assert.match(noLog.stderr, /--backfill requires one or more --log/)
  const empty = join(root, 'empty.log')
  writeFileSync(empty, 'no timings here\n')
  const r = runCli(['--backfill', '--log', empty, '--repo', root], root)
  assert.equal(r.status, 1)
  assert.match(r.stderr, /no GATE_FILE_MS data/)
  assert.equal(existsSync(join(root, TIMINGS_SEED_REL)), false)
})
