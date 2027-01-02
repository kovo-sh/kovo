/**
 * A round that edits only tests/** never reuses an earlier verdict of the Opus seam gate: the R6 test-assertion dilution
 * rule makes that verdict depend on the changed tests. Covers both reuse paths (shard cache, delta re-review) and the
 * clean twins that must still hit the cache. Real CLI process; only the reviewer command is a stub.
 */
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'

const SCRIPT = resolve('scripts/opus-diff-review.mjs')
const TEST_FILE = 'tests/a.test.ts'
const PROD_FILE = 'scripts/a.mjs'
const STRICT = 'assert.ok(count >= 1)\n'
const DILUTED = 'assert.ok(count >= 0)\n'
const finding = (ruleId: string, file: string) => ({
  severity: 'P0',
  ruleId,
  file,
  line: 1,
  proof: 'stub finding',
})
const verdict = (findings: object[]) =>
  JSON.stringify({ verdict: findings.length ? 'BLOCK' : 'PASS', findings })

/**
 * Reviewer stub. A full review reads the tests in the tree; a delta review trusts that everything outside the inline
 * delta diff was clean, so it sees a dilution only when that diff shows it. `BAD` in the production file is its own P0.
 */
const STUB = `
cat >/dev/null
echo "$KOVO_REVIEW_SHARD" >> "$STUB_CALLS"
if grep -q '^DELTA RE-REVIEW' "$KOVO_REVIEW_PROMPT_FILE"; then
  grep -q '^+.*>= 0' "$KOVO_REVIEW_PROMPT_FILE" && diluted=1
else
  grep -rq '>= 0' tests && diluted=1
fi
if [ -n "$diluted" ]; then
  echo '${verdict([finding('R6', TEST_FILE)])}'
elif grep -q BAD ${PROD_FILE}; then
  echo '${verdict([finding('R1', PROD_FILE)])}'
else
  echo '${verdict([])}'
fi
`

/** Repo whose base holds the strict assertion, plus `commit` and `review` (base..HEAD through the real CLI). */
function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'odr-tests-only-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cwd = join(dir, 'repo')
  mkdirSync(cwd)
  const calls = join(dir, 'calls')
  const git = (...a: string[]) => {
    const r = spawnSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', ...a], {
      cwd,
      encoding: 'utf8',
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (files: Record<string, string>) => {
    for (const [file, text] of Object.entries(files)) {
      mkdirSync(dirname(join(cwd, file)), { recursive: true })
      writeFileSync(join(cwd, file), text)
    }
    git('add', '.')
    git('commit', '-qm', 'change')
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q')
  const base = commit({ [TEST_FILE]: STRICT })
  const review = () => {
    rmSync(calls, { force: true })
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--base', base, '--cwd', cwd, '--json', '--queue-file', join(dir, 'queue.json')],
      {
        cwd,
        encoding: 'utf8',
        env: {
          ...process.env,
          KOVO_OPUS_REVIEW_CMD: STUB,
          KOVO_OPUS_REVIEW_CACHE_DIR: join(dir, 'cache'),
          STUB_CALLS: calls,
        },
      },
    )
    assert.ok(r.stdout.trim(), r.stderr)
    const out = JSON.parse(r.stdout)
    return {
      code: r.status,
      verdict: out.verdict,
      cachedShards: out.cachedShards,
      deltaFrom: out.deltaFrom,
      blocking: (out.blocking ?? []).map((f: { ruleId: string; file: string }) => [
        f.ruleId,
        f.file,
      ]),
      calls: existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').sort() : [],
    }
  }
  return { commit, review }
}

test('shard cache: a tests-only weakening after a cached PASS is re-reviewed and BLOCKs', t => {
  const s = sandbox(t)
  s.commit({ [PROD_FILE]: 'export const a = 1\n' })
  assert.equal(s.review().verdict, 'PASS')

  s.commit({ [TEST_FILE]: DILUTED })
  const weakened = s.review()
  assert.deepEqual(weakened.calls, ['1/1'])
  assert.equal(weakened.cachedShards, 0)
  assert.equal(weakened.verdict, 'BLOCK')
  assert.equal(weakened.code, 1)
  assert.deepEqual(weakened.blocking, [['R6', TEST_FILE]])
})

test('shard cache clean twin: unchanged production and tests reuse the cached PASS', t => {
  const s = sandbox(t)
  s.commit({
    [PROD_FILE]: 'export const a = 1\n',
    'tests/b.test.ts': 'assert.equal(a, 1)\n',
  })
  assert.deepEqual(s.review().calls, ['1/1'])

  s.commit({ README: 'neither production nor tests\n' })
  const again = s.review()
  assert.deepEqual(again.calls, [])
  assert.equal(again.cachedShards, 1)
  assert.equal(again.verdict, 'PASS')
  assert.equal(again.code, 0)
})

test('shard cache: a clean test addition is re-reviewed and PASSes', t => {
  const s = sandbox(t)
  s.commit({ [PROD_FILE]: 'export const a = 1\n' })
  s.review()

  s.commit({ 'tests/b.test.ts': 'assert.equal(a, 1)\n' })
  const added = s.review()
  assert.deepEqual(added.calls, ['1/1'])
  assert.equal(added.verdict, 'PASS')
  assert.equal(added.code, 0)
})

test('delta re-review: a test weakened in the round that fixes the prior P0 is in the delta diff', t => {
  const s = sandbox(t)
  const h1 = s.commit({ [PROD_FILE]: 'export const a = "BAD"\n' })
  assert.deepEqual(s.review().blocking, [['R1', PROD_FILE]])

  s.commit({ [PROD_FILE]: 'export const a = 1\n', [TEST_FILE]: DILUTED })
  const weakened = s.review()
  assert.equal(weakened.deltaFrom, h1, 'still a delta round')
  assert.equal(weakened.verdict, 'BLOCK')
  assert.deepEqual(weakened.blocking, [['R6', TEST_FILE]])
})

test('delta re-review: a tests-only edit never reuses a shard as unchanged', t => {
  const s = sandbox(t)
  const big = '// filler line\n'.repeat(14_000)
  s.commit({ [PROD_FILE]: `${big}// BAD\n`, 'src/b.ts': big })
  assert.deepEqual(s.review().calls, ['1/2', '2/2'])

  s.commit({ [TEST_FILE]: DILUTED })
  const weakened = s.review()
  assert.deepEqual(weakened.calls, ['1/2', '2/2'])
  assert.ok(weakened.blocking.some(([rule]: string[]) => rule === 'R6'))
})
