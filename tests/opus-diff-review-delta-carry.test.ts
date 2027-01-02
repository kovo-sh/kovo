/**
 * Delta re-review never drops an unresolved P0 on a file outside every review shard (a diluted tests/** assertion,
 * reported as R6). Before, planDeltaShard kept only findings on shard files, so the round after a BLOCK settled PASS
 * without calling the reviewer. Real CLI process; only the reviewer command is a stub.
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
const STRICT = 'assert.ok(count >= 1)\n'
const DILUTED = 'assert.ok(count >= 0)\n'
const P0 = { severity: 'P0', ruleId: 'R6', file: TEST_FILE, line: 1, proof: 'floor relaxed' }

/**
 * Reviewer stub. Full review: the LAST shard reports the dilution. Delta review: it trusts the prompt that the rest was
 * clean, so it reports the dilution only when listed as a prior P0 and still present in the tree.
 */
const STUB = `
cat >/dev/null
echo "$KOVO_REVIEW_SHARD" >> "$STUB_CALLS"
if grep -q '^DELTA RE-REVIEW' "$KOVO_REVIEW_PROMPT_FILE"; then
  grep -q '^- R6 ${TEST_FILE}' "$KOVO_REVIEW_PROMPT_FILE" && hit=1
else
  [ "\${KOVO_REVIEW_SHARD%/*}" = "\${KOVO_REVIEW_SHARD#*/}" ] && hit=1
fi
if [ -n "$hit" ] && grep -q '>= 0' ${TEST_FILE}; then
  echo '${JSON.stringify({ verdict: 'BLOCK', findings: [P0] })}'
else
  echo '${JSON.stringify({ verdict: 'PASS', findings: [] })}'
fi
`

/** Repo whose base holds the strict assertion, plus `commit` and `review` (base..HEAD through the real CLI). */
function sandbox(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'odr-carry-'))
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
    return {
      code: r.status,
      out: JSON.parse(r.stdout),
      calls: existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').sort() : [],
    }
  }
  return { commit, review }
}

const assertBlocked = (r: { code: number | null; out: any }) => {
  assert.equal(r.out.verdict, 'BLOCK')
  assert.equal(r.code, 1)
  assert.deepEqual(
    r.out.blocking.map((f: { file: string }) => f.file),
    [TEST_FILE],
  )
}

test('an unresolved P0 on a tests/** file survives delta rounds until the test is fixed', t => {
  const s = sandbox(t)
  const h1 = s.commit({ 'scripts/a.mjs': 'export const a = 1\n', [TEST_FILE]: DILUTED })
  assertBlocked(s.review())

  s.commit({ README: 'no production change\n' })
  const unchanged = s.review()
  assertBlocked(unchanged)
  assert.equal(unchanged.out.deltaFrom, h1)
  assert.deepEqual(unchanged.calls, ['1/1'], 'the reviewer re-verifies the prior P0')

  s.commit({ 'scripts/a.mjs': 'export const a = 2\n' })
  assertBlocked(s.review())

  s.commit({ [TEST_FILE]: STRICT })
  const fixed = s.review()
  assert.equal(fixed.out.verdict, 'PASS')
  assert.equal(fixed.code, 0)
  assert.deepEqual(fixed.calls, ['1/1'], 'the P0 closes only through a reviewer verdict')
})

test('the shard that inherits the P0 is re-reviewed even when its own verdict is cached', t => {
  const s = sandbox(t)
  const big = `${'// filler line\n'.repeat(14_000)}`
  s.commit({ 'scripts/a.mjs': big, 'src/b.ts': big, [TEST_FILE]: DILUTED })
  const first = s.review()
  assertBlocked(first)
  assert.deepEqual(first.calls, ['1/2', '2/2'])

  s.commit({ README: 'no production change\n' })
  const second = s.review()
  assertBlocked(second)
  assert.deepEqual(second.calls, ['1/2'], 'exactly one shard inherits the prior P0')
})
