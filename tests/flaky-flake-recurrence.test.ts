/**
 * Chronic retry-pass flakes get one owner (FLAKY-TESTS a+b): a flake-ledger file with FLAKY_PASS on >= 2 distinct
 * base SHAs is lifted into the flaky ledger by merge-batch and owned by exactly one fix worker; one SHA is not
 * recurrence. Real processes end to end: `scripts/merge-batch.mjs` (NOOP branch, so no gate runs) against a temp
 * repo whose `scripts/kovo-dispatch.mjs` is a stub dispatcher that only prints the start marker, then
 * `scripts/merge-queue-daemon.mjs --status` for the owner. A fix landing followed by recurrence on two new SHAs takes
 * the existing flaky_structural rule (one ticket line, no second worker).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  appendFlakyRows,
  flakyStructuralLogPath,
  readFlakyRows,
} from '../scripts/lib/flaky-test-ledger.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FILE = 'tests/chronic-race.test.ts'
const STREAM = 'fix-flaky-chronic-race'
const sha = (c: string) => c.repeat(40)

function scratch(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-flake-recur-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(stateDir, { recursive: true })
  // Stub dispatcher: the start-marker handshake only (no worker is launched).
  writeFileSync(
    join(repo, 'scripts', 'kovo-dispatch.mjs'),
    "console.log('[kovo-dispatch] start ' + process.argv.slice(2).join(' '))\n",
  )
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  git('init', '-q', '-b', 'main')
  git(
    '-c',
    'user.email=qa@example.test',
    '-c',
    'user.name=qa',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'init',
  )
  git('branch', 'landed-already')
  // Hermetic: no inherited state-dir overrides or dispatch switches from the runner's environment.
  const env: NodeJS.ProcessEnv = {}
  for (const [k, v] of Object.entries(process.env))
    if (!/^KOVO_/.test(k) && !/^GIT_/.test(k)) env[k] = v
  Object.assign(env, {
    KOVO_GATE_STATE_DIR: stateDir,
    KOVO_STATE_DIR: stateDir,
    KOVO_MERGE_NO_PUSH: '1',
    KOVO_NO_OPUS_REVIEW: '1',
  })
  const seed = (shas: string[], hour0 = 1) =>
    writeFileSync(
      join(stateDir, 'flake-ledger.jsonl'),
      shas
        .map((s, i) =>
          JSON.stringify({
            ts: `2026-12-12T${String(hour0 + i).padStart(2, '0')}:00:00.000Z`,
            sha: s,
            file: FILE,
            reason: 'contention_fail_isolated_pass: chronic race > settles — timed out',
          }),
        )
        .join('\n') + '\n',
      { flag: 'a' },
    )
  const mergeBatch = () => {
    const r = spawnSync(
      process.execPath,
      [
        join(ROOT, 'scripts', 'merge-batch.mjs'),
        'landed-already',
        '--json',
        '--remote-gate',
        'off',
      ],
      { cwd: repo, env, encoding: 'utf8', timeout: 30_000 },
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    return r.stderr
  }
  const status = () => {
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts', 'merge-queue-daemon.mjs'), '--status'],
      {
        cwd: repo,
        env,
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return r.stdout
  }
  const dispatched = () => readFlakyRows(stateDir).filter(r => r.kind === 'flaky_dispatched')
  return { stateDir, seed, mergeBatch, status, dispatched }
}

test('flake-ledger FLAKY_PASS on 2 base SHAs -> exactly one fix owner, shown by --status', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('b'), sha('a')])
  const err = s.mergeBatch()
  assert.match(err, new RegExp(`FLAKY_OWNED test=${FILE} stream=${STREAM}`))
  const rows = readFlakyRows(s.stateDir)
  const recurring = rows.filter(r => r.kind === 'flaky_test')
  assert.deepEqual(
    recurring.map(r =>
      r.kind === 'flaky_test' ? [r.origin, r.baseSha, r.fails, r.quarantine] : [],
    ),
    [
      ['flake_ledger', sha('a'), 2, 'none:gate-passed'],
      ['flake_ledger', sha('b'), 1, 'none:gate-passed'],
    ],
  )
  assert.equal(s.dispatched().length, 1)
  const brief = readFileSync(join(s.stateDir, 'flaky-dispatch', `${STREAM}.prompt.md`), 'utf8')
  assert.match(brief, /FLAKY_PASS in flake-ledger\.jsonl/)
  assert.doesNotMatch(
    brief,
    /QUARANTINE\.json/,
    'a gate-passed flake has no quarantine entry to remove',
  )
  assert.match(s.status(), new RegExp(`${FILE} x2 .*owner=${STREAM}`))

  // A re-sweep never duplicates rows; a third SHA adds evidence but never a second worker.
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_test').length, 2)
  s.seed([sha('c')], 5)
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_test').length, 3)
  assert.equal(s.dispatched().length, 1)
})

test('flake-ledger FLAKY_PASS on one base SHA is not recurrence: no flaky rows, no owner', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('a'), sha('a')])
  s.mergeBatch()
  assert.deepEqual(readFlakyRows(s.stateDir), [])
  assert.match(s.status(), /flaky_tests: {9}-/)
})

test('recurrence on 2 new SHAs after the owner fix landed -> one flaky_structural ticket, no second worker', t => {
  const s = scratch(t)
  s.seed([sha('a'), sha('b')])
  s.mergeBatch()
  appendFlakyRows(s.stateDir, [
    {
      kind: 'flaky_fix_landed',
      test: FILE,
      stream: STREAM,
      sha: sha('f'),
      ts: '2026-12-12T10:00:00.000Z',
    },
  ])
  s.seed([sha('c')], 11) // one post-fix SHA: not yet a recurrence
  s.mergeBatch()
  assert.equal(readFlakyRows(s.stateDir).filter(r => r.kind === 'flaky_structural').length, 0)
  s.seed([sha('d')], 12)
  s.mergeBatch()
  s.mergeBatch()
  const rows = readFlakyRows(s.stateDir)
  assert.equal(rows.filter(r => r.kind === 'flaky_structural').length, 1)
  assert.equal(s.dispatched().length, 1)
  assert.match(
    readFileSync(flakyStructuralLogPath(s.stateDir), 'utf8'),
    /FLAKY_STRUCTURAL test=tests\/chronic-race/,
  )
})
