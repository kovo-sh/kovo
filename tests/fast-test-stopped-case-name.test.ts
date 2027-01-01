/**
 * A test file stopped at a limit names the cases it was running (fast-test-hang-classifier.mts `whileRunning`), read from
 * the line node:test writes on SIGTERM. The real `run-fast-tests.sh` runs files that hang; a `timeout` on PATH ends its
 * 600 s outer stop after 2 s. Every reader of the runner's timeout verdict still reads the text with the names in it.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { isPureTimeoutFlake } from '../scripts/lib/ci-heal-dossier.mts'
import { classifyFileRun, whileRunning } from '../scripts/lib/fast-test-hang-classifier.mts'
import { timeoutCausedFiles } from '../scripts/lib/flake-ledger-sink.mts'
import { gateTimeoutFiles } from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const load = (path: string): Promise<unknown> =>
  import(new URL(`../scripts/${path}`, import.meta.url).href)
const { resolveOsTimeoutBin } = (await load('lib/fast-test-batches.mjs')) as {
  resolveOsTimeoutBin(): string | null
}
const { FLAKE_PASS_REASON_PREFIX, isTimeoutFlakeRow } = (await load('run-fast-tests.mjs')) as {
  readonly FLAKE_PASS_REASON_PREFIX: string
  isTimeoutFlakeRow(row: unknown): boolean
}
const POLLS = 'setInterval(() => {}, 50); await new Promise(() => {})'
const CAP = '600s wall cap'

/** The log of the real runner over one test file, each case isolated in its own fixture dir. */
async function runnerLog(t: TestContext, name: string, body: string) {
  // The runner names a place by its real path; on macOS /tmp is a link.
  const root = realpathSync(mkdtempSync('/tmp/ks-stop-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const tests = join(root, 'tests')
  const bin = join(root, 'bin')
  mkdirSync(tests)
  mkdirSync(bin)
  writeFileSync(
    join(tests, `${name}.test.ts`),
    `import { describe, test } from 'node:test'\nimport assert from 'node:assert/strict'\n${body}\n`,
  )
  const real = resolveOsTimeoutBin()
  assert.ok(real, 'the runner needs coreutils `timeout`')
  // Called as `timeout --signal=TERM --kill-after=<n>s 600s <command>`.
  const shim = `#!/bin/sh\n[ "$3" = 600s ] || exec '${real}' "$@"\nshift 3\nexec '${real}' --signal=TERM --kill-after=1s 2s "$@"\n`
  writeFileSync(join(bin, 'timeout'), shim)
  chmodSync(join(bin, 'timeout'), 0o755)
  const args = [join(REPO_ROOT, 'scripts/run-fast-tests.sh'), '--suites-only', '--tests-dir', tests]
  const r = await spawnAsync(t, 'bash', args, {
    cwd: REPO_ROOT,
    env: {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      TMPDIR: root,
      KOVO_CACHE_DIR: join(root, 'cache'),
      KOVO_FLAKE_LEDGER: join(root, 'flake-ledger.jsonl'),
      KOVO_FAST_TEST_TIMINGS: '0',
      KOVO_NO_FLAKE_RETRY: '1',
      KOVO_WARM_POOL: '0',
    },
    signal: t.signal,
  })
  const log = `${r.stdout}\n${r.stderr}`
  assert.equal(r.status, 1, log)
  const file = `tests/${name}.test.ts`
  return { log, file, at: (line: number, col = 1) => `${join(tests, name)}.test.ts:${line}:${col}` }
}

describe('the real runner', { concurrency: true }, () => {
  test('names the case that hangs, and its place', async t => {
    const { log, file, at } = await runnerLog(
      t,
      'polls',
      `test('ends', () => {})\ntest('the case that hangs', async () => { ${POLLS} })`,
    )
    const error = `TIMEOUT (>600s) killed at the ${CAP}, while running the case that hangs (${at(4)})`
    assert.ok(log.includes(`— <timeout> — ${error}\n`), log)
    assert.ok(log.includes(`    - [unlisted] <timeout> (${file})\n      ${error}\n`), log)
    assert.deepEqual([...gateTimeoutFiles(log)], [file], log)
    assert.deepEqual([...timeoutCausedFiles(log)], [file], log)
    assert.equal(isPureTimeoutFlake({ log, failedSteps: ['Run fast tests'] }), true, log)
    assert.equal(
      isTimeoutFlakeRow({ reason: `${FLAKE_PASS_REASON_PREFIX}<timeout> — ${error}` }),
      true,
    )
  })

  test('names every case that was running, after a case that had failed', async t => {
    const { log, file, at } = await runnerLog(
      t,
      'several',
      `test('failed early', () => assert.equal(1, 2))
describe('group', { concurrency: true }, () => {
  test('one # \\\\ at 5:5', async () => { ${POLLS} })
  test('parent', async t => { await t.test('two', () => new Promise(() => {})) })
})`,
    )
    const running = `one # \\ at 5:5 (${at(5, 3)}); two (${at(6, 39)})`
    assert.ok(
      log.includes(
        `TIMEOUT (>600s) TEST_TIMEOUT ${file}: suite still running at the ${CAP}, while running one #`,
      ),
      log,
    )
    assert.ok(log.replace(/\s+/g, ' ').includes(running), log)
    assert.match(log, /- \[unlisted\] failed early /)
    // The case that failed first is no timeout, so the file is none either.
    assert.deepEqual([...gateTimeoutFiles(log)], [])
    assert.deepEqual([...timeoutCausedFiles(log)], [])
  })

  test('a synchronous endless loop leaves no such line: the text names the limit only', async t => {
    const { log, file } = await runnerLog(t, 'loops', `test('loops', () => { while (true) {} })`)
    assert.ok(log.includes(`— <timeout> — TIMEOUT (>600s) killed at the ${CAP}\n`), log)
    assert.deepEqual([...gateTimeoutFiles(log)], [file], log)
  })
})

test('the names stay clear of the cases that failed before the kill', () => {
  const file = 'tests/x.test.ts'
  const tapText = `TAP version 13
not ok 1 - slow case
# Interrupted while running: a \\\\n b at /repo/${file}:3:1
# Interrupted while running: no place
`
  const running = whileRunning(tapText, '/repo')
  assert.equal(running, `, while running a \\n b (${file}:3:1); no place`)
  const exit = { kind: 'timed_out', detail: `55s wall cap${running}` } as const
  const { line } = classifyFileRun({ file, tapText, exit, openHandles: [], timeoutSec: 55 })
  assert.equal(
    line,
    `TEST_TIMEOUT ${file}: suite still running at the 55s wall cap${running} (killed); 1 case(s) failed before the kill: slow case`,
  )
  assert.deepEqual([...gateTimeoutFiles(line)], [])
  const timedOutToo = `  FAIL ${file} (1 unlisted / 1 cases, 9ms)\n    - [unlisted] slow case (${file}:1:1)\n      test timed out after 25000ms\n${line}`
  assert.deepEqual([...gateTimeoutFiles(timedOutToo)], [file])
})
