import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import {
  remergeUnrelatedFlake,
  UNRELATED_GATE_FLAKE,
} from '../scripts/lib/kovo-dispatch-unrelated-flake.mts'
// @ts-expect-error The fast-test runner is a JavaScript CLI module.
import { formatFlakeRetrySummary } from '../scripts/run-fast-tests.mjs'

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const QUARRY = join(SCRIPTS, 'test-tail-and-flake-quarry.mts')
const BACKLOG = join(SCRIPTS, 'coord-backlog.mts')
const timing = (files: Record<string, unknown>) => `GATE_FILE_MS ${JSON.stringify(files)}`
const retry = (file: string): string =>
  formatFlakeRetrySummary({ concurrency: 4, flaky: [], failedAgain: [{ file }] })[0]

async function remerge(stream: string, ...files: string[]): Promise<string> {
  let line = ''
  await remergeUnrelatedFlake(
    { stream },
    { repairable: false, reason: UNRELATED_GATE_FLAKE, files },
    { again: false, remerge: async () => {}, say: value => (line = value) },
  )
  return line
}

function fixture(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'test-tail-and-flake-quarry-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const logs = join(dir, 'merge-logs')
  const backlog = join(dir, 'coord-backlog.jsonl')
  mkdirSync(logs)
  const env = {
    ...process.env,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_MERGE_LOG_DIR: '',
  }
  const run = (script: string, ...args: string[]) => {
    const result = spawnSync(process.execPath, [script, ...args], { env, encoding: 'utf8' })
    assert.ifError(result.error)
    assert.equal(result.status, 0, result.stderr)
    return result
  }
  return {
    backlog,
    run,
    scan: (...args: string[]) => run(QUARRY, '--logs-dir', logs, '--json', ...args),
    log(name: string, lines: string[], hoursAgo = 1) {
      const path = join(logs, name)
      writeFileSync(path, `${lines.join('\n')}\n`)
      const time = new Date(Date.now() - hoursAgo * 60 * 60 * 1000)
      utimesSync(path, time, time)
    },
  }
}

test('quarry uses nearest-rank p95 across all recent timing records and requires two samples', t => {
  const { log, scan } = fixture(t)
  const slow = 'tests/slow.test.ts'
  const equal = 'tests/exact-threshold.test.ts'
  const single = 'tests/single.test.ts'
  const old = 'tests/old.test.ts'
  log('merge-batch-1-agents_alpha-1797207079933.log', [
    timing({ [slow]: 9000, [equal]: 5000, [single]: 8000, [old]: 8000 }),
    'GATE_FILE_MS {incomplete',
    timing({ [slow]: 'invalid', [single]: -1, 'tests/../invalid.test.ts': 9000 }),
    ...Array.from({ length: 18 }, () => timing({ [slow]: 5102.25, [equal]: 5000 })),
  ])
  log('merge-batch-2-agents_beta-1797207080000.log', [timing({ [slow]: 1 })])
  log('merge-batch-1-agents_old-1797107079933.log', [timing({ [old]: 8000 })], 36)
  log('merge-stream-agents_ignored.log', [timing({ [single]: 7000 })])
  log('merge-batch-1-agents_alpha-1797207079933.log.shard-1', [timing({ [single]: 7000 })])

  const result = scan()
  assert.match(
    result.stderr,
    /merge-batch-1-agents_alpha-1797207079933\.log:2: GATE_FILE_MS invalid JSON/,
  )
  assert.deepEqual(JSON.parse(result.stdout), [
    {
      testFile: slow,
      p95Ms: 5102.25,
      maxMs: 9000,
      samples: 20,
      flakeHits: 0,
      slow: true,
      flaky: false,
    },
  ])
  const wider = scan('--since-hours', '48', '--slow-ms', '5102.25')
  assert.deepEqual(JSON.parse(wider.stdout), [
    { testFile: old, p95Ms: 8000, maxMs: 8000, samples: 2, flakeHits: 0, slow: true, flaky: false },
  ])
})

test('quarry counts retry and dispatcher events once per distinct branch', async t => {
  const { log, scan } = fixture(t)
  const repeated = 'tests/sim/repeated.test.ts'
  const oneBranch = 'tests/one-branch.test.ts'
  const another = 'tests/another.test.ts'
  const stream = 'a-long-stream-name-that-is-clipped-in-the-merge-batch-label'
  const normal = `merge-batch-1-agents_${stream}`.slice(0, 60)
  const spec = `merge-batch-spec-2-agents_${stream}`.slice(0, 60)
  log(`${normal}-1797207079933.log`, [
    retry(repeated),
    retry(repeated),
    retry(oneBranch),
    retry(another),
  ])
  log(`${spec}-1797207080000.log`, [
    `\x1b[31m[affected-first] ${retry(repeated)}\x1b[0m`,
    retry(oneBranch),
    await remerge(stream, repeated, oneBranch, another),
    await remerge('beta', repeated, another),
  ])
  log('merge-batch-1-agents_beta-1797207080010.log', [retry(repeated)])
  log('merge-batch-1-agents_expired-1797107080010.log', [retry(oneBranch)], 36)

  assert.deepEqual(JSON.parse(scan().stdout), [
    {
      testFile: another,
      p95Ms: null,
      maxMs: null,
      samples: 0,
      flakeHits: 2,
      slow: false,
      flaky: true,
    },
    {
      testFile: repeated,
      p95Ms: null,
      maxMs: null,
      samples: 0,
      flakeHits: 2,
      slow: false,
      flaky: true,
    },
  ])
  assert.deepEqual(JSON.parse(scan('--min-flakes', '3').stdout), [])
})

test('quarry files stable backlog IDs and preserves existing and closed tickets across reruns', t => {
  const { backlog, log, run, scan } = fixture(t)
  const file = 'tests/slow-and-flaky.test.ts'
  log('merge-batch-1-agents_alpha-1797207079933.log', [timing({ [file]: 6123 }), retry(file)])
  log('merge-batch-1-agents_beta-1797207080000.log', [timing({ [file]: 7123 }), retry(file)])

  const preview = scan('--file-backlog', '--dry-run')
  assert.equal(existsSync(backlog), false)
  assert.equal(run(QUARRY, '--json', '--file-backlog').stdout, preview.stdout)
  const entries = readBacklog(backlog)
  assert.equal(entries.length, 2)
  const [slow, flake] = entries
  assert.match(slow.id, /^slow-test-[0-9a-f]+$/)
  assert.equal(flake.id, slow.id.replace(/^slow-/, 'flake-'))
  for (const entry of entries) {
    assert.deepEqual(entry.files, [file])
    assert.equal(entry.track, 'systemic')
    assert.equal(entry.priority, 'p2')
    assert.equal(entry.urgency, 'pull')
    assert.match(entry.summary, /p95Ms=7123 maxMs=7123 samples=2 flakeHits=2/)
  }

  const first = readFileSync(backlog, 'utf8')
  log('merge-batch-spec-1-agents_alpha-1797207080010.log', [timing({ [file]: 8123 }), retry(file)])
  const rerun = JSON.parse(scan('--file-backlog').stdout)
  assert.equal(rerun[0].p95Ms, 8123)
  assert.equal(rerun[0].samples, 3)
  assert.equal(readFileSync(backlog, 'utf8'), first)

  run(BACKLOG, 'done', slow.id)
  const closed = readFileSync(backlog, 'utf8')
  scan('--file-backlog')
  assert.equal(readFileSync(backlog, 'utf8'), closed)
})
