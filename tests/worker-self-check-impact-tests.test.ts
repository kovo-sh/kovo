/**
 * ENCODE-ANTI-SEQUENCING b: no multi-round pre-enqueue bounces.
 *   1. scripts/worker-self-check.sh runs every selected suite and names EVERY failing test file in its summary
 *      (`FAILED_TEST_FILES=`), via the real script in a temp checkout whose selector is a stub and whose tests are real
 *      `node --test` files. What it selects: worker-self-check-recent-failures.test.ts.
 *   2. A conclusive failing-suite shard drains the pre-enqueue tail queue instead of cancelling its siblings, and the
 *      fanout's failure is the deduplicated union of every shard's failing files.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  appendFileSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import type { DeliverBatch } from '../scripts/lib/gate-batch-dispatch.mts'
import { conclusive } from '../scripts/lib/merge-infra-verdict.mts'
import {
  failedFilesLine,
  mergeShardFailures,
  type ShardFailure,
} from '../scripts/lib/pre-enqueue-shard-failures.mts'
import {
  runStreamedShards,
  type StreamShard,
  streamToken,
} from '../scripts/lib/pre-enqueue-shard-run.mts'
import { selfCheckRuns } from '../scripts/lib/worker-cost.mts'
import {
  forwardToRepo,
  SELF_CHECK_RUN,
  SELF_CHECK_SELECT,
  selectionStub,
} from './helpers/self-check-checkout.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const pass = (rel: string) =>
  `import { test } from 'node:test'\ntest(${JSON.stringify(rel)}, () => {})\n`
const failing = (rel: string) =>
  `import { test } from 'node:test'\nimport assert from 'node:assert/strict'\n` +
  `test(${JSON.stringify(rel)}, () => assert.equal(1, 2))\ntest.todo('a todo failure never counts', () => assert.fail())\n`

function checkout(t: { after(fn: () => void): void }, tests: Record<string, 'pass' | 'fail'>) {
  const dir = mkdtempSync(join(tmpdir(), 'self-check-impact-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const put = (rel: string, body: string) => {
    mkdirSync(dirname(join(dir, rel)), { recursive: true })
    writeFileSync(join(dir, rel), body)
  }
  const ok = (line: string) => `console.log(${JSON.stringify(line)})\n`
  const script = 'scripts/worker-self-check.sh'
  put(script, '')
  copyFileSync(join(ROOT, script), join(dir, script))
  put('scripts/lib/prefer-mise-node.sh', 'prefer_mise_node() { :; }\n')
  put('scripts/check-oxfmt-changed.mjs', ok('oxfmt-changed: OK'))
  put('scripts/lib/pre-enqueue-static-ratchets.mts', ok('ratchets: OK'))
  put('node_modules/typescript/bin/tsc', '')
  put(SELF_CHECK_SELECT, selectionStub(Object.keys(tests)))
  put(SELF_CHECK_RUN, forwardToRepo(SELF_CHECK_RUN))
  put('scripts/kernel-manifest.json', JSON.stringify({ files: [] }))
  put('scripts/self-check-kernel-parity.sh', 'exit 0\n')
  put('scripts/lib/stale-revert-guard.mts', ok('stale-revert: PASS'))
  put('scripts/check-zero-contention-registries.ts', ok('zero-contention: PASS'))
  const git = (...args: string[]) => execFileSync('git', args, { cwd: dir, stdio: 'ignore' })
  git('init', '-q', '-b', 'main')
  git(
    '-c',
    'user.email=t@example.test',
    '-c',
    'user.name=t',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'base',
  )
  for (const [rel, kind] of Object.entries(tests))
    put(rel, kind === 'pass' ? pass(rel) : failing(rel))
  return dir
}

const selfCheck = (dir: string) => {
  const env: NodeJS.ProcessEnv = { ...process.env, TMPDIR: dir, KOVO_FAST_TEST_JOBS: '2' }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_WORKER_BRIEF
  return spawnSync('bash', ['scripts/worker-self-check.sh', '--base', 'main'], {
    cwd: dir,
    env,
    encoding: 'utf8',
  })
}

test('real process: every failing impacted test file is listed in the self-check summary', t => {
  const r = selfCheck(
    checkout(t, {
      'tests/a.test.ts': 'fail',
      'tests/b.test.ts': 'pass',
      'tests/c.test.ts': 'fail',
    }),
  )
  assert.equal(r.status, 1, r.stdout + r.stderr)
  assert.match(r.stdout, /^running 3 impacted fast test file\(s\)$/m)
  const tail = r.stdout.slice(r.stdout.lastIndexOf('worker-self-check: FAILED_STEPS='))
  assert.match(tail, /^worker-self-check: FAILED_STEPS=changed \/ impacted tests$/m)
  assert.match(
    tail,
    /^worker-self-check: FAILED_TEST_FILES=2\n {3}- tests\/a\.test\.ts\n {3}- tests\/c\.test\.ts$/m,
  )
  assert.doesNotMatch(tail, /- tests\/b\.test\.ts/, 'a passing file is never listed')
  assert.match(tail, /worker-self-check: FAILED in \d+s\s*$/)
})

test('real process: green impacted tests (todo failures included) pass with no FAILED_TEST_FILES', t => {
  const r = selfCheck(checkout(t, { 'tests/a.test.ts': 'pass', 'tests/b.test.ts': 'pass' }))
  assert.equal(r.status, 0, r.stdout + r.stderr)
  assert.match(r.stdout, /^running 2 impacted fast test file\(s\)$/m)
  assert.doesNotMatch(r.stdout, /FAILED/)
  assert.match(r.stdout, /worker-self-check: OK in \d+s\s*$/)
  // The dispatcher's reader gets the cost of this run from the real output.
  const [run, ...more] = selfCheckRuns(r.stdout)
  assert.deepEqual(more, [])
  assert.ok(run?.cost && run.cost.cpuSec > 0, r.stdout)
  assert.deepEqual([run.cost.tests, run.cost.deferred], [2, 0])
})

const testFailure = (files: string[]): ShardFailure => ({
  ok: false,
  reason: 'fast-test',
  detail: `fast suites failed: ${files.join(' ')}`,
  failedFiles: files,
  firstError: `not ok - ${files[0]}`,
  elapsedMs: 1,
  selected: files.length,
  deferredBuild: 0,
  selection: 'stream',
})

test('merged shard failures: the deduplicated union of every failing test file; the first failure leads', () => {
  assert.equal(mergeShardFailures([]), null)
  const merged = mergeShardFailures([
    testFailure(['tests/c.test.ts', 'tests/a.test.ts']),
    testFailure(['tests/b.test.ts', 'tests/a.test.ts']),
  ])
  assert.deepEqual(merged?.failedFiles, ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts'])
  assert.match(merged?.detail ?? '', /\(2 failing shards merged\)$/)
  assert.equal(
    failedFilesLine(merged!),
    'PRE_ENQUEUE_FAILED_FILES count=3 files=tests/a.test.ts,tests/b.test.ts,tests/c.test.ts',
  )
  const tsc = { ...testFailure(['src/x.ts']), reason: 'tsc' as const }
  assert.deepEqual(mergeShardFailures([tsc, testFailure(['tests/a.test.ts'])]), tsc)
})

test('merged shard failures: a sibling host fault arriving after a drained fast-test failure never leads', () => {
  for (const reason of ['host-deps', 'node-runtime'] as const) {
    const hostFault = { ...testFailure([]), reason, detail: `${reason} fault` }
    const merged = mergeShardFailures([
      testFailure(['tests/b.test.ts']),
      hostFault,
      testFailure(['tests/a.test.ts']),
    ])
    assert.equal(merged?.reason, 'fast-test', reason)
    assert.deepEqual(merged?.failedFiles, ['tests/a.test.ts', 'tests/b.test.ts'], reason)
    // Before any fast-test failure, the host fault cancelled the fanout and stays the lead.
    assert.deepEqual(
      mergeShardFailures([hostFault, testFailure(['tests/a.test.ts'])]),
      hostFault,
      reason,
    )
  }
})

test('a failing shard drains the queue: its in-flight sibling finishes (never cancelled) and both failures are kept', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'pe-drain-'))
  try {
    const delivered = new Map<string, readonly string[] | null>()
    const waiting = new Map<string, (files: readonly string[] | null) => void>()
    const answers: string[] = []
    const deliver: DeliverBatch = async (s, _inbox, n, files) => {
      const key = `${s.token}/${n}`
      answers.push(`${key}=${files === null ? 'END' : files.join(',')}`)
      const w = waiting.get(key)
      if (w) w(files)
      else delivered.set(key, files)
      return true
    }
    const next = (token: string, n: number) =>
      new Promise<readonly string[] | null>(res => {
        const key = `${token}/${n}`
        if (delivered.has(key)) res(delivered.get(key) ?? null)
        else waiting.set(key, res)
      })
    const cancelled: string[] = []
    /** Runs its head for `headMs` (exit 1 when `fails`), then pulls batches until END. */
    const launch = (s: StreamShard, headMs: number, fails: boolean) => ({
      done: (async () => {
        await delay(headMs)
        if (fails) return 1
        for (let n = 1; ; n++) {
          appendFileSync(
            s.logPath,
            `[gate-batch] WANT ${s.token} ${n} /wt/.kovo/gate-batches/${s.token}\n`,
          )
          if ((await next(s.token, n)) === null) return 1 // its head failed: it still exits after END
          appendFileSync(s.logPath, `[gate-batch] DONE ${s.token} ${n}\n`)
        }
      })(),
      cancel: () => void cancelled.push(s.token),
    })
    const shard = (k: number, head: string): StreamShard => ({
      node: { node: `n${k}`, host: `h${k}` },
      leaseId: null,
      head: [head],
      token: streamToken('gd', k),
      logPath: join(dir, `shard-${k}.log`),
      checks: false,
    })
    const out = await runStreamedShards({
      gate: 'gd',
      shards: [shard(1, 'tests/a.test.ts'), shard(2, 'tests/b.test.ts')],
      batches: [['tests/c.test.ts'], ['tests/d.test.ts']],
      late: null,
      primary: null,
      dir,
      signal: new AbortController().signal,
      deliver,
      launch: s => (s.token.endsWith('-1') ? launch(s, 1, true) : launch(s, 150, false)),
      refused: () => false,
      secondRun: () => null,
      verdict: (s, status) => {
        assert.equal(status, 1)
        return conclusive(testFailure([...s.head]))
      },
      say: () => undefined,
    })
    assert.deepEqual(cancelled, [], 'no sibling shard was cancelled')
    assert.equal(out.settled.length, 2)
    assert.deepEqual(answers, [`${streamToken('gd', 2)}/1=END`], 'the drained queue answers END')
    assert.deepEqual(
      out.pending,
      ['tests/c.test.ts', 'tests/d.test.ts'],
      'no batch handed after the failure',
    )
    const failures = out.settled.flatMap(s =>
      s.result.kind === 'conclusive' && !s.result.value.ok ? [s.result.value] : [],
    )
    assert.deepEqual(mergeShardFailures(failures)?.failedFiles, [
      'tests/a.test.ts',
      'tests/b.test.ts',
    ])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})
