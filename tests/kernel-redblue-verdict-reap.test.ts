/**
 * Real-process regression for the 2026-12-16 orphaned kernel post-reviews: the reviewer wrote its verdict, but a
 * detached grandchild (a gate daemon in its own session) held the dispatch pipes open. The loop then waited 4h and
 * never logged a `verdict` event. This spawns the real `scripts/kernel-redblue-loop.mjs` with a mock dispatch-worker
 * and checks that the verdict is recorded and the orphan reaped within seconds.
 */
import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const SCRIPT = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'scripts',
  'kernel-redblue-loop.mjs',
)
const BYPASS = 'k9-redblue-verdict-reap-fp'

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}

function setup(reviewerBody: string[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-redblue-reap-'))
  const worktree = join(root, 'wt')
  mkdirSync(join(worktree, 'tests'), { recursive: true })
  writeFileSync(
    join(worktree, 'tests', 'fuzz.test.ts'),
    "import test from 'node:test'\ntest('fuzz', () => {})\n",
  )
  const g = (...a: string[]) => spawnSync('git', a, { cwd: worktree, encoding: 'utf8' })
  g('init', '-q', '-b', 'kernel-branch')
  g('config', 'user.email', 't@example.invalid')
  g('config', 'user.name', 't')
  g('config', 'commit.gpgsign', 'false')
  g('add', '-A')
  g('commit', '-q', '-m', 'init', '--no-verify')
  const pidFile = join(root, 'orphan.pid')
  const bin = join(root, 'mock-dispatch.mjs')
  writeFileSync(
    bin,
    [
      "import { spawn } from 'node:child_process'",
      "import { writeFileSync } from 'node:fs'",
      // Detached like gate-daemon-client's auto-spawn (own session, ppid 1 after we die), inheriting our stdout/stderr.
      "const orphan = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { detached: true, stdio: ['ignore', 'inherit', 'inherit'] })",
      `writeFileSync(${JSON.stringify(pidFile)}, String(orphan.pid))`,
      'orphan.unref()',
      ...reviewerBody,
    ].join('\n'),
  )
  return {
    root,
    worktree,
    bin,
    pidFile,
    logDir: join(root, 'logs'),
    cleanup: () => rmSync(root, { recursive: true, force: true }),
  }
}

async function runLoop(
  t: TestContext,
  s: ReturnType<typeof setup>,
): Promise<{ code: number | null; stdout: string; ms: number }> {
  const t0 = Date.now()
  // spawnDisposable (via spawnAsync) tears the process group down in t.after; the timeout is the hang watchdog.
  const res = await spawnAsync(
    t,
    process.execPath,
    [
      SCRIPT,
      '--worktree',
      s.worktree,
      '--base',
      'HEAD',
      '--bypass-id',
      BYPASS,
      '--fuzz-test',
      'tests/fuzz.test.ts',
      '--max-rounds',
      '1',
      '--verdict-grace-ms',
      '100',
    ],
    {
      cwd: s.root,
      timeout: 15_000,
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: undefined,
        KOVO_REDBLUE_DISPATCH_BIN: s.bin,
        KOVO_REDBLUE_LOG_DIR: s.logDir,
        KOVO_STATE_DIR: join(s.root, 'state'),
      } as NodeJS.ProcessEnv,
    },
  )
  return { code: res.status, stdout: res.stdout, ms: Date.now() - t0 }
}

function events(logDir: string) {
  const run = join(logDir, readdirSync(logDir)[0]!)
  return readFileSync(join(run, 'loop.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map(l => JSON.parse(l) as Record<string, unknown>)
}

function assertRecordedAndReaped(
  s: ReturnType<typeof setup>,
  res: { code: number | null; stdout: string; ms: number },
  ended: string,
) {
  assert.equal(res.code, 1, res.stdout)
  assert.match(res.stdout, /^\[kernel-redblue\] DONE status=exhausted exit=1 rounds=1 /)
  // The 15s spawn timeout is the hard hang watchdog; the tighter wall-clock budget is a perf-lane measurement.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'redblue-orphan-pipes',
    ms: res.ms,
    budgetMs: 10_000,
  })
  const ev = events(s.logDir)
  const dispatch = ev.find(e => e.kind === 'dispatch' && e.role === 'review')
  assert.equal(dispatch?.ended, ended)
  assert.equal(dispatch?.code, 0)
  const verdict = ev.find(e => e.kind === 'verdict')
  assert.equal(verdict?.verdict, 'REJECTED')
  const orphan = Number(readFileSync(s.pidFile, 'utf8'))
  const reap = ev.find(e => e.kind === 'reap' && e.role === 'review')
  assert.ok(
    Array.isArray(reap?.pids) && (reap.pids as number[]).includes(orphan),
    JSON.stringify(reap),
  )
  assert.equal(alive(orphan), false, 'detached orphan in the review worktree is reaped')
}

describe('kernel-redblue-loop: reviewer dispatch with a pipe-holding detached child', () => {
  it('verdict file written, reviewer never exits -> grace, process group stopped, verdict recorded, orphan reaped', async t => {
    const s = setup([
      'const finding = { file: "src/x.ts", line: 3, invariant: "clean twin never confirms", probeClass: "header-echo", summary: "gap" }',
      'writeFileSync(process.env.KOVO_REDBLUE_VERDICT_FILE, JSON.stringify({ verdict: "REJECTED", findings: [finding] }))',
      "console.log('VERDICT: REJECTED')",
      'setInterval(() => {}, 1000)',
    ])
    try {
      const res = await runLoop(t, s)
      assertRecordedAndReaped(s, res, 'done_file')
      assert.match(res.stdout, /src\/x\.ts:3/)
    } finally {
      try {
        process.kill(Number(readFileSync(s.pidFile, 'utf8')), 'SIGKILL')
      } catch {
        /* already reaped */
      }
      s.cleanup()
    }
  })

  it('dispatch exits but the orphan holds stdout -> settles on exit, stdout verdict recorded, orphan reaped', async t => {
    const s = setup([
      "console.log('[dispatch-worker] DONE status=clean exit=0 mode=implement')",
      "console.log('VERDICT: REJECTED')",
      "console.log('- a structural gap')",
    ])
    try {
      assertRecordedAndReaped(s, await runLoop(t, s), 'exit')
    } finally {
      try {
        process.kill(Number(readFileSync(s.pidFile, 'utf8')), 'SIGKILL')
      } catch {
        /* already reaped */
      }
      s.cleanup()
    }
  })
})
