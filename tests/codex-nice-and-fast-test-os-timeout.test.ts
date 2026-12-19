/**
 * Workstation headroom for local work (FIX-LOCAL-CODEX-INNER-CPU b + c):
 *  b) scripts/lib/dispatch-codex.mjs spawns local codex under `nice -n 10` (inherited by its tsc / node --test
 *     children), pins the worker fast-test cap + a default libuv pool, and asks for `--test-concurrency=4`.
 *  c) scripts/run-fast-tests.sh wraps every isolated `node --test` child in an OS `timeout --kill-after` wall clock, so
 *     a synchronous hang (which swallows SIGTERM under `--test-isolation=none`) is SIGKILLed instead of spinning.
 * Real processes only: a fake codex binary, a `timeout` PATH shim, the real runner, temp dirs. $0, < 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { getPriority, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = async (rel: string) =>
  (await import(pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', rel)).href)) as Record<string, any>
const codex = await lib('dispatch-codex.mjs')
const batches = await lib('fast-test-batches.mjs')

function tempDir(t: { after: (fn: () => void) => void }, prefix: string) {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Real child (process group torn down by t.after); resolves on close with exit code / signal / stdout. */
async function runChild(
  t: Pick<TestContext, 'after'>,
  cmd: string,
  args: readonly string[],
  opts: { cwd?: string; env?: NodeJS.ProcessEnv } = {},
) {
  const { child } = spawnDisposable(t, cmd, args, { ...opts, stdio: ['ignore', 'pipe', 'pipe'] })
  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (c: Buffer) => (stdout += c.toString()))
  child.stderr?.on('data', (c: Buffer) => (stderr += c.toString()))
  const [code, signal] = await new Promise<[number | null, NodeJS.Signals | null]>(done =>
    child.once('close', (c, sig) => done([c, sig])),
  )
  return { code, signal, stdout, stderr }
}

function writeExec(path: string, body: string) {
  writeFileSync(path, body)
  chmodSync(path, 0o755)
  return path
}

const HANG_TEST =
  "import { test } from 'node:test'\ntest('sync hang', () => {\n  while (true) {}\n})\n"
const PASS_TEST =
  "import assert from 'node:assert/strict'\nimport { test } from 'node:test'\ntest('ok', () => assert.equal(1, 1))\n"

describe('dispatch-codex: nice -n 10 + test-concurrency throttle for local codex', () => {
  it('wraps the spawn in nice -n 10 only when nice resolves on a Linux PATH', t => {
    const dir = tempDir(t, 'kovo-codex-nice-')
    const nice = writeExec(join(dir, 'nice'), '#!/bin/sh\n')
    assert.equal(codex.resolveNiceBin({ PATH: `/nonexistent:${dir}` }, { platform: 'linux' }), nice)
    assert.equal(codex.resolveNiceBin({ PATH: dir }, { platform: 'darwin' }), null)
    assert.equal(codex.resolveNiceBin({ PATH: join(dir, 'absent') }, { platform: 'linux' }), null)
    const argv = codex.buildCodexExecArgv({
      mode: 'implement',
      model: 'gpt-6.2-sol',
      serviceTier: 'fast',
      reasoningEffort: 'high',
      cwd: '/w',
    })
    assert.equal(argv.includes('nice'), false, 'the codex argv itself never carries nice')
    assert.deepEqual(codex.codexSpawnCommand('/b/codex', argv, nice), {
      cmd: nice,
      args: ['-n', '10', '/b/codex', ...argv],
    })
    assert.deepEqual(codex.codexSpawnCommand('/b/codex', argv, null), {
      cmd: '/b/codex',
      args: argv,
    })
  })

  it('child env pins the worker fast-test cap and defaults UV_THREADPOOL_SIZE without mutating the input', () => {
    const base = { PATH: '/bin', KOVO_FAST_TEST_JOBS: '32' }
    const env = codex.codexLocalEnv(base)
    assert.deepEqual(
      [env.KOVO_FAST_TEST_JOBS, env.UV_THREADPOOL_SIZE, env.PATH],
      ['4', '4', '/bin'],
    )
    assert.deepEqual(base, { PATH: '/bin', KOVO_FAST_TEST_JOBS: '32' })
    const tuned = codex.codexLocalEnv({
      KOVO_DISPATCH_FAST_TEST_JOBS: '2',
      UV_THREADPOOL_SIZE: '8',
    })
    assert.deepEqual([tuned.KOVO_FAST_TEST_JOBS, tuned.UV_THREADPOOL_SIZE], ['2', '8'])
    assert.match(
      codex.codexPrompt('implement', 'brief'),
      /node --test --test-concurrency=4 <files>/,
    )
  })

  it('a real fake codex (and its node child) runs at +10 niceness with the throttled env', async t => {
    const dir = tempDir(t, 'kovo-codex-nice-run-')
    const report = join(dir, 'report.json')
    const bin = writeExec(
      join(dir, 'fake-codex.cjs'),
      `#!/usr/bin/env node
const { execFileSync } = require('node:child_process')
const os = require('node:os')
let stdin = ''
process.stdin.on('data', c => (stdin += c)).on('end', () => {
  const child = execFileSync(process.execPath, ['-e', 'process.stdout.write(String(require("node:os").getPriority()))'])
  require('node:fs').writeFileSync(${JSON.stringify(report)}, JSON.stringify({
    self: os.getPriority(), child: Number(String(child)), jobs: process.env.KOVO_FAST_TEST_JOBS,
    uv: process.env.UV_THREADPOOL_SIZE, note: stdin.includes('--test-concurrency=4'),
  }))
  for (const e of [{ type: 'item.completed', item: { type: 'agent_message', text: 'done' } },
    { type: 'turn.completed', usage: { input_tokens: 1, output_tokens: 1 } }]) process.stdout.write(JSON.stringify(e) + '\\n')
})
`,
    )
    const run = async (PATH: string) => {
      const { KOVO_DISPATCH_FAST_TEST_JOBS: _j, UV_THREADPOOL_SIZE: _u, ...rest } = process.env
      const env = {
        ...rest,
        PATH,
        KOVO_DISPATCH_CODEX_BIN: bin,
        KOVO_DISPATCH_LOG_DIR: join(dir, 'logs'),
      }
      const res = await codex.runCodexWorker({
        mode: 'research',
        model: 'sol',
        worktree: dir,
        prompt: 'q',
        env,
      })
      assert.equal(res.exitCode, 0, res.reason)
      return { ...JSON.parse(readFileSync(report, 'utf8')), log: readFileSync(res.logPath, 'utf8') }
    }
    const base = getPriority()
    const niceDir = dirname(codex.resolveNiceBin(process.env) ?? '/usr/bin/nice')
    const niced = await run(`${dirname(process.execPath)}:${niceDir}`)
    const want = Math.min(19, base + 10)
    assert.deepEqual(
      [niced.self, niced.child, niced.jobs, niced.uv, niced.note],
      [want, want, '4', '4', true],
    )
    // No nice on PATH: same env/prompt throttle, default priority, and the fallback is logged (never silent).
    const plain = await run(dirname(process.execPath))
    assert.deepEqual([plain.self, plain.jobs, plain.note], [base, '4', true])
    assert.match(plain.log, /nice not on PATH/)
  })
})

describe(
  'fast-test runner: hard OS wall clock on node --test children',
  { concurrency: true },
  () => {
    it('osWallClockCommand SIGKILLs a real synchronous-hang node --test child within seconds', async t => {
      const dir = tempDir(t, 'kovo-ft-hang-')
      const hang = join(dir, 'hang.test.mjs')
      writeFileSync(hang, HANG_TEST)
      const args = ['--test', '--test-isolation=none', '--test-timeout=200', hang]
      const cmd = batches.osWallClockCommand(process.execPath, args, 800, { killAfterMs: 400 })
      assert.equal(cmd.wrapped, true)
      assert.deepEqual(cmd.args.slice(0, 4), [
        '--signal=TERM',
        '--kill-after=0.4s',
        '0.8s',
        process.execPath,
      ])
      const t0 = Date.now()
      // No JS-side timeout at all: only the OS wall clock can end the spin.
      const err = await runChild(t, cmd.file, cmd.args)
      const ms = Date.now() - t0
      checkPerfBudget({
        file: import.meta.filename,
        name: 'os-wall-clock-kill',
        ms,
        budgetMs: 3000,
      })
      assert.equal(
        err.signal,
        'SIGKILL',
        'SIGTERM is swallowed by the sync hang; --kill-after escalates',
      )
      assert.equal(batches.isWallClockTimeout(err, true), true)
      assert.equal(
        batches.isWallClockTimeout({ code: 137, signal: null }, true),
        false,
        'OOM-killed child',
      )
      assert.equal(batches.isWallClockTimeout({ signal: 'SIGKILL' }, false), false)
      assert.equal(batches.isWallClockTimeout(null, true), false)
      const plain = batches.osWallClockCommand('node', ['x'], 1000, { timeoutBin: null })
      assert.deepEqual(plain, { file: 'node', args: ['x'], timeoutMs: 1000, wrapped: false })
    })

    it('run-fast-tests.sh end to end: the per-file budget rides `timeout` and a sync hang reports TIMEOUT', async t => {
      const dir = tempDir(t, 'kovo-ft-e2e-')
      const testsDir = join(dir, 'tests')
      const shimDir = join(dir, 'bin')
      mkdirSync(testsDir)
      mkdirSync(shimDir)
      // `@isolated`: the hang rides the isolated path's OS wall clock (a warm process is SIGKILLed by the pool).
      writeFileSync(
        join(testsDir, 'hang.test.ts'),
        `// ${['@', 'isolated'].join('')}: sync hang\n${HANG_TEST}`,
      )
      writeFileSync(join(testsDir, 'ok.test.ts'), PASS_TEST)
      const q = join(dir, 'QUARANTINE.json')
      writeFileSync(q, JSON.stringify({ version: 2, maxQuarantinedCases: 0, entries: [] }))
      const realTimeout = batches.resolveOsTimeoutBin(process.env)
      assert.ok(realTimeout, 'coreutils timeout on PATH')
      const log = join(dir, 'timeout.log')
      // Records the runner's real budget argv, then shrinks it (55s -> 0.6s, kill-after 5s -> 0.3s) to stay < 5s.
      writeExec(
        join(shimDir, 'timeout'),
        `#!/bin/sh\nprintf '%s\\n' "$*" >> '${log}'\nshift 3\nexec '${realTimeout}' --signal=TERM --kill-after=0.3s 0.6s "$@"\n`,
      )
      // Hermetic budgets: drop the host's CI markers so the nested runner keeps its local (unscaled) 55s per-file
      // budget even when this suite itself runs under GitHub Actions (IS_CI would double it to 110s).
      const {
        KOVO_STATE_DIR: _s,
        KOVO_SUITE_STATE_ROOT: _r,
        CI: _ci,
        GITHUB_ACTIONS: _gha,
        ...rest
      } = process.env
      const t0 = Date.now()
      const runner = join(REPO_ROOT, 'scripts/run-fast-tests.sh')
      const flags = [
        '--suites-only',
        '--json',
        '--jobs',
        '2',
        '--tests-dir',
        testsDir,
        '--quarantine',
        q,
      ]
      const res = await runChild(t, 'bash', [runner, ...flags], {
        cwd: REPO_ROOT,
        env: {
          ...rest,
          PATH: `${shimDir}:${process.env.PATH}`,
          KOVO_STATE_DIR: join(dir, 'state'),
          KOVO_FAST_TEST_TIMINGS: '0',
          KOVO_NO_FLAKE_RETRY: '1',
        },
      })
      checkPerfBudget({
        file: import.meta.filename,
        name: 'runner-hung-child',
        ms: Date.now() - t0,
        budgetMs: 10_000,
      })
      assert.equal(res.code, 1, res.stderr)
      const out = JSON.parse(res.stdout) as {
        files: Array<{ file: string; ok: boolean }>
        failedFiles: Array<{ file: string; reason: string }>
      }
      assert.deepEqual(out.files.map(f => [f.file, f.ok]).sort(), [
        ['tests/hang.test.ts', false],
        ['tests/ok.test.ts', true],
      ])
      assert.deepEqual(
        out.failedFiles.map(f => [f.file, f.reason]),
        [['tests/hang.test.ts', '<timeout> — TIMEOUT (>55s)']],
      )
      // The one wrapped call site: the isolated hang file at its 55s per-file budget (ok.test.ts runs warm).
      const calls = readFileSync(log, 'utf8').trim().split('\n')
      const budgets = calls.map(c => {
        const m =
          /^--signal=TERM --kill-after=5s (\d+(?:\.\d+)?)s (\S+) .*--test-isolation=none /.exec(c)
        assert.ok(m && m[2] === process.execPath, c)
        return Number(m[1])
      })
      assert.deepEqual(budgets, [55], calls.join('\n'))
    })
  },
)
