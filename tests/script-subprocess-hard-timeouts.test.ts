/**
 * Hard subprocess wall clocks for the two long-running script drivers (BL-R3 Scripts Track B, operator-approved):
 *
 *   1. `scripts/run-static-checks.ts` (bls-15 D-F5): a hung subprocess check is killed at `--check-timeout-ms` and the
 *      run continues; a hung in-process check stops the run, names the checks that did not run, and the CLI exits hard.
 *   2. `scripts/kernel-redblue-loop.mjs` (bls-05 K-18b): a hung dispatch / fuzz step is killed at its timeout flag and
 *      the loop ends `status=timeout`; a hung or failing git read fails closed instead of reading as "no commits".
 *
 * Every CLI case spawns the real script against throwaway fixtures (PATH-free node children), bounded well under 5s.
 */
import { describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUNNER = join(REPO_ROOT, 'scripts', 'run-static-checks.ts')
const LOOP = join(REPO_ROOT, 'scripts', 'kernel-redblue-loop.mjs')
const BYPASS = 'k9-redblue-timeout-fp'
const HANG = 'setInterval(() => {}, 1000)\n'

interface RunResult {
  code: number
  output: string
  timedOut?: boolean
}
interface RunOpts {
  cwd?: string
  timeoutMs?: number
}
type Runner = (command: string, args: string[], opts: RunOpts) => Promise<RunResult>
interface LoopModule {
  parseArgs(argv: string[]): Record<string, unknown>
  runRedBlueLoop(
    options: Record<string, unknown>,
    deps?: Record<string, unknown>,
  ): Promise<{ exitCode: number; status: string; summary?: string }>
  DEFAULT_DISPATCH_TIMEOUT_MS: number
  DEFAULT_STEP_TIMEOUT_MS: number
  GIT_STEP_TIMEOUT_MS: number
}
const loopMod = (await import(pathToFileURL(LOOP).href)) as LoopModule

class Sink {
  text = ''
  write(s: string) {
    this.text += s
    return true
  }
}

function tmp(): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-hard-timeouts-'))
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) }
}

const node = (args: string[], cwd: string, env: Record<string, string> = {}) =>
  spawnSync(process.execPath, args, {
    cwd,
    encoding: 'utf8',
    timeout: 20_000,
    env: { ...process.env, ...env, NODE_TEST_CONTEXT: undefined } as NodeJS.ProcessEnv,
  })

describe('run-static-checks: per-check hard wall clock', () => {
  it('kills a hung subprocess check at --check-timeout-ms, reports exit 124, and still runs the next check', () => {
    const t = tmp()
    try {
      writeFileSync(join(t.dir, 'hang.mjs'), HANG)
      writeFileSync(join(t.dir, 'ok.mjs'), "console.log('ok-check-ran')\n")
      writeFileSync(
        join(t.dir, 'specs.tsv'),
        'hung check\tnode\thang.mjs\nfine check\tnode\tok.mjs\n',
      )
      const t0 = Date.now()
      // The per-check clock also bounds ok.mjs: leave room for a cold node start under gate concurrency.
      const r = node([RUNNER, '--specs', 'specs.tsv', '--check-timeout-ms', '1500'], t.dir)
      assert.equal(r.error, undefined, 'runner exits on its own')
      assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
      assert.ok(Date.now() - t0 < 10_000)
      assert.match(r.stdout, /TIMEOUT hang\.mjs exceeded 1500ms \(subprocess; SIGTERM/)
      assert.match(r.stdout, /FAILED: hung check \(exit 124\)/)
      assert.match(r.stdout, /ok-check-ran/)
      assert.match(r.stdout, /timed out \(>1500ms\): hung check/)
      assert.doesNotMatch(r.stdout, /NOT RUN/)
    } finally {
      t.cleanup()
    }
  })

  it('stops after a hung in-process check, lists the checks that did not run, and exits hard', () => {
    const t = tmp()
    try {
      writeFileSync(
        join(t.dir, 'stuck.mjs'),
        `export async function main() {\n  ${HANG}  await new Promise(() => {})\n}\n`,
      )
      writeFileSync(join(t.dir, 'ok.mjs'), "console.log('ok-check-ran')\n")
      writeFileSync(
        join(t.dir, 'specs.tsv'),
        'stuck check\tnode\tstuck.mjs\nfine check\tnode\tok.mjs\n',
      )
      const r = node([RUNNER, '--specs', 'specs.tsv', '--check-timeout-ms', '400'], t.dir)
      assert.equal(r.error, undefined, 'abandoned in-process work must not keep the runner alive')
      assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
      assert.match(r.stdout, /TIMEOUT stuck\.mjs exceeded 400ms \(in-process; abandoned/)
      assert.match(r.stdout, /NOT RUN after in-process timeout: fine check/)
      assert.doesNotMatch(r.stdout, /ok-check-ran/)
    } finally {
      t.cleanup()
    }
  })

  it('rejects a non-positive or non-integer --check-timeout-ms as a config error (exit 2)', () => {
    const t = tmp()
    try {
      writeFileSync(join(t.dir, 'specs.tsv'), 'x\tnode\tx.mjs\n')
      for (const bad of ['0', '1.5', 'soon']) {
        const r = node([RUNNER, '--specs', 'specs.tsv', '--check-timeout-ms', bad], t.dir)
        assert.equal(r.status, 2, bad)
        assert.match(r.stderr, /--check-timeout-ms must be an integer/)
      }
    } finally {
      t.cleanup()
    }
  })
})

describe('kernel-redblue-loop: bounded children', () => {
  const setupWorktree = () => {
    const t = tmp()
    const worktree = join(t.dir, 'wt')
    mkdirSync(join(worktree, 'tests'), { recursive: true })
    writeFileSync(
      join(worktree, 'tests', 'fuzz.test.ts'),
      "import test from 'node:test'\ntest('fuzz', () => {})\n",
    )
    return { ...t, worktree, logDir: join(t.dir, 'logs') }
  }

  it('defaults and validates --dispatch-timeout-ms / --step-timeout-ms', () => {
    const base = ['--worktree', '/w', '--base', 'main', '--bypass-id', BYPASS]
    const d = loopMod.parseArgs(base)
    assert.equal(d.dispatchTimeoutMs, loopMod.DEFAULT_DISPATCH_TIMEOUT_MS)
    assert.equal(d.stepTimeoutMs, loopMod.DEFAULT_STEP_TIMEOUT_MS)
    assert.equal(loopMod.parseArgs([...base, '--step-timeout-ms', '1500']).stepTimeoutMs, 1500)
    assert.throws(() => loopMod.parseArgs([...base, '--dispatch-timeout-ms', '0']), /between 1 and/)
    assert.throws(
      () => loopMod.parseArgs([...base, '--step-timeout-ms', '999999999999']),
      /between 1 and/,
    )
  })

  it('CLI: a hung reviewer dispatch is killed at --dispatch-timeout-ms and the loop ends status=timeout', () => {
    const s = setupWorktree()
    try {
      const g = (...a: string[]) => spawnSync('git', a, { cwd: s.worktree, encoding: 'utf8' })
      g('init', '-q', '-b', 'kernel-branch')
      g('config', 'user.email', 't@example.invalid')
      g('config', 'user.name', 't')
      g('config', 'commit.gpgsign', 'false')
      g('add', '-A')
      g('commit', '-q', '-m', 'init', '--no-verify')
      const bin = join(s.dir, 'hung-dispatch.mjs')
      writeFileSync(bin, HANG)
      const t0 = Date.now()
      const r = node(
        [
          LOOP,
          '--worktree',
          s.worktree,
          '--base',
          'HEAD',
          '--bypass-id',
          BYPASS,
          '--fuzz-test',
          'tests/fuzz.test.ts',
          '--dispatch-timeout-ms',
          '400',
        ],
        s.dir,
        { KOVO_REDBLUE_DISPATCH_BIN: bin, KOVO_REDBLUE_LOG_DIR: s.logDir },
      )
      assert.equal(r.error, undefined)
      assert.equal(r.status, 1, `${r.stdout}\n${r.stderr}`)
      assert.ok(Date.now() - t0 < 15_000)
      const lines = r.stdout.trim().split('\n')
      assert.match(
        lines[0]!,
        /^\[kernel-redblue\] DONE status=timeout exit=1 rounds=1 head=[0-9a-f]{7,} /,
      )
      assert.match(
        r.stdout,
        /reviewer dispatch timed out after 400ms in round 1 \(--dispatch-timeout-ms\)/,
      )
    } finally {
      s.cleanup()
    }
  })

  const fakeLoop = async (
    git: (args: string[]) => RunResult,
    fuzz: RunResult = { code: 0, output: '' },
  ) => {
    const s = setupWorktree()
    const calls: Array<{ command: string; args: string[]; timeoutMs?: number }> = []
    const run: Runner = async (command, args, opts) => {
      calls.push({ command, args, timeoutMs: opts.timeoutMs })
      if (command === 'git') return git(args)
      if (args[0] === '--test') return fuzz
      throw new Error(`unexpected child ${command} ${args.join(' ')}`)
    }
    try {
      const stdout = new Sink()
      const res = await loopMod.runRedBlueLoop(
        {
          worktree: s.worktree,
          base: 'main',
          bypassId: BYPASS,
          logDir: s.logDir,
          fuzzTest: 'tests/fuzz.test.ts',
          stepTimeoutMs: 700,
        },
        { run, stdout, stderr: new Sink() },
      )
      return { res, calls, stdout: stdout.text }
    } finally {
      s.cleanup()
    }
  }
  const shortHead = (args: string[]): RunResult | null =>
    args.includes('--short') ? { code: 0, output: 'abc1234' } : null

  it('a hung git read fails closed with status=timeout (never read as an empty log / clean tree)', async () => {
    const { res, calls, stdout } = await fakeLoop(
      a => shortHead(a) ?? { code: 124, output: '', timedOut: true },
    )
    assert.equal(res.status, 'timeout')
    assert.equal(res.exitCode, 1)
    assert.match(
      stdout,
      new RegExp(`git rev-parse timed out after ${loopMod.GIT_STEP_TIMEOUT_MS}ms`),
    )
    assert.ok(
      calls
        .filter(c => c.command === 'git')
        .every(c => c.timeoutMs === loopMod.GIT_STEP_TIMEOUT_MS),
    )
    assert.equal(
      calls.some(c => c.command === process.execPath && c.args[0] !== '--test'),
      false,
      'no dispatch after a git timeout',
    )
  })

  it('a failing git read fails closed with status=error naming the exit code', async () => {
    const { res, stdout } = await fakeLoop(
      a => shortHead(a) ?? { code: 128, output: 'fatal: not a git repository' },
    )
    assert.equal(res.status, 'error')
    assert.match(stdout, /git rev-parse exited 128/)
  })

  it('a hung fuzz gate ends status=timeout at --step-timeout-ms without dispatching an author fix', async () => {
    const { res, calls, stdout } = await fakeLoop(a => shortHead(a) ?? { code: 0, output: '' }, {
      code: 124,
      output: '',
      timedOut: true,
    })
    assert.equal(res.status, 'timeout')
    assert.match(
      stdout,
      /fuzz gate node --test tests\/fuzz\.test\.ts timed out after 700ms \(--step-timeout-ms\)/,
    )
    assert.equal(calls.find(c => c.args[0] === '--test')?.timeoutMs, 700)
    assert.equal(calls.filter(c => c.args[0] === '--test').length, 1)
  })
})
