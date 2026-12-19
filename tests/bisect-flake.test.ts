/**
 * bisect-flake.mts: flake-rate measurement + first-bad-commit bisect. Unit cases use injected
 * runner/probe stubs; real-process cases spawn the actual CLI against hermetic temp git repos.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'bisect-flake.mts')
const mod = (await import(pathToFileURL(SCRIPT).href)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function tempRoot(): string {
  const d = mkdtempSync(join(tmpdir(), 'bisect-flake-test-'))
  roots.push(d)
  return d
}

const PASS_TEST = `import { test } from 'node:test'\ntest('ok', () => {})\n`
const FAIL_TEST = `import { test } from 'node:test'\nimport assert from 'node:assert/strict'
test('regressed', () => { assert.fail('regressed-at-c4') })\n`

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', args, { cwd, encoding: 'utf8' }).trim()
}

/** Temp repo with commits c1..cN; `bodyFor(i)` gives `flake.test.mjs` content at commit i. */
function makeRepo(root: string, n: number, bodyFor: (i: number) => string): string[] {
  const repo = join(root, 'repo')
  mkdirSync(repo)
  git(repo, 'init', '--quiet', '--initial-branch=main')
  git(repo, 'config', 'user.email', 'qa@example.test')
  git(repo, 'config', 'user.name', 'qa')
  git(repo, 'config', 'commit.gpgsign', 'false')
  const shas: string[] = []
  for (let i = 1; i <= n; i++) {
    writeFileSync(join(repo, 'flake.test.mjs'), bodyFor(i))
    writeFileSync(join(repo, 'step.txt'), `${i}\n`)
    git(repo, 'add', '-A')
    git(repo, 'commit', '--quiet', '-m', `c${i}`)
    shas.push(git(repo, 'rev-parse', 'HEAD'))
  }
  return shas
}

function stubRun(failAt: Set<number>, message = 'boom') {
  return async (index: number) =>
    failAt.has(index)
      ? {
          exitCode: 1,
          signal: null,
          timedOut: false,
          elapsedMs: 20 + index,
          stdout: `TAP version 13\nnot ok 1 - flaky\n  ---\n  error: '${message} #${index}'\n  ...\n`,
          stderr: '',
        }
      : {
          exitCode: 0,
          signal: null,
          timedOut: false,
          elapsedMs: 10 + index,
          stdout: 'ok 1\n',
          stderr: '',
        }
}

describe('measureFlakeRate (injected runner)', () => {
  it('(a) 0/N failures reports not_reproduced', async () => {
    const m = await mod.measureFlakeRate({
      testPath: 't.ts',
      runs: 5,
      concurrency: 1,
      runOnce: stubRun(new Set()),
    })
    assert.equal(m.status, 'not_reproduced')
    assert.equal(m.failures, 0)
    assert.equal(m.passes, 5)
    assert.equal(m.rate, 0)
    assert.equal(m.firstErrorLine, null)
    assert.deepEqual([m.elapsed.minMs, m.elapsed.maxMs, m.elapsed.meanMs], [10, 14, 12])
  })

  it('(b) intermittent 2/10 computes exact rate and first error line under concurrency', async () => {
    const m = await mod.measureFlakeRate({
      testPath: 't.ts',
      runs: 10,
      concurrency: 3,
      runOnce: stubRun(new Set([7, 3])),
    })
    assert.equal(m.status, 'flaky')
    assert.equal(m.failures, 2)
    assert.equal(m.passes, 8)
    assert.equal(m.rate, 0.2)
    assert.deepEqual(m.failingRuns, [3, 7])
    assert.equal(m.firstErrorLine, "error: 'boom #3'")
  })

  it('keeps incomplete runs from certifying a flake rate or a bisect verdict', async () => {
    const pass = await stubRun(new Set())(0)
    for (const runOnce of [
      async () => ({ ...pass, exitCode: 75 }),
      async () => ({ ...pass, exitCode: null, signal: 'SIGTERM', timedOut: true }),
      async () => ({ spawnError: 'spawn ENOENT', elapsedMs: 0 }),
    ]) {
      const m = await mod.measureFlakeRate({ testPath: 't.ts', runs: 1, concurrency: 1, runOnce })
      assert.equal(m.status, 'inconclusive')
      assert.deepEqual([m.passes, m.failures, m.rate], [0, 0, null])
    }
  })

  it('rejects non-positive runs/concurrency', async () => {
    await assert.rejects(
      mod.measureFlakeRate({ testPath: 't', runs: 0, concurrency: 1, runOnce: stubRun(new Set()) }),
    )
    await assert.rejects(
      mod.measureFlakeRate({ testPath: 't', runs: 1, concurrency: 0, runOnce: stubRun(new Set()) }),
    )
  })
})

describe('buildBisectPlan + bisectFirstBad (injected probe)', () => {
  const commits = Array.from({ length: 11 }, (_, i) => `sha${i + 1}`)

  it('(c) binary search locates the exact introducing commit for every position', async () => {
    const plan = mod.buildBisectPlan({ good: 'sha0', bad: 'sha11', commits })
    assert.equal(plan.maxSteps, 4)
    for (let k = 0; k < commits.length; k++) {
      const probed: string[] = []
      const probe = async (sha: string) => {
        probed.push(sha)
        return {
          kind: 'conclusive',
          value: { failures: commits.indexOf(sha) >= k ? 1 : 0, runs: 10 },
        }
      }
      const verdict = await mod.bisectFirstBad({ plan, probe })
      assert.equal(verdict.kind, 'conclusive')
      const { firstBad, steps } = verdict
      assert.equal(firstBad, commits[k])
      assert.ok(steps.length <= plan.maxSteps, `k=${k} took ${steps.length} steps`)
      assert.equal(new Set(probed).size, probed.length, 'never probes a commit twice')
      assert.ok(!probed.includes('sha11'), 'bad is known bad and never re-probed')
    }
  })

  it('stops at a commit without a verdict instead of moving either bound', async () => {
    const plan = mod.buildBisectPlan({ good: 'sha0', bad: 'sha11', commits })
    const probed: string[] = []
    const fault = { kind: 'inconclusive', fault: 'timeout', detail: 'wall clock expired' }
    const result = await mod.bisectFirstBad({
      plan,
      probe: async (sha: string) => {
        probed.push(sha)
        return fault
      },
    })
    assert.deepEqual(probed, ['sha6'])
    assert.deepEqual(result, { kind: 'inconclusive', sha: 'sha6', fault })
  })

  it('rejects empty or mis-terminated ancestry paths', () => {
    assert.throws(() => mod.buildBisectPlan({ good: 'a', bad: 'b', commits: [] }), /ancestor/)
    assert.throws(() => mod.buildBisectPlan({ good: 'a', bad: 'b', commits: ['x'] }), /end at b/)
  })
})

describe('bisect-flake CLI (real process, temp git repos)', { concurrency: true }, () => {
  it('measures an intermittent flake in the working tree (text report, exit 1)', () => {
    const root = tempRoot()
    const counter = join(root, 'count')
    writeFileSync(counter, '0')
    const body = `import { test } from 'node:test'
import { readFileSync, writeFileSync } from 'node:fs'
test('tick', () => {
  const n = Number(readFileSync(${JSON.stringify(counter)}, 'utf8')) + 1
  writeFileSync(${JSON.stringify(counter)}, String(n))
  if (n % 2 === 0) throw new Error('flake-tick-' + n)
})\n`
    writeFileSync(join(root, 'tick.test.mjs'), body)
    const r = spawnSync(process.execPath, [SCRIPT, '--test', 'tick.test.mjs', '--runs', '4'], {
      cwd: root,
      encoding: 'utf8',
    })
    assert.equal(r.status, 1, r.stderr)
    const lines = r.stdout.trim().split('\n')
    assert.equal(lines.length, 5, r.stdout)
    assert.match(lines[1], /failures 2 {2}rate 50\.0% {2}status flaky/)
    assert.match(lines[3], /^first error: error: 'flake-tick-2'$/)
    assert.match(lines[4], /not requested/)
  })

  it('bisects to the first bad commit in a temp worktree and leaves the checkout untouched', () => {
    const root = tempRoot()
    const shas = makeRepo(root, 7, i => (i >= 4 ? FAIL_TEST : PASS_TEST))
    const repo = join(root, 'repo')
    const wtRoot = join(root, 'wts')
    const args = [SCRIPT, '--test', 'flake.test.mjs', '--runs', '2', '--concurrency', '2']
    args.push('--good', shas[0], '--worktree-root', wtRoot, '--json')
    const r = spawnSync(process.execPath, args, { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 1, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.equal(report.status, 'always_fails')
    assert.equal(report.sha, shas[6])
    assert.equal(report.bisect.status, 'found')
    assert.equal(report.bisect.firstBad, shas[3])
    assert.equal(report.bisect.firstBadSubject, 'c4')
    assert.equal(report.bisect.candidates, 6)
    assert.match(report.firstErrorLine, /regressed-at-c4/)
    assert.equal(report.cleanup.removed, true)
    assert.deepEqual(readdirSync(wtRoot), [])
    assert.equal(git(repo, 'worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
    assert.equal(git(repo, 'rev-parse', 'HEAD'), shas[6])
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('skips bisect when --bad does not reproduce', () => {
    const root = tempRoot()
    const shas = makeRepo(root, 2, () => PASS_TEST)
    const args = [SCRIPT, '--test', 'flake.test.mjs', '--runs', '1', '--good', shas[0]]
    args.push('--worktree-root', join(root, 'wts'))
    const r = spawnSync(process.execPath, args, { cwd: join(root, 'repo'), encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /status not_reproduced/)
    assert.match(r.stdout, /bisect: skipped — HEAD did not reproduce in 1 runs/)
  })

  it('reports a real timeout as inconclusive (exit 75)', () => {
    const root = tempRoot()
    writeFileSync(join(root, 'hang.test.mjs'), 'setInterval(() => {}, 60_000)\n')
    const r = spawnSync(
      process.execPath,
      [SCRIPT, '--test', 'hang.test.mjs', '--runs', '1', '--timeout-ms', '1000', '--json'],
      { cwd: root, encoding: 'utf8', timeout: 4000 },
    )
    assert.equal(r.status, 75, r.stderr || r.stdout)
    assert.equal(JSON.parse(r.stdout).status, 'inconclusive')
  })

  it('reports a real spawn error as inconclusive (exit 75)', () => {
    const root = tempRoot()
    const preload = join(root, 'preload.mjs')
    writeFileSync(preload, `process.execPath = ${JSON.stringify(join(root, 'missing-node'))}\n`)
    const r = spawnSync(
      process.execPath,
      ['--import', preload, SCRIPT, '--test', 'sample.test.mjs', '--runs', '1', '--json'],
      { cwd: root, encoding: 'utf8', timeout: 4000 },
    )
    assert.equal(r.status, 75, r.stderr || r.stdout)
    const { status, inconclusiveRuns } = JSON.parse(r.stdout)
    assert.equal(status, 'inconclusive')
    assert.equal(inconclusiveRuns[0].fault, 'spawn')
  })

  it('usage errors exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--runs', '3'], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /--test <path> is required/)
  })

  it('SIGTERM kills in-flight runs and removes the temp worktree', async t => {
    const root = tempRoot()
    const pidFile = join(root, 'pid')
    const hang = `import { test } from 'node:test'\nimport { writeFileSync } from 'node:fs'
test('hang', async () => {
  writeFileSync(${JSON.stringify(pidFile)}, String(process.pid))
  await new Promise(r => setTimeout(r, 30_000))
})\n`
    const shas = makeRepo(root, 2, () => hang)
    const repo = join(root, 'repo')
    const wtRoot = join(root, 'wts')
    const args = [SCRIPT, '--test', 'flake.test.mjs', '--runs', '1', '--good', shas[0]]
    args.push('--worktree-root', wtRoot)
    const { child } = spawnDisposable(t, process.execPath, args, { cwd: repo, stdio: 'ignore' })
    const exited = new Promise<number | null>(r => child.on('exit', code => r(code)))
    const deadline = Date.now() + 4000
    while (!existsSync(pidFile) && Date.now() < deadline) await new Promise(r => setTimeout(r, 25))
    assert.ok(existsSync(pidFile), 'test run never started')
    const testPid = Number(readFileSync(pidFile, 'utf8'))
    child.kill('SIGTERM')
    assert.equal(await exited, 143)
    assert.deepEqual(readdirSync(wtRoot), [])
    assert.equal(git(repo, 'worktree', 'list', '--porcelain').match(/^worktree /gm)?.length, 1)
    await new Promise(r => setTimeout(r, 100))
    assert.throws(() => process.kill(testPid, 0), { code: 'ESRCH' }, 'test grandchild survived')
  })
})
