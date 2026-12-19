/**
 * FLEET-CPU-OPTIMIZE a (<5s, real processes, temp repos):
 *   1. `run-static-checks.ts --shard k/n`: lanes partition every registry index exactly once (the bash
 *      `static_lane_range` in scripts/lib/gate-static.sh is the same formula), and concurrent lanes sharing one log dir
 *      write each check's static-<i>.log / .rc.t / .rc under its registry index plus one first-writer static-firstfail.
 *   2. `worker-gate.sh --preflight` runs the registry in shared-parse lanes (one pid per lane, not per check) with
 *      NODE_COMPILE_CACHE exported, and still reports every failing check with its exit code.
 *   3. `withScratchWorktree` reuses a stable `gate-slot-<n>/wt` path sequentially, hands concurrent holders
 *      distinct paths, reclaims a dead holder's lock, and recovers a slot checkout left behind by a crash.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir, hostname } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { parseStaticCheckShard, staticCheckShardRange } from '../scripts/run-static-checks.ts'
import { withScratchWorktree } from '../scripts/lib/with-scratch-worktree.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { shipGateTscHelper, writeStubTypescript } from './helpers/gate-tsc-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const RUNNER = join(ROOT, 'scripts/run-static-checks.ts')
const GATE_STATIC_LIB = join(ROOT, 'scripts/lib/gate-static.sh')
const SCRATCH = join(homedir(), '.cache', 'kovo', 'tmp')

function tempDir(t: TestContext, prefix: string): string {
  mkdirSync(SCRATCH, { recursive: true })
  const dir = mkdtempSync(join(SCRATCH, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function run(
  t: TestContext,
  cmd: string,
  args: string[],
  cwd: string,
  env: NodeJS.ProcessEnv = process.env,
) {
  return new Promise<{ code: number | null; out: string }>(resolve => {
    const { child } = spawnDisposable(t, cmd, args, { cwd, env, stdio: ['ignore', 'pipe', 'pipe'] })
    let out = ''
    child.stdout!.on('data', d => (out += d))
    child.stderr!.on('data', d => (out += d))
    child.on('close', code => resolve({ code, out }))
  })
}

describe('run-static-checks --shard lanes', () => {
  test('lanes partition every index exactly once and match the bash lane formula', () => {
    const cases: string[] = []
    for (let count = 0; count <= 45; count += 1) {
      for (let n = 1; n <= 6; n += 1) {
        const seen: number[] = []
        for (let k = 1; k <= n; k += 1) {
          const { start, end } = staticCheckShardRange(count, { k, n })
          for (let i = start; i < end; i += 1) seen.push(i)
          cases.push(`${count} ${k} ${n} ${start} ${end}`)
        }
        assert.deepEqual(
          seen,
          Array.from({ length: count }, (_, i) => i),
          `${count}/${n}`,
        )
      }
    }
    const bash = spawnSync(
      'bash',
      [
        '-c',
        'source "$1"; while read -r m k n _; do echo "$m $k $n $(static_lane_range "$m" "$k" "$n")"; done',
        'lanes',
        GATE_STATIC_LIB,
      ],
      { input: `${cases.join('\n')}\n`, encoding: 'utf8' },
    )
    assert.equal(bash.status, 0, bash.stderr)
    assert.deepEqual(bash.stdout.trim().split('\n'), cases)
    assert.deepEqual(parseStaticCheckShard(' 2/4 '), { k: 2, n: 4 })
    for (const bad of ['0/3', '4/3', '1', 'a/b', '1/0'])
      assert.throws(() => parseStaticCheckShard(bad), /--shard/)
  })

  test('concurrent lanes share one log dir: registry-indexed rc/log/timing files, one firstfail', async t => {
    const dir = tempDir(t, 'static-lanes-')
    mkdirSync(join(dir, 'scripts'))
    const codes = [0, 3, 0, 0, 5, 0, 0]
    const specs = codes.map((code, i) => {
      writeFileSync(
        join(dir, 'scripts', `check-${i}.mjs`),
        `export function main() { console.log('check ${i} pid=' + process.pid); return ${code} }\n`,
      )
      return `check ${i}\tnode\tscripts/check-${i}.mjs`
    })
    writeFileSync(join(dir, 'specs.tsv'), `${specs.join('\n')}\n`)
    const lane = (shard: string) =>
      run(
        t,
        process.execPath,
        [RUNNER, '--specs', 'specs.tsv', '--shard', shard, '--log-dir', 'logs'],
        dir,
      )
    const lanes = await Promise.all(['1/3', '2/3', '3/3'].map(lane))
    assert.deepEqual(
      lanes.map(l => l.code),
      [1, 0, 1], // blocks [0,2) [2,4) [4,7): checks 1 and 4 fail
      lanes.map(l => l.out).join('\n'),
    )
    const pids = new Set<string>()
    codes.forEach((code, i) => {
      const log = readFileSync(join(dir, 'logs', `static-${i}.log`), 'utf8')
      assert.match(log, new RegExp(`^check ${i} pid=\\d+\\n$`))
      pids.add(log.split('pid=')[1]!.trim())
      assert.equal(readFileSync(join(dir, 'logs', `static-${i}.rc`), 'utf8'), `${code}\n`)
      const [t0, t1] = readFileSync(join(dir, 'logs', `static-${i}.rc.t`), 'utf8')
        .trim()
        .split(' ')
      assert.match(t0!, /^\d+\.\d{6}$/)
      assert.ok(Number(t1) >= Number(t0), 'rc.t is <start> <end> in EPOCHREALTIME format')
    })
    assert.equal(pids.size, 3, 'one process per lane, never one per check')
    assert.match(readFileSync(join(dir, 'logs', 'static-firstfail'), 'utf8'), /^check [14]$/)
    assert.equal(
      readdirSync(join(dir, 'logs')).filter(f => f.endsWith('.rc')).length,
      codes.length,
      'no dropped or duplicated checks',
    )

    const empty = await lane('1/9')
    assert.equal(empty.code, 0, empty.out)
    assert.match(empty.out, /lane 1\/9 owns no checks/)
    const mixed = await run(
      t,
      process.execPath,
      [RUNNER, '--specs', 'specs.tsv', '--shard', '1/2', '--only', 'check-0'],
      dir,
    )
    assert.equal(mixed.code, 2)
    assert.match(mixed.out, /mutually exclusive/)
  })
})

describe('worker-gate.sh static lanes', () => {
  test('preflight runs the registry in shared-parse lanes and reports each failing check', t => {
    const repo = tempDir(t, 'gate-lanes-')
    const git = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
    git('init', '-q', '-b', 'fixture')
    const tree = git('write-tree')
    git(
      'update-ref',
      'HEAD',
      git('-c', 'user.name=f', '-c', 'user.email=f@e', 'commit-tree', tree, '-m', 'f'),
    )
    mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
    copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
    symlinkSync(GATE_STATIC_LIB, join(repo, 'scripts/lib/gate-static.sh'))
    symlinkSync(RUNNER, join(repo, 'scripts/run-static-checks.ts'))
    shipGateTscHelper(repo)
    writeStubTypescript(join(repo, 'node_modules'))
    const home = join(repo, 'home')
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      HOME: home,
      KOVO_TMPDIR: join(repo, 'scratch'),
      KOVO_GATE_FIXTURE_REPO: '1',
      KOVO_GATE_FULL: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_CPUS: '8',
      KOVO_GATE_STATIC_LANES: '3',
      KOVO_PREFLIGHT_SKIP_TESTS: '1',
    }
    delete env.NODE_COMPILE_CACHE
    delete env.KOVO_GATE_BASE_REF
    const print = spawnSync('bash', ['scripts/worker-gate.sh', '--print-static-checks'], {
      cwd: repo,
      env,
      encoding: 'utf8',
    })
    assert.equal(print.status, 0, print.stderr)
    const scripts = print.stdout
      .trim()
      .split('\n')
      .map(line => line.split('\t')[2]!)
    assert.ok(scripts.length >= 6, print.stdout)
    const failing = new Map([
      ['scripts/check-v8-contamination.ts', 7],
      ['scripts/check-fixture-contamination.ts', 9],
    ])
    for (const script of [...scripts, 'scripts/check-unwired.ts']) {
      const code = failing.get(script) ?? 0
      writeFileSync(
        join(repo, script),
        [
          "import { appendFileSync } from 'node:fs'",
          'export function main() {',
          `  appendFileSync('pids.log', process.pid + ' ' + process.env.NODE_COMPILE_CACHE + '\\n')`,
          `  console.log('${script} diagnostic')`,
          `  return ${code}`,
          '}',
          // Run as a CLI (check-unwired is its own gate job); in a lane the runner imports it and calls main().
          'if (process.argv[1] === new URL(import.meta.url).pathname) process.exitCode = main()',
          '',
        ].join('\n'),
      )
    }
    const gate = spawnSync('bash', ['scripts/worker-gate.sh', '--preflight'], {
      cwd: repo,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    const output = gate.stdout + gate.stderr
    assert.ifError(gate.error)
    assert.equal(gate.status, 1, output)
    assert.match(
      output,
      new RegExp(`static checks: ${scripts.length} in 3 shared-parse lane\\(s\\), 0 forked`),
    )
    assert.match(
      output,
      /== v8 anti-contamination lint\nscripts\/check-v8-contamination\.ts diagnostic\n/,
    )
    assert.match(output, /FAILED: v8 anti-contamination lint \(exit 7\)/)
    assert.match(output, /FAILED: fixture-contamination ratchet lint \(exit 9\)/)
    assert.match(output, /worker-gate: PREFLIGHT FAIL/)
    const rows = readFileSync(join(repo, 'pids.log'), 'utf8').trim().split('\n')
    // Every registry check ran in one of 3 lane processes (+ check-unwired, still its own gate job).
    assert.equal(rows.length, scripts.length + 1)
    assert.equal(new Set(rows.map(r => r.split(' ')[0])).size, 4, rows.join('\n'))
    for (const row of rows)
      assert.equal(row.split(' ')[1], join(home, '.cache/kovo/node-compile-cache'))
  })
})

describe('withScratchWorktree gate slots', () => {
  function repoFixture(t: TestContext) {
    const dir = tempDir(t, 'gate-slot-')
    const repo = join(dir, 'repo')
    const tmp = join(dir, 'tmp')
    mkdirSync(repo)
    const sh = (...args: string[]) =>
      execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
    sh('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), 'one\n')
    sh('add', '-A')
    sh('-c', 'user.name=f', '-c', 'user.email=f@e', 'commit', '-q', '-m', 'one')
    const sha = sh('rev-parse', 'HEAD')
    const git = (cwd: string, args: string[]) => ({
      code: spawnSync('git', args, { cwd, stdio: 'ignore' }).status ?? 1,
    })
    const env = { ...process.env, KOVO_TMPDIR: tmp }
    const scratch = <T>(fn: (wt: string) => T) =>
      withScratchWorktree({ repoRoot: repo, sha, env, git, prefix: 'kovo-test-' }, wt => fn(wt))
    const worktrees = () =>
      sh('worktree', 'list', '--porcelain')
        .split('\n')
        .filter(l => l.startsWith('worktree ')).length
    return { repo, tmp, sha, scratch, worktrees }
  }

  test('sequential runs reuse one stable slot path; nested holders get distinct paths', t => {
    const { tmp, scratch, worktrees } = repoFixture(t)
    const first = scratch(wt => [wt, readFileSync(join(wt, 'a.txt'), 'utf8')])
    const second = scratch(wt => wt)
    assert.deepEqual(first, [join(tmp, 'gate-slot-0', 'wt'), 'one\n'])
    assert.equal(second, first[0], 'the compile-cache key (absolute path) is stable across runs')
    assert.equal(existsSync(first[0]!), false, 'the checkout is removed after each run')
    assert.equal(existsSync(join(tmp, 'gate-slot-0.lock')), false, 'the slot lock is released')
    assert.equal(worktrees(), 1)
    let inner: unknown
    const outer = scratch(o => {
      inner = scratch(i => i)
      return o
    })
    assert.equal(outer, join(tmp, 'gate-slot-0', 'wt'))
    assert.notEqual(inner, outer, 'a held slot is never shared')
    assert.equal(worktrees(), 1)
  })

  test('two processes holding slots at once get distinct slot paths', async t => {
    const { repo, tmp, sha } = repoFixture(t)
    const mod = pathToFileURL(join(ROOT, 'scripts/lib/with-scratch-worktree.mts')).href
    const holder = [
      `import { withScratchWorktree } from ${JSON.stringify(mod)}`,
      "import { spawnSync } from 'node:child_process'",
      "import { existsSync, writeFileSync } from 'node:fs'",
      "const git = (cwd, args) => ({ code: spawnSync('git', args, { cwd, stdio: 'ignore' }).status ?? 1 })",
      `const [repo, sha, me, peer] = process.argv.slice(1)`,
      "withScratchWorktree({ repoRoot: repo, sha, env: process.env, git, prefix: 'kovo-test-' }, wt => {",
      '  writeFileSync(me, wt)',
      '  const until = Date.now() + 3000',
      '  while (!existsSync(peer) && Date.now() < until) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10)',
      '})',
    ].join('\n')
    const env = { ...process.env, KOVO_TMPDIR: tmp }
    const [a, b] = [join(tmp, '..', 'a.path'), join(tmp, '..', 'b.path')]
    const procs = await Promise.all([
      run(t, process.execPath, ['--input-type=module', '-e', holder, repo, sha, a, b], repo, env),
      run(t, process.execPath, ['--input-type=module', '-e', holder, repo, sha, b, a], repo, env),
    ])
    assert.deepEqual(
      procs.map(p => p.code),
      [0, 0],
      procs.map(p => p.out).join('\n'),
    )
    const paths = [readFileSync(a, 'utf8'), readFileSync(b, 'utf8')]
    assert.notEqual(paths[0], paths[1])
    assert.ok(paths.includes(join(tmp, 'gate-slot-0', 'wt')), paths.join(' '))
  })

  test('a dead holder lock is reclaimed and its leftover checkout is replaced', t => {
    const { repo, tmp, scratch, worktrees } = repoFixture(t)
    const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
      encoding: 'utf8',
    }).stdout
    mkdirSync(join(tmp, 'gate-slot-0.lock'), { recursive: true })
    writeFileSync(join(tmp, 'gate-slot-0.lock', 'owner'), `${hostname()}\t${dead}\n`)
    // The killed holder also left its registered checkout behind (dirty).
    execFileSync('git', ['worktree', 'add', '-q', '--detach', join(tmp, 'gate-slot-0', 'wt')], {
      cwd: repo,
    })
    writeFileSync(join(tmp, 'gate-slot-0', 'wt', 'a.txt'), 'dirty\n')
    const seen = scratch(wt => [wt, readFileSync(join(wt, 'a.txt'), 'utf8')])
    assert.deepEqual(seen, [join(tmp, 'gate-slot-0', 'wt'), 'one\n'])
    assert.equal(worktrees(), 1)

    // A live holder (this process) keeps its slot: the next run takes another path.
    mkdirSync(join(tmp, 'gate-slot-0.lock'))
    writeFileSync(join(tmp, 'gate-slot-0.lock', 'owner'), `${hostname()}\t${process.pid}\n`)
    assert.notEqual(
      scratch(wt => wt),
      join(tmp, 'gate-slot-0', 'wt'),
    )
    assert.ok(existsSync(join(tmp, 'gate-slot-0.lock', 'owner')), 'a live lock is never stolen')
  })
})
