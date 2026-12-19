/**
 * Devbox routing with local disabled. The daemon CLIs and kernel checker use the real pool scheduler
 * over SSH/SCP shims with isolated Git fixtures.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  chmodSync,
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { runKernelCheck } from '../scripts/lib/kernel-check-offload.mts'
import { POOL_REPO_GENESIS, wallClock } from '../scripts/lib/post-job-placement.mts'
import type { RunResult, SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import { runPlacedPreEnqueueCheck } from '../scripts/lib/pre-enqueue-check.mts'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = 'kovo-worker-1'
const LOCAL_PARKED = JSON.stringify([{ name: 'local', disabled: true }, NODE])
const PLACED = { action: 'place', node: NODE, host: NODE, leaseId: 'lease-1', local: false }
const SCHEDULER = join(ROOT, 'scripts/pool-scheduler.mjs')

function scratch(t: TestContext): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-devbox-offload-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Hermetic env: isolated state/tmp, `local` parked, the pool on, no inherited git repo overrides. */
function parkedEnv(root: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'offload-test',
    GIT_AUTHOR_EMAIL: 'offload@test.invalid',
    GIT_COMMITTER_NAME: 'offload-test',
    GIT_COMMITTER_EMAIL: 'offload@test.invalid',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_COMPUTE_POOL: LOCAL_PARKED,
    KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0',
    CI: '',
    KOVO_POOL_OFF: '',
  }
  for (const k of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'KOVO_GATE_BASE_REF'])
    delete env[k]
  mkdirSync(join(root, 'state'), { recursive: true })
  mkdirSync(join(root, 'tmp'), { recursive: true })
  return env
}

function gitIn(repo: string, env: NodeJS.ProcessEnv) {
  return (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
}
function write(base: string, rel: string, body: string): void {
  mkdirSync(dirname(join(base, rel)), { recursive: true })
  writeFileSync(join(base, rel), body)
}
const flag = (args: readonly string[], f: string) => args[args.indexOf(f) + 1]

describe('pre-enqueue pinned tests with `local` parked', () => {
  /** Pool-served repo: main moved past the fork of agents/feat (a source + a test). */
  function setup(t: TestContext, poolServed = true) {
    const root = scratch(t)
    const env = { ...parkedEnv(root), NODE_TEST_CONTEXT: undefined }
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = gitIn(repo, env)
    const commit = (files: Record<string, string>) => {
      for (const [p, body] of Object.entries(files)) write(repo, p, body)
      git('add', '-A')
      git('commit', '-qm', `touch ${Object.keys(files).join(' ')}`)
      return git('rev-parse', 'HEAD')
    }
    git('init', '-q', '-b', 'main')
    if (poolServed) git('fetch', '-q', '--no-tags', ROOT, POOL_REPO_GENESIS)
    commit({ 'README.md': 'base\n' })
    git('checkout', '-qb', 'agents/feat')
    const tip = commit({ 'tests/a.test.ts': "import test from 'node:test'\ntest('a', () => {})\n" })
    git('checkout', '-q', 'main')
    const main = commit({ 'docs/main.md': 'main moved\n' })
    return { repo, env, main, tip }
  }

  type Res = { status: number | null; stdout?: string; stderr?: string }
  function fakeSpawn(pick: object, ...gates: Res[]) {
    const seen: { what: string; args: string[] }[] = []
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions) => {
      const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
      const local = cmd === 'bash' || (cmd === process.execPath && sub === null)
      const what = sub ?? (local ? `local:${[cmd, ...args].join(' ')}` : null)
      if (what === null) return spawnSync(cmd, args, { ...opts, encoding: 'utf8' })
      seen.push({ what, args })
      if (what === 'pick') return { status: 0, stdout: `${JSON.stringify(pick)}\n`, stderr: '' }
      if (what === 'remote-gate') return gates.shift()
      return { status: 0, stdout: '', stderr: '' }
    }
    return { seen, spawn: spawn as never, of: (w: string) => seen.filter(c => c.what === w) }
  }
  const TESTS = ['tests/a.test.ts']
  const verdict = `PRE_ENQUEUE_RESULT ${JSON.stringify({ ok: true, tsc: 'ok', elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'pinned', ran: TESTS })}`

  test('ships the pinned list to the placed node as tree --files; nothing runs on this host', t => {
    const s = setup(t)
    const gate = {
      status: 0,
      stdout: `${JSON.stringify({ ok: true, exitCode: 0 })}\n`,
      stderr: `${verdict}\n`,
    }
    const f = fakeSpawn(PLACED, gate)
    const lines: string[] = []
    const r = runPlacedPreEnqueueCheck(
      { repoRoot: s.repo, branch: 'agents/feat', skip: false, tests: TESTS },
      { stream: 'feat', postJobPool: null, say: l => lines.push(l) },
      { env: s.env, spawnSync: f.spawn },
    )
    assert.equal(r.ok, true, `${JSON.stringify(r)}\n${lines.join('\n')}`)
    assert.equal(flag(f.of('pick')[0]!.args, '--exclude-node'), 'local')
    const g = f.of('remote-gate')
    assert.equal(g.length, 1, 'one remote tree run (no fanout, no remote planning)')
    const cmd = flag(g[0]!.args, '--gate-cmd')!
    assert.match(
      cmd,
      /node scripts\/lib\/pre-enqueue-check\.mts tree --main [0-9a-f]{40} --tip [0-9a-f]{40}/,
    )
    assert.ok(cmd.endsWith(` --pinned --files '${JSON.stringify(TESTS)}'`), cmd)
    assert.deepEqual(
      f.seen.filter(c => c.what.startsWith('local:')).map(c => c.what),
      [],
      'no local tsc / test runner on the dispatcher host',
    )
  })

  test('no remote in the wait budget: unplaced, deferred to the merge gate, never a local run', t => {
    const s = setup(t)
    const f = fakeSpawn({ action: 'wait', reason: 'no_eligible_node' }, { status: 0 })
    const lines: string[] = []
    const r = runPlacedPreEnqueueCheck(
      { repoRoot: s.repo, branch: 'agents/feat', skip: false, tests: TESTS },
      { stream: 'feat', postJobPool: null, say: l => lines.push(l) },
      { env: s.env, spawnSync: f.spawn },
    )
    assert.equal(f.of('remote-gate').length, 0)
    assert.deepEqual(
      f.seen.filter(c => c.what.startsWith('local:')).map(c => c.what),
      [],
    )
    assert.ok(!('ran' in r) || r.ran === undefined, JSON.stringify(r))
    assert.match(lines.join('\n'), /unplaced \(local_disabled/)
  })

  test('an isolated checkout cannot fall back to devbox with local disabled', t => {
    const s = setup(t, false)
    const f = fakeSpawn(PLACED)
    const result = runPlacedPreEnqueueCheck(
      { repoRoot: s.repo, branch: 'agents/feat', skip: false, tests: TESTS },
      { stream: 'feat', postJobPool: null, say: () => {} },
      { env: s.env, spawnSync: f.spawn },
    )
    assert.equal(result.ok, true, JSON.stringify(result))
    assert.ok(!('ran' in result) || result.ran === undefined)
    assert.deepEqual(f.seen, [])
  })

  test('the pinned tree CLI accepts an empty list and retains the whole-tree docs lane', t => {
    const s = setup(t, false)
    write(
      s.repo,
      'scripts/worker-gate.sh',
      `printf '%s\\n' '{"mode":"docs-only","reason":"fixture"}'\n`,
    )
    const r = runScript(
      join(ROOT, 'scripts/lib/pre-enqueue-check.mts'),
      ['tree', '--main', s.main, '--tip', s.tip, '--pinned', '--files', '[ ]'],
      s.repo,
      s.env,
    )
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    const line = r.stdout.split('\n').find(l => l.startsWith('PRE_ENQUEUE_RESULT '))
    assert.ok(line, r.stdout)
    assert.equal(JSON.parse(line.slice('PRE_ENQUEUE_RESULT '.length)).tsc, 'skipped:docs-only')
  })

  test('plans impact on the placed primary before the single-node check', t => {
    const s = setup(t)
    const env = {
      ...s.env,
      KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'local', disabled: true }, NODE, 'kovo-worker-2']),
      KOVO_POOL_LEASES_PATH: join(s.repo, '..', 'leases.json'),
      KOVO_PRE_ENQUEUE_RUN_TESTS: '1',
      KOVO_PRE_ENQUEUE_NO_SHARD: '0',
    }
    const f = fakeSpawn(
      PLACED,
      { status: 0, stdout: '{}', stderr: 'PRE_ENQUEUE_PLAN null\n' },
      { status: 0, stdout: '{}', stderr: `${verdict}\n` },
    )
    const result = runPlacedPreEnqueueCheck(
      { repoRoot: s.repo, branch: 'agents/feat', skip: false },
      { stream: 'feat', postJobPool: null, say: () => {} },
      { env, spawnSync: f.spawn },
    )
    assert.equal(result.ok, true, JSON.stringify(result))
    const gates = f.of('remote-gate')
    assert.deepEqual(
      gates.map(g => flag(g.args, '--host')),
      [NODE, NODE],
    )
    assert.match(
      flag(gates[0]!.args, '--gate-cmd')!,
      /node scripts\/lib\/pre-enqueue-remote-plan\.mts/,
    )
    assert.match(
      flag(gates[1]!.args, '--gate-cmd')!,
      /node scripts\/lib\/pre-enqueue-check\.mts tree /,
    )
    assert.deepEqual(
      f.seen.filter(c => c.what.startsWith('local:')),
      [],
    )
  })
})

test('checker inputs changed on a diverged branch: runs the trusted base checker on the pool', t => {
  const root = scratch(t)
  const env = parkedEnv(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = gitIn(repo, env)
  git('init', '-q', '-b', 'main')
  const checker = (who: string) =>
    `console.log(JSON.stringify({
      who: ${JSON.stringify(who)}, argv: process.argv.slice(2), cwd: process.cwd(),
      remote: process.env.KOVO_POOL_REMOTE,
    }))\n`
  write(repo, 'scripts/check.mjs', checker('common'))
  git('add', '-A')
  git('commit', '-qm', 'common')
  git('branch', 'agents/kernel')
  const pool = loopbackPool(root, repo, env)

  write(repo, 'scripts/check.mjs', checker('trusted'))
  git('commit', '-qam', 'advance trusted main')
  const base = git('rev-parse', 'HEAD')
  git('switch', '-q', 'agents/kernel')
  write(repo, 'scripts/check.mjs', checker('candidate'))
  write(repo, 'package.json', '{"private":true}\n')
  git('add', '-A')
  git('commit', '-qm', 'candidate edits checker inputs')
  const tip = git('rev-parse', 'HEAD')
  const calls: string[][] = []
  const scheduler: SchedulerSpawn = (args, opts) => {
    calls.push([...args])
    const r = runScript(SCHEDULER, args, opts.cwd, opts.env)
    return { status: r.status, stdout: r.stdout, stderr: r.stderr }
  }
  let ranHere = false
  const run = runKernelCheck({
    label: 'check-kernel-review',
    cwd: repo,
    local: [process.execPath, 'scripts/check.mjs', '--root', repo, '--base', 'main'],
    remote: ['scripts/check.mjs', '--root', repo, '--base', 'main'],
    checker: 'trusted-host',
    pinLocal: null,
    timeoutMs: 5_000,
    clock: wallClock,
    env: pool.env,
    runLocal: () => {
      ranHere = true
      return { status: 0, stdout: 'local', stderr: '' }
    },
    scheduler,
    say: () => {},
  })
  assert.equal(run.where, 'remote', JSON.stringify(run))
  assert.equal(ranHere, false)
  const { status, stdout, stderr } = (run as { result: RunResult }).result
  assert.equal(status, 0, stderr)
  const out = JSON.parse(stdout)
  assert.equal(out.who, 'trusted')
  assert.deepEqual(out.argv, ['--root', '.', '--base', base])
  assert.equal(out.remote, '1')
  assert.equal(dirname(dirname(out.cwd)), pool.remoteTmp)
  const exec = calls.find(args => args[0] === 'remote-exec')!
  assert.equal(flag(exec, '--base-ref'), tip, 'the exact clean HEAD is checked out')
  assert.equal(flag(exec, '--extra-ref'), base, 'the worker starts without the diverged base')
  assert.deepEqual(readdirSync(pool.remoteTmp), [])
  assert.doesNotMatch(gitIn(pool.remoteRepo, env)('worktree', 'list'), /kovo-trusted-base/)
})

function loopbackPool(root: string, repo: string, env: NodeJS.ProcessEnv) {
  const home = join(root, 'home')
  const remoteTmp = join(root, 'remote-tmp')
  const remoteRepo = join(root, 'remote')
  const trace = join(root, 'remote-runs')
  const ssh = join(root, 'ssh')
  const scp = join(root, 'scp')
  mkdirSync(home)
  gitIn(repo, env)('clone', '-q', '--no-local', repo, remoteRepo)
  const stripOptions =
    'while [ "$#" -gt 0 ]; do case "$1" in -o) shift 2 ;; -q) shift ;; --) shift; break ;; *) break ;; esac; done'
  writeFileSync(
    ssh,
    `#!/bin/sh
set -eu
${stripOptions}
[ "$1" = '${NODE}' ] || exit 255
shift
case "$*" in
  *'/job.sh'*) printf '%s\\n' remote-exec >> '${trace}' ;;
  *'__KOVO_PREFLIGHT__='*|*"rm -rf '${remoteTmp}/"*) ;;
  *) exit 255 ;;
esac
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
KOVO_TMPDIR='${remoteTmp}' exec /bin/sh -c "$*"
`,
  )
  writeFileSync(
    scp,
    `#!/bin/sh
set -eu
${stripOptions}
cp "\${1#*:}" "\${2#*:}"
`,
  )
  chmodSync(ssh, 0o700)
  chmodSync(scp, 0o700)
  return {
    remoteRepo,
    remoteTmp,
    trace,
    env: {
      ...env,
      HOME: home,
      NODE_TEST_CONTEXT: undefined,
      KOVO_SSH_BIN: ssh,
      KOVO_SCP_BIN: scp,
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ [NODE]: '0 0 64 131072000 120000000 0 0 0 0' }),
      KOVO_POOL_REMOTE: '0',
      KOVO_REMOTE_REPO_DIR: remoteRepo,
      KOVO_CACHE_DIR: join(root, 'cache'),
      KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
    },
  }
}

function runScript(script: string, args: readonly string[], cwd: string, env: NodeJS.ProcessEnv) {
  return spawnSync(process.execPath, [script, ...args], {
    cwd,
    env,
    encoding: 'utf8',
    timeout: 5_000,
  })
}

/** A harmless fixture whose output attests the actual job environment. */
function remoteOnlyScript(marker: string): string {
  return `import assert from 'node:assert/strict'
import { appendFileSync } from 'node:fs'
assert.equal(process.env.KOVO_POOL_REMOTE, '1')
assert.equal(process.env.KOVO_POOL_NODE, ${JSON.stringify(NODE)})
appendFileSync(${JSON.stringify(marker)}, JSON.stringify(process.argv.slice(2)) + '\\n')
`
}

test('async R3-05 runs the review script and clean-twin precheck on the pool', t => {
  const root = scratch(t)
  const env = parkedEnv(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = gitIn(repo, env)
  const checkerTrace = join(root, 'checker-args')
  const fuzzerTrace = join(root, 'clean-twin-args')
  git('init', '-q', '-b', 'main')
  write(
    repo,
    'scripts/check-kernel-review.ts',
    remoteOnlyScript(checkerTrace) +
      `
import { execFileSync } from 'node:child_process'
const stamped = execFileSync('git', ['log', '-1', '--format=%B'], { encoding: 'utf8' }).includes('Post-review: pending')
console.log(JSON.stringify(process.argv.includes('--list-pending')
  ? { open: [] }
  : { ok: stamped, required: true, kernelFilesTouched: ['src/server/kernel/example.ts'] }))
if (!stamped && !process.argv.includes('--list-pending')) process.exitCode = 1
`,
  )
  write(repo, 'scripts/kernel-clean-twin-fuzzer.mts', remoteOnlyScript(fuzzerTrace))
  git('add', '-A')
  git('commit', '-qm', 'base with fixture checkers')
  const pool = loopbackPool(root, repo, env)
  const branch = 'agents/kernel'
  git('switch', '-qc', branch)
  git('commit', '-qm', 'candidate', '--allow-empty')
  const driver = join(root, 'async-review.mts')
  writeFileSync(
    driver,
    `
import { runPostMergeKernelLane } from ${JSON.stringify(join(ROOT, 'scripts/lib/kernel-async-post-review.mts'))}
const repo = process.cwd()
console.log(JSON.stringify(runPostMergeKernelLane(
  { stream: 'kernel', branch: ${JSON.stringify(branch)}, localWorktree: repo },
  { repoRoot: repo, say: console.error },
)))
`,
  )
  const r = runScript(driver, [], repo, pool.env)
  assert.equal(r.status, 0, `${r.error ?? ''}\n${r.stderr}`)
  const verdict = JSON.parse(r.stdout)
  assert.equal(verdict.ok, true, `${r.stdout}\n${r.stderr}`)
  assert.equal(typeof verdict.postReviewId, 'string')
  assert.equal(readFileSync(pool.trace, 'utf8'), 'remote-exec\n'.repeat(3))
  assert.deepEqual(JSON.parse(readFileSync(fuzzerTrace, 'utf8')), [])
  const checkerCalls = readFileSync(checkerTrace, 'utf8')
    .trim()
    .split('\n')
    .map(line => JSON.parse(line))
  const range = ['--base', git('rev-parse', 'main'), '--json']
  // REVIEW-LIMIT-2 a: no open-review count before stamping; the range gate runs before and after the stamp.
  assert.deepEqual(checkerCalls, [range, range])
  assert.doesNotMatch(r.stderr, /POST_JOB_OFFLOAD host=local/)
})

test('remote-exec reuses a cached checkout bundle when the extra ref is already in its history', t => {
  const root = scratch(t)
  const env = parkedEnv(root)
  const repo = join(root, 'repo')
  mkdirSync(repo)
  const git = gitIn(repo, env)
  git('init', '-q', '-b', 'main')
  git('commit', '-qm', 'first ancestor', '--allow-empty')
  const extra = git('rev-parse', 'HEAD')
  git('commit', '-qm', 'worker head', '--allow-empty')
  const pools = ['first', 'second'].map(name => {
    const dir = join(root, name)
    mkdirSync(dir)
    return loopbackPool(dir, repo, env)
  })
  git('commit', '-qm', 'commit to ship', '--allow-empty')
  const tip = git('rev-parse', 'HEAD')
  for (const [index, pool] of pools.entries()) {
    const r = runScript(
      SCHEDULER,
      [
        'remote-exec',
        '--host',
        NODE,
        '--base-ref',
        tip,
        '--extra-ref',
        extra,
        '--json',
        '--cmd',
        'test "$KOVO_POOL_REMOTE" = 1 && git cat-file -e "${KOVO_EXTRA_REFS#*=}^{commit}"',
      ],
      repo,
      { ...pool.env, KOVO_CACHE_DIR: join(root, 'bundle-cache') },
    )
    assert.equal(r.status, 0, `${r.error ?? ''}\n${r.stdout}\n${r.stderr}`)
    assert.equal(JSON.parse(r.stdout).bundleCache.status, index === 0 ? 'created' : 'hit')
    assert.equal(readFileSync(pool.trace, 'utf8'), 'remote-exec\n')
  }
})

describe('heavy coordinator daemons with local disabled', () => {
  test('C103 runs its fuzzer via remote-exec and reads its report', t => {
    const root = scratch(t)
    const env = parkedEnv(root)
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = gitIn(repo, env)
    git('init', '-q', '-b', 'main')
    git('commit', '-qm', 'base', '--allow-empty')
    const pool = loopbackPool(root, repo, env)
    const marker = join(root, 'fuzzer-args')
    const report = {
      seeds: ['fixture'],
      cells: [{}],
      mutators: 1,
      elapsedMs: 1,
      appliedCount: 1,
      invalid: [],
      discoveries: [],
      cleanTwinFps: [],
    }
    write(
      repo,
      'scripts/c103-recall-killer-fuzzer.mts',
      remoteOnlyScript(marker) + `console.log(${JSON.stringify(JSON.stringify(report))})\n`,
    )
    git('add', '-A')
    git('commit', '-qm', 'fixture report')
    const rules = join(root, 'rules.json')
    writeFileSync(rules, '[]')
    const r = runScript(
      join(ROOT, 'scripts/c103-recall-fuzzer-daemon.mts'),
      ['--force', '--json', '--sample', '1', '--workers', '8', '--council-rules', rules],
      repo,
      { ...pool.env, GIT_DIR: join(repo, '.git'), GIT_WORK_TREE: repo },
    )
    assert.equal(r.status, 0, `${r.error ?? ''}\n${r.stdout}\n${r.stderr}`)
    assert.equal(JSON.parse(r.stdout).status, 'clean')
    assert.equal(readFileSync(pool.trace, 'utf8'), 'remote-exec\n')
    assert.deepEqual(JSON.parse(readFileSync(marker, 'utf8')), [
      '--pairwise',
      '--sample',
      '1',
      '--workers',
      '8',
      '--json',
    ])
    assert.doesNotMatch(r.stderr, /POST_JOB_OFFLOAD host=local/)
  })

  test('BL runs its ratchet via remote-exec and reads back the baseline', t => {
    const root = scratch(t)
    const env = parkedEnv(root)
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = gitIn(repo, env)
    git('init', '-q', '-b', 'main')
    const marker = join(root, 'ratchet-args')
    write(repo, 'scripts/check-bl-heuristic-ratchet.mts', remoteOnlyScript(marker))
    copyFileSync(
      join(ROOT, 'scripts/bl-heuristic-baseline.json'),
      join(repo, 'scripts/bl-heuristic-baseline.json'),
    )
    git('add', '-A')
    git('commit', '-qm', 'fixture ratchet')
    const pool = loopbackPool(root, repo, env)
    git('remote', 'add', 'origin', pool.remoteRepo)
    const r = runScript(
      join(ROOT, 'scripts/bl-baseline-daily-green.mts'),
      [
        '--json',
        '--repo-dir',
        repo,
        '--state-dir',
        env.KOVO_STATE_DIR!,
        '--branch',
        'agents/bl-baseline-fixture',
      ],
      repo,
      pool.env,
    )
    assert.equal(r.status, 0, `${r.error ?? ''}\n${r.stdout}\n${r.stderr}`)
    assert.equal(JSON.parse(r.stdout).action, 'noop')
    assert.equal(readFileSync(pool.trace, 'utf8'), 'remote-exec\n')
    assert.deepEqual(JSON.parse(readFileSync(marker, 'utf8')), ['--write-baseline'])
    assert.doesNotMatch(r.stderr, /POST_JOB_OFFLOAD host=local/)
  })
})
