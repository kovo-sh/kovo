/**
 * Kernel-check offload (scripts/lib/kernel-check-offload.mts) behind the R3-05 checker callers
 * (merge-train-kernel-review.mts, kovo-dispatch-kernel-review.mjs, kovo-dispatch-kernel-overlap.mts):
 *  - with `local` disabled, a check runs on the picked remote (base shipped as its commit, root as the remote
 *    worktree) and its stdout crosses back through the base64 frame, never running locally;
 *  - an unplaced pick, a frameless remote result and the real range CLI with no placeable remote all fail closed;
 *  - a trusted-host checker whose inputs the candidate changed runs the trusted `--base` copy on the remote,
 *    never the candidate's copy and never this host;
 *  - 4 concurrent real job-done processes' `defaultGit` probes serialize to concurrency 1.
 * Real git + real child processes; only the pool-scheduler wire is stubbed (it runs the remote cmd in a worktree).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  kernelCheckResult,
  runKernelCheck,
  type KernelCheckSpec,
} from '../scripts/lib/kernel-check-offload.mts'
import type { RunResult, SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'

const REPO_ROOT = join(import.meta.dirname, '..')
const OVERLAP_URL = pathToFileURL(
  join(REPO_ROOT, 'scripts/lib/kovo-dispatch-kernel-overlap.mts'),
).href
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-kcheck-offload-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

type Env = Record<string, string | undefined>
function stateEnv(pool: unknown): Env {
  const state = join(scratch(), 'state')
  mkdirSync(state, { recursive: true })
  if (pool !== null) writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
  return {
    HOME: process.env.HOME,
    PATH: process.env.PATH,
    KOVO_STATE_DIR: state,
    KOVO_TMPDIR: scratch(),
  }
}
const LOCAL_DISABLED = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1'] }

/** A repo with a checker that prints its argv + cwd as JSON and exits 1 when `--fail` is given. */
function repoFixture(): { repo: string; base: string } {
  const repo = join(scratch(), 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(scratch(), 'init', '-q', '-b', 'main', repo)
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t.test')
  writeFileSync(
    join(repo, 'scripts', 'check.mjs'),
    [
      `const args = process.argv.slice(2)`,
      `process.stdout.write(JSON.stringify({ ok: !args.includes('--fail'), args, cwd: process.cwd() }) + '\\n')`,
      `process.exitCode = args.includes('--fail') ? 1 : 0`,
      '',
    ].join('\n'),
  )
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'base')
  const base = git(repo, 'rev-parse', 'HEAD')
  writeFileSync(join(repo, 'src.ts'), 'candidate\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'candidate')
  return { repo, base }
}

/** A pool-scheduler stand-in: `pick` places kovo-worker-1, `remote-exec` runs `--cmd` in a worktree at the snapshot. */
function remoteScheduler(
  repo: string,
  seen: string[][],
  execOverride?: () => RunResult,
): SchedulerSpawn {
  return args => {
    seen.push([...args])
    const flag = (f: string) => args[args.indexOf(f) + 1]!
    if (args[0] === 'pick') {
      const d = { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    if (execOverride) return execOverride()
    const wt = join(scratch(), 'remote-wt')
    git(repo, 'worktree', 'add', '-q', '--detach', wt, flag('--base-ref'))
    try {
      // remote-exec exports the pool repo checkout as KOVO_REPO_DIR (the trusted-base checker's node_modules).
      const env = { ...process.env, KOVO_REPO_DIR: repo }
      const r = spawnSync('sh', ['-c', flag('--cmd')], { cwd: wt, env, encoding: 'utf8' })
      const res = { ok: r.status === 0, exitCode: r.status, fallbackLocal: false }
      // remote-exec --json: the job's stdout + stderr go to the scheduler's stderr, the result JSON to stdout.
      return {
        status: r.status,
        stdout: `${JSON.stringify(res)}\n`,
        stderr: `${r.stdout}${r.stderr}`,
      }
    } finally {
      git(repo, 'worktree', 'remove', '--force', wt)
    }
  }
}

function spec(
  repo: string,
  env: Env,
  scheduler: SchedulerSpawn,
  lines: string[],
  over: Partial<KernelCheckSpec> = {},
): KernelCheckSpec {
  const remote = ['scripts/check.mjs', '--root', repo, '--base', 'main~1', '--json']
  return {
    label: 'kernel-check',
    cwd: repo,
    local: [process.execPath, join(repo, 'scripts/check.mjs'), '--root', repo, '--base', 'main~1'],
    remote,
    checker: 'worktree',
    pinLocal: null,
    timeoutMs: 30_000,
    clock: { now: () => 0, sleep: () => assert.fail('no capacity wait in these cases') },
    env,
    runLocal: () => assert.fail('the kernel check must not run locally while local is disabled'),
    scheduler,
    say: l => void lines.push(l),
    ...over,
  }
}

describe('runKernelCheck with local disabled', () => {
  it('runs the checker on the picked remote: base shipped as its commit, root = remote worktree, stdout framed back', () => {
    const { repo, base } = repoFixture()
    const seen: string[][] = []
    const lines: string[] = []
    const run = runKernelCheck(
      spec(repo, stateEnv(LOCAL_DISABLED), remoteScheduler(repo, seen), lines),
    )
    assert.equal(run.where, 'remote')
    const r = kernelCheckResult(run)
    assert.equal(r.status, 0)
    const out = JSON.parse(r.stdout) as { ok: boolean; args: string[]; cwd: string }
    assert.deepEqual(out.args, ['--root', '.', '--base', base, '--json'])
    assert.notEqual(out.cwd, repo, 'ran in the remote worktree, not the local checkout')
    assert.deepEqual(
      seen.map(a => a[0]),
      ['pick', 'remote-exec', 'release'],
    )
    assert.ok(
      lines.some(l => l.startsWith('POST_JOB_OFFLOAD host=kovo-worker-1 ')),
      lines.join('\n'),
    )
  })

  it("propagates the remote checker's failing exit with its framed verdict", () => {
    const { repo } = repoFixture()
    const s = spec(repo, stateEnv(LOCAL_DISABLED), remoteScheduler(repo, []), [])
    const r = kernelCheckResult(runKernelCheck({ ...s, remote: [...s.remote, '--fail'] }))
    assert.equal(r.status, 1)
    assert.equal((JSON.parse(r.stdout) as { ok: boolean }).ok, false)
  })

  it('fails closed (status null, never local) on an unplaced pick, an unreachable remote or a frameless result', () => {
    const { repo } = repoFixture()
    const env = stateEnv(LOCAL_DISABLED)
    const noPlace: SchedulerSpawn = () => ({
      status: 0,
      stdout: '{"action":"wait","reason":"saturated"}\n',
      stderr: '',
    })
    const unplaced = runKernelCheck(spec(repo, env, noPlace, []))
    assert.equal(unplaced.where, 'unplaced')
    assert.equal(kernelCheckResult(unplaced).status, null)
    const unreachable = () => ({
      status: 75,
      stdout: '{"fallbackLocal":true,"reason":"launch_failed"}\n',
      stderr: '',
    })
    assert.equal(
      runKernelCheck(spec(repo, env, remoteScheduler(repo, [], unreachable), [])).where,
      'unplaced',
    )
    const frameless = () => ({
      status: 0,
      stdout: '{"ok":true,"exitCode":0}\n',
      stderr: '{"ok":true}\n',
    })
    const r = kernelCheckResult(
      runKernelCheck(spec(repo, env, remoteScheduler(repo, [], frameless), [])),
    )
    assert.equal(r.status, null, 'a remote pass without the framed verdict is no verdict')
    assert.match(r.stderr, /no stdout frame/)
  })

  it("runs the trusted base checker on the remote (never the candidate's copy, never local) when the candidate changed its inputs", () => {
    const { repo, base } = repoFixture()
    writeFileSync(
      join(repo, 'scripts', 'check.mjs'),
      'process.stdout.write("{\\"who\\":\\"candidate\\"}")\n',
    )
    git(repo, 'commit', '-qam', 'candidate edits the checker')
    const seen: string[][] = []
    const s = spec(repo, stateEnv(LOCAL_DISABLED), remoteScheduler(repo, seen), [], {
      checker: 'trusted-host',
      remote: ['scripts/check.mjs', '--root', repo, '--base', 'main~2', '--json'],
    })
    const run = runKernelCheck(s)
    assert.equal(run.where, 'remote', JSON.stringify(run))
    const r = kernelCheckResult(run)
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout) as { ok: boolean; args: string[]; cwd: string }
    assert.deepEqual(
      out.args,
      ['--root', '.', '--base', base, '--json'],
      'the trusted base copy ran',
    )
    assert.notEqual(out.cwd, repo, 'ran in the remote worktree, not the local checkout')
    assert.deepEqual(
      seen.map(a => a[0]),
      ['pick', 'remote-exec', 'release'],
    )
    assert.doesNotMatch(git(repo, 'worktree', 'list'), /kovo-trusted-base/)
  })

  it('the real range CLI fails closed as infra_fault at once when no remote can ever run a fixture repo', () => {
    const { repo } = repoFixture()
    const env = stateEnv({ nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] })
    const r = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, 'scripts/lib/merge-train-kernel-review.mts'),
        '--root',
        repo,
        '--base',
        'main~1',
        '--json',
      ],
      {
        env: {
          ...env,
          KOVO_SSH_BIN: '/bin/false',
          // The real scheduler (an offline node is the capacity reason `nodes_unavailable`); the default
          // budget stays, so a capacity wait on this never-pool-served fixture would outlive the spawn timeout.
          NODE_TEST_CONTEXT: undefined,
        },
        encoding: 'utf8',
        timeout: 60_000,
      },
    )
    assert.equal(r.status, 75, `${r.stdout}\n${r.stderr}`)
    const verdict = JSON.parse(r.stdout.trim().split('\n').pop()!) as { kind: string; note: string }
    assert.equal(verdict.kind, 'infra_fault')
    assert.match(
      verdict.note,
      /not offloaded .*pick: \w+; repo-not-pool-served.*review fails closed/,
    )
    assert.match(r.stderr, /POST_JOB_OFFLOAD host=none /)
    assert.doesNotMatch(r.stderr, /POST_JOB_OFFLOAD_WAIT/)
  })
})

describe('job-done git probes', () => {
  it('4 concurrent real processes calling defaultGit serialize to concurrency 1 (zero overlap)', () => {
    const dir = scratch()
    const log = join(dir, 'log.txt')
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    const shim = join(bin, 'git')
    writeFileSync(
      shim,
      `#!/bin/sh\necho "start $PPID" >> "$GIT_LOG"\nsleep 0.15\necho "end $PPID" >> "$GIT_LOG"\n`,
    )
    chmodSync(shim, 0o755)
    const child = join(dir, 'child.mts')
    writeFileSync(
      child,
      [
        `import { defaultGit } from ${JSON.stringify(OVERLAP_URL)}`,
        `const r = defaultGit(${JSON.stringify(dir)}, ['rev-parse', 'HEAD'])`,
        `if (r.code !== 0) { process.stderr.write(JSON.stringify(r)); process.exitCode = 1 }`,
        '',
      ].join('\n'),
    )
    const env: Env = { ...stateEnv(null), NODE_TEST_CONTEXT: undefined }
    const fanOut = [
      'pids=""',
      'for i in 1 2 3 4; do "$NODE_BIN" --experimental-strip-types --no-warnings "$CHILD" & pids="$pids $!"; done',
      'codes=""',
      'for p in $pids; do wait "$p"; codes="$codes$?"; done',
      'printf "%s" "$codes"',
    ].join('\n')
    const codes = execFileSync('bash', ['-c', fanOut], {
      env: {
        ...env,
        PATH: `${bin}:${env.PATH}`,
        GIT_LOG: log,
        NODE_BIN: process.execPath,
        CHILD: child,
      },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    assert.equal(codes, '0000')
    const events = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' '))
    assert.equal(events.length, 8)
    for (let i = 0; i < events.length; i += 2) {
      assert.equal(events[i]![0], 'start')
      assert.equal(events[i + 1]![0], 'end')
      assert.equal(events[i]![1], events[i + 1]![1])
    }
    assert.equal(new Set(events.map(e => e[1])).size, 4)
  })
})
