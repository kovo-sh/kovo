/**
 * Post-job remote offload (scripts/lib/post-job-remote-offload.mts): `local`-disabled registry detection, remote
 * routing of the kernel-manifest generator through an injected pool-scheduler transport (the snapshot it ships holds
 * the dirty working tree, the written manifest is copied back, the generator never runs locally, the placement lease
 * is released), fail-closed `unplaced` outcomes, and the cross-process local post-job lock serializing 5 real
 * concurrent processes to concurrency 1. Real git + real child processes; only the scheduler wire is stubbed.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  isLocalNodeDisabled,
  runOffloadedPostJobCommand,
  withLocalPostJobLock,
  type OffloadedPostJobCommand,
  type RunResult,
  type SchedulerSpawn,
} from '../scripts/lib/post-job-remote-offload.mts'
import { loadPoolConfig } from '../scripts/lib/pool-registry.mts'

const MODULE_URL = pathToFileURL(
  join(import.meta.dirname, '../scripts/lib/post-job-remote-offload.mts'),
).href
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function scratch(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pj-offload-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

/** Env with an isolated state dir holding `pool` as compute-pool.json (null = no registry file). */
function stateEnv(pool: unknown): Record<string, string | undefined> {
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

describe('isLocalNodeDisabled', () => {
  it('reads disabled:true / omitted local as disabled, an enabled local or no registry as enabled', () => {
    assert.equal(isLocalNodeDisabled(undefined, stateEnv(LOCAL_DISABLED)), true)
    assert.equal(isLocalNodeDisabled(undefined, stateEnv(['kovo-worker-1'])), true)
    assert.equal(isLocalNodeDisabled(undefined, stateEnv(['local', 'kovo-worker-1'])), false)
    assert.equal(isLocalNodeDisabled(undefined, stateEnv(null)), false)
  })

  it('agrees with the pool-registry placement answer: `enabled` is not a registry key, so it never parks local', () => {
    const registries: unknown[] = [
      [{ name: 'local', enabled: false }, 'kovo-worker-1'],
      [{ name: 'local', enabled: true }, 'kovo-worker-1'],
      { nodes: [{ name: 'local', enabled: false, disabled: true }, 'kovo-worker-1'] },
      LOCAL_DISABLED,
      ['kovo-worker-1'],
      ['local'],
      null,
    ]
    for (const pool of registries) {
      const env = stateEnv(pool)
      const warnings: string[] = []
      const placeable = loadPoolConfig({ env, warn: w => warnings.push(w) })
      const registryLocalEnabled = placeable.some(n => n.local)
      assert.equal(isLocalNodeDisabled(undefined, env), !registryLocalEnabled, JSON.stringify(pool))
    }
    assert.equal(
      isLocalNodeDisabled(undefined, stateEnv([{ name: 'local', enabled: false }, 'w1'])),
      false,
    )
  })

  it('honors an explicit registry path and KOVO_POOL_OFF=1', () => {
    const file = join(scratch(), 'pool.json')
    writeFileSync(file, JSON.stringify(LOCAL_DISABLED))
    assert.equal(isLocalNodeDisabled(file, stateEnv(null)), true)
    assert.equal(
      isLocalNodeDisabled(undefined, { ...stateEnv(LOCAL_DISABLED), KOVO_POOL_OFF: '1' }),
      false,
    )
  })

  it('fails closed on a malformed registry', () => {
    const env = stateEnv(null)
    writeFileSync(join(env.KOVO_STATE_DIR!, 'compute-pool.json'), '{not json')
    assert.throws(() => isLocalNodeDisabled(undefined, env), /invalid JSON/)
  })
})

/** A repo whose working tree has an uncommitted edit (the snapshot must carry it). */
function repoFixture(): string {
  const repo = join(scratch(), 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(scratch(), 'init', '-q', '-b', 'main', repo)
  git(repo, 'config', 'user.name', 't')
  git(repo, 'config', 'user.email', 't@t.test')
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), '{"v":1}\n')
  writeFileSync(join(repo, 'src.ts'), 'committed\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  writeFileSync(join(repo, 'src.ts'), 'merged-but-uncommitted\n')
  return repo
}

const ok = (stdout: string): RunResult => ({ status: 0, stdout, stderr: '' })
const ARGV = [process.execPath, 'scripts/gen-kernel-manifest.ts', '--write']

function command(
  repo: string,
  env: Record<string, string | undefined>,
  scheduler: SchedulerSpawn,
  lines: string[],
  writes: readonly string[] = ['scripts/kernel-manifest.json'],
): OffloadedPostJobCommand {
  return {
    label: 'gen-kernel-manifest',
    cwd: repo,
    argv: ARGV,
    writes,
    jobKind: 'tsc',
    timeoutMs: 30_000,
    env,
    runLocal: () =>
      assert.fail('gen-kernel-manifest.ts must not run locally while local is disabled'),
    scheduler,
    say: l => void lines.push(l),
  }
}

describe('runOffloadedPostJobCommand', () => {
  it('runs the generator on a picked remote, ships the dirty tree, copies the manifest back, releases the lease', () => {
    const repo = repoFixture()
    const env = stateEnv(LOCAL_DISABLED)
    const calls: string[][] = []
    let outBranch = ''
    const scheduler: SchedulerSpawn = args => {
      calls.push([...args])
      if (args[0] === 'pick')
        return ok(
          JSON.stringify({ action: 'place', node: 'kovo-worker-1', host: 'kw1', leaseId: 'L1' }),
        )
      if (args[0] === 'release') return ok('{"released":true}')
      assert.equal(args[0], 'remote-exec')
      const flag = (k: string) => args[args.indexOf(k) + 1]!
      const snapshot = flag('--base-ref')
      assert.equal(git(repo, 'show', `${snapshot}:src.ts`), 'merged-but-uncommitted')
      assert.equal(git(repo, 'rev-parse', `${snapshot}^`), git(repo, 'rev-parse', 'HEAD'))
      assert.match(
        flag('--cmd'),
        /^node 'scripts\/gen-kernel-manifest\.ts' '--write' && git add -- 'scripts\/kernel-manifest\.json' && /,
      )
      // Simulate the remote job + pull-back: a result commit on --branch carrying the regenerated manifest.
      outBranch = flag('--branch')
      const blob = execFileSync('git', ['-C', repo, 'hash-object', '-w', '--stdin'], {
        input: '{"v":2}\n',
        encoding: 'utf8',
      }).trim()
      const idx = { ...process.env, GIT_INDEX_FILE: join(scratch(), 'idx') }
      execFileSync('git', ['-C', repo, 'read-tree', snapshot], { env: idx })
      execFileSync(
        'git',
        ['-C', repo, 'update-index', '--cacheinfo', `100644,${blob},scripts/kernel-manifest.json`],
        { env: idx },
      )
      const tree = execFileSync('git', ['-C', repo, 'write-tree'], {
        env: idx,
        encoding: 'utf8',
      }).trim()
      const sha = git(repo, 'commit-tree', tree, '-p', snapshot, '-m', 'readback')
      git(repo, 'branch', outBranch, sha)
      return ok(JSON.stringify({ ok: true, exitCode: 0, resultSha: sha, resultBranch: outBranch }))
    }
    const lines: string[] = []
    const out = runOffloadedPostJobCommand(command(repo, env, scheduler, lines))
    assert.equal(out.where, 'remote')
    assert.ok(
      out.where === 'remote' &&
        out.node === 'kovo-worker-1' &&
        out.host === 'kw1' &&
        out.result.status === 0,
    )
    assert.equal(readFileSync(join(repo, 'scripts', 'kernel-manifest.json'), 'utf8'), '{"v":2}\n')
    assert.deepEqual(
      calls.map(c => c[0]),
      ['pick', 'remote-exec', 'release'],
    )
    assert.deepEqual(calls[0]!.slice(0, 5), ['pick', '--job', 'tsc', '--exclude-node', 'local'])
    assert.deepEqual(calls[2], ['release', '--lease-id', 'L1', '--json'])
    assert.equal(git(repo, 'branch', '--list', outBranch), '', 'pull-back branch removed')
    assert.deepEqual(lines, [
      'POST_JOB_OFFLOAD host=kovo-worker-1 cmd="node scripts/gen-kernel-manifest.ts --write" reason=local_disabled',
    ])
  })

  it('a failed remote --check returns its exit and stderr; nothing is copied back', () => {
    const repo = repoFixture()
    const scheduler: SchedulerSpawn = args =>
      args[0] === 'pick'
        ? ok(JSON.stringify({ action: 'place', node: 'w2', leaseId: null }))
        : {
            status: 1,
            stdout: JSON.stringify({ ok: false, exitCode: 1, reason: 'job_failed' }),
            stderr: 'manifest stale',
          }
    const out = runOffloadedPostJobCommand(
      command(repo, stateEnv(LOCAL_DISABLED), scheduler, [], []),
    )
    assert.ok(out.where === 'remote' && out.host === 'w2' && out.result.status === 1)
    assert.ok(out.where === 'remote' && out.result.stderr.includes('manifest stale'))
    assert.equal(readFileSync(join(repo, 'scripts', 'kernel-manifest.json'), 'utf8'), '{"v":1}\n')
  })

  it('fails closed (unplaced, never local) when no remote places or the remote is unreachable', () => {
    const repo = repoFixture()
    const wait: SchedulerSpawn = () => ({
      status: 3,
      stdout: JSON.stringify({ action: 'wait', reason: 'pool_saturated' }),
      stderr: '',
    })
    const lines: string[] = []
    const a = runOffloadedPostJobCommand(command(repo, stateEnv(LOCAL_DISABLED), wait, lines))
    assert.deepEqual(a, { where: 'unplaced', cause: 'capacity', reason: 'pick: pool_saturated' })
    assert.match(
      lines[0]!,
      /^POST_JOB_OFFLOAD host=none .* reason=local_disabled_unplaced \(pick: pool_saturated\)$/,
    )

    const unreachable: SchedulerSpawn = args =>
      args[0] === 'pick'
        ? ok(JSON.stringify({ action: 'place', node: 'w3', leaseId: null }))
        : {
            status: 75,
            stdout: JSON.stringify({ ok: false, fallbackLocal: true, reason: 'ssh_unreachable' }),
            stderr: '',
          }
    const b = runOffloadedPostJobCommand(command(repo, stateEnv(LOCAL_DISABLED), unreachable, []))
    assert.deepEqual(b, {
      where: 'unplaced',
      cause: 'routing',
      reason: 'remote w3 unreachable: ssh_unreachable',
    })
  })

  it('runs locally (never consulting the scheduler) under KOVO_POOL_OFF=1 or an enabled local', () => {
    const repo = repoFixture()
    const noScheduler: SchedulerSpawn = () => assert.fail('scheduler must not run on a local route')
    for (const [env, route] of [
      [{ ...stateEnv(LOCAL_DISABLED), KOVO_POOL_OFF: '1' }, 'pool_off'],
      [stateEnv(['local', 'kovo-worker-1']), 'local_enabled'],
    ] as const) {
      const lines: string[] = []
      const ran: string[] = []
      const out = runOffloadedPostJobCommand({
        ...command(repo, env, noScheduler, lines),
        runLocal: (argv, cwd) => (ran.push(`${cwd}:${argv.slice(1).join(' ')}`), ok('done')),
      })
      assert.deepEqual(out, { where: 'local', route, result: ok('done') })
      assert.deepEqual(ran, [`${repo}:scripts/gen-kernel-manifest.ts --write`])
      assert.deepEqual(lines, [
        `POST_JOB_OFFLOAD host=local cmd="node scripts/gen-kernel-manifest.ts --write" reason=${route}`,
      ])
    }
  })
})

describe('withLocalPostJobLock', () => {
  it('serializes 5 concurrent real processes to concurrency 1 (zero overlap)', () => {
    const dir = scratch()
    const log = join(dir, 'log.txt')
    const child = join(dir, 'child.mts')
    writeFileSync(
      child,
      [
        `import { appendFileSync } from 'node:fs'`,
        `import { withLocalPostJobLock } from ${JSON.stringify(MODULE_URL)}`,
        `const cell = new Int32Array(new SharedArrayBuffer(4))`,
        `withLocalPostJobLock('gen-kernel-manifest', () => {`,
        `  appendFileSync(${JSON.stringify(log)}, 'start ' + process.pid + ' ' + performance.timeOrigin + performance.now() + '\\n')`,
        `  Atomics.wait(cell, 0, 0, 120)`,
        `  appendFileSync(${JSON.stringify(log)}, 'end ' + process.pid + ' ' + performance.timeOrigin + performance.now() + '\\n')`,
        `})`,
        '',
      ].join('\n'),
    )
    const env = { ...stateEnv(null), NODE_TEST_CONTEXT: undefined }
    // One synchronous bash parent launches the 5 children at once (`&`) and reports each exit (`wait <pid>`).
    const fanOut = [
      'pids=""',
      'for i in 1 2 3 4 5; do "$NODE_BIN" --experimental-strip-types --no-warnings "$CHILD" & pids="$pids $!"; done',
      'codes=""',
      'for p in $pids; do wait "$p"; codes="$codes$?"; done',
      'printf "%s" "$codes"',
    ].join('\n')
    const codes = execFileSync('bash', ['-c', fanOut], {
      env: { ...env, NODE_BIN: process.execPath, CHILD: child },
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'inherit'],
    })
    assert.equal(codes, '00000')
    const events = readFileSync(log, 'utf8')
      .trim()
      .split('\n')
      .map(l => l.split(' '))
    assert.equal(events.length, 10)
    // Strict alternation start(pid) -> end(same pid): no process ever entered while another held the lock.
    for (let i = 0; i < events.length; i += 2) {
      assert.equal(events[i]![0], 'start')
      assert.equal(events[i + 1]![0], 'end')
      assert.equal(events[i]![1], events[i + 1]![1])
    }
    assert.equal(new Set(events.map(e => e[1])).size, 5)
  })

  it('rejects a lock name that could escape the locks directory', () => {
    assert.throws(
      () => withLocalPostJobLock('../x', () => 0, stateEnv(null)),
      /invalid post-job lock name/,
    )
  })
})
