/**
 * fleet-gc: pure worktree / volume planners, the probe layer over injected git / docker stubs, and a real-process
 * E2E (`node scripts/fleet-gc.mts --apply`) over a real temporary git repo plus a `docker` PATH shim.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  planVolumeGc,
  planWorktreeGc,
  runFleetGc,
  type GcDeps,
  type LiveHolders,
  type RunResult,
  type WorktreeFacts,
} from '../scripts/fleet-gc.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/fleet-gc.mts')
const HOUR = 3_600_000
const NOW = Date.parse('2026-12-12T12:00:00Z')
const ROOT = '/srv/lab/worktrees'
const PRIMARY = '/srv/lab/repo'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const scratch = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'fleet-gc-')))
  roots.push(d)
  return d
}

const facts = (over: Partial<WorktreeFacts> = {}): WorktreeFacts => ({
  path: `${ROOT}/merged-idle`,
  branch: 'agents/merged-idle',
  head: 'a'.repeat(40),
  isPrimary: false,
  locked: false,
  merged: true,
  dirty: false,
  operationInProgress: false,
  lastActivityMs: NOW - 5 * HOUR,
  ...over,
})
const noHolders: LiveHolders = { registry: [], processes: [] }
const plan1 = (wt: WorktreeFacts, holders: LiveHolders | null = noHolders) =>
  planWorktreeGc({
    worktrees: [wt],
    worktreesRoot: ROOT,
    primaryRepo: PRIMARY,
    holders,
    now: NOW,
    minAgeMs: 2 * HOUR,
  })[0]

describe('planWorktreeGc', () => {
  it('(d) prunes an old, merged, clean, idle worktree', () => {
    assert.deepEqual(plan1(facts()), {
      path: `${ROOT}/merged-idle`,
      branch: 'agents/merged-idle',
      head: 'a'.repeat(40),
      action: 'prune',
      reasons: [],
    })
  })

  it('(a) never prunes an unmerged worktree, or one whose merge probe failed', () => {
    assert.deepEqual(plan1(facts({ merged: false })).reasons, ['not-merged'])
    assert.deepEqual(plan1(facts({ merged: null })).reasons, ['merge-check-failed'])
  })

  it('(b) never prunes a worktree held by the live registry (path, branch or key) or a live process', () => {
    const byPath = {
      registry: [{ key: 'x', worktree: `${ROOT}/merged-idle`, branch: null }],
      processes: [],
    }
    const byBranch = {
      registry: [{ key: 'y', worktree: null, branch: 'agents/merged-idle' }],
      processes: [],
    }
    const byKey = {
      registry: [{ key: 'merged-idle', worktree: null, branch: null }],
      processes: [],
    }
    for (const h of [byPath, byBranch, byKey])
      assert.deepEqual(plan1(facts(), h).reasons, ['live-registry'])
    const cwd = {
      registry: [],
      processes: [{ pid: 7, cwd: `${ROOT}/merged-idle/src`, argv: ['node'] }],
    }
    const argv = {
      registry: [],
      processes: [{ pid: 8, cwd: '/', argv: ['claude', `--add-dir=${ROOT}/merged-idle`] }],
    }
    assert.deepEqual(plan1(facts(), cwd).reasons, ['live-process:7'])
    assert.deepEqual(plan1(facts(), argv).reasons, ['live-process:8'])
    // A sibling whose name merely shares the prefix is not a reference.
    const sibling = {
      registry: [],
      processes: [{ pid: 9, cwd: `${ROOT}/merged-idle-2`, argv: [] }],
    }
    assert.equal(plan1(facts(), sibling).action, 'prune')
    assert.deepEqual(plan1(facts(), null).reasons, ['liveness-unknown'])
  })

  it('(c) never prunes held experimental branches or the primary checkout', () => {
    for (const branch of ['agents/exp-foo', 'agents/c3-cutover', 'agents/pino-notes'])
      assert.deepEqual(plan1(facts({ branch })).reasons, ['held-branch'], branch)
    assert.ok(plan1(facts({ path: PRIMARY, isPrimary: true })).reasons.includes('primary-repo'))
    assert.deepEqual(plan1(facts({ path: '/elsewhere/wt' })).reasons, ['outside-worktrees-root'])
  })

  it('keeps recent, dirty, locked, mid-operation, or age-unknown worktrees', () => {
    assert.deepEqual(plan1(facts({ lastActivityMs: NOW - HOUR })).reasons, ['recent-activity'])
    assert.deepEqual(plan1(facts({ dirty: true })).reasons, ['dirty'])
    assert.deepEqual(plan1(facts({ locked: true })).reasons, ['locked'])
    assert.deepEqual(plan1(facts({ operationInProgress: true })).reasons, ['operation-in-progress'])
    assert.deepEqual(plan1(facts({ lastActivityMs: null })).reasons, ['age-unknown'])
  })
})

describe('planVolumeGc', () => {
  it('(e) prunes only >24h, detached kovo-org-sim-*_scratch volumes', () => {
    const old = new Date(NOW - 25 * HOUR).toISOString()
    const fresh = new Date(NOW - 23 * HOUR).toISOString()
    const out = planVolumeGc({
      now: NOW,
      volumes: [
        { name: 'kovo-org-sim-a_scratch', createdAt: old, attachedContainers: 0 },
        { name: 'kovo-org-sim-b_scratch', createdAt: fresh, attachedContainers: 0 },
        { name: 'kovo-org-sim-c_scratch', createdAt: old, attachedContainers: 1 },
        { name: 'kovo-org-sim-d_scratch', createdAt: old, attachedContainers: null },
        { name: 'kovo-org-sim-e_db', createdAt: old, attachedContainers: 0 },
        { name: 'kovo-dogfood', createdAt: old, attachedContainers: 0 },
        { name: 'kovo-org-sim-x/y_scratch', createdAt: old, attachedContainers: 0 },
      ],
    })
    assert.deepEqual(
      out.map(v => [v.name, v.action, v.reasons.join(',')]),
      [
        ['kovo-org-sim-a_scratch', 'prune', ''],
        ['kovo-org-sim-b_scratch', 'keep', 'too-new'],
        ['kovo-org-sim-c_scratch', 'keep', 'attached:1'],
        ['kovo-org-sim-d_scratch', 'keep', 'container-check-failed'],
        ['kovo-org-sim-e_db', 'keep', 'not-sim-scratch'],
        ['kovo-dogfood', 'keep', 'not-sim-scratch'],
        ['kovo-org-sim-x/y_scratch', 'keep', 'not-sim-scratch'],
      ],
    )
  })
})

describe('runFleetGc over injected git / docker stubs', () => {
  it('removes only the merged idle worktree and old detached sim volume; a broken registry keeps everything', () => {
    const base = scratch()
    const primary = join(base, 'repo')
    const root = join(base, 'worktrees')
    const paths = { merged: join(root, 'merged'), wip: join(root, 'wip'), exp: join(root, 'exp') }
    for (const p of [primary, ...Object.values(paths)]) mkdirSync(p, { recursive: true })
    const old = (NOW - 10 * HOUR) / 1000
    for (const p of Object.values(paths)) utimesSync(p, old, old)
    const heads: Record<string, string> = {
      merged: '1'.repeat(40),
      wip: '2'.repeat(40),
      exp: '3'.repeat(40),
    }
    const listing = [
      `worktree ${primary}\nHEAD ${'0'.repeat(40)}\nbranch refs/heads/main`,
      ...Object.entries(paths).map(
        ([k, p]) =>
          `worktree ${p}\nHEAD ${heads[k]}\nbranch refs/heads/agents/${k === 'exp' ? 'exp-x' : k}`,
      ),
    ].join('\n\n')
    const calls: string[] = []
    const ok = (stdout = ''): RunResult => ({ status: 0, stdout, stderr: '', errorCode: null })
    const run = (cmd: string, args: readonly string[]): RunResult => {
      const line = `${cmd} ${args.join(' ')}`
      calls.push(line)
      if (cmd === 'docker') {
        if (args[1] === 'ls')
          return ok('kovo-org-sim-a_scratch\nkovo-org-sim-b_scratch\nkovo-dogfood\n')
        if (args[1] === 'inspect') {
          const age = args.at(-1) === 'kovo-org-sim-a_scratch' ? 30 : 2
          return ok(`${new Date(NOW - age * HOUR).toISOString()}\n`)
        }
        if (args[0] === 'ps') return ok('')
        return ok()
      }
      if (line.includes('worktree list')) return ok(listing)
      if (line.includes('--is-ancestor'))
        return { ...ok(), status: args.includes(heads.wip) ? 1 : 0 }
      if (line.includes('rev-parse --absolute-git-dir')) return ok(join(base, 'no-such-gitdir'))
      if (line.includes(' log -1 ')) return ok(String(Math.floor(old)))
      return ok()
    }
    const deps = (readRegistry: GcDeps['readRegistry']): GcDeps => ({
      run,
      now: () => NOW,
      readRegistry,
      scanProcesses: () => ({ processes: [], uninspectable: 0 }),
    })
    const opts = { apply: true, minAgeMs: 2 * HOUR, primaryRepo: primary, worktreesRoot: root }
    const report = runFleetGc(
      deps(() => []),
      opts,
    )
    assert.deepEqual(report.errors, [])
    assert.deepEqual(report.worktrees.removed, [paths.merged])
    const reasons = Object.fromEntries(report.worktrees.plan.map(e => [e.path, e.reasons]))
    assert.ok(reasons[primary]?.includes('primary-repo'))
    assert.deepEqual(reasons[paths.merged], [])
    assert.deepEqual(reasons[paths.wip], ['not-merged'])
    assert.deepEqual(reasons[paths.exp], ['held-branch'])
    assert.deepEqual(report.volumes.removed, ['kovo-org-sim-a_scratch'])
    assert.ok(calls.includes(`git -C ${primary} worktree remove --force ${paths.merged}`))
    assert.ok(calls.includes(`git -C ${primary} worktree prune`))
    assert.ok(!calls.some(c => c.includes('remove --force') && !c.endsWith(paths.merged)))
    assert.ok(
      !calls.some(c => c.startsWith('docker volume rm') && !c.endsWith('kovo-org-sim-a_scratch')),
    )

    calls.length = 0
    const broken = runFleetGc(
      deps(() => {
        throw new Error('bad json')
      }),
      opts,
    )
    assert.deepEqual(broken.worktrees.removed, [])
    assert.ok(broken.worktrees.plan.every(e => e.action === 'keep'))
    assert.match(broken.errors[0] ?? '', /worker registry unreadable.*bad json/)
    assert.ok(!calls.some(c => c.includes('remove --force')))
  })
})

describe('fleet-gc CLI (real process, real git, docker PATH shim)', () => {
  const OLD_DATE = '2026-01-01T00:00:00Z'
  const gitEnv = {
    ...process.env,
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@example.invalid',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@example.invalid',
    GIT_AUTHOR_DATE: OLD_DATE,
    GIT_COMMITTER_DATE: OLD_DATE,
  }
  const git = (cwd: string, ...args: string[]): string => {
    const r = spawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', env: gitEnv })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }

  function fixture() {
    const base = scratch()
    const primary = join(base, 'repo')
    const root = join(base, 'worktrees')
    const state = join(base, 'state')
    const bin = join(base, 'bin')
    for (const d of [primary, root, state, bin]) mkdirSync(d, { recursive: true })
    git(primary, 'init', '-q', '-b', 'main')
    writeFileSync(join(primary, 'a.txt'), 'a\n')
    git(primary, 'add', 'a.txt')
    git(primary, 'commit', '-q', '-m', 'init')
    git(primary, 'update-ref', 'refs/remotes/origin/main', 'HEAD')
    const wts = {
      merged: 'agents/merged',
      wip: 'agents/wip',
      exp: 'agents/exp-hold',
      live: 'agents/live',
    }
    for (const [name, branch] of Object.entries(wts))
      git(primary, 'worktree', 'add', '-q', '-b', branch, join(root, name))
    writeFileSync(join(root, 'wip', 'b.txt'), 'b\n')
    git(join(root, 'wip'), 'add', 'b.txt')
    git(join(root, 'wip'), 'commit', '-q', '-m', 'unmerged work')
    const oldS = Date.parse(OLD_DATE) / 1000
    for (const name of Object.keys(wts)) {
      const admin = join(primary, '.git', 'worktrees', name)
      for (const p of [join(root, name), join(admin, 'index'), join(admin, 'HEAD')])
        utimesSync(p, oldS, oldS)
    }
    writeFileSync(
      join(state, 'worker-registry.json'),
      JSON.stringify({
        version: 1,
        workers: { live: { status: 'running', pid: 2 ** 30, branch: 'agents/live' } },
      }),
    )
    const rmLog = join(base, 'docker-rm.log')
    const shim = `#!/bin/sh
case "$1 $2" in
  "volume ls") printf 'kovo-org-sim-a_scratch\\nkovo-org-sim-b_scratch\\nkovo-org-sim-c_scratch\\nkovo-dogfood\\nkovo-org-sim-d_db\\n' ;;
  "volume inspect") if [ "$5" = kovo-org-sim-b_scratch ]; then date -u +%Y-%m-%dT%H:%M:%SZ; else echo ${OLD_DATE}; fi ;;
  "ps -a") if [ "$6" = volume=kovo-org-sim-c_scratch ]; then echo deadbeef; fi ;;
  "volume rm") echo "$3" >> '${rmLog}' ;;
  *) echo "unexpected docker $*" >&2; exit 9 ;;
esac
`
    writeFileSync(join(bin, 'docker'), shim)
    chmodSync(join(bin, 'docker'), 0o755)
    return { primary, root, state, bin, rmLog }
  }

  const runCli = (f: ReturnType<typeof fixture>, ...extra: string[]) => {
    const args = [
      SCRIPT,
      '--json',
      '--repo',
      f.primary,
      '--worktrees-dir',
      f.root,
      '--state-dir',
      f.state,
      ...extra,
    ]
    const env = { ...gitEnv, PATH: `${f.bin}:${process.env.PATH}` }
    const r = spawnSync(process.execPath, args, { encoding: 'utf8', env, cwd: REPO_ROOT })
    return { status: r.status, stderr: r.stderr, report: r.stdout ? JSON.parse(r.stdout) : null }
  }

  it('dry-run (default) plans without touching anything; --apply removes only the merged idle worktree + sim volume', () => {
    const f = fixture()
    const dry = runCli(f)
    assert.equal(dry.status, 0, dry.stderr)
    assert.equal(dry.report.mode, 'dry-run')
    const byName = (r: any) =>
      Object.fromEntries(
        r.worktrees.plan.map((e: any) => [e.path.slice(f.root.length + 1) || e.path, e]),
      )
    const planned = byName(dry.report)
    assert.equal(planned.merged.action, 'prune')
    assert.deepEqual(planned.wip.reasons, ['not-merged'])
    assert.deepEqual(planned.exp.reasons, ['held-branch'])
    assert.deepEqual(planned.live.reasons, ['live-registry'])
    assert.equal(planned[f.primary].action, 'keep')
    assert.deepEqual(
      dry.report.volumes.plan.filter((v: any) => v.action === 'prune').map((v: any) => v.name),
      ['kovo-org-sim-a_scratch'],
    )
    assert.ok(existsSync(join(f.root, 'merged')))
    assert.ok(!existsSync(f.rmLog))

    const applied = runCli(f, '--apply')
    assert.equal(applied.status, 0, applied.stderr)
    assert.deepEqual(applied.report.errors, [])
    assert.deepEqual(applied.report.worktrees.removed, [join(f.root, 'merged')])
    assert.ok(!existsSync(join(f.root, 'merged')))
    for (const kept of ['wip', 'exp', 'live']) assert.ok(existsSync(join(f.root, kept)), kept)
    assert.ok(!git(f.primary, 'worktree', 'list').includes(join(f.root, 'merged')))
    assert.ok(
      git(f.primary, 'branch', '--list', 'agents/merged').length > 0,
      'branches are never deleted',
    )
    assert.equal(readFileSync(f.rmLog, 'utf8'), 'kovo-org-sim-a_scratch\n')
  })

  it('skips the worktree section (exit 0, nothing removed) when origin/main is not resolvable', () => {
    const f = fixture()
    git(f.primary, 'update-ref', '-d', 'refs/remotes/origin/main')
    const r = runCli(f, '--apply')
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.report.worktrees.skipped, /^origin\/main not resolvable in /)
    assert.deepEqual(r.report.worktrees.removed, [])
    assert.ok(existsSync(join(f.root, 'merged')))
  })

  it('rejects unknown flags with exit 2', () => {
    const r = spawnSync(process.execPath, [SCRIPT, '--nope'], { encoding: 'utf8' })
    assert.equal(r.status, 2)
    assert.match(r.stderr, /unknown argument: --nope/)
  })
})
