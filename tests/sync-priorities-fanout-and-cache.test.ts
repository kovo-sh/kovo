/**
 * sync-priorities worktree fan-out: bounded `git status` concurrency, the HEAD/index fingerprint cache (0 probes on an
 * unchanged fleet, immediate invalidation on HEAD / index / branch-tip change), and the bounded fail-closed
 * `gcStaleAgentWorktrees`. Real-process E2Es spawn `scripts/sync-priorities.mjs` against a real temporary git repo
 * with a `git` PATH shim that logs every `status` invocation.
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
  defaultWorktreeConcurrency,
  gcStaleAgentWorktrees,
  mapBounded,
  readWtCache,
  WT_CACHE_MAX_AGE_MS,
  worktreeDirtyStates,
  type DirtyStateInput,
} from '../scripts/lib/sync-priorities-wt-cache.mts'
import { spawnRunner, type GcDeps, type ProcessScan } from '../scripts/fleet-gc.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SYNC = join(REPO_ROOT, 'scripts', 'sync-priorities.mjs')
const NOW = Date.parse('2026-12-13T12:00:00Z')

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const scratch = (): string => {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-sp-fanout-')))
  roots.push(d)
  return d
}
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
function git(cwd: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    ['-c', 'commit.gpgsign=false', '-c', 'core.hooksPath=/dev/null', '-C', cwd, ...args],
    {
      encoding: 'utf8',
      env: GIT_ENV,
    },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

/** Synthetic worktree: `.git` pointer file + gitdir holding HEAD and index (no real git needed). */
function synthWorktree(base: string, name: string): { path: string; gitDir: string } {
  const path = join(base, 'wt', name)
  const gitDir = join(base, 'gitdirs', name)
  mkdirSync(path, { recursive: true })
  mkdirSync(gitDir, { recursive: true })
  writeFileSync(join(path, '.git'), `gitdir: ${gitDir}\n`)
  writeFileSync(join(gitDir, 'HEAD'), `ref: refs/heads/agents/${name}\n`)
  writeFileSync(join(gitDir, 'index'), 'DIRC')
  return { path, gitDir }
}

describe('bounded worktree fan-out', () => {
  it('derives concurrency from cores within [2, 8]', () => {
    assert.equal(defaultWorktreeConcurrency(1), 2)
    assert.equal(defaultWorktreeConcurrency(16), 4)
    assert.equal(defaultWorktreeConcurrency(32), 8)
    assert.equal(defaultWorktreeConcurrency(256), 8)
    assert.ok(defaultWorktreeConcurrency() <= 8)
  })

  it('never exceeds the pool bound across 36 worktrees and keeps result order', async () => {
    const base = scratch()
    const wts: DirtyStateInput[] = Array.from({ length: 36 }, (_, i) => ({
      path: synthWorktree(base, `w${i}`).path,
      branch: `agents/w${i}`,
      sha: `${i}`.padStart(40, '0'),
    }))
    let inFlight = 0
    let peak = 0
    const r = await worktreeDirtyStates(wts, {
      cachePath: null,
      concurrency: 5,
      status: async p => {
        peak = Math.max(peak, ++inFlight)
        await new Promise(res => setTimeout(res, 2))
        inFlight--
        return p.endsWith('7') ? ' M x' : ''
      },
      warn: m => assert.fail(m),
    })
    assert.equal(peak, 5)
    assert.equal(r.probed, 36)
    assert.deepEqual(
      r.dirty,
      wts.map(w => w.path.endsWith('7')),
    )
    await assert.rejects(
      mapBounded([1], 0, async x => x),
      /limit must be >= 1/,
    )
  })
})

describe('HEAD + index fingerprint cache', () => {
  it('skips every git status on an unchanged fleet and invalidates on index / HEAD / tip / expiry', async () => {
    const base = scratch()
    const cachePath = join(base, 'state', 'cache.json')
    const synth = Array.from({ length: 4 }, (_, i) => synthWorktree(base, `c${i}`))
    let wts: DirtyStateInput[] = synth.map((s, i) => ({
      path: s.path,
      branch: `agents/c${i}`,
      sha: 'a'.repeat(40),
    }))
    const calls: string[] = []
    const run = (now = NOW) =>
      worktreeDirtyStates(wts, {
        cachePath,
        now,
        random: () => 1,
        status: async p => {
          calls.push(p)
          return p === synth[1]!.path ? '?? new' : ''
        },
        warn: m => assert.fail(m),
      })
    const first = await run()
    assert.equal(first.probed, 4)
    assert.deepEqual(first.dirty, [false, true, false, false])
    calls.length = 0
    const second = await run()
    assert.deepEqual([calls.length, second.reused], [0, 4], 'unchanged fleet: zero git status')
    assert.deepEqual(second.dirty, first.dirty)

    const later = new Date(NOW + 60_000)
    utimesSync(join(synth[0]!.gitDir, 'index'), later, later)
    writeFileSync(join(synth[2]!.gitDir, 'HEAD'), 'ref: refs/heads/agents/renamed-c2\n')
    wts = wts.map((w, i) => (i === 3 ? { ...w, sha: 'b'.repeat(40) } : w))
    calls.length = 0
    await run()
    assert.deepEqual(calls.sort(), [synth[0]!.path, synth[2]!.path, synth[3]!.path].sort())

    calls.length = 0
    await run(NOW + WT_CACHE_MAX_AGE_MS + 1)
    assert.equal(calls.length, 4, 'expired entries are re-probed')

    wts = wts.slice(0, 2)
    await run(NOW + WT_CACHE_MAX_AGE_MS + 2)
    assert.deepEqual(
      Object.keys(readWtCache(cachePath).entries).sort(),
      wts.map(w => w.path).sort(),
      'gone worktrees dropped',
    )
  })

  it('surfaces a corrupt cache, probes everything, and rewrites it', async () => {
    const base = scratch()
    const cachePath = join(base, 'cache.json')
    writeFileSync(cachePath, '{not json')
    const warnings: string[] = []
    const { path } = synthWorktree(base, 'x')
    const r = await worktreeDirtyStates([{ path, branch: 'agents/x', sha: null }], {
      cachePath,
      status: async () => '',
      warn: m => warnings.push(m),
    })
    assert.equal(r.probed, 1)
    assert.match(warnings.join('\n'), /cache unreadable/)
    assert.ok(readWtCache(cachePath).entries[path])
  })
})

/** Primary repo + `origin/main` + worktrees root with a set of `agents/*` worktrees. */
function makeFleet(
  specs: Array<{ name: string; branch: string; extraCommit?: boolean; dirty?: boolean }>,
  ageMs = 0,
) {
  const base = scratch()
  const repo = join(base, 'repo')
  const root = join(base, 'worktrees')
  mkdirSync(repo)
  mkdirSync(root)
  const when = new Date(Date.now() - ageMs)
  const env = { GIT_COMMITTER_DATE: when.toISOString(), GIT_AUTHOR_DATE: when.toISOString() }
  Object.assign(GIT_ENV, env)
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'a.txt'), 'a\n')
  git(repo, 'add', 'a.txt')
  git(repo, 'commit', '-q', '-m', 'init')
  git(repo, 'update-ref', 'refs/remotes/origin/main', 'main')
  const paths: Record<string, string> = {}
  for (const s of specs) {
    const p = join(root, s.name)
    git(repo, 'worktree', 'add', '-q', '-b', s.branch, p, 'main')
    if (s.extraCommit) {
      writeFileSync(join(p, 'b.txt'), 'b\n')
      git(p, 'add', 'b.txt')
      git(p, 'commit', '-q', '-m', 'unmerged')
    }
    if (s.dirty) writeFileSync(join(p, 'untracked.txt'), 'x\n')
    if (ageMs > 0) {
      const gitDir = git(p, 'rev-parse', '--absolute-git-dir')
      for (const f of [join(gitDir, 'index'), join(gitDir, 'HEAD'), p]) utimesSync(f, when, when)
    }
    paths[s.name] = p
  }
  delete (GIT_ENV as Record<string, string | undefined>).GIT_COMMITTER_DATE
  delete (GIT_ENV as Record<string, string | undefined>).GIT_AUTHOR_DATE
  return { base, repo, root, paths }
}

describe('gcStaleAgentWorktrees', () => {
  const fleet = () =>
    makeFleet([
      { name: 'clean-a', branch: 'agents/clean-a' },
      { name: 'clean-b', branch: 'agents/clean-b' },
      { name: 'dirty', branch: 'agents/dirty', dirty: true },
      { name: 'unmerged', branch: 'agents/unmerged', extraCommit: true },
      { name: 'feature', branch: 'feat/not-agents' },
      { name: 'held', branch: 'agents/exp-held' },
      { name: 'busy', branch: 'agents/busy' },
      { name: 'registered', branch: 'agents/registered' },
    ])
  const deps = (busy: string, scan?: () => ProcessScan): GcDeps => ({
    run: spawnRunner,
    now: Date.now,
    readRegistry: () => [{ key: 'registered', worktree: null, branch: 'agents/registered' }],
    scanProcesses:
      scan ??
      (() => ({
        processes: [{ pid: 4242, cwd: join(busy, 'src'), argv: ['node'] }],
        uninspectable: 0,
      })),
  })

  it('removes ONLY clean merged idle agents/* worktrees, bounded per call', () => {
    const f = fleet()
    const opts = {
      primaryRepo: f.repo,
      worktreesRoot: f.root,
      apply: true,
      minAgeMs: 0,
      maxRemovals: 1,
    }
    const first = gcStaleAgentWorktrees(deps(f.paths.busy!), opts)
    assert.equal(first.skipped, null)
    assert.equal(first.pruned.length, 1, 'bounded to maxRemovals')
    const second = gcStaleAgentWorktrees(deps(f.paths.busy!), { ...opts, maxRemovals: 50 })
    const removed = [...first.pruned, ...second.pruned].sort()
    assert.deepEqual(removed, [f.paths['clean-a'], f.paths['clean-b']].sort())
    for (const p of removed) assert.equal(existsSync(p), false)
    for (const keep of ['dirty', 'unmerged', 'feature', 'held', 'busy', 'registered'])
      assert.ok(existsSync(f.paths[keep]!), `${keep} must survive`)
    const reasons = Object.fromEntries(second.kept.map(k => [k.branch, k.reasons.join(',')]))
    assert.match(reasons['agents/dirty']!, /dirty/)
    assert.match(reasons['agents/busy']!, /live-process:4242/)
    assert.match(reasons['agents/registered']!, /live-registry/)
    assert.equal(second.failed.length, 0)
  })

  it('fails closed when /proc is unavailable and plans without removing in dry-run', () => {
    const f = makeFleet([
      { name: 'clean-a', branch: 'agents/clean-a' },
      { name: 'clean-b', branch: 'agents/clean-b' },
      { name: 'busy', branch: 'agents/busy' },
    ])
    const opts = { primaryRepo: f.repo, worktreesRoot: f.root, apply: true, minAgeMs: 0 }
    const blind = gcStaleAgentWorktrees(
      deps(f.paths.busy!, () => {
        throw new Error('ENOENT /proc')
      }),
      opts,
    )
    assert.equal(blind.skipped, 'liveness unavailable')
    assert.deepEqual(blind.pruned, [])
    const dry = gcStaleAgentWorktrees(deps(f.paths.busy!), { ...opts, apply: false })
    assert.equal(dry.pruned.length, 2)
    for (const p of Object.values(f.paths)) assert.ok(existsSync(p), 'dry run never removes')
  })

  it('keeps recently active worktrees (default 2h idle floor)', () => {
    const f = makeFleet([{ name: 'fresh', branch: 'agents/fresh' }])
    const r = gcStaleAgentWorktrees(deps('/nonexistent'), {
      primaryRepo: f.repo,
      worktreesRoot: f.root,
      apply: true,
    })
    assert.deepEqual(r.pruned, [])
    assert.match(r.kept[0]!.reasons.join(','), /recent-activity/)
  })
})

describe('sync-priorities.mjs real process', () => {
  function shim(base: string): { env: NodeJS.ProcessEnv; log: string } {
    const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()
    const bin = join(base, 'bin')
    const log = join(base, 'git-status.log')
    mkdirSync(bin)
    writeFileSync(
      join(bin, 'git'),
      `#!/bin/sh\nfor a in "$@"; do [ "$a" = status ] && echo "$*" >> "${log}"; done\nexec "${realGit}" "$@"\n`,
    )
    chmodSync(join(bin, 'git'), 0o755)
    writeFileSync(log, '')
    const env = { ...GIT_ENV, PATH: `${bin}:${process.env.PATH}`, NODE_TEST_CONTEXT: '' }
    return { env, log }
  }
  const statusCalls = (log: string) => readFileSync(log, 'utf8').split('\n').filter(Boolean).length

  it('second sync spawns zero git status; an index change re-probes exactly that worktree', () => {
    const f = makeFleet([
      { name: 'one', branch: 'agents/one' },
      { name: 'two', branch: 'agents/two' },
      { name: 'three', branch: 'agents/three', dirty: true },
    ])
    const state = join(f.base, 'state')
    const { env, log } = shim(f.base)
    const sync = () => {
      const r = spawnSync(
        process.execPath,
        [
          SYNC,
          '--repo',
          f.repo,
          '--out',
          join(state, 'live-status.md'),
          '--registry',
          join(state, 'reg.json'),
        ],
        {
          encoding: 'utf8',
          env: { ...env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state },
        },
      )
      assert.equal(r.status, 0, r.stderr)
      assert.equal(r.stderr, '')
      return r.stdout
    }
    assert.match(sync(), /git status: 3 probed, 0 cached, <=\d parallel/)
    assert.equal(statusCalls(log), 3)
    assert.ok(
      readFileSync(log, 'utf8').includes('--no-optional-locks'),
      'status never takes optional locks',
    )
    writeFileSync(log, '')
    assert.match(sync(), /git status: 0 probed, 3 cached/)
    assert.equal(statusCalls(log), 0)
    writeFileSync(join(f.paths.one!, 'staged.txt'), 's\n')
    git(f.paths.one!, 'add', 'staged.txt')
    assert.match(sync(), /git status: 1 probed, 2 cached/)
    assert.equal(statusCalls(log), 1)
    assert.match(readFileSync(join(state, 'live-status.md'), 'utf8'), /`one`.*\| dirty \|/)
  })

  it('--gc-stale removes the idle clean merged worktree and keeps dirty / cwd-held ones', () => {
    const hours = 3 * 3_600_000
    const f = makeFleet(
      [
        { name: 'stale', branch: 'agents/stale' },
        { name: 'dirty', branch: 'agents/dirty', dirty: true },
        { name: 'busy', branch: 'agents/busy' },
      ],
      hours,
    )
    const state = join(f.base, 'state')
    const { env } = shim(f.base)
    // Detached `sleep` whose cwd is inside the busy worktree (spawnSync returns once the shell prints its pid).
    const bg = spawnSync('sh', ['-c', 'sleep 30 >/dev/null 2>&1 </dev/null & echo $!'], {
      cwd: f.paths.busy,
      encoding: 'utf8',
    })
    const holderPid = Number(bg.stdout.trim())
    assert.ok(holderPid > 0, bg.stderr)
    try {
      const args = [
        SYNC,
        '--repo',
        f.repo,
        '--out',
        join(state, 'live-status.md'),
        '--registry',
        join(state, 'reg.json'),
        '--gc-stale',
      ]
      const r = spawnSync(process.execPath, args, {
        encoding: 'utf8',
        env: {
          ...env,
          KOVO_STATE_DIR: state,
          KOVO_GATE_STATE_DIR: state,
          KOVO_WORKTREES_DIR: f.root,
        },
      })
      assert.equal(r.status, 0, r.stderr)
      assert.equal(r.stderr, '')
      assert.match(r.stdout, /gc-stale removed 1\/3 merged agents\/\* worktree\(s\)/)
      assert.equal(existsSync(f.paths.stale!), false)
      assert.ok(existsSync(f.paths.dirty!))
      assert.ok(existsSync(f.paths.busy!), 'a live process cwd holds the worktree')
      assert.doesNotMatch(git(f.repo, 'worktree', 'list'), /worktrees\/stale/)
    } finally {
      process.kill(holderPid, 'SIGKILL')
    }
  })

  it('rejects --dry-run without --gc-stale without touching anything', () => {
    const base = scratch()
    const r = spawnSync(
      process.execPath,
      [SYNC, '--repo', base, '--out', join(base, 'o.md'), '--dry-run'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 0)
    assert.match(r.stderr, /--dry-run requires --gc-stale/)
    assert.equal(existsSync(join(base, 'o.md')), false)
  })
})
