import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import {
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import {
  REMOTE_WORKTREE_DEPS_LINES,
  remoteWorktreeLifecycle,
} from '../scripts/lib/pool-remote-run.mts'
import {
  acquireWarmGateWorktree,
  runGit,
  type GitRunner,
  type WarmPoolEvent,
} from '../scripts/lib/warm-gate-worktree-pool.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const PRIMITIVE = readFileSync(
  fileURLToPath(new URL('../scripts/lib/remote-checkout-enter.sh', import.meta.url)),
  'utf8',
)
const LOCK_TIMEOUT_EXIT = 75

// Real git, isolated from operator hooks (a global core.hooksPath may police checkouts).
const HOOKLESS_ENV = {
  GIT_CONFIG_COUNT: '1',
  GIT_CONFIG_KEY_0: 'core.hooksPath',
  GIT_CONFIG_VALUE_0: '/dev/null',
}
const git: GitRunner = (cwd, args) => runGit(cwd, ['-c', 'core.hooksPath=/dev/null', ...args])

function gitOk(cwd: string, args: readonly string[]): string {
  const r = spawnSync(
    'git',
    [
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      '-c',
      'core.hooksPath=/dev/null',
      ...args,
    ],
    { cwd, encoding: 'utf8' },
  )
  assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout.trim()
}

interface Fixture {
  readonly root: string
  readonly repo: string
  readonly pool: string
  readonly deps: string
  readonly sha1: string
  readonly sha2: string
}

/** A node repo with two commits, a committed .gitignore (deps links, build output, .kovo) and a dep source tree. */
function fixture(t: TestContext): Fixture {
  // On-disk scratch (never the RAM-backed /tmp the pool refuses).
  const root = mkdtempSync(join(resolveKovoTmpDir(process.env), 'pooled-remote-wt-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const deps = join(root, 'deps')
  mkdirSync(repo)
  mkdirSync(join(deps, 'node_modules', 'pkg'), { recursive: true })
  writeFileSync(join(deps, 'node_modules', 'pkg', 'index.js'), 'dep\n')
  gitOk(repo, ['init', '--quiet', '-b', 'main'])
  writeFileSync(join(repo, '.gitignore'), 'node_modules\ndist/\n/.kovo/\n')
  writeFileSync(join(repo, 'a.txt'), 'one\n')
  gitOk(repo, ['add', '.gitignore', 'a.txt'])
  gitOk(repo, ['commit', '--quiet', '-m', 'one'])
  const sha1 = gitOk(repo, ['rev-parse', 'HEAD'])
  writeFileSync(join(repo, 'a.txt'), 'two\n')
  gitOk(repo, ['commit', '--quiet', '-am', 'two'])
  const sha2 = gitOk(repo, ['rev-parse', 'HEAD'])
  // The node repo's own dependency trees (REMOTE_WORKTREE_DEPS_LINES link them into $WT).
  const nm = join(repo, 'node_modules')
  spawnSync('ln', ['-s', join(deps, 'node_modules'), nm])
  return { root, repo, pool: join(root, 'pool-worktrees'), deps, sha1, sha2 }
}

/**
 * The remote side of one pooled job, as a real shell: lifecycle lock + shipped primitive, then enter a slot (or fall
 * back to a fresh scratch worktree), link deps, run `body`, release. Prints `WT=<dir> RC=<enter rc>`.
 */
function jobScript(f: Fixture, sha: string, slots: number, body: string[] = []): string {
  return [
    'set -eu',
    `REMOTE_REPO='${f.repo}'`,
    `SCRATCH='${f.root}/scratch-'$$`,
    remoteWorktreeLifecycle(LOCK_TIMEOUT_EXIT),
    PRIMITIVE,
    'RC=0',
    `if kovo_pool_slot_enter '${f.pool}' ${slots} '${sha}'; then WT=$KOVO_POOL_SLOT_WT`,
    `else RC=$?; WT="$SCRATCH/wt"; remote_worktree add --quiet --detach "$WT" '${sha}' >&2; fi`,
    ...REMOTE_WORKTREE_DEPS_LINES,
    'echo "WT=$WT RC=$RC"',
    ...body,
    'kovo_pool_slot_release',
  ].join('\n')
}

interface ShResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
  readonly wt: string
  readonly rc: number
}

function runSh(script: string): ShResult {
  const r = spawnSync('sh', ['-c', script], {
    encoding: 'utf8',
    env: { ...process.env, ...HOOKLESS_ENV },
  })
  const m = /WT=(\S+) RC=(\d+)/.exec(r.stdout)
  return {
    status: r.status,
    stdout: r.stdout,
    stderr: r.stderr,
    wt: m?.[1] ?? '',
    rc: Number(m?.[2] ?? -1),
  }
}

const slotWt = (f: Fixture, n: number) => join(f.pool, `slot-${n}`, 'wt')
const head = (wt: string) => gitOk(wt, ['rev-parse', 'HEAD'])

describe('pooled remote worktrees: kovo_pool_slot_enter (remote-checkout-enter.sh)', () => {
  test('reuse checks out the new commit cleanly: .kovo kept, every dirty/untracked/ignored file wiped', t => {
    const f = fixture(t)
    // Job 1 fills slot 0, works on a job branch (as pool jobs do), release detaches it.
    const first = runSh(jobScript(f, f.sha1, 2, ['git -C "$WT" checkout --quiet -B kovo-job-1']))
    assert.equal(first.status, 0, first.stderr)
    assert.equal(first.rc, 0)
    assert.equal(first.wt, slotWt(f, 0))
    assert.match(first.stderr, /pool_slot=fill slot=0 /)
    assert.ok(lstatSync(join(first.wt, 'node_modules')).isSymbolicLink())

    // Everything a finished job can leave behind.
    writeFileSync(join(first.wt, 'a.txt'), 'dirty tracked\n')
    writeFileSync(join(first.wt, 'stray.txt'), 'untracked\n')
    mkdirSync(join(first.wt, 'dist'))
    writeFileSync(join(first.wt, 'dist', 'bundle.js'), 'stale build\n')
    mkdirSync(join(first.wt, '.kovo'))
    writeFileSync(join(first.wt, '.kovo', 'tsc.tsbuildinfo'), 'warm\n')
    gitOk(first.wt, ['add', 'stray.txt'])

    const second = runSh(jobScript(f, f.sha2, 2))
    assert.equal(second.status, 0, second.stderr)
    assert.equal(second.wt, first.wt, 'the same stable slot path is reused (no fresh checkout)')
    assert.match(second.stderr, /pool_slot=reuse slot=0 /)
    assert.equal(head(second.wt), f.sha2)
    assert.equal(readFileSync(join(second.wt, 'a.txt'), 'utf8'), 'two\n')
    assert.equal(existsSync(join(second.wt, 'stray.txt')), false)
    assert.equal(
      existsSync(join(second.wt, 'dist')),
      false,
      'ignored build artifacts are wiped (-x)',
    )
    assert.equal(readFileSync(join(second.wt, '.kovo', 'tsc.tsbuildinfo'), 'utf8'), 'warm\n')
    assert.equal(gitOk(second.wt, ['status', '--porcelain', '--untracked-files=all']), '')
    assert.equal(readlinkSync(join(second.wt, 'node_modules')), join(f.repo, 'node_modules'))
    assert.ok(
      existsSync(join(f.deps, 'node_modules', 'pkg', 'index.js')),
      'clean never follows the dep link',
    )
    // The slot holds no branch: the job branch stays deletable and was never moved by the reuse.
    assert.equal(spawnSync('git', ['-C', second.wt, 'symbolic-ref', '-q', 'HEAD']).status, 1)
    assert.equal(gitOk(f.repo, ['rev-parse', 'kovo-job-1']), f.sha1)
    gitOk(f.repo, ['branch', '-D', 'kovo-job-1'])
  })

  test('concurrent jobs lease distinct slots via flock; a full pool falls back to a fresh scratch worktree', async t => {
    const f = fixture(t)
    const hold = () => {
      const h = spawnDisposable(t, 'sh', ['-c', jobScript(f, f.sha1, 2, ['read _'])], {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, ...HOOKLESS_ENV },
      })
      return h
    }
    // Two holders start at once: the fills race on the lifecycle lock, never on a slot.
    const holders = [hold(), hold()]
    const wts = await Promise.all(
      holders.map(async h => {
        const [chunk] = (await once(h.child.stdout!, 'data')) as [Buffer]
        return /WT=(\S+) RC=0/.exec(chunk.toString())?.[1] ?? chunk.toString()
      }),
    )
    assert.deepEqual([...wts].sort(), [slotWt(f, 0), slotWt(f, 1)], 'zero slot collision')

    const extra = runSh(jobScript(f, f.sha2, 2))
    assert.equal(extra.status, 0, extra.stderr)
    assert.equal(extra.rc, 8)
    assert.match(extra.stderr, /checkout_enter=pool-slots-busy /)
    assert.ok(extra.wt.startsWith(join(f.root, 'scratch-')), extra.wt)
    assert.equal(head(extra.wt), f.sha2)

    // A holder's exit (or death) drops its flock: the next job reuses that slot.
    const freed = holders[0]!
    freed.child.stdin!.end('\n')
    await once(freed.child, 'exit')
    const next = runSh(jobScript(f, f.sha2, 2))
    assert.equal(next.rc, 0, next.stderr)
    assert.equal(next.wt, wts[0])
    assert.equal(head(next.wt), f.sha2)
    holders[1]!.child.stdin!.end('\n')
    await once(holders[1]!.child, 'exit')
  })

  test('a corrupt or uncleanable slot is evicted fail-closed to a fresh worktree, then refilled', t => {
    const f = fixture(t)
    assert.equal(runSh(jobScript(f, f.sha1, 1)).rc, 0)

    // (a) The slot lost its gitdir link: not a checkout of the node repo any more.
    rmSync(join(slotWt(f, 0), '.git'))
    const lost = runSh(jobScript(f, f.sha2, 1))
    assert.equal(lost.status, 0, lost.stderr)
    assert.equal(lost.rc, 10)
    assert.match(lost.stderr, /checkout_enter=pool-slot-corrupt /)
    assert.notEqual(lost.wt, slotWt(f, 0))
    assert.equal(head(lost.wt), f.sha2)
    assert.equal(existsSync(slotWt(f, 0)), false, 'the corrupt slot was evicted')

    // (b) An untracked nested repo survives Git's clean and leaves the refilled worktree dirty.
    const refill = runSh(jobScript(f, f.sha1, 1))
    assert.equal(refill.rc, 0, refill.stderr)
    assert.match(refill.stderr, /pool_slot=fill slot=0 /)
    gitOk(slotWt(f, 0), ['init', '--quiet', 'nested'])
    const dirty = runSh(jobScript(f, f.sha2, 1))
    assert.equal(dirty.rc, 10)
    assert.match(dirty.stderr, /pool_slot=dirty-after-clean /)
    assert.equal(existsSync(slotWt(f, 0)), false)

    // (c) A checkout of a different repository sitting at the slot path is never adopted.
    const other = join(f.root, 'other')
    mkdirSync(other)
    gitOk(other, ['init', '--quiet', '-b', 'main'])
    gitOk(other, ['commit', '--quiet', '--allow-empty', '-m', 'x'])
    mkdirSync(join(f.pool, 'slot-0'), { recursive: true })
    gitOk(other, ['worktree', 'add', '--quiet', '--detach', slotWt(f, 0)])
    const foreign = runSh(jobScript(f, f.sha2, 1))
    assert.equal(foreign.rc, 10)
    assert.match(foreign.stderr, /pool_slot=foreign-common-dir /)
    assert.equal(head(foreign.wt), f.sha2)
    assert.equal(head(other), gitOk(other, ['rev-parse', 'main']), 'the foreign repo is untouched')
  })

  test('config refusals: RAM-backed /tmp pool dir, relative dir, bad sha, double enter', t => {
    const f = fixture(t)
    const enter = (args: string, pre = '') =>
      spawnSync(
        'sh',
        [
          '-c',
          [
            `REMOTE_REPO='${f.repo}'`,
            remoteWorktreeLifecycle(75),
            PRIMITIVE,
            pre,
            `kovo_pool_slot_enter ${args}`,
          ].join('\n'),
        ],
        { encoding: 'utf8', env: { ...process.env, ...HOOKLESS_ENV } },
      )
    for (const args of [
      `/tmp/kovo-pool 1 ${f.sha1}`,
      `rel/pool 1 ${f.sha1}`,
      `'${f.pool}' 1 main`,
      `'${f.pool}' x ${f.sha1}`,
    ]) {
      const r = enter(args)
      assert.equal(r.status, 9, `${args}: ${r.stderr}`)
      assert.match(r.stderr, /checkout_enter=pool-config-refused /)
    }
    const twice = enter(`'${f.pool}' 2 ${f.sha1}`, `kovo_pool_slot_enter '${f.pool}' 2 ${f.sha1}`)
    assert.equal(twice.status, 9, twice.stderr)
  })
})

describe('pooled remote worktrees: warm-gate-worktree-pool reuse semantics', () => {
  test('reuse detaches (never moves a branch), wipes ignored artifacts, keeps .kovo and re-links deps', t => {
    const f = fixture(t)
    const events: WarmPoolEvent[] = []
    const cfg = {
      repoRoot: f.repo,
      poolDir: join(f.root, 'gate-worktrees'),
      slots: 1,
      depSource: f.deps,
      git,
      emit: (e: WarmPoolEvent) => events.push(e),
    }
    const first = acquireWarmGateWorktree(cfg, f.sha1)
    assert.equal(first.kind, 'warm')
    gitOk(first.worktree, ['checkout', '--quiet', '-b', 'gate-scratch'])
    mkdirSync(join(first.worktree, 'dist'))
    writeFileSync(join(first.worktree, 'dist', 'bundle.js'), 'stale\n')
    mkdirSync(join(first.worktree, '.kovo'))
    writeFileSync(join(first.worktree, '.kovo', 'tsc.tsbuildinfo'), 'warm\n')
    first.release()

    const second = acquireWarmGateWorktree(cfg, f.sha2)
    assert.equal(second.kind, 'warm')
    assert.equal(second.worktree, first.worktree)
    assert.equal(head(second.worktree), f.sha2)
    assert.equal(
      gitOk(f.repo, ['rev-parse', 'gate-scratch']),
      f.sha1,
      'branch ref never rewritten by reuse',
    )
    assert.equal(existsSync(join(second.worktree, 'dist')), false)
    assert.equal(readFileSync(join(second.worktree, '.kovo', 'tsc.tsbuildinfo'), 'utf8'), 'warm\n')
    assert.ok(lstatSync(join(second.worktree, 'node_modules')).isSymbolicLink())
    assert.ok(existsSync(join(f.deps, 'node_modules', 'pkg', 'index.js')))
    assert.equal(gitOk(second.worktree, ['status', '--porcelain', '--untracked-files=all']), '')
    second.release()
    assert.deepEqual(
      events.map(e => e.kind),
      ['warm_fill', 'released', 'warm_reuse', 'released'],
    )
  })
})
