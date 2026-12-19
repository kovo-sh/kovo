/**
 * `<5s` real-process pin: `scripts/bug-hunt-gate.mjs` lease scan skips host-owned temp worktrees (detached AND
 * under `${KOVO_CACHE_DIR}/tmp`), so a dirty warm gate slot never truncates the lease set; branch worktrees and
 * detached worktrees outside the cache tmp dir stay leases.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'

const SCRIPT = resolve(import.meta.dirname, '../scripts/bug-hunt-gate.mjs')
const root = mkdtempSync(join(tmpdir(), 'bug-hunt-host-wt-'))
after(() => rmSync(root, { recursive: true, force: true }))

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.email=qa@example.test', '-c', 'user.name=qa', ...args], {
    cwd,
    encoding: 'utf8',
  })

describe('bug-hunt-gate activeLeases', () => {
  it('skips detached worktrees under KOVO_CACHE_DIR/tmp and keeps branch + outside worktrees', () => {
    const repo = join(root, 'repo')
    const cache = join(root, 'cache')
    mkdirSync(repo)
    mkdirSync(join(cache, 'tmp'), { recursive: true })
    git(repo, 'init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'base.txt'), 'base\n')
    git(repo, 'add', '.')
    git(repo, 'commit', '-qm', 'base')

    const branchWt = join(cache, 'tmp', 'agent-wt') // branch worktree inside the cache tmp dir: still a lease
    git(repo, 'worktree', 'add', '-q', '-b', 'agents/x', branchWt)
    writeFileSync(join(branchWt, 'lease-a.txt'), 'a\n')

    const hostWt = join(cache, 'tmp', 'gate-slot-0', 'wt')
    git(repo, 'worktree', 'add', '-q', '--detach', hostWt)
    mkdirSync(join(hostWt, 'build'))
    for (let i = 0; i < 450; i++) writeFileSync(join(hostWt, 'build', `f${i}.txt`), 'x\n')

    const outsideWt = join(root, 'outside-detached')
    git(repo, 'worktree', 'add', '-q', '--detach', outsideWt)
    writeFileSync(join(outsideWt, 'lease-b.txt'), 'b\n')

    const res = spawnSync(
      process.execPath,
      [
        SCRIPT,
        '--json',
        '--repo',
        repo,
        '--ledger',
        join(root, 'ledger.json'),
        '--red-lock',
        join(root, 'no.lock'),
      ],
      { encoding: 'utf8', env: { ...process.env, KOVO_CACHE_DIR: cache } },
    )
    assert.equal(res.status, 0, res.stderr)
    const out = JSON.parse(res.stdout)
    assert.deepEqual(out.activeLeaseFiles, ['lease-a.txt', 'lease-b.txt'])
    assert.equal(out.activeLeaseFilesTruncated, false)
    assert.equal(out.skippedHostWorktrees, 1)
    assert.deepEqual(out.worktrees.map((w: { branch: string | null }) => w.branch).sort(), [
      'agents/x',
      null,
    ])
  })
})
