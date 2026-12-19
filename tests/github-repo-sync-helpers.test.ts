/**
 * Per-repo operation lock: a queued waiter that aborts must not unlink the lock chain while an earlier
 * holder is still inside `fn()`, and the busy flag must stay set until every holder finishes. The sync pre-check
 * rejects dot-leading names that `listMountedRepos` (and so project disk accounting) never sees.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import '../src/server/remediation/github-repo-sync.ts'
import { cloneGithubRepos } from '../src/server/remediation/github-repo-sync-clone.ts'
import {
  assertMountableRepoName,
  isRepoOperationLocked,
  withRepoOperationLock,
} from '../src/server/remediation/github-repo-sync-helpers.ts'

const ROOT = '/tmp/kovo-repo-lock-abort-root'
const SLUG = 'acme/lock-abort'

function deferred(): { promise: Promise<void>; resolve: () => void } {
  let resolve!: () => void
  const promise = new Promise<void>(r => {
    resolve = r
  })
  return { promise, resolve }
}

const tick = () => new Promise<void>(r => setImmediate(r))

test('repo lock keeps mutual exclusion when a queued waiter aborts while the holder is inside fn', async () => {
  const timeline: string[] = []
  const holderGate = deferred()
  const holderEntered = deferred()
  const holder = withRepoOperationLock(ROOT, SLUG, async () => {
    timeline.push('A:start')
    holderEntered.resolve()
    await holderGate.promise
    assert.equal(isRepoOperationLocked(ROOT, SLUG), true)
    timeline.push('A:end')
    return 'A'
  })
  await holderEntered.promise
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true)

  const ac = new AbortController()
  const waiter = withRepoOperationLock(
    ROOT,
    SLUG,
    async () => {
      timeline.push('B:ran')
      return 'B'
    },
    { signal: ac.signal },
  )
  ac.abort(new Error('waiter cancelled'))
  await assert.rejects(() => waiter, /waiter cancelled/)
  await tick()
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true, 'busy flag must survive the aborted waiter')

  const late = withRepoOperationLock(ROOT, SLUG, async () => {
    timeline.push('C:start')
    assert.equal(isRepoOperationLocked(ROOT, SLUG), true)
    return 'C'
  })
  await tick()
  await tick()
  assert.deepEqual(timeline, ['A:start'], 'caller C must wait for holder A')
  assert.equal(isRepoOperationLocked(ROOT, SLUG), true)

  holderGate.resolve()
  assert.deepEqual(await Promise.all([holder, late]), ['A', 'C'])
  assert.deepEqual(timeline, ['A:start', 'A:end', 'C:start'])
  await tick()
  assert.equal(isRepoOperationLocked(ROOT, SLUG), false)

  // The chain fully drains: a fresh caller enters immediately with no stale predecessor.
  assert.equal(await withRepoOperationLock(ROOT, SLUG, () => 'D'), 'D')
})

test('sync pre-check rejects dot-leading repo names that project disk accounting never counts', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-dot-repo-'))
  try {
    assert.doesNotThrow(() => assertMountableRepoName('acme/api'))
    assert.throws(() => assertMountableRepoName('acme/.github'), /Dot-leading owner\/repo names/)
    const target = join(root, 'repos')
    await assert.rejects(
      cloneGithubRepos(['acme/api', 'acme/.dotfiles'], target),
      /Unsupported GitHub repository name: "acme\/\.dotfiles"/,
    )
    assert.equal(existsSync(target), false, 'rejected before any clone root or staging dir exists')
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('real clone mounts a .git/config rebuilt from clone facts (credential-free origin, branch stanza, nothing else)', async () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-clone-config-'))
  try {
    const source = join(root, 'src')
    const originRoot = join(root, 'origin')
    execFileSync('git', ['init', '-q', '-b', 'main', source], { stdio: 'ignore' })
    writeFileSync(join(source, 'README.md'), 'hello\n')
    execFileSync('git', ['-C', source, 'add', '-A'], { stdio: 'ignore' })
    execFileSync(
      'git',
      [
        '-C',
        source,
        '-c',
        'user.email=qa@example.test',
        '-c',
        'user.name=QA',
        'commit',
        '-qm',
        'init',
      ],
      {
        stdio: 'ignore',
      },
    )
    mkdirSync(join(originRoot, 'acme'), { recursive: true })
    execFileSync(
      'git',
      ['clone', '-q', '--bare', source, join(originRoot, 'acme', 'cfg-app.git')],
      { stdio: 'ignore' },
    )
    const patPath = join(root, 'github.pat')
    writeFileSync(patPath, 'github_pat_11TEST_CLONE_CONFIG_REBUILD_0123456789\n', { mode: 0o600 })
    chmodSync(patPath, 0o600)

    const target = join(root, 'repos')
    await cloneGithubRepos(['acme/cfg-app'], target, undefined, {
      patPath,
      gitBaseUrl: `file://${originRoot}`,
      allowLocalFileProtocol: true,
    })
    const configPath = join(target, 'acme', 'cfg-app', '.git', 'config')
    const entries = execFileSync(
      'git',
      ['config', '--no-includes', '--file', configPath, '--list'],
      { encoding: 'utf8' },
    )
      .trim()
      .split('\n')
    assert.deepEqual(entries, [
      'core.repositoryformatversion=0',
      'core.bare=false',
      `remote.origin.url=file://${originRoot}/acme/cfg-app.git`,
      'remote.origin.fetch=+refs/heads/main:refs/remotes/origin/main',
      'branch.main.remote=origin',
      'branch.main.merge=refs/heads/main',
    ])
    assert.equal(readFileSync(configPath, 'utf8').includes('github_pat_'), false)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
