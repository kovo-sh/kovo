/**
 * Pre-review kernel-manifest sync: a drifted `scripts/kernel-manifest.json` is regenerated and committed alone
 * (carrying HEAD's `Fixes:` trailers), a fresh manifest is a no-op, and a branch already carrying a
 * `Reviewed-by:` trailer is never mutated. Real git + a real `node scripts/gen-kernel-manifest.ts --write`
 * subprocess (a fixture stub generator copies `../next-manifest.json`) — nothing is mocked.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  KERNEL_MANIFEST_SYNC_COMMIT_SUBJECT,
  KernelManifestSyncError,
  spawnRunCmd,
  syncKernelManifestPreReview,
  type RunCmd,
} from '../scripts/lib/dispatch-kernel-manifest-sync.mts'

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, ...args], { encoding: 'utf8' }).trim()

const STUB_GENERATOR = [
  "import { copyFileSync } from 'node:fs'",
  "if (process.argv[2] !== '--write') { process.stderr.write('stub: expected --write\\n'); process.exit(2) }",
  "copyFileSync('../next-manifest.json', 'scripts/kernel-manifest.json')",
  '',
].join('\n')
const MANIFEST_V1 = '{\n  "files": ["src/server/kernel/a.ts"]\n}\n'
const MANIFEST_V2 = '{\n  "files": ["src/server/kernel/a.ts", "src/server/kernel/b.ts"]\n}\n'

/** Repo with `main` holding MANIFEST_V1, plus a branch commit carrying `branchMessage`. */
function fixture(branchMessage: string, nextManifest: string): { repo: string; base: string } {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-km-sync-')))
  roots.push(root)
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'config', 'user.name', 'tip-author')
  git(repo, 'config', 'user.email', 'tip@author.test')
  git(repo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(repo, 'scripts', 'gen-kernel-manifest.ts'), STUB_GENERATOR)
  writeFileSync(join(repo, 'scripts', 'kernel-manifest.json'), MANIFEST_V1)
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const base = git(repo, 'rev-parse', 'HEAD')
  git(repo, 'switch', '-q', '-c', 'agents/kernel-split')
  writeFileSync(join(repo, 'b.txt'), 'kernel split\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', branchMessage)
  writeFileSync(join(root, 'next-manifest.json'), nextManifest)
  return { repo, base }
}

function recording(): { calls: string[]; runCmd: RunCmd } {
  const calls: string[] = []
  return {
    calls,
    runCmd: (cmd, args, opts) => {
      calls.push([cmd === process.execPath ? 'node' : cmd, ...args].join(' '))
      return spawnRunCmd(cmd, args, opts)
    },
  }
}

describe('syncKernelManifestPreReview', () => {
  it('commits ONLY a drifted manifest pre-review and preserves HEAD Fixes trailers', () => {
    const { repo, base } = fixture(
      'feat(kernel): split a.ts\n\nFixes: task-6243\nFixes: task-7001',
      MANIFEST_V2,
    )
    // An unrelated staged edit must not ride along in the sync commit.
    writeFileSync(join(repo, 'b.txt'), 'staged but unrelated\n')
    git(repo, 'add', 'b.txt')
    const prevHead = git(repo, 'rev-parse', 'HEAD')
    const { calls, runCmd } = recording()

    const res = syncKernelManifestPreReview({ worktreeDir: repo, baseRef: base, runCmd })

    assert.equal(res.updated, true)
    assert.ok(res.updated)
    assert.deepEqual(res.preservedFixes, ['task-6243', 'task-7001'])
    assert.equal(res.commitSha, git(repo, 'rev-parse', 'HEAD'))
    assert.equal(git(repo, 'rev-parse', 'HEAD~1'), prevHead)
    assert.ok(calls.includes('node scripts/gen-kernel-manifest.ts --write'))
    assert.equal(git(repo, 'log', '-1', '--format=%s'), KERNEL_MANIFEST_SYNC_COMMIT_SUBJECT)
    assert.deepEqual(
      git(repo, 'log', '-1', '--format=%(trailers:key=Fixes,valueonly)').split('\n'),
      ['task-6243', 'task-7001'],
    )
    assert.equal(git(repo, 'log', '-1', '--format=%an <%ae>'), 'tip-author <tip@author.test>')
    assert.deepEqual(git(repo, 'show', '--name-only', '--format=', 'HEAD').split('\n'), [
      'scripts/kernel-manifest.json',
    ])
    assert.equal(git(repo, 'show', 'HEAD:scripts/kernel-manifest.json') + '\n', MANIFEST_V2)
    assert.equal(git(repo, 'diff', '--cached', '--name-only'), 'b.txt')
  })

  it('omits the trailer block when HEAD has no Fixes trailer', () => {
    const { repo, base } = fixture('feat(kernel): split a.ts', MANIFEST_V2)
    const res = syncKernelManifestPreReview({
      worktreeDir: repo,
      baseRef: base,
      runCmd: spawnRunCmd,
    })
    assert.ok(res.updated)
    assert.deepEqual(res.preservedFixes, [])
    assert.equal(git(repo, 'log', '-1', '--format=%B'), KERNEL_MANIFEST_SYNC_COMMIT_SUBJECT)
  })

  it('is a no-op when the regenerated manifest is unchanged', () => {
    const { repo, base } = fixture('feat(kernel): tweak\n\nFixes: task-6243', MANIFEST_V1)
    const prevHead = git(repo, 'rev-parse', 'HEAD')
    const { calls, runCmd } = recording()

    const res = syncKernelManifestPreReview({ worktreeDir: repo, baseRef: base, runCmd })

    assert.deepEqual(res, { updated: false, skippedReason: 'manifest_unchanged' })
    assert.ok(calls.includes('node scripts/gen-kernel-manifest.ts --write'))
    assert.equal(git(repo, 'rev-parse', 'HEAD'), prevHead)
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('never runs the generator or mutates a branch that already carries Reviewed-by', () => {
    const { repo, base } = fixture(
      'feat(kernel): split a.ts\n\nFixes: task-6243\nReviewed-by: claude-opus-5-5 pmr-case-1',
      MANIFEST_V2,
    )
    writeFileSync(join(repo, 'c.txt'), 'after review\n')
    git(repo, 'add', 'c.txt')
    git(repo, 'commit', '-q', '-m', 'docs: post-review note')
    const reviewed = git(repo, 'rev-parse', 'HEAD~1')
    const prevHead = git(repo, 'rev-parse', 'HEAD')
    const { calls, runCmd } = recording()

    const res = syncKernelManifestPreReview({ worktreeDir: repo, baseRef: base, runCmd })

    assert.deepEqual(res, {
      updated: false,
      skippedReason: 'already_kernel_reviewed',
      reviewedCommits: [reviewed],
    })
    assert.ok(!calls.some(c => c.includes('gen-kernel-manifest')))
    assert.equal(git(repo, 'rev-parse', 'HEAD'), prevHead)
    assert.equal(readFileSync(join(repo, 'scripts', 'kernel-manifest.json'), 'utf8'), MANIFEST_V1)
    assert.equal(git(repo, 'status', '--porcelain'), '')
  })

  it('fails closed naming the command and stderr when the generator exits non-zero', () => {
    const { repo, base } = fixture('feat(kernel): split a.ts', MANIFEST_V2)
    writeFileSync(
      join(repo, 'scripts', 'gen-kernel-manifest.ts'),
      "process.stderr.write('boom\\n'); process.exit(1)\n",
    )
    assert.throws(
      () => syncKernelManifestPreReview({ worktreeDir: repo, baseRef: base, runCmd: spawnRunCmd }),
      (err: unknown) =>
        err instanceof KernelManifestSyncError &&
        err.message.includes('scripts/gen-kernel-manifest.ts --write') &&
        err.message.includes('exited 1: boom'),
    )
  })
})
