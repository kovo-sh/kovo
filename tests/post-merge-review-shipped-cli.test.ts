/**
 * A landing that changes only what users install (the CLI's code and assets, the install scripts) starts a post-merge
 * review; a docs-only or tests-only one is still skipped. Until 2026-12-28 every CLI landing was ledgered `no_prod_files`
 * and never reviewed, though that code deletes files, volumes and services on a user's machine. Real git repos and the
 * real ledger; only the review child's spawn is injected.
 */
import assert from 'node:assert/strict'
import { type spawn, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { startPostMergeReview } from '../scripts/lib/post-merge-review.mts'
import { ledgerPath, readLedger } from '../scripts/lib/post-merge-review-ledger.mts'
import { SHIPPED_CLI_RULE_TEXT } from '../scripts/lib/seam-rules-contract.mts'
// @ts-expect-error untyped script module
import { buildPrompt } from '../scripts/opus-diff-review.mjs'

/** Lands one commit that adds `files`; returns the review rows it left and whether a review child was spawned. */
function land(t: TestContext, files: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-pmr-cli-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repo = join(dir, 'repo')
  const stateDir = join(dir, 'state')
  mkdirSync(repo)
  mkdirSync(stateDir)
  const git = (...args: string[]): string => {
    const id = ['-c', 'user.email=t@example.invalid', '-c', 'user.name=t']
    const r = spawnSync('git', [...id, ...args], { cwd: repo, encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  const commit = (paths: readonly string[]): string => {
    for (const p of paths) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), 'x\n')
    }
    git('add', '-A')
    git('commit', '-q', '-m', 'change')
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const baseSha = commit(['README.md'])
  const headSha = commit(files)
  const children: string[][] = []
  const spawnChild = ((_cmd: string, args: string[]) => {
    children.push(args)
    return Object.assign(new EventEmitter(), { unref: () => {}, pid: 4242 })
  }) as unknown as typeof spawn
  const r = startPostMergeReview(
    {
      ...{ repo, baseSha, headSha, branches: [{ name: 'agents/x', sha: headSha }], stateDir },
      queueFile: join(dir, 'queue.json'),
    },
    {
      spawnChild,
      scopeProbe: {
        ...{ env: {}, run: () => ({ status: 1, stdout: '', stderr: '' }), platform: 'darwin' },
      },
    },
  )
  const rows = readLedger(ledgerPath(stateDir)).records.filter(x => x.kind.startsWith('review_'))
  const reviews = children.filter(a => a.includes('--head') && a.includes(headSha)).length
  return { started: r.started, kinds: rows.map(x => x.kind), reviews }
}

for (const file of [
  'packages/cli/src/uninstall.mjs',
  'packages/cli/bin/kovo.mjs',
  'packages/cli/assets/chromium-seccomp.json',
  'packages/cli/assets/emulate-install/package-lock.json',
  'packages/cli/package.json',
  'install/install.sh',
  'install/install.ps1',
])
  test(`a landing of ${file} alone starts a review`, t => {
    assert.deepEqual(land(t, [file]), { started: true, kinds: ['review_started'], reviews: 1 })
  })

test('a landing of docs or tests alone is still skipped', t => {
  const files = [
    'docs/a.md',
    'install/README.md',
    'packages/cli/README.md',
    'packages/cli/src/notes.md',
    'tests/cli.test.mjs',
  ]
  assert.deepEqual(land(t, files), { started: false, kinds: ['review_skipped'], reviews: 0 })
})

test('the reviewer gets the shipped-CLI rule for those files, and only for them', () => {
  const prompt = (file: string): string =>
    buildPrompt({ base: 'a', head: 'b', files: [file], diff: '+x' })
  assert.ok(prompt('packages/cli/src/uninstall.mjs').includes(SHIPPED_CLI_RULE_TEXT))
  assert.ok(!prompt('src/server/x.ts').includes(SHIPPED_CLI_RULE_TEXT))
})
