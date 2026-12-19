/**
 * Bug-hunt 9f2b16c94 (merge ops, item 2): in merge-batch preflight, a fault of the R3-05 checker ITSELF
 * (timeout, spawn error, no JSON, invalid wall clock) used to become the final BLOCKED_KERNEL_REVIEW for every
 * branch, even one that touches no kernel-lane path. It must be transient (GATE_UNAVAILABLE, retried), like
 * land()'s landing-tip review. A kernel-lane branch under the same fault never lands either, but it is the same infra
 * fault (GATE_UNAVAILABLE, re-queued), never the terminal BLOCKED_KERNEL_REVIEW (bh-proof d3b9c4fcf-16).
 *
 * Real process: the merge-batch CLI on a temp repo carrying the trusted kernel manifest, with the checker's
 * operator wall clock set invalid so the real `trainKernelReview` child path faults before any verdict.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parseMergeBatchResultV1 } from '../scripts/lib/harness-contracts.mts'
import { RETRY_STATUSES } from '../scripts/lib/merge-status.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const MANIFEST = readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')
const KERNEL_FILE = (JSON.parse(MANIFEST) as { files: string[] }).files[0]!
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'mb-test',
  GIT_AUTHOR_EMAIL: 'mb@test.local',
  GIT_COMMITTER_NAME: 'mb-test',
  GIT_COMMITTER_EMAIL: 'mb@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function repoWith(t: TestContext, branches: Record<string, Record<string, string>>) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mb-prefault-'))
  const state = mkdtempSync(join(tmpdir(), 'kovo-mb-prefault-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [f, c] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, f)), { recursive: true })
      writeFileSync(join(repo, f), c)
    }
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit(
    { 'README.md': 'base\n', 'scripts/kernel-manifest.json': MANIFEST, [KERNEL_FILE]: 'k0\n' },
    'base',
  )
  for (const [name, files] of Object.entries(branches)) {
    git('checkout', '-q', '-b', name, 'main')
    commit(files, `work on ${name}`)
  }
  git('checkout', '-q', 'main')
  return { repo, state }
}

test('a preflight R3-05 checker fault is transient for a non-kernel and a kernel-lane branch alike (never lands)', t => {
  const { repo, state } = repoWith(t, {
    docs: { 'docs.txt': 'd\n' },
    kern: { [KERNEL_FILE]: 'k1\n' },
  })
  const r = spawnSync(
    process.execPath,
    [
      join(REPO_ROOT, 'scripts/merge-batch.mjs'),
      'docs',
      'kern',
      '--remote-gate',
      'off',
      '--dry-run',
      '--json',
    ],
    {
      cwd: repo,
      encoding: 'utf8',
      timeout: 20_000,
      env: {
        ...GIT_ENV,
        KOVO_TMPDIR: state,
        KOVO_STATE_DIR: state,
        KOVO_GATE_STATE_DIR: state,
        KOVO_GATE_CACHE_BYPASS: '1',
        KOVO_MERGE_BATCH_GATE_CMD: 'true',
        KOVO_NO_OPUS_REVIEW: '1',
        KOVO_POOL_OFF: '1',
        // The checker child never runs: the review faults (fails closed) with no verdict on any file.
        KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS: 'not-a-number',
      },
    },
  )
  const parsed = parseMergeBatchResultV1(r.stdout)
  assert.ok(parsed.ok, `${parsed.ok ? '' : parsed.reason}\n${r.stderr}`)
  const status = (b: string) => parsed.value.results.find(x => x.branch === b)
  const docs = status('docs')
  assert.equal(docs?.status, 'GATE_UNAVAILABLE', JSON.stringify(docs))
  assert.match(
    docs?.note ?? '',
    /preflight R3-05 review faulted: .*KOVO_MERGE_KERNEL_REVIEW_TIMEOUT_MS/,
  )
  assert.ok(
    (RETRY_STATUSES as readonly string[]).includes('GATE_UNAVAILABLE'),
    'the fault is retried',
  )
  // The same checker fault on a kernel-lane branch never lands unreviewed, and is retried, never blamed.
  assert.equal(status('kern')?.status, 'GATE_UNAVAILABLE', JSON.stringify(status('kern')))
  assert.match(r.stderr, /MERGE_INFRA_FAULT site=preflight_review fault=no_verdict branches=kern /)
  assert.notEqual(r.status, 0)
})
