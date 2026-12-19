/**
 * R305-FLOOD-HOLISTIC-FIX (a): a kernel P0 fix-forward of a rejected async R3-05 review runs the sync review lane
 * and its host review commit closes the PARENT `Post-review: pending <orig-id>`. The id rides the one-node P0 DAG
 * (`closesPostReviews`, post-merge-review-p0.mts) through kovo-dispatch's job plan into the review commit
 * (kovo-dispatch-review-commit.mts `parentPostReviews`; host commit behavior: kovo-dispatch-kernel-review-post-review-close).
 * Real `kovo-dispatch.mjs --dag --dry-run --json` processes (plan only: no worktree, worker or merge).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { p0DispatchArgv } from '../scripts/lib/post-merge-p0-dispatch.mts'
import {
  kernelParentPostReviews,
  writeP0DagManifest,
} from '../scripts/lib/post-merge-review-p0.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const STREAM = 'fix-p0-pmr-0123456789ab'

function dag(t: TestContext, closesPostReviews: readonly string[], extra: object = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-closes-parent-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const promptFile = join(dir, 'p.md')
  writeFileSync(promptFile, 'Fix-forward one post-merge P0 in the kernel lane.\n')
  const file = join(dir, 'd.json')
  writeP0DagManifest(file, { stream: STREAM, promptFile, lease: ['src/a.ts'], closesPostReviews })
  if (Object.keys(extra).length) {
    const [node] = JSON.parse(readFileSync(file, 'utf8')) as object[]
    writeFileSync(file, JSON.stringify([{ ...node, ...extra }]))
  }
  return file
}
function plan(argv: readonly string[]) {
  // p0DispatchArgv is repo-relative; strip the script path and run the real CLI in dry-run JSON mode.
  const [script, ...rest] = argv
  const r = spawnSync(
    process.execPath,
    [join(REPO_ROOT, script!), ...rest, '--dry-run', '--json'],
    {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 30_000,
    },
  )
  return r
}

test('kernel P0 argv runs the sync lane and the DAG carries the parent post-review id into the job plan', t => {
  const parents = kernelParentPostReviews([
    { reviewId: 'kernel-r305-parent-1' },
    { reviewId: 'kernel-r305-parent-1' },
    { reviewId: 'rv-0123456789-abcdef0123' }, // an 8-Rule review names no parent
  ])
  assert.deepEqual(parents, ['r305-parent-1'])
  const argv = p0DispatchArgv(dag(t, parents), { kernel: true, rawEvidence: false })
  assert.ok(argv.includes('--sync-kernel-review'))
  const r = plan(argv)
  assert.equal(r.status, 0, r.stderr)
  const job = (JSON.parse(r.stdout) as { jobs: Array<Record<string, unknown>> }).jobs[0]!
  assert.equal(job.syncKernelReview, true)
  assert.deepEqual(job.closesPostReviews, ['r305-parent-1'])
  // A non-kernel P0 has no parent and no sync lane: the node carries no field at all.
  const plain = p0DispatchArgv(dag(t, []), { kernel: false, rawEvidence: false })
  assert.ok(!plain.includes('--sync-kernel-review'))
  const p = plan(plain)
  assert.equal(p.status, 0, p.stderr)
  assert.equal(
    (JSON.parse(p.stdout) as { jobs: Array<Record<string, unknown>> }).jobs[0]!.closesPostReviews,
    undefined,
  )
})

test('closesPostReviews outside the sync kernel lane, or with a placeholder id, is a usage error', t => {
  const noSync = p0DispatchArgv(dag(t, ['r305-parent-1']), { kernel: false, rawEvidence: false })
  const r = plan(noSync)
  assert.equal(r.status, 2)
  assert.match(
    r.stderr,
    /closesPostReviews needs an implement job with --kernel-review --sync-kernel-review/,
  )
  const bad = p0DispatchArgv(dag(t, [], { closesPostReviews: ['<id>'] }), {
    kernel: true,
    rawEvidence: false,
  })
  const b = plan(bad)
  assert.equal(b.status, 2)
  assert.match(b.stderr, /non-concrete review id/)
})
