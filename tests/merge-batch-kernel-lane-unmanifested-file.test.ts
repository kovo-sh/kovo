/**
 * Kernel-lane parity between the direct merge-batch R3-05 default (`defaultKernelReview`, used by
 * `merge-batch.mjs` CLI / fast-lane / repair-merge runs) and the merge train (`trainKernelReview`).
 *
 * A branch that adds a new `src/server/kernel/**` file that the manifest does not (yet) list is a
 * kernel-lane change: the train re-runs the real checker with a widened manifest and blocks it without
 * a `Reviewed-by:` trailer. The direct merge-batch default must reach the same verdict on the same range.
 * Clean twin: a non-kernel-lane change passes both lanes.
 *
 * Real `scripts/check-kernel-review.ts` child processes against a throwaway git repo, plus a static guard
 * that the train and direct runs keep one shared entry point.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { test, type TestContext } from 'node:test'
import { trainKernelReview } from '../scripts/lib/merge-train-kernel-review.mts'

type KernelReviewFn = (o: { worktree: string; base: string }) => { ok: boolean; note: string }
const MERGE_BATCH = '../scripts/merge-batch.mjs'
const { defaultKernelReview } = (await import(MERGE_BATCH)) as {
  defaultKernelReview: KernelReviewFn
}

const LISTED = 'src/server/kernel/listed-oracle.ts'
const UNLISTED = 'src/server/kernel/oracles/unlisted-oracle.ts'
const NON_KERNEL = 'src/server/plain-helper.ts'

function gitIn(cwd: string, args: string[]): string {
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: 'qa',
    GIT_AUTHOR_EMAIL: 'qa@example.invalid',
    GIT_COMMITTER_NAME: 'qa',
    GIT_COMMITTER_EMAIL: 'qa@example.invalid',
  }
  return execFileSync('git', args, { cwd, env, encoding: 'utf8' }).trim()
}

function put(root: string, rel: string, body: string) {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), body)
}

/** Repo whose base commit has a one-entry manifest; HEAD adds `rel`. Returns { root, base }. */
function repoAdding(t: TestContext, rel: string) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-mb-kernel-lane-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  gitIn(root, ['init', '-q', '-b', 'main'])
  put(root, 'scripts/kernel-manifest.json', `${JSON.stringify({ version: 1, files: [LISTED] })}\n`)
  put(root, LISTED, 'export function evaluateListedOracle(): boolean {\n  return false\n}\n')
  gitIn(root, ['add', '-A'])
  gitIn(root, ['commit', '-q', '-m', 'base'])
  const base = gitIn(root, ['rev-parse', 'HEAD'])
  put(root, rel, 'export function evaluateUnlistedOracle(): boolean {\n  return true\n}\n')
  gitIn(root, ['add', '-A'])
  gitIn(root, ['commit', '-q', '-m', 'feat: add file without review trailer'])
  return { root, base }
}

const trainSpecial = (rel: string) => (rel.startsWith('src/server/kernel/') ? [rel] : [])

test('clean twin: a non-kernel-lane file passes both the merge-batch default and the train', t => {
  const { root, base } = repoAdding(t, NON_KERNEL)
  assert.deepEqual(
    trainKernelReview({ worktree: root, baseRef: base, special: trainSpecial(NON_KERNEL) }),
    { kind: 'pass', ok: true, note: '' },
  )
  assert.equal(defaultKernelReview({ worktree: root, base }).ok, true)
})

test('unmanifested src/server/kernel file: merge-batch default blocks it like the train does', t => {
  const { root, base } = repoAdding(t, UNLISTED)
  const train = trainKernelReview({
    worktree: root,
    baseRef: base,
    special: trainSpecial(UNLISTED),
  })
  assert.equal(
    train.ok,
    false,
    `train lane must block the unreviewed kernel-lane file: ${train.note}`,
  )
  assert.equal(train.kind, 'violation')
  assert.match(train.note, /Reviewed-by/)
  const direct = defaultKernelReview({ worktree: root, base })
  assert.equal(
    direct.ok,
    false,
    `merge-batch defaultKernelReview passed an unreviewed ${UNLISTED} that the train blocks (${train.note})`,
  )
})

test('static guard: one R3-05 entry point (no train-only reviewer, no plain-manifest checker spawn)', () => {
  const scripts = join(dirname(fileURLToPath(import.meta.url)), '..', 'scripts')
  const queue = readFileSync(join(scripts, 'lib', 'merge-train-queue.mjs'), 'utf8')
  assert.doesNotMatch(
    queue,
    /\bkernelReview\s*[(:]/,
    'merge-train-queue.mjs must not inject its own kernelReview',
  )
  assert.doesNotMatch(
    queue,
    /trainKernelReview/,
    'the train reaches trainKernelReview only via defaultKernelReview',
  )
  const batch = readFileSync(join(scripts, 'merge-batch.mjs'), 'utf8')
  assert.match(
    batch,
    /return reviewCandidateRange\(/,
    'defaultKernelReview must delegate to the shared reviewCandidateRange entry',
  )
  assert.doesNotMatch(
    batch,
    /\[script, '--root'/,
    'merge-batch must not spawn check-kernel-review.ts directly',
  )
  const lib = readFileSync(join(scripts, 'lib', 'merge-train-kernel-review.mts'), 'utf8')
  assert.match(
    lib,
    /return trainKernelReview\(/,
    'reviewCandidateRange must delegate to trainKernelReview',
  )
  const stream = readFileSync(join(scripts, 'merge-stream.sh'), 'utf8')
  assert.match(
    stream,
    /reviewer="\$\{SCRIPT_DIR\}\/lib\/merge-train-kernel-review\.mts"/,
    'merge-stream.sh run_kernel_review must route through the trusted shared entry point',
  )
  assert.doesNotMatch(
    stream,
    /^[^#\n]*check-kernel-review\.ts/m,
    'merge-stream.sh must not invoke check-kernel-review.ts directly (plain manifest skips new kernel files)',
  )
})
