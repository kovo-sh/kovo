/**
 * `kernelRepo().enqueue()` (kernel-review-first-repo.ts) with the real command of `scripts/lib/merge-train-queue.mjs` run
 * in the test process: the same exit code, stderr and ticket from the same queue file. A module of its own, so a suite that
 * never enqueues does not load the merge train.
 */
import assert from 'node:assert/strict'
import { cpSync, rmSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { cli } from '../../scripts/lib/merge-train-queue-cli.mts'
import { BRANCH, type kernelRepo } from './kernel-review-first-repo.ts'
import { type Ended, runAsyncAsChild } from './kernel-review-rig.ts'

const SCRIPT = resolve(
  fileURLToPath(new URL('../../scripts/lib/merge-train-queue.mjs', import.meta.url)),
)
type Repo = Pick<ReturnType<typeof kernelRepo>, 'repo' | 'env' | 'enqueue'>

const queueCli = (s: Repo, argv: readonly string[]): Promise<Ended> =>
  runAsyncAsChild({ script: SCRIPT, argv, cwd: s.repo, env: s.env }, () => cli(argv))

export async function enqueueInProcess(s: Repo): Promise<ReturnType<Repo['enqueue']>> {
  const args = ['enqueue', '--branch', BRANCH, '--skip-check', '--repo', s.repo]
  const { status, stderr } = await queueCli(s, args)
  const queue = await queueCli(s, ['status'])
  assert.equal(queue.status, 0, queue.stderr)
  const { entries } = JSON.parse(queue.stdout) as { entries: { branch: string; sha: string }[] }
  return { status, stderr, ticket: entries.find(e => e.branch === BRANCH) }
}

/** The enqueue in this process, then on the same queue state as the two real processes, which must answer the same. */
export async function enqueueBothWays(s: Repo): Promise<ReturnType<Repo['enqueue']>> {
  const state = s.env.KOVO_STATE_DIR!
  const before = join(s.repo, '..', 'state-before-enqueue')
  cpSync(state, before, { recursive: true })
  const here = await enqueueInProcess(s)
  rmSync(state, { recursive: true })
  cpSync(before, state, { recursive: true })
  const child = s.enqueue()
  assert.equal(here.status, child.status, `${here.stderr}\n--- real process\n${child.stderr}`)
  assert.equal(plain(here.stderr), plain(child.stderr))
  assert.equal(here.ticket?.sha, child.ticket?.sha)
  return child
}

/** Without running times and the random names of scratch worktrees. */
const plain = (text: string) =>
  text.replace(/\b\d+ms\b/g, '<ms>').replace(/(kovo-enqueue-kernel-lane-)\w+/g, '$1<tmp>')
