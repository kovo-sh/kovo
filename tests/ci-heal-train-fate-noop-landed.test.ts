/**
 * Proof (P1 candidate): a heal ticket the train settled as `landed` / `NOOP` ("already in base") must not count as
 * still in flight. An empty heal (branch tip == failed head) is not a fix, so `healHandoffFate` must judge it
 * `rejected` and let red main re-heal or escalate, never `in_train` (NOOP_HEAL_ENQUEUED forever).
 * Drives the real `healHandoffFate` against a sandbox git repo and a stub queue `status` exec; no network.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { it, type TestContext } from 'node:test'

import { healHandoffFate } from '../scripts/lib/ci-heal-train-fate.mts'

const STREAM = 'ci-heal-90001'
const BRANCH = `agents/${STREAM}`

function sandbox(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'ci-heal-fate-noop-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'user.email=t@t', '-c', 'user.name=t', '-C', root, ...args], {
      encoding: 'utf8',
    }).trim()
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'base')
  const failedHead = git('rev-parse', 'HEAD')
  git('update-ref', 'refs/remotes/origin/main', failedHead)
  const fate = (sha: string, entries: unknown[]) =>
    healHandoffFate({
      exec: () => ({ code: 0, stdout: `${JSON.stringify({ schema: 1, entries })}\n` }),
      root,
      branch: 'main',
      failedHead,
      rs: { attempts: [{ outcome: 'enqueued', stream: STREAM, sha }] },
    })
  return { git, failedHead, fate }
}

it('an empty heal the train settled landed/NOOP (already in base) is rejected, not in_train', t => {
  const sb = sandbox(t)
  // The heal agent committed nothing: agents/<stream> tip == failed head.
  sb.git('branch', BRANCH, sb.failedHead)
  const v = sb.fate(sb.failedHead, [
    { branch: BRANCH, sha: sb.failedHead, state: 'landed', status: 'NOOP' },
  ])
  assert.equal(v.kind, 'rejected', JSON.stringify(v))
})

it('clean twin: a live queued ticket for a real fix commit still waits in_train', t => {
  const sb = sandbox(t)
  sb.git('checkout', '-q', '-b', BRANCH)
  sb.git('commit', '-q', '--allow-empty', '-m', 'fix')
  const fix = sb.git('rev-parse', 'HEAD')
  sb.git('checkout', '-q', 'main')
  const v = sb.fate(fix, [{ branch: BRANCH, sha: fix, state: 'queued' }])
  assert.equal(v.kind, 'in_train', JSON.stringify(v))
})
