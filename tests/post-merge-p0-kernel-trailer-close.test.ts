/**
 * `Fixes-post-merge:` trailers close BOTH P0 id families. A grouped kernel P0 (`kernel-<review-id>-p0-<n>`) is
 * named only by its trailer (the owner-branch binding covers just the lead stream), so a pmr-only trailer parser
 * left every grouped kernel finding open and the dispatcher re-dispatched an already-fixed P0.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { closeLandedFixes } from '../scripts/lib/post-merge-p0-dispatch.mts'
import { kernelP0Id } from '../scripts/lib/post-merge-p0-id.mts'
import * as ledger from '../scripts/lib/post-merge-review-ledger.mts'

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
const CO = 'Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>'

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0k-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0k-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(stateDir, { recursive: true, force: true })
  })
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  let n = 0
  const commit = (msg: string) => {
    writeFileSync(join(repo, 'f.txt'), `${++n}\n`)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  const base = commit('base')
  const ids = [
    kernelP0Id('r305-lead-review-0a1b2c3d4e5f', {
      file: 'tests/fuzz.test.ts',
      line: null,
      edge: null,
      proof: 'fuzz red',
    }),
    kernelP0Id('r305-solo-0a1b2c3d4e5f', {
      file: 'tests/fuzz.test.ts',
      line: null,
      edge: null,
      proof: 'fuzz red',
    }),
  ]
  const finding = (id: string): ledger.FindingRecord => ({
    kind: 'finding',
    id,
    reviewId: id,
    severity: 'P0',
    ruleId: 'R3-05',
    file: 'tests/fuzz.test.ts',
    line: null,
    edge: null,
    proof: 'fuzzer red',
    branch: null,
    blame: 'post-review',
    landed: [base],
    base,
    head: base,
    status: 'open',
    ts: new Date(0).toISOString(),
  })
  ledger.appendLedger(ledger.ledgerPath(stateDir), ids.map(finding))
  const status = (id: string) =>
    ledger
      .foldLedger(ledger.readLedger(ledger.ledgerPath(stateDir)).records)
      .findings.find(f => f.id === id)?.status
  const close = (head: string) =>
    closeLandedFixes({ repo, baseSha: base, headSha: head, branches: [], stateDir }, () => {})
  return { commit, ids, status, close }
}

test('grouped kernel P0 trailers close every named kernel finding', t => {
  const { commit, ids, status, close } = setup(t)
  const fix = commit(
    `fix\n\nbody\n\nFixes-post-merge: ${ids[0]}\nFixes-post-merge: ${ids[1]}\n${CO}`,
  )
  assert.deepEqual(
    close(fix)
      .map(c => c.id)
      .sort(),
    [...ids].sort(),
  )
  for (const id of ids) assert.equal(status(id), 'closed')
})

test('a Fixes-post-merge line with a non-id token stays prose and closes nothing', t => {
  const { commit, ids, status, close } = setup(t)
  const fix = commit(`fix\n\nFixes-post-merge: ${ids[0]} once the review lands\n\n${CO}`)
  assert.deepEqual(close(fix), [])
  assert.equal(status(ids[0]), 'open')
})
