/**
 * The landing close reads the same P0 claim trailers as the critical lane (`claimedP0IdsOfMessage`): a kernel P0 fix
 * carrying only `Closes-post-review: <id>`, landed on a relaunched branch (not `fix-p0-<id>`), closes that P0 by its
 * trailer. A `Closes-post-review:` id with no open P0 finding closes nothing and does not throw.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { claimedP0IdsOfMessage } from '../scripts/lib/merge-train-claimed-p0s.mts'
import { closeLandedFixes } from '../scripts/lib/post-merge-p0-dispatch.mts'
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
const P0 = 'kernel-r305-fix-p0-readonly-fb5b93e03fed-p0-d20b86ccd9'

function setup(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0c-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0c-state-'))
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
  ledger.appendLedger(ledger.ledgerPath(stateDir), [
    {
      kind: 'finding',
      id: P0,
      reviewId: P0,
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
    },
  ])
  const status = (id: string) =>
    ledger
      .foldLedger(ledger.readLedger(ledger.ledgerPath(stateDir)).records)
      .findings.find(f => f.id === id)?.status
  const close = (head: string) => {
    const lines: string[] = []
    const branches = [{ name: 'agents/fix-p0-d20b86ccd9-nr1', sha: head }]
    const closed = closeLandedFixes({ repo, baseSha: base, headSha: head, branches, stateDir }, m =>
      lines.push(m),
    )
    return { closed, lines }
  }
  return { commit, status, close }
}

test('a Closes-post-review trailer on a relaunched branch closes its open P0 via=trailer', t => {
  const { commit, status, close } = setup(t)
  const fix = commit(
    `fix(kernel): restore readonly gate\n\nbody\n\nCloses-post-review: ${P0}\n${CO}`,
  )
  const { closed, lines } = close(fix)
  assert.deepEqual(closed, [{ id: P0, by: fix }])
  assert.equal(status(P0), 'closed')
  assert.ok(lines.includes(`POST_MERGE_P0_CLOSED id=${P0} by=${fix} via=trailer`), lines.join('\n'))
})

test('a Closes-post-review id with no open P0 finding closes nothing and does not throw', t => {
  const { commit, status, close } = setup(t)
  const other = 'r305-some-kernel-review-0a1b2c3d4e5f'
  const fix = commit(`fix(kernel): unrelated\n\nbody\n\nCloses-post-review: ${other}\n${CO}`)
  const { closed, lines } = close(fix)
  assert.deepEqual(closed, [])
  assert.equal(status(P0), 'open')
  assert.ok(
    lines.some(l => l.startsWith(`POST_MERGE_P0_CLOSE_SKIPPED id=${other} `)),
    lines.join('\n'),
  )
})

test('claimedP0IdsOfMessage dedupes both trailer kinds and claims nothing from a trailer-free message', () => {
  const msg = `fix: a\n\nbody\n\nFixes-post-merge: ${P0}\nCloses-post-review: ${P0}\nCloses-post-review: r305-b\n${CO}`
  assert.deepEqual(claimedP0IdsOfMessage(msg), [P0, 'r305-b'])
  assert.ok(!claimedP0IdsOfMessage('fix: none\n\nbody mentions no claim').length)
})
