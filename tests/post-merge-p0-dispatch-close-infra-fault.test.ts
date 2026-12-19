/**
 * QA 54c1b619a: closeLandedFixes contains a throwing close-verdict read per id. A QUARANTINE-EXPIRY P0 whose main has
 * no readable tests/QUARANTINE.json made closeVerdictOnMain throw, which aborted the whole close loop: every other
 * landed fix in the same range stayed open and was re-dispatched. Now that id logs
 * `POST_MERGE_P0_CLOSE_SKIPPED ... reason=infra_fault` and stays open; the other ids still close.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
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
const QUARANTINE_ID = 'pmr-0a1b2c3d4e51'
const FIX_ID = 'pmr-0a1b2c3d4e52'

test('a throwing QUARANTINE.json read skips that id as infra_fault and still closes the others', t => {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-p0ci-repo-'))
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-p0ci-state-'))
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
  const finding = (id: string, ruleId: string): ledger.FindingRecord => ({
    kind: 'finding',
    id,
    reviewId: 'pmr-0a1b2c3d4e5f',
    severity: 'P0',
    ruleId,
    file: 'tests/a.test.ts',
    line: null,
    edge: null,
    proof: 'red',
    branch: null,
    blame: 'post-review',
    landed: [base],
    base,
    head: base,
    status: 'open',
    ts: new Date(0).toISOString(),
  })
  const file = ledger.ledgerPath(stateDir)
  // The quarantine finding binds first: its throw used to abort the loop before FIX_ID was reached.
  ledger.appendLedger(file, [
    finding(QUARANTINE_ID, ledger.QUARANTINE_EXPIRY_RULE),
    finding(FIX_ID, 'R3-05'),
  ])
  const head = commit(
    `fix\n\nFixes-post-merge: ${QUARANTINE_ID}\nFixes-post-merge: ${FIX_ID}\n\n${CO}`,
  )
  const said: string[] = []
  const closed = closeLandedFixes(
    { repo, baseSha: base, headSha: head, branches: [], stateDir },
    l => said.push(l),
  )
  assert.deepEqual(closed, [{ id: FIX_ID, by: head }])
  const skipped = said.find(l => l.startsWith(`POST_MERGE_P0_CLOSE_SKIPPED id=${QUARANTINE_ID} `))
  assert.ok(skipped, said.join('\n'))
  assert.match(skipped, / via=trailer reason=infra_fault detail=\S/)
  const status = (id: string) =>
    ledger.foldLedger(ledger.readLedger(file).records).findings.find(f => f.id === id)?.status
  assert.equal(status(QUARANTINE_ID), 'open')
  assert.equal(status(FIX_ID), 'closed')
})
