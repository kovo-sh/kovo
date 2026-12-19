/**
 * QA bug hunt ca421986d: `resolvePlansAppend` (merge-train-plans-append.mts) returned refuse() ("not append-only") when
 * `git add` of the cleanly resolved ledger failed, so a git fault settled as the branch's conflict verdict. Now every
 * git run goes through merge-infra-git.mts: a failed add or a faulted merge-file is an infra_fault; a ledger hunk that
 * edits a base line (clean twin) stays the violation. Real git in a temp repo; faults come from the PATH shim.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { resolvePlansAppend } from '../scripts/lib/merge-train-plans-append.mts'
import { gitFaultRepo, REAL_GIT } from './helpers/git-fault-shim.ts'

const LEDGER = 'plans/ledger.md'

/** A merge in progress whose only conflict is `plans/ledger.md`: both sides append (or, `edit`, rewrite line 1). */
function ledgerConflict(t: TestContext, edit = false) {
  const f = gitFaultRepo(t, { conflict: false })
  const git = (...a: string[]) => spawnSync(REAL_GIT, a, { cwd: f.repo, encoding: 'utf8' })
  const commit = (body: string) => {
    mkdirSync(join(f.repo, 'plans'), { recursive: true })
    writeFileSync(join(f.repo, LEDGER), body)
    git('add', LEDGER)
    assert.equal(git('commit', '-qm', 'ledger').status, 0)
  }
  commit('# Ledger\n\nA\n')
  git('branch', '-f', 'side')
  commit(edit ? '# Main ledger\n\nA\n' : '# Ledger\n\nA\nB main\n')
  git('checkout', '-q', 'side')
  commit(edit ? '# Side ledger\n\nA\n' : '# Ledger\n\nA\nC side\n')
  git('checkout', '-q', 'main')
  assert.equal(git('merge', '-q', '--no-edit', 'side').status, 1, 'fixture must conflict')
  return f
}

test('an append-only ledger conflict resolves keep-both and is staged', t => {
  const f = ledgerConflict(t)
  assert.equal(resolvePlansAppend(f.repo, [LEDGER], process.env), null)
  assert.equal(readFileSync(join(f.repo, LEDGER), 'utf8'), '# Ledger\n\nA\nB main\n\nC side\n')
})

test('a failed `git add` of the resolved ledger is an infra_fault, never "not append-only"', t => {
  const f = ledgerConflict(t)
  f.shim('add', 128)
  const o = resolvePlansAppend(f.repo, [LEDGER], process.env)
  assert.equal(o?.kind, 'infra_fault')
  assert.equal(o?.kind === 'infra_fault' && o.fault, 'no_verdict')
})

test('a killed `git add` is a crash infra_fault', t => {
  const f = ledgerConflict(t)
  f.shim('add', 'kill')
  const o = resolvePlansAppend(f.repo, [LEDGER], process.env)
  assert.equal(o?.kind === 'infra_fault' && o.fault, 'crash')
})

test('a killed `git merge-file` is a crash infra_fault', t => {
  const f = ledgerConflict(t)
  f.shim('merge-file', 'kill')
  const o = resolvePlansAppend(f.repo, [LEDGER], process.env)
  assert.equal(o?.kind === 'infra_fault' && o.fault, 'crash')
})

test('clean twin: a hunk that rewrites a base line stays the append-only refusal', t => {
  const f = ledgerConflict(t, true)
  const o = resolvePlansAppend(f.repo, [LEDGER], process.env)
  assert.equal(o?.kind, 'violation')
})
