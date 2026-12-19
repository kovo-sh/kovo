/**
 * QA bug hunt ca421986d (P1): `stageText` (merge-train-conflict-stages.mts) read ANY non-zero `git show :N:path` as
 * "stage absent" and threw MergeContentConflict, so a git fault (killed child, exit 128 on a missing object / stale
 * index.lock) settled as the branch's conflict verdict. Now a stage is absent only when `git ls-files -u` exited 0
 * without it; a faulted git throws MergeInfraFault -> infra_fault. Clean twin: a real add/add (stage 1 absent) stays
 * a violation. Real git in a temp repo; faults come from the PATH shim.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { stageText } from '../scripts/lib/merge-train-conflict-stages.mts'
import { thrownMergeFail } from '../scripts/lib/merge-train-thrown-fail.mts'
import { gitFaultRepo, REAL_GIT } from './helpers/git-fault-shim.ts'

function conflicted(t: TestContext) {
  const f = gitFaultRepo(t, { conflict: true })
  const r = spawnSync(REAL_GIT, ['merge', '-q', '--no-edit', 'feature'], { cwd: f.repo })
  assert.equal(r.status, 1, 'fixture merge must conflict on a.txt')
  return f
}

const outcomeOf = (run: () => unknown) => {
  try {
    run()
  } catch (err) {
    return thrownMergeFail(err)
  }
  return assert.fail('stageText must throw')
}

test('present stages read through git (modify/modify conflict)', t => {
  const f = conflicted(t)
  assert.equal(stageText(f.repo, 1, 'a.txt', process.env), 'base\n')
  assert.equal(stageText(f.repo, 2, 'a.txt', process.env), 'main moved\n')
  assert.equal(stageText(f.repo, 3, 'a.txt', process.env), 'feature side\n')
})

test('a killed `git show` of a present stage is a crash infra fault, never the conflict verdict', t => {
  const f = conflicted(t)
  f.shim('show', 'kill')
  const o = outcomeOf(() => stageText(f.repo, 1, 'a.txt', process.env))
  assert.equal(o.kind, 'infra_fault')
  assert.equal(o.kind === 'infra_fault' && o.fault, 'crash')
})

test('`git show` exiting 128 (missing object / index.lock) is a no_verdict infra fault', t => {
  const f = conflicted(t)
  f.shim('show', 128)
  const o = outcomeOf(() => stageText(f.repo, 2, 'a.txt', process.env))
  assert.equal(o.kind === 'infra_fault' && o.fault, 'no_verdict')
})

test('a faulted stage listing (`git ls-files`) is an infra fault, never "stage absent"', t => {
  const f = conflicted(t)
  f.shim('ls-files', 128)
  const o = outcomeOf(() => stageText(f.repo, 3, 'a.txt', process.env))
  assert.equal(o.kind, 'infra_fault')
})

test('clean twin: a real add/add conflict (stage 1 absent) stays the conflict verdict', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const git = (...a: string[]) => spawnSync(REAL_GIT, a, { cwd: f.repo, encoding: 'utf8' })
  const commitOn = (branch: string, body: string) => {
    git('checkout', '-q', branch)
    writeFileSync(join(f.repo, 'n.txt'), body)
    git('add', 'n.txt')
    assert.equal(git('commit', '-qm', `n on ${branch}`).status, 0)
  }
  commitOn('feature', 'feature n\n')
  commitOn('main', 'main n\n')
  assert.equal(git('merge', '-q', '--no-edit', 'feature').status, 1)
  const o = outcomeOf(() => stageText(f.repo, 1, 'n.txt', process.env))
  assert.deepEqual(o, { kind: 'violation', note: 'n.txt: merge stage 1 unavailable' })
  assert.equal(stageText(f.repo, 3, 'n.txt', process.env), 'feature n\n')
})
