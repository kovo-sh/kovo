/**
 * QA bug hunt ca421986d: merge-train-manifest-conflict.mts read git faults as content verdicts.
 *   - completeMerge: a failed `git commit --no-edit` (or `git add`) returned rejected() -> a `violation` with no
 *     infra_fault tag. Now it is an infra_fault (MANIFEST_AUTO_REGEN_REJECTED … infra_fault=<kind>).
 *   - blobAt: a failed `git show <base>:<path>` returned null ("base lacks the file") -> a false violation and a false
 *     ratchet-growth row. Now null only when `git ls-tree` exited 0 without the path; a fault throws MergeInfraFault.
 * Real git in a temp repo; faults come from the PATH shim.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { blobAt } from '../scripts/lib/merge-infra-git.mts'
import {
  isGeneratedJsonOnlyConflict,
  resolveManifestConflict,
} from '../scripts/lib/merge-train-manifest-conflict.mts'
import {
  GENERATED_JSON_REGISTRY,
  KERNEL_MANIFEST_PATH,
} from '../scripts/lib/merge-train-regen-registry.mts'
import { MergeInfraFault, thrownMergeFail } from '../scripts/lib/merge-train-thrown-fail.mts'
import { gitFaultRepo, REAL_GIT } from './helpers/git-fault-shim.ts'

const LEDGER = 'plans/ledger.md'

/** A merge in progress whose only conflict is an append-only `plans/*.md` ledger (resolvable by the train). */
function ledgerConflict(t: TestContext) {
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
  commit('# Ledger\n\nA\nB main\n')
  git('checkout', '-q', 'side')
  commit('# Ledger\n\nA\nC side\n')
  git('checkout', '-q', 'main')
  const base = f.sha('HEAD')
  assert.equal(git('merge', '-q', '--no-edit', 'side').status, 1, 'fixture must conflict')
  const resolve = () =>
    resolveManifestConflict({
      worktree: f.repo,
      base,
      branch: 'agents/side',
      depsSource: f.repo,
      env: { ...process.env, KOVO_MANIFEST_REVIEW_CMD: JSON.stringify(['true']) },
    })
  return { f, base, resolve }
}

test('completeMerge: a ledger-only conflict resolves and commits the merge', t => {
  const { f, resolve } = ledgerConflict(t)
  const r = resolve()
  assert.equal(r.ok, true)
  assert.equal(r.ok && r.sha, f.sha('HEAD'))
})

test('completeMerge: a failed `git commit --no-edit` is an infra_fault, never a violation', t => {
  const { f, base, resolve } = ledgerConflict(t)
  f.shim('commit', 128)
  const r = resolve()
  assert.equal(r.ok, false)
  assert.equal(!r.ok && r.outcome.kind, 'infra_fault')
  assert.equal(f.sha('HEAD'), base)
})

test('completeMerge: a killed `git commit` is a crash infra_fault', t => {
  const { f, resolve } = ledgerConflict(t)
  f.shim('commit', 'kill')
  const r = resolve()
  assert.equal(!r.ok && r.outcome.kind === 'infra_fault' && r.outcome.fault, 'crash')
})

test('blobAt: a tracked nested file reads its text; an untracked path is null (git ls-tree said so)', t => {
  const f = gitFaultRepo(t, { conflict: false })
  mkdirSync(join(f.repo, 'd/e'), { recursive: true })
  writeFileSync(join(f.repo, 'd/e/f.json'), '{"k":1}\n')
  f.git('add', '-A')
  f.git('commit', '-qm', 'nested')
  assert.equal(blobAt(f.repo, 'HEAD', 'd/e/f.json', process.env), '{"k":1}\n')
  assert.equal(blobAt(f.repo, 'HEAD', 'd/e/absent.json', process.env), null)
  assert.equal(blobAt(f.repo, 'HEAD', 'd/e', process.env), null)
})

const faultOf = (run: () => unknown) => {
  try {
    run()
  } catch (err) {
    assert.ok(err instanceof MergeInfraFault, `expected MergeInfraFault, got ${String(err)}`)
    return thrownMergeFail(err)
  }
  return assert.fail('blobAt must throw')
}

test('blobAt: a faulted read is an infra fault, never "base lacks the file"', t => {
  const f = gitFaultRepo(t, { conflict: false })
  f.shim('cat-file', 128)
  assert.equal(faultOf(() => blobAt(f.repo, 'HEAD', 'a.txt', process.env)).kind, 'infra_fault')
})

test('blobAt: a killed listing or an unknown rev is an infra fault', t => {
  const f = gitFaultRepo(t, { conflict: false })
  const o = faultOf(() => blobAt(f.repo, 'deadbeef'.repeat(5), 'a.txt', process.env))
  assert.equal(o.kind === 'infra_fault' && o.fault, 'no_verdict')
  f.shim('ls-tree', 'kill')
  const k = faultOf(() => blobAt(f.repo, 'HEAD', 'a.txt', process.env))
  assert.equal(k.kind === 'infra_fault' && k.fault, 'crash')
})

test('two branches that each add a true-positive fixture conflict only in the invariance baseline: the train regenerates it', () => {
  const path = 'scripts/tp-invariance-baseline.json'
  assert.ok(isGeneratedJsonOnlyConflict([path, KERNEL_MANIFEST_PATH]))
  assert.ok(!isGeneratedJsonOnlyConflict([path, 'scripts/kernel-tp-invariance-fuzzer.mts']))
  const row = GENERATED_JSON_REGISTRY.find(r => r.path === path)
  assert.ok(row?.resolution.kind === 'regen')
  // The generator refuses a recorded survivor that now drops; the plain run re-proves the merged tree.
  const fuzzer = 'scripts/kernel-tp-invariance-fuzzer.mts'
  assert.deepEqual(row.resolution.regen.argv.slice(-2), [fuzzer, '--update-baseline'])
  assert.deepEqual(row.resolution.regen.host.writes, [path])
  assert.equal(row.check.argv.at(-1), fuzzer)
})
