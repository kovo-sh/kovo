/**
 * scripts/static-invariants/merge-train-raw-git.mts: the merge-train resolvers run git only through
 * scripts/lib/merge-infra-git.mts. Fixtures over a temp tree (violating fails, clean passes) and the real
 * single-pass runner over this checkout.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createRepoContext,
  type FixtureFiles,
  runInvariants,
} from '../scripts/check-repo-invariants.mts'
import { invariant } from '../scripts/static-invariants/merge-train-raw-git.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))

function check(t: { after: (fn: () => void) => void }, files: FixtureFiles) {
  const root = mkdtempSync(join(tmpdir(), 'merge-train-raw-git-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return invariant.check(createRepoContext(root))
}

test('a raw spawnSync of git in a merge-train module is a violation naming the file and line', t => {
  const v = check(t, invariant.fixtures.violating)
  assert.equal(v.length, 1)
  assert.match(v[0]!, /^scripts\/lib\/merge-train-sibling-rebase\.mts:3: raw `spawnSync\('git'/)
})

test('every guarded prefix family under scripts/lib is guarded (a new module too); other files are not', t => {
  const raw = "spawnSync('git', ['status'])\n"
  const v = check(t, {
    'scripts/lib/merge-train-brand-new.mts': raw,
    'scripts/lib/merge-train-queue.mjs': raw,
    'scripts/lib/merge-batch.mts': raw,
    'scripts/merge-train-cli.mts': raw,
    'scripts/lib/post-merge-p0-brand-new.mts': raw,
    'scripts/lib/ratchet-base-compare.ts': raw,
    'scripts/lib/kernel-review-repro-gate.mts': raw,
    'scripts/lib/post-merge-review-ledger.mts': raw,
    'scripts/lib/pre-enqueue-check.mts': raw,
  })
  assert.deepEqual(v.map(x => x.split(':')[0]).sort(), [
    'scripts/lib/merge-train-brand-new.mts',
    'scripts/lib/post-merge-p0-brand-new.mts',
    'scripts/lib/ratchet-base-compare.ts',
    'scripts/lib/kernel-review-repro-gate.mts',
  ])
})

test('the runner and a non-git spawn pass', t => {
  assert.deepEqual(check(t, invariant.fixtures.clean), [])
})

test('execFileSync / spawn of git are banned too', t => {
  const file = 'scripts/lib/merge-train-generated-reset.mts'
  const v = check(t, {
    [file]: "execFileSync('git', ['add'])\nchild.spawn(`git`, ['commit'])\nspawnSync('node', [])\n",
  })
  assert.deepEqual(
    v.map(x => x.split(':').slice(0, 2).join(':')),
    [`${file}:1`, `${file}:2`],
  )
})

test('the checkout holds the rule', () => {
  const report = runInvariants([invariant], createRepoContext(ROOT))
  assert.deepEqual(report.rules[0]!.violations, [])
})
