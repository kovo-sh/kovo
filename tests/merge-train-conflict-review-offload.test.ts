/**
 * Real process: the merge train resolves a conflict in a generated file on a merge host that has no npm packages (its
 * `local` node is disabled). The resolver's real CLI (merge-train-manifest-conflict.mts) sends the generator, the row's
 * check and the kernel review to a pool node through the real `pool-scheduler.mjs remote-exec` over `ssh` / `scp` shims.
 *   - The review passes: the merge completes.
 *   - The review refuses the merge: the conflict verdict (exit 1).
 *   - The checker crashes, as it does where a package is missing: exit 75 (retried), never a conflict of the branch.
 * The repository's own checker stands in for check-kernel-review.ts: the node runs the copy of the merge's base.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { toolFail } from '../scripts/lib/merge-train-manifest-conflict.mts'
import { git, NODE, ROOT, sandbox } from './helpers/docker-suite-rig.ts'

const BASELINE = 'scripts/tp-invariance-baseline.json'
const ANSWERS = {
  pass: `console.log(JSON.stringify({ ok: true, violations: [] }))`,
  refuse: `console.log(JSON.stringify({ ok: false, violations: ['no review trailer'] })); process.exitCode = 1`,
  crash: `await import('a-package-this-machine-lacks')`,
}

/** Main and `agents/side` each record a fixture in the baseline; the merge of the two goes through the resolver. */
function resolve(t: TestContext, answer: keyof typeof ANSWERS) {
  const { local, env } = sandbox(t, 1)
  const commit = (files: Record<string, string>) => {
    mkdirSync(join(local, 'scripts'), { recursive: true })
    for (const [rel, text] of Object.entries(files)) writeFileSync(join(local, rel), text)
    git(local, 'add', '-A')
    git(local, 'commit', '-qm', 'edit')
    return git(local, 'rev-parse', 'HEAD')
  }
  git(local, 'config', 'user.name', 't')
  git(local, 'config', 'user.email', 't@t')
  git(local, 'checkout', '-qf', 'main')
  commit({
    [BASELINE]: '["old"]\n',
    'scripts/regen.mjs': `import { writeFileSync } from 'node:fs'\nwriteFileSync('${BASELINE}', '["rebuilt"]\\n')\n`,
    'scripts/check-kernel-review.ts': `${ANSWERS[answer]}\n`,
  })
  git(local, 'checkout', '-qb', 'agents/side')
  commit({ [BASELINE]: '["old", "side"]\n' })
  git(local, 'checkout', '-q', 'main')
  const base = commit({ [BASELINE]: '["old", "main"]\n' })
  const merge = ['merge', '--no-commit', '--no-ff', '-q', 'agents/side']
  assert.equal(spawnSync('git', merge, { cwd: local }).status, 1, 'the two sides conflict')
  const cli = join(ROOT, 'scripts/lib/merge-train-manifest-conflict.mts')
  const args = ['--worktree', local, '--base', base, '--branch', 'agents/side']
  const r = spawnSync(process.execPath, [cli, ...args, '--deps-source', local], {
    cwd: local,
    env: {
      ...env,
      KOVO_MANIFEST_TP_INVARIANCE_REGEN_CMD: JSON.stringify([
        process.execPath,
        'scripts/regen.mjs',
      ]),
      KOVO_MANIFEST_TP_INVARIANCE_CHECK_CMD: JSON.stringify(['grep', '-q', 'rebuilt', BASELINE]),
    },
    encoding: 'utf8',
  })
  const hosts = [...r.stderr.matchAll(/^POST_JOB_OFFLOAD host=(\S+) /gm)].map(m => m[1])
  assert.deepEqual(hosts, [NODE, NODE, NODE], `generator, check and review: ${r.stderr}`)
  return { ...r, base, head: git(local, 'rev-parse', 'HEAD'), local }
}

test('the review of a resolved conflict runs on a pool node, and the merge completes', t => {
  const r = resolve(t, 'pass')
  assert.equal(r.status, 0, r.stderr)
  assert.equal(r.stdout.trim(), r.head)
  assert.equal(git(r.local, 'show', `HEAD:${BASELINE}`), '["rebuilt"]')
  assert.equal(git(r.local, 'rev-parse', 'HEAD^1'), r.base)
})

test('a review that refuses the merge is the conflict verdict', t => {
  const r = resolve(t, 'refuse')
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED .*review: no review trailer/)
  assert.doesNotMatch(r.stderr, /infra_fault=/)
  assert.equal(r.head, r.base)
})

test('a checker that crashes on a missing package names no verdict: retried, never a conflict', t => {
  const r = resolve(t, 'crash')
  assert.equal(r.status, 75, r.stderr)
  assert.match(r.stderr, /MANIFEST_AUTO_REGEN_REJECTED .*infra_fault=no_verdict/)
  assert.equal(r.head, r.base)
})

test('a generator the full pool never took is not charged to the ticket', () => {
  const faultOf = (cause: 'capacity' | 'routing') => {
    const f = toolFail({ kind: 'unplaced', detail: 'x', cause, lostNode: null })
    return f?.kind === 'infra_fault' && f.fault
  }
  assert.equal(faultOf('capacity'), 'unplaced')
  assert.equal(faultOf('routing'), 'setup')
})
