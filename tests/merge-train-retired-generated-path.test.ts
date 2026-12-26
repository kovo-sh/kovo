/**
 * Transition for a generated file deleted from the tree (`RETIRED_GENERATED_PATHS`, merge-train-regen-registry.mts): a
 * branch forked before the deletion that still edits `scripts/bl-heuristic-baseline.json` hits a modify/delete conflict,
 * which every merge path settles by taking the deletion. Real git repos; the resolver runs as its real CLI
 * (merge-train-manifest-conflict.mts) with only the review command stubbed.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { withBookkeepingBaselines } from '../scripts/lib/dispatch-lease-rules.mts'
import { composeMergeStep } from '../scripts/lib/merge-batch-git-verdict.mts'
import { splitTrainOwned } from '../scripts/lib/merge-train-owned-paths.mts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const RETIRED = 'scripts/bl-heuristic-baseline.json'
const RESOLVER = resolve(
  import.meta.dirname,
  '../scripts/lib/merge-train-manifest-conflict.mts',
)

/** Main deletes (or, with `keep`, edits) the file after `agents/old` forked and edited it beside `src/a.ts`. */
function fixture(t: TestContext, o: { keep?: boolean; clash?: boolean } = {}) {
  const sandbox = mkdtempSync(join(tmpdir(), 'retired-path-'))
  t.after(() => rmSync(sandbox, { recursive: true, force: true }))
  const env = hermeticHostEnv(join(sandbox, 'host'), {
    KOVO_POOL_OFF: '1',
    KOVO_MANIFEST_REVIEW_CMD: JSON.stringify(['true']),
    ...{ GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t' },
    ...{ GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' },
  })
  const dir = join(sandbox, 'repo')
  mkdirSync(dir)
  const run = (...args: string[]) => spawnSync('git', args, { cwd: dir, env, encoding: 'utf8' })
  const git = (...args: string[]) => {
    const r = run(...args)
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (msg: string, files: Record<string, string>) => {
    for (const [rel, text] of Object.entries(files)) {
      mkdirSync(dirname(join(dir, rel)), { recursive: true })
      writeFileSync(join(dir, rel), text)
    }
    git('add', '-A')
    git('commit', '-qm', msg)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('fork', { [RETIRED]: '{"total":5}\n', 'src/a.ts': 'a\n', 'src/b.ts': 'b\n' })
  git('checkout', '-qb', 'agents/old')
  const branch = commit('edit the old totals', { [RETIRED]: '{"total":4}\n', 'src/a.ts': 'a2\n' })
  git('checkout', '-q', 'main')
  const other: Record<string, string> = o.clash ? { 'src/a.ts': 'a3\n' } : { 'src/b.ts': 'b2\n' }
  if (!o.keep) git('rm', '-q', RETIRED)
  const base = commit('main moves on', o.keep ? { [RETIRED]: '{"total":3}\n', ...other } : other)
  const resolveCli = () => {
    assert.equal(run('merge', '--no-commit', '--no-ff', '-q', 'agents/old').status, 1)
    const args = ['--worktree', dir, '--base', base, '--branch', 'agents/old', '--deps-source', dir]
    return spawnSync(process.execPath, [RESOLVER, ...args], { cwd: dir, env, encoding: 'utf8' })
  }
  return { dir, env, git, base, branch, resolveCli }
}

test('a branch that edited the deleted file merges: the deletion wins, its other changes land', t => {
  const f = fixture(t)
  const r = f.resolveCli()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /RETIRED_PATH_DELETED path=scripts\/bl-heuristic-baseline\.json/)
  assert.equal(r.stdout.trim(), f.git('rev-parse', 'HEAD'))
  assert.equal(f.git('ls-tree', '-r', '--name-only', 'HEAD'), 'src/a.ts\nsrc/b.ts')
  assert.equal(existsSync(join(f.dir, RETIRED)), false)
  assert.equal(f.git('show', 'HEAD:src/a.ts'), 'a2')
  assert.equal(f.git('status', '--porcelain'), '')
})

test("the train's worktree-less compose step resolves the same conflict", t => {
  const f = fixture(t)
  const step = composeMergeStep({
    ...{ repo: f.dir, head: f.base, message: 'Merge agents/old', env: f.env },
    branch: { name: 'agents/old', sha: f.branch },
  })
  assert.equal(step.kind, 'resolved', JSON.stringify(step))
  if (step.kind !== 'resolved') return
  assert.equal(f.git('ls-tree', '-r', '--name-only', step.sha), 'src/a.ts\nsrc/b.ts')
})

test('the deletion wins from the branch side too (main still edits the file)', t => {
  const f = fixture(t, { keep: true })
  f.git('checkout', '-q', 'agents/old')
  f.git('rm', '-q', RETIRED)
  f.git('commit', '-qm', 'delete the totals')
  f.git('checkout', '-q', 'main')
  const r = f.resolveCli()
  assert.equal(r.status, 0, r.stderr)
  assert.equal(f.git('ls-tree', '-r', '--name-only', 'HEAD'), 'src/a.ts\nsrc/b.ts')
})

test('fails closed: both sides still holding the file, or any real conflict beside it, stays a conflict', t => {
  for (const [o, why] of [
    [{ keep: true }, /retired, but neither side deleted it/],
    [{ clash: true }, /conflicts beyond the generated-JSON registry: .*src\/a\.ts/],
  ] as const) {
    const f = fixture(t, o)
    const r = f.resolveCli()
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, why)
    assert.equal(f.git('rev-parse', 'HEAD'), f.base)
    assert.equal(f.git('status', '--porcelain'), '')
  }
})

test('the enqueue precheck waives the path and the lease gate admits an edit of it', () => {
  assert.deepEqual(splitTrainOwned([RETIRED, 'src/a.ts']), { owned: [RETIRED], others: ['src/a.ts'] })
  const audit = withBookkeepingBaselines({ ok: false, outOfLease: [RETIRED] }, { allowLedgers: true })
  assert.deepEqual(audit, { ok: true, outOfLease: [], bookkeeping: [RETIRED] })
})
