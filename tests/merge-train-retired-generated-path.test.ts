/**
 * A generated file nothing reads any more (`RETIRED_GENERATED_PATHS`, merge-train-regen-registry.mts): an open branch
 * that still edits `scripts/bl-heuristic-baseline.json` never conflicts on it. Every merge path takes main's side: its
 * copy while main still has the file, the deletion once it does not. Real git repos; the resolver runs as its real CLI
 * (merge-train-manifest-conflict.mts) with only the review command stubbed, the train's compose step in a child process.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { pathToFileURL } from 'node:url'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const RETIRED = 'scripts/bl-heuristic-baseline.json'
const LIB = resolve(import.meta.dirname, '../scripts/lib')
const RESOLVER = join(LIB, 'merge-train-manifest-conflict.mts')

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

test('this checkout no longer has the file', () => {
  assert.equal(existsSync(resolve(import.meta.dirname, '..', RETIRED)), false)
})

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

/** `expr` over the named exports of scripts/lib modules, evaluated in a child node process; its JSON value. */
function inChild(
  f: { readonly dir: string; readonly env: NodeJS.ProcessEnv },
  imports: Readonly<Record<string, string>>,
  expr: string,
): unknown {
  const lines = Object.entries(imports).map(
    ([name, file]) =>
      `import { ${name} } from ${JSON.stringify(pathToFileURL(join(LIB, file)).href)}`,
  )
  const script = [...lines, `console.log(JSON.stringify(${expr}))`].join('\n')
  const r = spawnSync(process.execPath, ['--input-type=module', '-e', script], {
    ...{ cwd: f.dir, env: f.env, encoding: 'utf8' },
  })
  assert.equal(r.status, 0, r.stderr)
  return JSON.parse(r.stdout)
}

test("the train's worktree-less compose step resolves the same conflict", t => {
  const f = fixture(t)
  const member = JSON.stringify({ name: 'agents/old', sha: f.branch })
  const step = inChild(
    f,
    { composeMergeStep: 'merge-batch-git-verdict.mts' },
    `composeMergeStep({ repo: process.cwd(), head: '${f.base}', message: 'm', env: process.env, branch: ${member} })`,
  ) as { kind: string; sha: string }
  assert.equal(step.kind, 'resolved', JSON.stringify(step))
  assert.equal(f.git('ls-tree', '-r', '--name-only', step.sha), 'src/a.ts\nsrc/b.ts')
})

test("main's copy wins over a branch's deletion (main still has the file)", t => {
  const f = fixture(t, { keep: true })
  f.git('checkout', '-q', 'agents/old')
  f.git('rm', '-q', RETIRED)
  f.git('commit', '-qm', 'delete the totals')
  f.git('checkout', '-q', 'main')
  const r = f.resolveCli()
  assert.equal(r.status, 0, r.stderr)
  assert.equal(f.git('show', `HEAD:${RETIRED}`), '{"total":3}')
})

test("both sides edited the file: main's copy lands, with the branch's other changes", t => {
  const f = fixture(t, { keep: true })
  const r = f.resolveCli()
  assert.equal(r.status, 0, r.stderr)
  assert.match(r.stderr, /RETIRED_PATH_KEPT path=scripts\/bl-heuristic-baseline\.json/)
  assert.equal(f.git('show', `HEAD:${RETIRED}`), '{"total":3}')
  assert.equal(f.git('show', 'HEAD:src/a.ts'), 'a2')
  assert.equal(f.git('status', '--porcelain'), '')
})

test('fails closed: a real conflict beside the file stays a conflict', t => {
  for (const keep of [false, true]) {
    const f = fixture(t, { keep, clash: true })
    const r = f.resolveCli()
    assert.equal(r.status, 1, r.stderr)
    assert.match(r.stderr, /conflicts beyond the generated-JSON registry: .*src\/a\.ts/)
    assert.equal(f.git('rev-parse', 'HEAD'), f.base)
    assert.equal(f.git('status', '--porcelain'), '')
  }
})

test('the enqueue precheck waives the path and the lease gate admits an edit of it', t => {
  const [split, audit] = inChild(
    fixture(t),
    {
      splitTrainOwned: 'merge-train-owned-paths.mts',
      withBookkeepingBaselines: 'dispatch-lease-rules.mts',
    },
    `[splitTrainOwned(['${RETIRED}', 'src/a.ts']), ` +
      `withBookkeepingBaselines({ ok: false, outOfLease: ['${RETIRED}'] }, { allowLedgers: true })]`,
  ) as unknown[]
  assert.deepEqual(split, { owned: [RETIRED], others: ['src/a.ts'] })
  assert.deepEqual(audit, { ok: true, outOfLease: [], bookkeeping: [RETIRED] })
})
