/**
 * Tree-SHA keyed disk tier of the test-impact session (`scripts/lib/test-impact-graph-cache.mts`):
 *
 *  1. Over a clean git checkout a second process (a fresh cache instance) reads the graph back without rebuilding,
 *     and the decoded graph iterates exactly like the built one (selection stays byte-identical).
 *  2. Fail closed: a modified, untracked, assume-unchanged, or stray git-ignored file, or a non-root directory,
 *     bypasses the cache (recomputes, writes nothing); a new commit re-keys it.
 *  3. A repo-guard scan with fresh (possibly failed) derivations is never stored.
 *  4. End to end: the real `test-impact.ts` CLI selects identically cold vs warm over a git fixture repo.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { buildImportGraph, type ImportGraph } from '../scripts/lib/test-impact-graph.ts'
import { treeGraphCache } from '../scripts/lib/test-impact-graph-cache.mts'
import type { RepoGuardScan } from '../scripts/lib/test-impact-repo-guards.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const SELECTOR = join(REPO_ROOT, 'scripts/lib/test-impact.ts')
const GIT_ENV = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)

type Cleanup = { after: (fn: () => void) => void }

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

function git(root: string, ...args: string[]): string {
  const r = spawnSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', ...args],
    { cwd: root, encoding: 'utf8', env: GIT_ENV },
  )
  assert.equal(r.status, 0, r.stderr)
  return r.stdout
}

const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

/** A committed mini-repo: one module, two suites importing it, one unrelated suite. */
function gitFixture(t: Cleanup): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-ti-graph-cache-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  write(root, '.gitignore', 'node_modules/\n*.local\n')
  write(root, 'src/a.ts', 'export const a = 1\n')
  write(root, 'src/b.ts', "import { a } from './a.ts'\nexport const b = a\n")
  write(root, 'tests/a.test.ts', T("import { a } from '../src/a.ts'\nvoid a"))
  write(root, 'tests/b.test.ts', T("import { b } from '../src/b.ts'\nvoid b"))
  write(root, 'tests/other.test.ts', T(''))
  git(root, 'init', '-q')
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'fixture')
  return root
}

function cacheDir(t: Cleanup): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ti-graph-cache-store-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const ROOTS = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/other.test.ts']
const ARGS = [false, [], []]

/** Graph lookups through a FRESH cache instance (a new process's view), counting real builds. */
function lookups(root: string, store: string) {
  let builds = 0
  return {
    graph: (dir = root): ImportGraph =>
      treeGraphCache({ ...process.env, KOVO_CACHE_DIR: store }, root).graph(
        dir,
        [ARGS, ROOTS],
        () => {
          builds++
          return buildImportGraph(root, ROOTS, false, new Set(), true)
        },
      ),
    builds: () => builds,
    entries: () => readdirSync(join(store, 'test-impact-graph-cache')).length,
  }
}

/** Every field in iteration order: equal iff the graphs iterate identically. */
const ordered = (g: ImportGraph): string =>
  JSON.stringify(
    Object.entries(g).map(([k, v]) => [
      k,
      v instanceof Map
        ? [...v].map(([key, val]) => [
            key,
            val instanceof Set || val instanceof Map ? [...val] : val,
          ])
        : v instanceof Set
          ? [...v]
          : v,
    ]),
  )

describe('test-impact graph cache: tree-SHA keyed disk tier', () => {
  test('clean checkout: a fresh instance reads the graph back, iterating exactly like the built one', t => {
    const root = gitFixture(t)
    const c = lookups(root, cacheDir(t))
    const built = c.graph()
    assert.equal(c.builds(), 1)
    assert.equal(c.entries(), 1)
    const read = c.graph()
    assert.equal(c.builds(), 1, 'warm lookup must not rebuild')
    assert.equal(ordered(read), ordered(built))
    assert.deepEqual([...read.forward.get('tests/b.test.ts')!], [['src/b.ts', 'import']])
  })

  test('dirty, untracked, assume-unchanged, stray ignored content, or a subdirectory bypass; a commit re-keys', t => {
    const root = gitFixture(t)
    const c = lookups(root, cacheDir(t))
    c.graph()
    const bypasses = (why: string): void => {
      const before = c.builds()
      const entries = c.entries()
      c.graph()
      c.graph()
      assert.equal(c.builds(), before + 2, `${why}: every lookup rebuilds`)
      assert.equal(c.entries(), entries, `${why}: nothing stored`)
    }
    const hits = (why: string): void => {
      const before = c.builds()
      c.graph()
      assert.equal(c.builds(), before, `${why}: served from the cache`)
    }
    write(root, 'src/a.ts', "import './b.ts'\nexport const a = 2\n")
    bypasses('modified tracked file')
    git(root, 'checkout', '--', 'src/a.ts')
    hits('restored tree')
    write(root, 'src/new.ts', 'export const n = 1\n')
    bypasses('untracked file')
    rmSync(join(root, 'src/new.ts'))
    write(root, 'cfg.local', 'x\n')
    bypasses('git-ignored content outside node_modules')
    rmSync(join(root, 'cfg.local'))
    git(root, 'update-index', '--assume-unchanged', 'src/a.ts')
    write(root, 'src/a.ts', 'export const a = 3\n')
    bypasses('assume-unchanged entry hiding an edit')
    git(root, 'update-index', '--no-assume-unchanged', 'src/a.ts')
    git(root, 'checkout', '--', 'src/a.ts')
    hits('flags cleared')
    {
      const before = c.builds()
      c.graph(join(root, 'src'))
      assert.equal(
        c.builds(),
        before + 1,
        'a non-root directory is never keyed by its checkout tree',
      )
    }
    write(root, 'node_modules/pkg/index.js', 'module.exports = 1\n')
    const keyed = c.builds()
    c.graph()
    assert.equal(
      c.builds(),
      keyed + 1,
      'a new ignored node_modules entry re-keys (its name joins the key)',
    )
    hits('ignored node_modules content')
    write(root, 'src/a.ts', 'export const a = 4\n')
    git(root, 'commit', '-qam', 'edit')
    const committed = c.builds()
    c.graph()
    assert.equal(c.builds(), committed + 1, 'a new tree is a miss')
    hits('the new tree, warm')
  })

  test('a repo-guard scan with fresh derivations is never stored; a fully content-cached one is', t => {
    const root = gitFixture(t)
    const store = cacheDir(t)
    const scan = (misses: number): RepoGuardScan => ({
      tests: ['tests/other.test.ts'],
      edges: new Map([['tests/a.test.ts', [['src/a.ts', 'path']] as const]]),
      unresolvedWalks: [],
      cache: { path: join(store, 'guards.json'), hits: 3 - misses, misses },
    })
    let scans = 0
    const guards = (misses: number): RepoGuardScan =>
      treeGraphCache({ ...process.env, KOVO_CACHE_DIR: store }, root).guards(root, () => {
        scans++
        return scan(misses)
      })
    guards(1)
    guards(1)
    assert.equal(scans, 2, 'a scan that derived a test (it may have failed) is recomputed')
    guards(0)
    const read = guards(0)
    assert.equal(scans, 3)
    assert.deepEqual(read, scan(0))
  })

  test('real CLI: test-impact.ts selects byte-identically cold vs warm over a git fixture', t => {
    const root = gitFixture(t)
    const store = cacheDir(t)
    const select = () =>
      spawnSync(
        process.execPath,
        [SELECTOR, '--root', root, '--changed', 'src/a.ts', '--max-ratio', '1'],
        {
          encoding: 'utf8',
          env: { ...GIT_ENV, KOVO_GATE_FULL: '0', KOVO_CACHE_DIR: store, KOVO_FAST_TEST_JOBS: '2' },
          timeout: 30_000,
        },
      )
    const cold = select()
    const warm = select()
    assert.equal(cold.status, 0, cold.stderr)
    assert.equal(warm.status, 0, warm.stderr)
    const selection = (stdout: string): unknown => {
      const { elapsedMs: _elapsed, ...rest } = JSON.parse(stdout) as { elapsedMs?: number }
      return rest
    }
    assert.deepEqual(selection(warm.stdout), selection(cold.stdout))
    const sel = selection(cold.stdout) as { mode: string; closureTests: string[] }
    assert.equal(sel.mode, 'scoped', cold.stdout)
    assert.deepEqual(sel.closureTests, ['tests/a.test.ts', 'tests/b.test.ts'])
    // The fixture tree is always keyable; the selector checkout (this repo) is too unless it is mid-edit.
    const graphLine = (stderr: string): string | undefined =>
      /test-impact: graph_cache slot=graph outcome=(\w+)(?: reason=(".*"))?/
        .exec(stderr)
        ?.slice(1)
        .join(' ')
    const w = graphLine(warm.stderr)
    assert.ok(w, warm.stderr)
    if (!w.startsWith('hit')) assert.match(w, new RegExp(`^bypass "${REPO_ROOT}: `), warm.stderr)
  })
})
