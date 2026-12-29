/**
 * Tree-SHA keyed disk tier of the test-impact session (`scripts/lib/test-impact-graph-cache.mts`):
 *
 *  1. Over a clean git checkout a second process (a fresh cache instance) reads the graph back without rebuilding,
 *     and the decoded graph iterates exactly like the built one (selection stays byte-identical).
 *  2. Fail closed: a modified, untracked, assume-unchanged, or stray git-ignored file, or a non-root directory,
 *     bypasses the cache (recomputes, writes nothing); a new commit re-keys it.
 *  3. A repo-guard scan with a FAILED derivation is never stored; a cold-cache scan (fresh, successful) is.
 *  4. The machinery slot keys on the selector's `scripts/` subtree: identical machinery hits across different trees.
 *  4b. The guards slot keys on the guard analyser's code and revalidates the scan's recorded tree inputs: an edit to a
 *     file the scan never read keeps the hit; an edit to one it read misses, naming the changed input.
 *  4c. `KOVO_TEST_IMPACT_READ_CACHE_DIR` answers a lookup the own store cannot, and is never written or touched; the
 *     hermetic test env names the host's cache dir but never turns that fallback on.
 *  5. End to end: the real `test-impact.ts` CLI selects identically cold vs warm over a git fixture repo.
 *  6. The real gate plan (`worker-gate.sh --print-plan`, the merge-train coordinator's plan call) keeps its stdout one
 *     JSON plan and carries every graph_cache lookup line on stderr (forwarded by remote-sharded-gate.mts).
 */
import assert from 'node:assert/strict'
import { execFile, spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { buildImportGraph, type ImportGraph } from '../scripts/lib/test-impact-graph.ts'
import { treeGraphCache } from '../scripts/lib/test-impact-graph-cache.mts'
import { repoGuardTests, type RepoGuardScan } from '../scripts/lib/test-impact-repo-guards.mts'
import { buildHermeticTestEnv } from '../scripts/runtime-profile.ts'
import { gateLaneFixture } from './helpers/gate-lane-fixture.ts'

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

/** Run `fn`, returning its value and the `test-impact: graph_cache` lines it wrote to stderr. */
function captureStderr<T>(fn: () => T): { value: T; stderr: string } {
  const lines: string[] = []
  const write = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = write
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
    // Gate-slot scratch / telemetry outside the graph's code roots is never scanned: still a hit.
    write(root, 'scratch/run-1/telemetry.jsonl', '{}\n')
    write(root, 'notes.txt', 'x\n')
    hits('untracked content outside src/ worker/ tests/ scripts/')
    rmSync(join(root, 'scratch'), { recursive: true })
    rmSync(join(root, 'notes.txt'))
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

  test('a dirty-tree bypass names its first 5 offending paths (and the count)', t => {
    const root = gitFixture(t)
    const c = lookups(root, cacheDir(t))
    for (let i = 0; i < 7; i++) write(root, `tests/new-${i}.test.ts`, T(''))
    const untracked = captureStderr(() => c.graph()).stderr
    assert.match(
      untracked,
      /outcome=bypass reason=".*untracked files under graph code roots \(7\): tests\/new-0\.test\.ts, (?:tests\/new-\d\.test\.ts, ){3}tests\/new-4\.test\.ts, \.\.\."/,
    )
    for (let i = 0; i < 7; i++) rmSync(join(root, `tests/new-${i}.test.ts`))
    write(root, 'src/a.ts', 'export const a = 9\n')
    git(root, 'mv', 'src/b.ts', 'src/c.ts')
    const dirty = captureStderr(() => c.graph()).stderr
    assert.match(
      dirty,
      /outcome=bypass reason=".*dirty working tree \(2\): (?=.*src\/c\.ts)(?=.*src\/a\.ts)/,
    )
    assert.doesNotMatch(dirty, /src\/b\.ts/, 'a rename names its destination only')
  })

  test('a repo-guard scan with a failed derivation is never stored; a cold-cache scan (misses > 0) is', t => {
    const root = gitFixture(t)
    const store = cacheDir(t)
    const scan = (misses: number, failed: number): RepoGuardScan => ({
      tests: ['tests/other.test.ts'],
      edges: new Map([['tests/a.test.ts', [['src/a.ts', 'path']] as const]]),
      unboundedReach: [],
      inputs: { universe: ROOTS, dirEdges: [], unversioned: [] },
      entries: {},
      cache: { path: join(store, 'guards.json'), hits: 3 - misses, misses, failed },
    })
    let scans = 0
    const guards = (misses: number, failed: number) =>
      captureStderr(() =>
        treeGraphCache({ ...process.env, KOVO_CACHE_DIR: store }, root).guards(root, () => {
          scans++
          return scan(misses, failed)
        }),
      )
    assert.match(guards(1, 1).stderr, /slot=guards outcome=uncacheable/)
    guards(1, 1)
    assert.equal(scans, 2, 'a scan whose derivation failed (a fail-closed guard) is recomputed')
    assert.match(
      guards(2, 0).stderr,
      /slot=guards outcome=miss/,
      'a cold content-hash cache persists',
    )
    const read = guards(2, 0)
    assert.equal(scans, 3, 'the cold-cache scan is read back')
    assert.match(read.stderr, /slot=guards outcome=hit/)
    assert.deepEqual(read.value, scan(2, 0))
  })

  test('guards key on the analyser code: an unread src/ edit hits, an edit to a read input misses and names it', t => {
    const root = gitFixture(t)
    const store = cacheDir(t)
    const env = { ...GIT_ENV, KOVO_CACHE_DIR: store, KOVO_FAST_TEST_JOBS: '1' }
    let scans = 0
    const guards = () =>
      captureStderr(() =>
        treeGraphCache(env, root).guards(root, () => {
          scans++
          return repoGuardTests(root, env)
        }),
      )
    const commit = (rel: string, content: string): void => {
      write(root, rel, content)
      git(root, 'commit', '-qam', rel)
    }
    const cold = guards()
    assert.match(
      cold.stderr,
      /slot=guards outcome=miss key=\w+ ms=\d+ inputs=analyzer:\w{12},args:\w{12}\n/,
    )
    const deps = Object.assign({}, ...Object.values(cold.value.entries).map(e => e.deps))
    assert.ok(Object.keys(deps).includes('src:tests/b.test.ts'), cold.stderr)
    assert.equal(deps['src:src/b.ts'], undefined, 'the scan never reads src/b.ts bytes')
    const key = /key=(\w+)/.exec(cold.stderr)![1]

    commit('src/b.ts', "import { a } from './a.ts'\nexport const b = a + 1\n")
    const unrelated = guards()
    assert.match(
      unrelated.stderr,
      new RegExp(`slot=guards outcome=hit key=${key} `),
      'a new HEAD, same guards',
    )
    assert.equal(scans, 1)
    assert.deepEqual(unrelated.value.tests, cold.value.tests)

    commit('tests/b.test.ts', T("import { b } from '../src/b.ts'\nvoid b\nvoid 2"))
    const edited = guards()
    assert.match(
      edited.stderr,
      new RegExp(
        `slot=guards outcome=miss key=${key} ms=\\d+ inputs=analyzer:\\w{12},args:\\w{12} ` +
          `changed="prior entry inputs \\(1\\): src:tests/b\\.test\\.ts"`,
      ),
    )
    assert.equal(scans, 2, 'an edit to a file the scan read recomputes')
    assert.match(guards().stderr, /slot=guards outcome=hit/, 'the recomputed scan is stored')

    write(root, 'tests/new.test.ts', T(''))
    git(root, 'add', '-A')
    git(root, 'commit', '-qm', 'new suite')
    const grown = guards()
    assert.match(grown.stderr, /outcome=extended .* changed="prior entry inputs \(\d+\): universe/)
    assert.equal(scans, 2, 'a new fast test extends the stored scan: no full re-scan')
    assert.ok(grown.value.inputs.universe.includes('tests/new.test.ts'))
    assert.match(guards().stderr, /slot=guards outcome=hit/, 'the extended scan is stored back')
  })

  test('machinery keys on the scripts/ subtree: identical machinery hits across different trees', t => {
    const store = cacheDir(t)
    const withMachinery = (src: string, sel = 'export const sel = 1\n'): string => {
      const root = gitFixture(t)
      write(root, 'scripts/lib/sel.ts', sel)
      write(root, 'src/a.ts', src)
      git(root, 'add', '-A')
      git(root, 'commit', '-qm', 'machinery')
      return root
    }
    let scans = 0
    const machinery = (selectorRoot: string) =>
      captureStderr(() =>
        treeGraphCache({ ...process.env, KOVO_CACHE_DIR: store }, selectorRoot).machinery(() => {
          scans++
          return new Set(['scripts/lib/sel.ts'])
        }),
      )
    const a = withMachinery('export const a = 10\n')
    const b = withMachinery('export const a = 20\n')
    assert.notEqual(git(a, 'rev-parse', 'HEAD^{tree}'), git(b, 'rev-parse', 'HEAD^{tree}'))
    assert.match(machinery(a).stderr, /slot=machinery outcome=miss/)
    const hit = machinery(b)
    assert.match(hit.stderr, /slot=machinery outcome=hit/, 'another tree, same machinery: a hit')
    assert.deepEqual([...hit.value], ['scripts/lib/sel.ts'])
    assert.equal(scans, 1)
    const changed = withMachinery('export const a = 20\n', 'export const sel = 2\n')
    assert.match(
      machinery(changed).stderr,
      /slot=machinery outcome=miss/,
      'changed machinery re-keys',
    )
    write(changed, 'scripts/lib/sel.ts', 'export const sel = 3\n')
    assert.match(
      machinery(changed).stderr,
      /slot=machinery outcome=bypass/,
      'a dirty selector bypasses',
    )
    assert.match(machinery(gitFixture(t)).stderr, /outcome=bypass reason=".*no scripts\/ subtree/)
    assert.equal(scans, 4)
  })

  test('the read-only directory answers a miss of the own store and is never written or touched', t => {
    const root = gitFixture(t)
    const [host, own] = [cacheDir(t), cacheDir(t)]
    const names = (store: string) => readdirSync(join(store, 'test-impact-graph-cache'))
    let builds = 0
    const graph = () =>
      captureStderr(() =>
        treeGraphCache(
          { ...process.env, KOVO_CACHE_DIR: own, KOVO_TEST_IMPACT_READ_CACHE_DIR: host },
          root,
        ).graph(root, [ARGS, ROOTS], () => {
          builds++
          return buildImportGraph(root, ROOTS, false, new Set(), true)
        }),
      )
    const built = lookups(root, host).graph()
    const [entry] = names(host)
    const path = join(host, 'test-impact-graph-cache', entry!)
    const old = new Date(Date.now() - 60_000)
    utimesSync(path, old, old)

    const read = graph()
    assert.equal(builds, 0, 'the host entry is read, not rebuilt')
    assert.match(read.stderr, /slot=graph outcome=hit .* source=read-only\n/)
    assert.equal(ordered(read.value), ordered(built))
    assert.equal(statSync(path).mtimeMs, old.getTime(), 'a read-only hit leaves the mtime')

    write(root, 'src/a.ts', 'export const a = 7\n')
    git(root, 'commit', '-qam', 'a tree the host never saw')
    assert.match(graph().stderr, /slot=graph outcome=miss/)
    assert.equal(builds, 1, 'a miss in both computes')
    assert.deepEqual(names(host), [entry], 'the computed entry never lands in the host directory')
    assert.equal(names(own).length, 1)
    const again = graph().stderr
    assert.match(again, /slot=graph outcome=hit/)
    assert.doesNotMatch(again, /source=read-only/)
  })

  test('hermetic test env: the host cache dir is named, the read-only fallback stays off', () => {
    const env = buildHermeticTestEnv('/sandbox/kf-1', {
      baseEnv: { HOME: '/h', KOVO_TEST_IMPACT_READ_CACHE_DIR: '/h/x' },
    })
    assert.equal(env.KOVO_CACHE_DIR, '/sandbox/kf-1/c')
    assert.equal(env.KOVO_HOST_CACHE_DIR, '/h/.cache/kovo')
    assert.equal(env.KOVO_TEST_IMPACT_READ_CACHE_DIR, undefined)
    const moved = buildHermeticTestEnv('/sandbox/kf-1', { baseEnv: { KOVO_CACHE_DIR: '/moved' } })
    assert.equal(moved.KOVO_HOST_CACHE_DIR, '/moved')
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
    // The fixture tree is always keyable; the selector checkout (this live repo) is too unless it is mid-edit. Each
    // process reads that checkout's identity ONCE (memoized across its slots), but concurrent gate lanes may dirty or
    // clean it between the two processes. The graph key carries both identities: an equal graph key means an equal
    // identity, and then the warm graph lookup must hit cold's entry.
    const lines = (run: typeof cold) => {
      const slot = (name: string) => {
        const m = new RegExp(
          `test-impact: graph_cache slot=${name} outcome=(\\w+)(?: key=(\\w+))?(?: reason=(".*"))?`,
        ).exec(run.stderr)
        assert.ok(m, run.stderr)
        const [, outcome, key, reason] = m
        if (outcome === 'bypass')
          assert.ok((JSON.parse(reason!) as string).startsWith(`${REPO_ROOT}: `), run.stderr)
        return { outcome, key }
      }
      return { guards: slot('guards'), graph: slot('graph') }
    }
    const [c, w] = [lines(cold), lines(warm)]
    assert.equal(c.guards.outcome, 'miss', cold.stderr)
    if (c.guards.key !== undefined && c.guards.key === w.guards.key)
      assert.equal(w.guards.outcome, 'hit', warm.stderr)
    if (c.graph.key !== undefined && c.graph.key === w.graph.key) {
      assert.equal(w.graph.outcome, 'hit', warm.stderr)
      assert.equal(w.graph.key, c.graph.key, warm.stderr)
    } else {
      assert.notEqual(
        w.graph.outcome,
        'hit',
        `the selector checkout changed between runs\n${warm.stderr}`,
      )
    }
  })

  test('real gate plan: worker-gate.sh --print-plan stdout stays one JSON plan; graph_cache lines ride stderr', async t => {
    const fx = gateLaneFixture(t, {
      'scripts/lib/gate-worker-health.mts': 'export const health = 1\n',
      'tests/pool-health.test.ts':
        "import { health } from '../scripts/lib/gate-worker-health.mts'\nvoid health\n",
    })
    fx.put('scripts/lib/gate-worker-health.mts', 'export const health = 2\n')
    const env: NodeJS.ProcessEnv = {
      ...GIT_ENV,
      KOVO_GATE_FULL: '0',
      KOVO_GATE_SLICED: '1',
      KOVO_GATE_SHARD_NODES: '0',
      KOVO_GATE_BASE_REF: 'main',
      KOVO_MERGE_STREAM_BASE: 'main',
      KOVO_CACHE_DIR: cacheDir(t),
    }
    delete env.NODE_TEST_CONTEXT
    const { stdout, stderr } = await promisify(execFile)(
      'bash',
      ['scripts/worker-gate.sh', '--print-plan'],
      { cwd: fx.repo, env, timeout: 30_000, encoding: 'utf8' },
    )
    const plan = JSON.parse(stdout) as { mode: string; reason: string; scopedTestFiles: string[] }
    assert.equal(plan.mode, 'graph', plan.reason)
    assert.ok(plan.scopedTestFiles.includes('tests/pool-health.test.ts'), plan.reason)
    assert.doesNotMatch(stdout, /graph_cache/)
    // The fixture's dirty working tree bypasses its slots; the line names the slot, outcome and the reason.
    const lines = stderr.split('\n').filter(l => l.startsWith('test-impact: graph_cache '))
    const graph = lines.find(l => l.startsWith('test-impact: graph_cache slot=graph '))
    assert.ok(graph, stderr)
    assert.match(graph, /^test-impact: graph_cache slot=graph outcome=bypass reason="/, stderr)
    assert.ok(graph.includes(fx.repo), graph)
  })
})
