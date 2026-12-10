/**
 * scripts/lib/merge-driver-generated-json.mts (three-way set merge driver for generated/append-only JSON) and
 * the enqueue-time `PRECHECK_CONFLICT` precheck in scripts/lib/merge-train-land.mts.
 * Hermetic: isolated temp git repos (no global/system config), real `git merge-tree` + real driver process.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  GENERATED_JSON_MERGE_FILES,
  MERGE_DRIVER_NAME,
  mergeGeneratedJson,
} from '../scripts/lib/merge-driver-generated-json.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DRIVER_REL = 'scripts/lib/merge-driver-generated-json.mts'
const LAND = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-land.mts')
const BASELINE = 'scripts/unwired-baseline.json'
const MANIFEST = 'scripts/kernel-manifest.json'

const { GIT_DIR: _d, GIT_WORK_TREE: _w, GIT_INDEX_FILE: _i, ...cleanEnv } = process.env
const GIT_ENV = {
  ...cleanEnv,
  GIT_AUTHOR_NAME: 'mdj-test',
  GIT_AUTHOR_EMAIL: 'mdj@test.local',
  GIT_COMMITTER_NAME: 'mdj-test',
  GIT_COMMITTER_EMAIL: 'mdj@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

const fmt = (v: unknown) => `${JSON.stringify(v, null, 2)}\n`

function baseline(exports: string[], version = 1) {
  return fmt({
    version,
    keepUnwired: [{ key: 'a.ts::x', ticket: 'T-1' }],
    baselinedExports: exports,
  })
}

function manifest(files: string[], reach: Record<string, string[]> = {}) {
  const entries = files.map(file => ({
    file,
    reasons: ['call_graph_reachable'],
    reachableFrom: reach[file] ?? [],
  }))
  return fmt({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files, entries })
}

test('append-only arrays: additions from both sides union, base removals stay removed, sorted output', () => {
  const base = baseline(['b.ts::b', 'd.ts::d', 'f.ts::f'])
  const ours = baseline(['a.ts::a', 'b.ts::b', 'd.ts::d', 'f.ts::f'])
  const theirs = baseline(['b.ts::b', 'e.ts::e', 'f.ts::f']) // pruned d, added e
  const r = mergeGeneratedJson(base, ours, theirs, BASELINE)
  assert.ok(r.ok, JSON.stringify(r))
  assert.deepEqual(JSON.parse(r.text).baselinedExports, [
    'a.ts::a',
    'b.ts::b',
    'e.ts::e',
    'f.ts::f',
  ])
  assert.ok(
    r.text.endsWith('}\n') && r.text.includes('\n  "version": 1'),
    'ours formatting preserved',
  )
  const objs = mergeGeneratedJson(
    fmt({ k: [] }),
    fmt({ k: [{ key: 'x', t: 1 }] }),
    fmt({ k: [{ key: 'y', t: 2 }], added: ['z'] }),
    'tests/parity/kernel-parity-pin-fp-signatures.json',
  )
  assert.ok(objs.ok, JSON.stringify(objs))
  assert.deepEqual(JSON.parse(objs.text), {
    k: [
      { key: 'x', t: 1 },
      { key: 'y', t: 2 },
    ],
    added: ['z'],
  })
})

test('structural / scalar divergence, duplicates, bad JSON and unregistered paths fail closed', () => {
  const base = baseline(['a'])
  const cases: Array<[string, string, string, string, RegExp]> = [
    [base, baseline(['a'], 2), baseline(['a'], 3), BASELINE, /\$\.version: both sides changed/],
    [
      fmt({ k: [] }),
      fmt({ k: ['x'] }),
      fmt({ k: { x: 1 } }),
      BASELINE,
      /\$\.k: both sides changed/,
    ],
    [base, baseline(['a', 'b', 'b']), baseline(['a', 'c']), BASELINE, /duplicate item b/],
    [base, '{ nope', baseline(['a', 'c']), BASELINE, /ours side is not valid JSON/],
    [base, baseline(['a', 'b']), baseline(['a', 'c']), 'scripts/other.json', /not a registered/],
  ]
  for (const [b, o, t, p, re] of cases) {
    const r = mergeGeneratedJson(b, o, t, p)
    assert.equal(r.ok, false, p)
    assert.match(r.ok ? '' : r.reason, re)
  }
})

test('kernel-manifest: disjoint additions merge 1:1; the same entry changed on both sides conflicts', () => {
  const base = manifest(['src/a.ts', 'src/c.ts'])
  const ok = mergeGeneratedJson(
    base,
    manifest(['src/a.ts', 'src/b.ts', 'src/c.ts']),
    manifest(['src/a.ts', 'src/c.ts', 'src/d.ts']),
    MANIFEST,
  )
  assert.ok(ok.ok, JSON.stringify(ok))
  assert.equal(ok.text, manifest(['src/a.ts', 'src/b.ts', 'src/c.ts', 'src/d.ts']))
  const clash = mergeGeneratedJson(
    base,
    manifest(['src/a.ts', 'src/c.ts'], { 'src/a.ts': ['x'] }),
    manifest(['src/a.ts', 'src/c.ts'], { 'src/a.ts': ['y'] }),
    MANIFEST,
  )
  assert.equal(clash.ok, false)
  assert.match(clash.ok ? '' : clash.reason, /entries\[\] not keyed 1:1 by file \(src\/a\.ts\)/)
})

test('.gitattributes registers exactly the reviewed GENERATED_JSON_MERGE_FILES list', () => {
  const lines = readFileSync(join(REPO_ROOT, '.gitattributes'), 'utf8')
    .split('\n')
    .filter(l => l.trim() && !l.startsWith('#'))
  const registered = lines
    .filter(l => l.includes(`merge=${MERGE_DRIVER_NAME}`))
    .map(l => l.split(/\s+/)[0])
  assert.deepEqual(registered.sort(), Object.keys(GENERATED_JSON_MERGE_FILES).sort())
})

function fixtureRepo(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'kovo-mdj-repo-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]) => {
    const r = spawnSync('git', args, { cwd: repo, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const write = (rel: string, text: string) => {
    mkdirSync(dirname(join(repo, rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  const commit = (files: Record<string, string>, msg: string) => {
    for (const [rel, text] of Object.entries(files)) write(rel, text)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
  }
  git('init', '-q', '-b', 'main')
  commit(
    {
      '.gitattributes': readFileSync(join(REPO_ROOT, '.gitattributes'), 'utf8'),
      [DRIVER_REL]: readFileSync(join(REPO_ROOT, DRIVER_REL), 'utf8'),
      [BASELINE]: baseline(['b']),
      'notes.txt': 'base\n',
    },
    'base',
  )
  return { repo, git, commit }
}

function land(repo: string, args: string[]) {
  return spawnSync(process.execPath, [LAND, ...args], {
    cwd: repo,
    encoding: 'utf8',
    env: GIT_ENV,
    timeout: 4_000,
  })
}

test('precheck: driver resolves the JSON; a surviving text conflict -> PRECHECK_CONFLICT exit 3, no enqueue', t => {
  const { repo, git, commit } = fixtureRepo(t)
  git('checkout', '-q', '-b', 'agents/x')
  commit({ [BASELINE]: baseline(['a', 'b']), 'notes.txt': 'branch\n' }, 'branch')
  git('checkout', '-q', 'main')
  commit({ [BASELINE]: baseline(['b', 'c']), 'notes.txt': 'main\n' }, 'main')

  const r = land(repo, ['agents/x'])
  assert.equal(r.status, 3, `${r.stdout}\n${r.stderr}`)
  assert.match(
    r.stderr,
    /^merge-stream: PRECHECK_CONFLICT notes\.txt \(base=main, stream=agents\/x\)$/m,
  )
  assert.doesNotMatch(r.stderr, /enqueue/)
  assert.equal(
    git('config', '--local', `merge.${MERGE_DRIVER_NAME}.driver`),
    `node ${DRIVER_REL} %O %A %B %P`,
  )
  const json = land(repo, ['agents/x', '--json'])
  assert.equal(json.status, 3)
  assert.deepEqual(JSON.parse(json.stdout).files, ['notes.txt'])

  // The same JSON-only divergence merges cleanly through the installed driver (real git merge-tree).
  git('checkout', '-q', '-b', 'agents/y', 'main~1')
  commit({ [BASELINE]: baseline(['a', 'b']) }, 'json only')
  const tree = git('merge-tree', '--write-tree', 'main', 'agents/y')
  assert.deepEqual(JSON.parse(git('show', `${tree}:${BASELINE}`)).baselinedExports, ['a', 'b', 'c'])
})

test('precheck: structural JSON divergence stays a normal conflict (driver fails closed)', t => {
  const { repo, git, commit } = fixtureRepo(t)
  git('checkout', '-q', '-b', 'agents/z')
  commit({ [BASELINE]: baseline(['b'], 2) }, 'v2')
  git('checkout', '-q', 'main')
  commit({ [BASELINE]: baseline(['b'], 3) }, 'v3')
  const r = land(repo, ['agents/z'])
  assert.equal(r.status, 3, `${r.stdout}\n${r.stderr}`)
  assert.match(r.stderr, /PRECHECK_CONFLICT scripts\/unwired-baseline\.json /)
  const missing = land(repo, ['agents/missing'])
  assert.equal(missing.status, 1)
  assert.match(missing.stderr, /PRECHECK_ERROR — git merge-tree main agents\/missing failed/)
})
