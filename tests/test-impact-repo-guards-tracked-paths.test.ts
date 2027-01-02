/**
 * A test that reads the repository's tracked-file list (`git ls-files` over the repo root, directly or through a
 * `tests/` or `scripts/` helper) observes every path, a stray root file such as `-c` included. The repo-guard scan
 * derives it as a guard of unbounded reach (`unboundedReach`), so the pre-enqueue matched-guard floor selects it for
 * ANY branch change. Controls: `git ls-files` over a fresh temp repo is no guard; an exact file read and a spawned
 * repo script stay bounded by their edges, so a root `-c` add does not match them.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { matchedGuardTests } from '../scripts/lib/pre-enqueue-matched-guards.mts'
import { repoGuardTests, type RepoGuardScan } from '../scripts/lib/test-impact-repo-guards.mts'
import { importGraphSession } from '../scripts/lib/test-impact.ts'
import { T, write } from './helpers/test-impact-fixture.ts'

type After = { after: (fn: () => void) => void }

const ROOT_DECL = "import { join } from 'node:path'\nconst ROOT = join(import.meta.dirname, '..')\n"
const LS_FILES = "execFileSync('git', ['ls-files', '-z'], { cwd, encoding: 'utf8' }).split('\\0')"
const TRACKED_READERS = [
  'tests/lists-tracked.test.ts',
  'tests/tracked-via-scripts-helper.test.ts',
  'tests/tracked-via-tests-helper.test.ts',
]

function tempDir(t: After, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function fixture(t: After): string {
  const root = tempDir(t, 'kovo-guards-tracked-')
  write(root, 'src/a.ts', 'export const a = 1\n')
  write(root, 'scripts/check.mts', 'console.log(process.argv[2])\n')
  const exec = "import { execFileSync } from 'node:child_process'\n"
  const helper = `${exec}export function trackedPaths(cwd: string): string[] {\n  return ${LS_FILES}\n}\n`
  write(root, 'tests/helpers/tracked.ts', helper)
  write(root, 'scripts/lib/tracked.mts', helper)
  write(
    root,
    'tests/lists-tracked.test.ts',
    T(`${exec}${ROOT_DECL}const cwd = ROOT\nvoid ${LS_FILES}`),
  )
  write(
    root,
    'tests/tracked-via-tests-helper.test.ts',
    T(`import { trackedPaths } from './helpers/tracked.ts'\n${ROOT_DECL}void trackedPaths(ROOT)`),
  )
  write(
    root,
    'tests/tracked-via-scripts-helper.test.ts',
    T(
      `import { trackedPaths } from '../scripts/lib/tracked.mts'\n${ROOT_DECL}void trackedPaths(ROOT)`,
    ),
  )
  write(
    root,
    'tests/fixture-ls.test.ts',
    T(
      `${exec}import { mkdtempSync } from 'node:fs'\nimport { tmpdir } from 'node:os'\nimport { join } from 'node:path'\n` +
        `const cwd = mkdtempSync(join(tmpdir(), 'x-'))\nvoid ${LS_FILES}`,
    ),
  )
  write(
    root,
    'tests/reads-file.test.ts',
    T("import { readFileSync } from 'node:fs'\nreadFileSync('src/a.ts', 'utf8')"),
  )
  write(
    root,
    'tests/runs-script.test.ts',
    T(
      `import { spawnSync } from 'node:child_process'\n${ROOT_DECL}` +
        "spawnSync(process.execPath, [join(ROOT, 'scripts/check.mts'), ROOT], { cwd: ROOT })",
    ),
  )
  const git = (...args: string[]) => execFileSync('git', args, { cwd: root, stdio: 'pipe' })
  git('init', '-q')
  git('add', '-A')
  git('-c', 'user.email=t@example.invalid', '-c', 'user.name=t', 'commit', '-qm', 'fixture')
  return root
}

function scanOf(t: After, root: string): RepoGuardScan {
  const env = { KOVO_CACHE_DIR: tempDir(t, 'kovo-guards-tracked-cache-'), KOVO_FAST_TEST_JOBS: '2' }
  return repoGuardTests(root, env)
}

test('tests reading the tracked-file list are guards of unbounded reach; controls stay bounded', t => {
  const scan = scanOf(t, fixture(t))
  for (const reader of TRACKED_READERS) {
    assert.ok(
      scan.tests.includes(reader),
      `${reader} is a guard: ${JSON.stringify(scan.entries[reader])}`,
    )
    assert.ok(scan.unboundedReach.includes(reader), `${reader} has unbounded reach`)
  }
  assert.deepEqual(scan.unboundedReach, TRACKED_READERS)
  assert.ok(
    !scan.tests.includes('tests/fixture-ls.test.ts'),
    'a temp-repo ls-files reads no repo path',
  )
  assert.ok(
    !scan.tests.includes('tests/reads-file.test.ts'),
    'an exact read is an edge, not a guard',
  )
  assert.ok(
    scan.tests.includes('tests/runs-script.test.ts'),
    'a script spawned over the repo is a guard',
  )
  assert.deepEqual(scan.edges.get('tests/runs-script.test.ts'), [['scripts/check.mts', 'import']])
})

test('pre-enqueue matched-guard floor: a stray root "-c" selects every tracked-list reader, no bounded guard', t => {
  const root = fixture(t)
  const scan = scanOf(t, root)
  write(root, '-c', '')
  const graphs = { ...importGraphSession(), guards: () => scan }
  const matched = matchedGuardTests(root, { changed: ['-c'], mainChanged: [] }, new Set(), graphs)
  assert.deepEqual(matched.tests, TRACKED_READERS, matched.why)
  const viaEdge = matchedGuardTests(
    root,
    { changed: ['scripts/check.mts'], mainChanged: [] },
    new Set(),
    graphs,
  )
  assert.ok(viaEdge.tests.includes('tests/runs-script.test.ts'), viaEdge.why)
})

test('a helper that may return nothing is analysed: its caller is no failed, never cached guard', t => {
  const root = tempDir(t, 'kovo-guards-bare-return-')
  write(root, 'src/a.ts', 'export const a = 1\n')
  write(
    root,
    'tests/bare-return.test.ts',
    T(
      "import { readFileSync } from 'node:fs'\nfunction pick(on: boolean) {\n  if (!on) return\n  return 'src/a.ts'\n}\n" +
        'const read = (path?: string) => path && readFileSync(path)\nread(pick(true))',
    ),
  )
  const { cache, entries, tests } = scanOf(t, root)
  assert.equal(cache.failed, 0, JSON.stringify(entries))
  assert.deepEqual(tests, [])
})
