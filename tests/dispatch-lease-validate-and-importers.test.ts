import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, unlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  expandDirectImporters,
  validateLeasePaths,
} from '../scripts/lib/dispatch-lease-validate.mts'

const repoRoot = fileURLToPath(new URL('..', import.meta.url))
const cli = fileURLToPath(new URL('../scripts/lib/dispatch-lease-validate.mts', import.meta.url))
const scratch = join(repoRoot, '.kovo')

const REPO_FILES = [
  'src/server/proof-kernel/publicness.ts',
  'src/server/kernel/oracles/boundary-witness.ts',
  'src/server/core/text/types.ts',
  'src/server/kernel/fact-graph/types.ts',
  'tests/dispatch-lease-rules.test.ts',
]

/** Throwaway git repo: seed module, importers across src/scripts/tests, a kernel-manifest importer. */
function importerRepo(t: TestContext): string {
  mkdirSync(scratch, { recursive: true })
  const repo = mkdtempSync(join(scratch, 'dispatch-lease-validate-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const files: Record<string, string> = {
    'src/core/doomed.ts': 'export const doomed = 1\n',
    'src/core/bystander.ts': 'export const bystander = 2\n',
    'src/app/user.ts': "import { doomed } from '../core/doomed.ts'\nexport const u = doomed\n",
    'src/app/reexport.ts': "export { doomed } from '../core/doomed.js'\n",
    'src/app/mention-only.ts':
      "// doomed is mentioned but never imported\nimport '../core/bystander.ts'\n",
    'src/app/held.ts':
      "import type { doomed } from '../core/doomed'\nexport type H = typeof doomed\n",
    'src/server/kernel/oracles/gate.ts':
      "import { doomed } from '../../../core/doomed.ts'\nexport const g = doomed\n",
    'src/kernel-listed.ts': "const m = await import('./core/doomed.ts')\nexport default m\n",
    'scripts/tool.mjs': "import { doomed } from '../src/core/doomed.ts'\nconsole.log(doomed)\n",
    'tests/doomed.test.ts': "import { doomed } from '../src/core/doomed.ts'\nvoid doomed\n",
    'scripts/kernel-manifest.json': JSON.stringify({ files: ['src/kernel-listed.ts'] }),
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(repo, dirname(rel)), { recursive: true })
    writeFileSync(join(repo, rel), text)
  }
  execFileSync('git', ['init', '-q', repo])
  return repo
}

const base = (repoDir: string) => ({
  seedFiles: ['src/core/doomed.ts'],
  repoDir,
  activeLeases: [],
  maxAdded: Number.POSITIVE_INFINITY,
  allowKernel: false,
})

test('validateLeasePaths: wrong directory fails fast with the unique basename suggestion', () => {
  const r = validateLeasePaths({
    jobs: [{ stream: 's1', lease: ['src/server/kernel/oracles/publicness.ts', 'tests/**'] }],
    repoFiles: REPO_FILES,
    newMarkers: [],
  })
  assert.equal(r.ok, false)
  assert.deepEqual(r.errors, [
    {
      kind: 'wrong_directory',
      stream: 's1',
      path: 'src/server/kernel/oracles/publicness.ts',
      suggestion: 'src/server/proof-kernel/publicness.ts',
    },
  ])
})

test('validateLeasePaths: genuine new files, flagged-new paths, moves and directories pass cleanly', () => {
  const r = validateLeasePaths({
    jobs: [
      {
        stream: 's1',
        lease: [
          'scripts/lib/dispatch-lease-validate.mts',
          'tests/dispatch-lease-validate-and-importers.test.ts',
          'src/server/kernel/oracles/',
          'src/server/proof-kernel/publicness.ts',
          'src/server/kernel/oracles/publicness.ts',
        ],
      },
      { stream: 's2', lease: ['src/new-area/publicness.ts', 'tests/**/*.test.ts'] },
    ],
    repoFiles: REPO_FILES,
    newMarkers: ['src/new-area/'],
  })
  assert.deepEqual(r, { ok: true, errors: [], warnings: [] })
})

test('validateLeasePaths: several basename matches warn with candidates instead of failing', () => {
  const r = validateLeasePaths({
    jobs: [{ stream: 's1', lease: ['src/server/proof-kernel/types.ts'] }],
    repoFiles: REPO_FILES,
    newMarkers: [],
  })
  assert.equal(r.ok, true)
  assert.deepEqual(r.warnings[0]?.candidates, [
    'src/server/core/text/types.ts',
    'src/server/kernel/fact-graph/types.ts',
  ])
})

test('expandDirectImporters: finds direct importers of a seed across src, scripts and tests', t => {
  const repo = importerRepo(t)
  const r = expandDirectImporters({ ...base(repo), allowKernel: true })
  assert.deepEqual(r.added, [
    'scripts/tool.mjs',
    'src/app/held.ts',
    'src/app/reexport.ts',
    'src/app/user.ts',
    'src/kernel-listed.ts',
    'src/server/kernel/oracles/gate.ts',
    'tests/doomed.test.ts',
  ])
  assert.equal(r.complete, true)
})

test('expandDirectImporters: an already-deleted seed still matches its relative importers', t => {
  const repo = importerRepo(t)
  unlinkSync(join(repo, 'src/core/doomed.ts'))
  const r = expandDirectImporters({ ...base(repo), allowKernel: true })
  assert.ok(r.added.includes('src/app/user.ts'))
  assert.ok(r.added.includes('src/app/held.ts'), 'extensionless specifier')
  assert.ok(r.added.includes('src/app/reexport.ts'), '.js -> .ts specifier')
})

test('expandDirectImporters: skips importers held by an active lease', t => {
  const repo = importerRepo(t)
  const r = expandDirectImporters({
    ...base(repo),
    allowKernel: true,
    activeLeases: [{ stream: 'other-p1', lease: ['src/app/held.ts', 'tests/**'] }],
  })
  assert.deepEqual(r.held, [
    { path: 'src/app/held.ts', streams: ['other-p1'] },
    { path: 'tests/doomed.test.ts', streams: ['other-p1'] },
  ])
  assert.ok(!r.added.includes('src/app/held.ts'))
  assert.equal(r.complete, false)
})

test('expandDirectImporters: refuses kernel-lane importers unless allowKernel', t => {
  const repo = importerRepo(t)
  const r = expandDirectImporters(base(repo))
  assert.deepEqual(r.kernelRefused, ['src/kernel-listed.ts', 'src/server/kernel/oracles/gate.ts'])
  assert.ok(!r.added.some(f => r.kernelRefused.includes(f)))
  assert.equal(r.complete, false)
})

test('expandDirectImporters: overflow past maxAdded is reported, not silently dropped', t => {
  const repo = importerRepo(t)
  const r = expandDirectImporters({ ...base(repo), maxAdded: 2 })
  assert.equal(r.added.length, 2)
  assert.equal(r.truncated?.limit, 2)
  assert.equal(r.truncated?.total, 5)
  assert.deepEqual([...r.added, ...(r.truncated?.dropped ?? [])].length, 5)
})

test('CLI validate: real process flags the wrong-directory lease against this checkout', () => {
  const r = spawnSync(
    process.execPath,
    [cli, 'validate', '--repo', repoRoot, '--lease', 'src/server/kernel/oracles/publicness.ts'],
    { encoding: 'utf8' },
  )
  assert.equal(r.status, 1, r.stderr)
  assert.equal(JSON.parse(r.stdout).errors[0].suggestion, 'src/server/proof-kernel/publicness.ts')
})

test('CLI importers: real process expands, honours active leases and exits 0 when complete', t => {
  const repo = importerRepo(t)
  const run = (...extra: string[]) =>
    spawnSync(
      process.execPath,
      [cli, 'importers', '--repo', repo, '--seed', 'src/core/doomed.ts', ...extra],
      {
        encoding: 'utf8',
      },
    )
  const refused = run()
  assert.equal(refused.status, 1, refused.stderr)
  assert.equal(JSON.parse(refused.stdout).kernelRefused.length, 2)
  const ok = run('--allow-kernel')
  assert.equal(ok.status, 0, ok.stderr)
  assert.equal(JSON.parse(ok.stdout).added.length, 7)
  const held = run('--allow-kernel', '--active-lease', 'p1=scripts/**')
  assert.equal(held.status, 1)
  assert.deepEqual(JSON.parse(held.stdout).held, [{ path: 'scripts/tool.mjs', streams: ['p1'] }])
})
