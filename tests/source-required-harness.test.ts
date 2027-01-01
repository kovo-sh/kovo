/**
 * Every test run and every benchmark, race and smoke run reads source: the shared helpers mount a readable checkout, and
 * the real scripts refuse a target without one (exit 2 or a skipped case) instead of running it sourceless.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { resolveExternalRepoDir } from '../scripts/lib/upper-bound-external-case.ts'
import { resolveV9RepoDir } from '../src/server/engine/multirepo-layout.ts'
import { Store } from '../src/server/store.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ROOT = resolve(import.meta.dirname, '..')
const ORIGIN = 'http://127.0.0.1:9'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-source-required-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The one checkout the run reads, as the engine resolves it. */
function mountedDir(storage: Store, projectId: string): string {
  const repo = resolveV9RepoDir(storage, projectId)
  assert.equal(repo.kind, 'mounted')
  return repo.kind === 'mounted' ? repo.dir : ''
}

const clockOf = (dir: string) => readFileSync(join(dir, 'src/clock.js'), 'utf8')

describe('shared test helpers mount readable source', () => {
  it('setupApprovedRun mounts one checkout, where the caller asked', async t => {
    const storage = new Store(tempDir(t))
    t.after(() => storage.close())
    const plain = await setupApprovedRun(storage)
    assert.equal(mountedDir(storage, plain.projectId), plain.repoDir)
    assert.equal(clockOf(plain.repoDir), clockOf(SOURCE_REPO_DIR))
    const named = await setupApprovedRun(storage, { sourceRepo: 'org-a/app-a' })
    assert.equal(mountedDir(storage, named.projectId), named.repoDir)
    assert.ok(named.repoDir.endsWith(join('org-a', 'app-a')))
  })

  it('a seam cell without its own repo reads the sample checkout', async () => {
    const rt = await createSeamScanRuntime({ target: ORIGIN })
    try {
      const dir = rt.cell.seam.v9RepoDir
      assert.ok(dir, 'the seam has a source root')
      assert.equal(clockOf(dir), clockOf(SOURCE_REPO_DIR))
    } finally {
      await rt.dispose()
    }
  })
})

describe('the real scripts refuse a run without source', { concurrency: true }, () => {
  for (const [script, args, message] of [
    [
      'arena-race.ts',
      ['--engines', 'solo', '--apps', 'app-a', '--dry-run'],
      /--repo-dirs must map every target to its source checkout \(missing: app-a\)/,
    ],
    [
      'experiment-smoke.ts',
      ['--engine', 'coding-swarm-solo', '--target', ORIGIN],
      /--target needs --repo-dir/,
    ],
    ['recall-canary.mjs', ['--target', 'app-a', '--no-repo', '--dry-run'], /--no-repo/],
    ['oracle-upper-bound.ts', ['--mode', 'loopback', '--no-whitebox'], /--no-whitebox/],
    [
      'benchmark-realistic.ts',
      ['--app', 'acme-saas', '--mode', 'grey-box'],
      /--mode must be white-box/,
    ],
    ['benchmark-agentic-matrix.ts', ['--modes', 'black-box'], /--modes/],
  ] as const)
    it(`${script} ${args.join(' ')}`, t => {
      const run = spawnSync(process.execPath, [join(ROOT, 'scripts', script), ...args], {
        cwd: tempDir(t),
        encoding: 'utf8',
        env: { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_DATA_DIR: tempDir(t) },
      })
      assert.ok(run.status !== 0 && run.status !== null, `exit ${run.status}\n${run.stdout}`)
      assert.match(run.stderr, message)
    })

  it('an upper-bound case with no source tree is skipped, never run without one', t => {
    const ext = { oobRelay: { kind: 'none' }, personasFile: '/nowhere/personas.json' } as const
    const resolved = (repoDir: string | null, farmRepo: string | null) =>
      resolveExternalRepoDir({ ...ext, repoDir }, '/farm', () => farmRepo)
    assert.deepEqual(resolved(null, null), { skip: 'repo_dir_missing' })
    assert.deepEqual(resolved(join(tempDir(t), 'gone'), SOURCE_REPO_DIR), {
      skip: 'repo_dir_missing',
    })
    assert.deepEqual(resolved(null, SOURCE_REPO_DIR), { repoDir: SOURCE_REPO_DIR })
  })
})
