import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import {
  buildStrictScopeBaseline,
  evaluateStrictScope,
  isWorkerAnalyzersPath,
  runStrictScope,
  type StrictScopeLibCache,
} from '../scripts/check-strict-scope.ts'
import { hostTscSeedFiles, install } from '../scripts/lib/tsc-seed.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'check-strict-scope.ts')
/** One parsed ES2022 lib set shared by every fixture program in this file (identical options). */
const FIXTURE_LIB_CACHE: StrictScopeLibCache = new Map()

function withTempDir(prefix: string, fn: (dir: string) => void): void {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  try {
    fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

function writeFixtureConfig(dir: string): void {
  writeFileSync(
    join(dir, 'tsconfig.strict.json'),
    JSON.stringify({
      compilerOptions: {
        target: 'ES2022',
        module: 'ESNext',
        moduleResolution: 'bundler',
        lib: ['ES2022'],
        types: [],
        strict: true,
        noUncheckedIndexedAccess: true,
        exactOptionalPropertyTypes: true,
        incremental: true,
        tsBuildInfoFile: '.kovo/tsc-strict.tsbuildinfo',
        noEmit: true,
      },
      include: ['src/**/*.ts'],
    }),
  )
}

function withFixtureRepo(fn: (dir: string) => void): void {
  withTempDir('kovo-strict-scope-', dir => {
    writeFixtureConfig(dir)
    fn(dir)
  })
}

function writeSource(dir: string, indexedReads: number): void {
  const lines = ['const xs: number[] = [1, 2, 3]']
  for (let i = 0; i < indexedReads; i += 1) lines.push(`export const v${i}: number = xs[${i}]`)
  const srcDir = join(dir, 'src')
  mkdirSync(srcDir, { recursive: true })
  writeFileSync(join(srcDir, 'a.ts'), `${lines.join('\n')}\n`)
}

describe('strict scope leak guard', () => {
  test('repo strict scope loads zero worker/analyzers/** files and stays within baseline', t => {
    // Private buildinfo seeded from the host strict cache: warm start without racing the gate's
    // `.kovo/tsc-strict.tsbuildinfo`. A missing/rejected seed only means a cold (never wrong) run.
    let report: ReturnType<typeof runStrictScope> | undefined
    withTempDir('kovo-strict-scope-repo-', dir => {
      const tsBuildInfoFile = join(dir, 'tsc-strict.tsbuildinfo')
      const seeded = install(hostTscSeedFiles().strict, tsBuildInfoFile, REPO_ROOT)
      t.diagnostic(seeded.installed ? `seeded from ${seeded.seed}` : `cold: ${seeded.reason}`)
      report = runStrictScope({ tsBuildInfoFile })
    })
    assert.ok(report)
    assert.deepEqual(report.leakedFiles, [])
    assert.equal(report.regressions.length, 0, JSON.stringify(report.regressions.slice(0, 5)))
    assert.ok(report.roots > 0)
    assert.equal(Object.keys(report.counts).some(isWorkerAnalyzersPath), false)
  })

  test('worker analyzer path matcher covers facade + submodules only', () => {
    assert.equal(isWorkerAnalyzersPath('worker/analyzers.ts'), true)
    assert.equal(isWorkerAnalyzersPath('worker/analyzers/inspectors.ts'), true)
    assert.equal(isWorkerAnalyzersPath('worker/protocol.ts'), false)
    assert.equal(isWorkerAnalyzersPath('src/server/worker/analyzers.ts'), false)
  })

  test('leaked analyzer source fails even with zero diagnostics', () => {
    const r = evaluateStrictScope({
      sourceFiles: ['src/server/verify/a.ts', 'worker/analyzers/inspectors.ts'],
      rootFiles: new Set(['src/server/verify/a.ts']),
      counts: {},
      baseline: {},
    })
    assert.equal(r.ok, false)
    assert.deepEqual(r.leakedFiles, ['worker/analyzers/inspectors.ts'])
  })
})

describe('strict scope down-only ratchet', () => {
  test('rejects a count above baseline and a new unbaselined file; reports improvements', () => {
    const r = evaluateStrictScope({
      sourceFiles: ['a.ts', 'b.ts', 'c.ts'],
      rootFiles: new Set(['a.ts', 'b.ts']),
      counts: { 'a.ts': 3, 'b.ts': 1, 'c.ts': 2 },
      baseline: { 'a.ts': 2, 'b.ts': 4 },
    })
    assert.equal(r.ok, false)
    assert.deepEqual(r.regressions, [
      { file: 'a.ts', baseline: 2, current: 3 },
      { file: 'c.ts', baseline: 0, current: 2 },
    ])
    assert.deepEqual(r.improved, [{ file: 'b.ts', baseline: 4, current: 1 }])
    assert.equal(r.rootsDiags, 4)
    assert.equal(r.transitiveDiags, 2)
  })

  test('baseline serialization drops zero-count files and sorts keys', () => {
    assert.deepEqual(buildStrictScopeBaseline({ 'z.ts': 1, 'a.ts': 0, 'm.ts': 2 }).files, {
      'm.ts': 2,
      'z.ts': 1,
    })
  })

  test('--update-baseline lowers counts but refuses to raise them (fixture program)', () => {
    withFixtureRepo(dir => {
      const baselinePath = join(dir, 'baseline.json')
      writeSource(dir, 2)
      const bootstrap = runStrictScope({
        rootDir: dir,
        baselinePath,
        updateBaseline: true,
        libCache: FIXTURE_LIB_CACHE,
      })
      assert.equal(bootstrap.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 2 })

      writeSource(dir, 3)
      const regressed = runStrictScope({
        rootDir: dir,
        baselinePath,
        updateBaseline: true,
        libCache: FIXTURE_LIB_CACHE,
      })
      assert.equal(regressed.ok, false)
      assert.deepEqual(regressed.regressions, [{ file: 'src/a.ts', baseline: 2, current: 3 }])
      assert.equal(regressed.wroteBaseline, undefined)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 2 })

      writeSource(dir, 1)
      const lowered = runStrictScope({
        rootDir: dir,
        baselinePath,
        updateBaseline: true,
        libCache: FIXTURE_LIB_CACHE,
      })
      assert.equal(lowered.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 1 })
    })
  })

  test('--tsbuildinfo redirects the incremental build info (real process)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-strict-scope-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    writeFixtureConfig(dir)
    writeSource(dir, 1)
    const baselinePath = join(dir, 'baseline.json')
    writeFileSync(baselinePath, `${JSON.stringify(buildStrictScopeBaseline({ 'src/a.ts': 1 }))}\n`)
    const privateInfo = join(dir, 'private', 'strict.tsbuildinfo')
    const args = [STRICT_SCOPE, '--json', '--root', dir, '--baseline', baselinePath]
    const { child } = spawnDisposable(
      t,
      process.execPath,
      [...args, '--tsbuildinfo', privateInfo],
      {
        cwd: REPO_ROOT,
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    )
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', chunk => (stdout += String(chunk)))
    child.stderr?.on('data', chunk => (stderr += String(chunk)))
    const code = await new Promise<number | null>(done => child.on('close', done))
    assert.equal(code, 0, stderr)
    const report = JSON.parse(stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.counts, { 'src/a.ts': 1 })
    assert.equal(existsSync(privateInfo), true)
    assert.equal(existsSync(join(dir, '.kovo', 'tsc-strict.tsbuildinfo')), false)
  })
})
