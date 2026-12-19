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
} from '../scripts/check-strict-scope.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'check-strict-scope.ts')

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

/** A clean strict program, or (leaky) one whose only root reaches worker/analyzers/** through an import edge. */
function writeLeakFixture(dir: string, leaky: boolean): void {
  mkdirSync(join(dir, 'src'), { recursive: true })
  mkdirSync(join(dir, 'worker', 'analyzers'), { recursive: true })
  writeFileSync(
    join(dir, 'worker', 'analyzers', 'inspectors.ts'),
    'export const inspect = (x: number): number => x\n',
  )
  writeFileSync(
    join(dir, 'src', 'a.ts'),
    leaky
      ? "import { inspect } from '../worker/analyzers/inspectors'\nexport const v: number = inspect(1)\n"
      : 'export const v: number = 1\n',
  )
}

describe('strict scope leak guard', () => {
  // The repo's own strict program is checked by the gate's strict-scope job (scripts/lib/gate-strict-scope.sh) and
  // CI (`node scripts/check-strict-scope.ts`); here the same runStrictScope() path runs the real native tsc over a
  // two-file fixture, so the leak contract is proven without a second full-repo typecheck per test run.
  test('real tsc program: a transitive worker/analyzers import leaks and fails; its clean twin passes', () => {
    withFixtureRepo(dir => {
      const baselinePath = join(dir, 'baseline.json')
      writeLeakFixture(dir, true)
      const leaky = runStrictScope({ rootDir: dir, baselinePath, updateBaseline: true })
      assert.equal(leaky.ok, false)
      assert.deepEqual(leaky.leakedFiles, ['worker/analyzers/inspectors.ts'])
      assert.deepEqual(leaky.regressions, [])
      assert.equal(
        leaky.roots,
        1,
        'the analyzer file is reached transitively, not as a config root',
      )
      assert.equal(leaky.wroteBaseline, undefined, 'a leaking program never writes a baseline')
      assert.equal(existsSync(baselinePath), false)

      writeLeakFixture(dir, false)
      const clean = runStrictScope({ rootDir: dir, baselinePath })
      assert.equal(clean.ok, true)
      assert.deepEqual(clean.leakedFiles, [])
      assert.equal(clean.regressions.length, 0, JSON.stringify(clean.regressions.slice(0, 5)))
      assert.ok(clean.roots > 0)
      assert.equal(Object.keys(clean.counts).some(isWorkerAnalyzersPath), false)
    })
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
      })
      assert.equal(bootstrap.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 2 })

      writeSource(dir, 3)
      const regressed = runStrictScope({
        rootDir: dir,
        baselinePath,
        updateBaseline: true,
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
      })
      assert.equal(lowered.ok, true)
      assert.deepEqual(JSON.parse(readFileSync(baselinePath, 'utf8')).files, { 'src/a.ts': 1 })
    })
  })

  test('--config/--baseline single lane counts per file and writes no build info (real process)', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-strict-scope-cli-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    writeFixtureConfig(dir)
    writeSource(dir, 1)
    const baselinePath = join(dir, 'baseline.json')
    writeFileSync(baselinePath, `${JSON.stringify(buildStrictScopeBaseline({ 'src/a.ts': 1 }))}\n`)
    const args = [STRICT_SCOPE, '--json', '--root', dir, '--baseline', baselinePath]
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: REPO_ROOT,
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout?.on('data', chunk => (stdout += String(chunk)))
    child.stderr?.on('data', chunk => (stderr += String(chunk)))
    const code = await new Promise<number | null>(done => child.on('close', done))
    assert.equal(code, 0, stderr)
    const report = JSON.parse(stdout)
    assert.equal(report.ok, true)
    assert.deepEqual(report.counts, { 'src/a.ts': 1 })
    assert.equal(
      existsSync(join(dir, '.kovo')),
      false,
      'the config tsBuildInfoFile is never written',
    )
  })
})
