import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { spawnSync } from 'node:child_process'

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

/** Real process: `node scripts/check-strict-scope.ts --root <fixture> --config tsconfig.strict.json --json`. */
function runStrict(dir: string): {
  status: number | null
  report: { ok: boolean; leakedFiles: string[]; output: string }
} {
  const r = spawnSync(
    process.execPath,
    [
      STRICT_SCOPE,
      '--root',
      dir,
      '--config',
      'tsconfig.strict.json',
      '--baseline',
      'ignored.json',
      '--json',
    ],
    { encoding: 'utf8' },
  )
  return { status: r.status, report: JSON.parse(r.stdout) }
}

describe('check-strict-scope (real process, fixture program)', () => {
  test('a transitive worker/analyzers import leaks and fails; its clean twin passes', () => {
    for (const leaky of [true, false]) {
      withFixtureRepo(dir => {
        writeLeakFixture(dir, leaky)
        const { status, report } = runStrict(dir)
        assert.equal(status, leaky ? 1 : 0, report.output)
        assert.equal(report.ok, !leaky)
        assert.deepEqual(report.leakedFiles, leaky ? ['worker/analyzers/inspectors.ts'] : [])
      })
    }
  })

  test('any strict diagnostic fails closed with the verbatim tsc line; zero diagnostics pass', () => {
    for (const reads of [2, 0]) {
      withFixtureRepo(dir => {
        writeSource(dir, reads)
        const { status, report } = runStrict(dir)
        assert.equal(status, reads ? 1 : 0, report.output)
        assert.equal(report.ok, reads === 0)
        if (reads) assert.match(report.output, /src\/a\.ts\(\d+,\d+\): error TS2322/)
      })
    }
  })
})
