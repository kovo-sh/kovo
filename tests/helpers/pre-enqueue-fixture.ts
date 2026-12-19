/**
 * Throwaway git repo for pre-enqueue check tests: `main` with a tiny strict TS project, the REAL gate runner
 * (`scripts/` symlinked to this checkout), the real quarantine ledger + stream backlog it validates, linked
 * node_modules, and a warm-shaped `.kovo/tsc.tsbuildinfo`. Fast tests: `tests/m.test.ts` imports `src/m.ts`,
 * `tests/dyn.test.ts` loads `src/x.ts` through a non-literal `import()` (OPAQUE to the graph selector), and six
 * unrelated `tests/u<i>.test.ts` keep the impacted closure under the selector's FULL fallback ratio.
 */
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

export const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..')
// The fixture's `scripts/` is a symlink to this checkout: its gate registry would run every real static ratchet over
// this checkout. Pre-enqueue's static phase has its own fixture (tests/pre-enqueue-static-ratchets.test.ts).
process.env.KOVO_PRE_ENQUEUE_STATIC_CHECKS ??= '0'
/** Fixture repos get an empty v2 quarantine: copying the live file breaks them whenever main auto-quarantines a test. */
export const EMPTY_QUARANTINE_JSON = `${JSON.stringify({ version: 2, maxQuarantinedCases: 0, maxKernelVerdictQuarantinedCases: 0, entries: [] }, null, 2)}\n`
export const PASSING_TEST = "import test from 'node:test'\ntest('ok', () => {})\n"
export const FAILING_TEST =
  "import test from 'node:test'\ntest('boom', () => { throw new Error('pre-enqueue boom') })\n"
/** A test asserting `src/m.ts` exports `m === <value>`. */
export const mTest = (value: number) =>
  "import test from 'node:test'\nimport assert from 'node:assert/strict'\nimport { m } from '../src/m.ts'\n" +
  `test('m', () => assert.equal(m, ${value}))\n`

const TSCONFIG = {
  compilerOptions: {
    strict: true,
    noEmit: true,
    target: 'es2022',
    module: 'esnext',
    moduleResolution: 'bundler',
    types: [],
    lib: ['es2022'],
  },
  include: ['src'],
}
const DYN_TEST =
  "import test from 'node:test'\nconst spec = ['..', 'src', 'x.ts'].join('/')\n" +
  "test('dyn', async () => { await import(spec) })\n"

export interface PreEnqueueRepo {
  root: string
  repo: string
  git: (...args: string[]) => string
  /** Write `files` and commit them on the current branch; returns the new head SHA. */
  commit: (files: Record<string, string>, msg?: string) => string
}

export function preEnqueueRepo(): PreEnqueueRepo & { dispose: () => void } {
  const root = mkdtempSync(join(tmpdir(), 'kovo-pre-enqueue-'))
  const repo = join(root, 'repo')
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@localhost', ...args],
      {
        encoding: 'utf8',
      },
    ).trim()
  const write = (files: Record<string, string>) => {
    for (const [p, body] of Object.entries(files)) {
      mkdirSync(dirname(join(repo, p)), { recursive: true })
      writeFileSync(join(repo, p), body)
    }
  }
  const commit = (files: Record<string, string>, msg = 'work') => {
    write(files)
    git('add', '-A')
    git('commit', '-q', '-m', msg)
    return git('rev-parse', 'HEAD')
  }
  mkdirSync(join(repo, '.kovo'), { recursive: true })
  mkdirSync(join(repo, 'tests'))
  symlinkSync(join(REPO_ROOT, 'scripts'), join(repo, 'scripts'))
  symlinkSync(join(REPO_ROOT, 'node_modules'), join(repo, 'node_modules'))
  writeFileSync(join(repo, 'tests', 'QUARANTINE.json'), EMPTY_QUARANTINE_JSON)
  writeFileSync(join(repo, '.kovo', 'tsc.tsbuildinfo'), '{}')
  git('init', '-q', '-b', 'main')
  const unrelated = Object.fromEntries(
    Array.from({ length: 6 }, (_, i) => [`tests/u${i}.test.ts`, PASSING_TEST]),
  )
  commit(
    {
      '.gitignore': '/node_modules\n.kovo/\n',
      'tsconfig.json': JSON.stringify(TSCONFIG),
      'src/m.ts': 'export const m: number = 1\n',
      'src/x.ts': 'export const x = 1\n',
      'tests/m.test.ts': mTest(1),
      'tests/dyn.test.ts': DYN_TEST,
      ...unrelated,
    },
    'init',
  )
  return { root, repo, git, commit, dispose: () => rmSync(root, { recursive: true, force: true }) }
}
