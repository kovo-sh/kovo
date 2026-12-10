/**
 * Rung-1 (<3s) real-process guards for `scripts/worker-gate.sh` seed rebasing and the tests/**-only fast lane:
 *   - both seeders (the gate tsc seed chain and `scripts/lib/gate-strict-scope.sh`) rebase `../node_modules/…`,
 *     `../../<checkout>/node_modules/…`, and `../worker/node_modules/…` entries onto this worktree's node_modules;
 *   - `--print-plan` classifies a diff confined to tests/** as `testsOnly` (strict-scope skipped unless a changed
 *     file falls under a tsconfig.strict.json include) and any src/, scripts/, worker/, or package.json edit as not;
 *   - on a build/-less tree a tests/ui/** diff still runs the vite prebuild while a pure backend tests/** diff does not.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join, relative } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const SEED_ENTRIES = [
  '../node_modules/typescript/lib/lib.es2024.d.ts',
  '../../checkout/node_modules/@types/node/index.d.ts',
  '../worker/node_modules/zod/index.d.ts',
  '../source.ts',
  '../tests/foo.test.ts',
]

function scratch(t: TestContext, prefix: string): string {
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const dir = realpathSync(mkdtempSync(join(base, prefix)))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(path: string, content: string, mode?: number) {
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, content, mode === undefined ? undefined : { mode })
}

function exec(cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  const child = spawn(cmd, args, { cwd, env, timeout: 2_500 })
  let output = ''
  child.stdout.on('data', c => (output += c))
  child.stderr.on('data', c => (output += c))
  return new Promise<{ status: number | null; output: string }>((resolveRun, reject) => {
    child.on('error', reject)
    child.on('close', status => resolveRun({ status, output }))
  })
}

/** A worktree whose node_modules / worker/node_modules are symlinks into a sibling shared checkout. */
function sharedNodeModules(dir: string) {
  const repo = join(dir, 'repo')
  const nm = join(dir, 'shared', 'node_modules')
  const wnm = join(dir, 'shared', 'worker-nm')
  mkdirSync(join(nm, '.bin'), { recursive: true })
  mkdirSync(wnm, { recursive: true })
  mkdirSync(join(repo, 'worker'), { recursive: true })
  symlinkSync(nm, join(repo, 'node_modules'))
  symlinkSync(wnm, join(repo, 'worker', 'node_modules'))
  const local = join(repo, '.kovo')
  const nmRel = relative(local, nm)
  const wnmRel = relative(local, wnm)
  const expected = [
    `${nmRel}/typescript/lib/lib.es2024.d.ts`,
    `${nmRel}/@types/node/index.d.ts`,
    `${wnmRel}/zod/index.d.ts`,
    '../source.ts',
    '../tests/foo.test.ts',
  ]
  return { repo, nm, expected }
}

const seedJson = (marker: string) =>
  JSON.stringify({ version: '5.9.3', fileNames: SEED_ENTRIES, marker })

test('strict-scope seed rebases ../node_modules, ../../<checkout>/node_modules and worker entries', async t => {
  const dir = scratch(t, 'gate-rebase-strict-')
  const { repo, expected } = sharedNodeModules(dir)
  const seed = join(dir, 'strict.tsbuildinfo')
  writeFileSync(seed, seedJson('strict-seed'))
  const script = 'tsc_buildinfo_valid() { return 1; }; source "$1" && strict_scope_seed'
  const res = await exec(
    'bash',
    ['-c', script, 'gate', join(ROOT, 'scripts/lib/gate-strict-scope.sh')],
    repo,
    {
      ...process.env,
      ROOT: repo,
      KOVO_STRICT_CACHE_FILE: seed,
    },
  )
  assert.equal(res.status, 0, res.output)
  assert.match(res.output, /strict-scope: seeded from strict\.tsbuildinfo/)
  const local = JSON.parse(readFileSync(join(repo, '.kovo/tsc-strict.tsbuildinfo'), 'utf8'))
  assert.deepEqual(local.fileNames, expected)
})

test('worker-gate tsc seed chain rebases ../node_modules entries before the incremental compile', async t => {
  const dir = scratch(t, 'gate-rebase-tsc-')
  const { repo, nm, expected } = sharedNodeModules(dir)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'fixture')
  const head = git(
    '-c',
    'user.name=Gate',
    '-c',
    'user.email=gate@example.com',
    'commit-tree',
    git('write-tree'),
    '-m',
    'x',
  )
  git('update-ref', 'HEAD', head)
  mkdirSync(join(repo, 'scripts'))
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  write(join(repo, 'tsconfig.json'), JSON.stringify({ files: ['source.ts'] }))
  write(join(repo, 'source.ts'), 'export const value = 1\n')
  write(
    join(repo, 'bin/node'),
    'case "$1" in scripts/check-*) ;; *) exec "$GATE_TEST_NODE" "$@" ;; esac\n',
    0o755,
  )
  // Stub compiler: snapshot the (seeded) buildinfo it starts from, then write a green one.
  write(
    join(nm, '.bin/tsc'),
    `#!/usr/bin/env bash\ncp .kovo/tsc.tsbuildinfo seen.json\nprintf '%s' '${seedJson('green')}' > .kovo/tsc.tsbuildinfo\n`,
    0o755,
  )
  const cacheDir = join(dir, 'tsc-cache')
  mkdirSync(cacheDir)
  writeFileSync(join(cacheDir, 'main.tsbuildinfo'), seedJson('main-seed'))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: join(dir, 'home'),
    PATH: [join(repo, 'bin'), process.env.PATH].join(delimiter),
    KOVO_TMPDIR: join(dir, 'scratch'),
    KOVO_GATE_FULL: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_TSC_CACHE_DIR: cacheDir,
    KOVO_TSC_INCREMENTAL: '1',
    GATE_TEST_NODE: process.execPath,
  }
  for (const key of ['KOVO_GATE_TSC_CACHE', 'KOVO_TSC_CACHE_FILE', 'NODE_TEST_CONTEXT'])
    delete env[key]
  const res = await exec('bash', ['scripts/worker-gate.sh', '--preflight'], repo, env)
  assert.equal(res.status, 0, res.output)
  const seen = JSON.parse(readFileSync(join(repo, 'seen.json'), 'utf8'))
  assert.equal(seen.marker, 'main-seed', res.output)
  assert.deepEqual(seen.fileNames, expected)
})

function planFixture(t: TestContext) {
  const repo = scratch(t, 'gate-tests-only-')
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Test')
  git('config', 'user.email', 'gate-test@example.invalid')
  const put = (path: string, content = 'export {}\n') => write(join(repo, path), content)
  put('.gitignore', '/node_modules/\n/.kovo/\n')
  put('scripts/kernel-manifest.json', '{"version":1,"files":["scripts/protected.mts"]}\n')
  put('scripts/protected.mts')
  put(
    'tsconfig.strict.json',
    JSON.stringify({
      include: ['src/server/kernel/**/*.ts', 'tests/type-contracts/**/*.typecheck.ts'],
    }),
  )
  put('tests/foo.test.ts')
  put('package.json', '{"name":"gate-fixture"}\n')
  // Fast-suite inventory stub: every scoped selection is runnable; suites themselves never run here.
  const inventory = '{"ok":true,"selectedFiles":["stub"]}'
  put(
    'scripts/run-fast-tests.sh',
    `case " $* " in *" --check-only "*) echo '${inventory}' ;; esac\n`,
  )
  for (const name of ['gen-kernel-manifest.ts', 'test-tiers.ts'])
    symlinkSync(join(ROOT, 'scripts', name), join(repo, 'scripts', name))
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  git('add', '-A')
  git('update-ref', 'refs/heads/main', git('commit-tree', git('write-tree'), '-m', 'base'))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
  }
  for (const key of ['KOVO_GATE_BASE_REF', 'KOVO_CONTRACT_BASE', 'NODE_TEST_CONTEXT'])
    delete env[key]
  const plan = async (files: Record<string, string>) => {
    for (const [path, content] of Object.entries(files)) put(path, content)
    const res = await exec('bash', ['scripts/worker-gate.sh', '--print-plan'], repo, env)
    assert.equal(res.status, 0, res.output)
    return JSON.parse(res.output) as Record<string, unknown>
  }
  // Real (non-plan) gate run on a build/-less tree: PATH shims stub node check-* scripts and npm, and
  // node_modules/.bin stubs vite + tsc, so only the prebuild decision is observable (static checks may fail).
  const gate = async (files: Record<string, string>) => {
    git('update-ref', 'refs/heads/feature', 'refs/heads/main')
    git('symbolic-ref', 'HEAD', 'refs/heads/feature')
    for (const [path, content] of Object.entries(files)) put(path, content)
    const bin = join(repo, '.kovo', 'bin')
    write(
      join(bin, 'node'),
      'case "$1" in scripts/check-*) ;; *) exec "$GATE_TEST_NODE" "$@" ;; esac\n',
      0o755,
    )
    write(join(bin, 'npm'), 'exit 0\n', 0o755)
    for (const tool of ['vite', 'tsc'])
      write(join(repo, 'node_modules/.bin', tool), 'exit 0\n', 0o755)
    const res = await exec('bash', ['scripts/worker-gate.sh'], repo, {
      ...env,
      PATH: [bin, process.env.PATH].join(delimiter),
      HOME: join(repo, '.kovo', 'home'),
      KOVO_TMPDIR: join(repo, '.kovo', 'scratch'),
      KOVO_TSC_CACHE_DIR: join(repo, '.kovo', 'tsc-cache'),
      KOVO_FAST_TESTS_POOL: '0',
      GATE_TEST_NODE: process.execPath,
    })
    return res.output
  }
  return { plan, gate }
}

test('pure tests/** diffs classify as tests-only; any src/, scripts/, worker/ or package.json edit does not', async t => {
  const cases: [string, Record<string, string>, Record<string, unknown>][] = [
    [
      'tests/foo.test.ts only',
      { 'tests/foo.test.ts': 'export const changed = 1\n' },
      {
        mode: 'scripts-only',
        testsOnly: true,
        runStrictScope: false,
        fastTestMode: 'scoped',
        scopedTestFiles: ['tests/foo.test.ts'],
      },
    ],
    [
      'nested tests plus a strict-scope type contract',
      {
        'tests/nested/a.test.ts': 'export {}\n',
        'tests/type-contracts/x.typecheck.ts': 'export {}\n',
      },
      { mode: 'scripts-only', testsOnly: true, runStrictScope: true },
    ],
    [
      'tests + scripts/',
      { 'tests/foo.test.ts': '//\n', 'scripts/foo.mts': 'export {}\n' },
      { testsOnly: false, runStrictScope: true },
    ],
    [
      'tests + src/',
      { 'tests/foo.test.ts': '//\n', 'src/a.ts': 'export {}\n' },
      { mode: 'full', testsOnly: false },
    ],
    [
      'tests + worker/',
      { 'tests/foo.test.ts': '//\n', 'worker/a.ts': 'export {}\n' },
      { mode: 'full', testsOnly: false },
    ],
    [
      'tests + package.json',
      { 'tests/foo.test.ts': '//\n', 'package.json': '{}\n' },
      { mode: 'full', testsOnly: false },
    ],
  ]
  // Independent repos so the cases run concurrently inside the Rung-1 budget.
  await Promise.all(
    cases.map(async ([name, files, want]) => {
      const { plan } = planFixture(t)
      const got = await plan(files)
      for (const [key, value] of Object.entries(want))
        assert.deepEqual(got[key], value, `${name}: ${key} (${String(got.reason)})`)
    }),
  )
})

test('tests/ui/** diffs still prebuild on a build/-less tree; a pure backend tests/** diff keeps the fast path', async t => {
  const prebuild = /== prebuild \(build\/ missing/
  const [ui, backend] = await Promise.all([
    planFixture(t).gate({ 'tests/ui/e2e-v9-realistic-blackbox.test.ts': 'export const ui = 1\n' }),
    planFixture(t).gate({ 'tests/foo.test.ts': 'export const changed = 1\n' }),
  ])
  // Both runs must reach the verdict line, so the negative check never passes on a truncated run.
  for (const out of [ui, backend]) assert.match(out, /\nworker-gate: (?:PASS|FAIL)\b/, out)
  assert.match(ui, /FAST_LANE=tests-only \(files=1, tests=1\)/, ui)
  assert.match(ui, prebuild, ui)
  assert.match(backend, /FAST_LANE=tests-only \(files=1, tests=1\)/, backend)
  assert.doesNotMatch(backend, prebuild, backend)
})
