/**
 * Rung-1 (<3s) real-process guards for `scripts/worker-gate.sh` seed rebasing and the tests/**-only fast lane:
 *   - the strict-scope seeder (`scripts/lib/gate-strict-scope.sh`) installs seeds through
 *     `scripts/lib/tsc-seed.mts`, re-anchoring entries exactly via the `.origin.json` sidecar (shared node_modules,
 *     in-tree worker/node_modules, sources) onto this worktree's realpaths;
 *   - the installer fails closed (missing / stale origin, TS version mismatch, missing local dependency tree) and a
 *     real `publish` -> `install` round trip between checkouts at different depths is exact;
 *   - `--print-plan` classifies a diff confined to tests/** as `testsOnly` (strict-scope skipped unless a changed
 *     file falls under a tsconfig.strict.json include) and any src/, scripts/, worker/, or package.json edit as not;
 *   - on a build/-less tree a tests/ui/** diff still runs the vite prebuild while a pure backend tests/** diff does not.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import {
  copyFileSync,
  existsSync,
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
import { type OriginPaths, publishRaw } from '../scripts/lib/tsc-seed.mts'
import { shipGateSelector } from './helpers/gate-tsc-fixture.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TSC_SEED = join(ROOT, 'scripts/lib/tsc-seed.mts')
/** Where the seed was published: a worktree whose node_modules resolved into a sibling shared checkout. */
const ORIGIN: OriginPaths = {
  dir: '/origin/wt/.kovo',
  rootReal: '/origin/wt',
  nmReal: '/origin/shared/nm',
  wnmReal: '/origin/wt/worker/node_modules',
}
const SEED_ENTRIES = [
  '../../shared/nm/typescript/lib/lib.es2024.d.ts',
  '../../shared/nm/@types/node/index.d.ts',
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

/**
 * Run a real child bound to its test's lifetime: `t.signal` (the runner's per-case `--test-timeout`, or cancellation)
 * kills it. No private wall-clock deadline: these runs are deterministic, and a fixed kill timer turned host CPU
 * contention into a SIGTERM'd gate (exit 143) mid-preflight.
 */
function exec(t: TestContext, cmd: string, args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  const child = spawn(cmd, args, { cwd, env, signal: t.signal })
  let output = ''
  let stdout = ''
  child.stdout.on('data', c => ((output += c), (stdout += c)))
  child.stderr.on('data', c => (output += c))
  return new Promise<{ status: number | null; output: string; stdout: string }>(
    (resolveRun, reject) => {
      child.on('error', reject)
      child.on('close', status => resolveRun({ status, output, stdout }))
    },
  )
}

/** A worktree whose node_modules / worker/node_modules are symlinks into a sibling shared checkout. */
function sharedNodeModules(dir: string, tsVersion = '5.9.3') {
  const repo = join(dir, 'repo')
  const nm = join(dir, 'shared', 'node_modules')
  const wnm = join(dir, 'shared', 'worker-nm')
  mkdirSync(join(nm, '.bin'), { recursive: true })
  write(join(nm, 'typescript', 'package.json'), JSON.stringify({ version: tsVersion }))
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
  return { repo, nm, wnm, expected }
}

const seedJson = (marker: string) =>
  JSON.stringify({ version: '5.9.3', fileNames: SEED_ENTRIES, marker })
/** Publish a seed (+ `.origin.json`) exactly as a green gate on ORIGIN would. */
function publishSeed(file: string, marker: string, origin: OriginPaths = ORIGIN) {
  const r = publishRaw(seedJson(marker), file, origin, null)
  assert.ok(r.ok, JSON.stringify(r))
}
const install = (t: TestContext, repo: string, ...seeds: string[]) =>
  exec(
    t,
    'node',
    [TSC_SEED, 'install', '--root', repo, '--local', join(repo, '.kovo/x.tsbuildinfo'), ...seeds],
    repo,
    process.env,
  )

test('strict-scope seed re-anchors shared node_modules, in-tree worker deps and sources via .origin.json', async t => {
  const dir = scratch(t, 'gate-rebase-strict-')
  const { repo, expected } = sharedNodeModules(dir)
  const seed = join(dir, 'strict.tsbuildinfo')
  publishSeed(seed, 'strict-seed')
  const script = 'tsc_buildinfo_valid() { return 1; }; source "$1" && strict_scope_seed'
  const res = await exec(
    t,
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

test('tsc-seed install fails closed: missing / stale origin, TS version mismatch, missing local worker deps', async t => {
  const dir = scratch(t, 'tsc-seed-reject-')
  const { repo, wnm } = sharedNodeModules(dir)
  const seed = (name: string) => join(dir, name)
  writeFileSync(seed('bare.tsbuildinfo'), seedJson('bare'))
  publishSeed(seed('stale.tsbuildinfo'), 'stale')
  writeFileSync(seed('stale.tsbuildinfo'), seedJson('tampered'))
  const other = JSON.stringify({ version: '5.8.0', fileNames: SEED_ENTRIES })
  assert.ok(publishRaw(other, seed('old-ts.tsbuildinfo'), ORIGIN, null).ok)
  const res = await install(
    t,
    repo,
    seed('bare.tsbuildinfo'),
    seed('stale.tsbuildinfo'),
    seed('old-ts.tsbuildinfo'),
  )
  assert.equal(res.status, 1, res.output)
  assert.match(res.output, /^rejected$/m)
  for (const why of [
    /bare\.tsbuildinfo: missing_origin/,
    /stale\.tsbuildinfo: origin_stale/,
    /old-ts\.tsbuildinfo: ts_version_mismatch:5\.8\.0!=5\.9\.3/,
  ])
    assert.match(res.output, why)
  rmSync(join(repo, 'worker', 'node_modules'))
  rmSync(wnm, { recursive: true })
  publishSeed(seed('good.tsbuildinfo'), 'good')
  const noWorker = await install(t, repo, seed('good.tsbuildinfo'))
  assert.equal(noWorker.status, 1, noWorker.output)
  assert.match(noWorker.output, /local_worker_node_modules_missing/)
  assert.equal(
    existsSync(join(repo, '.kovo/x.tsbuildinfo')),
    false,
    'a rejected seed never installs',
  )
})

test('tsc-seed publish -> install round trip between checkouts at different depths is exact', async t => {
  const dir = scratch(t, 'tsc-seed-trip-')
  const a = sharedNodeModules(join(dir, 'a'))
  const b = sharedNodeModules(join(dir, 'deep', 'er', 'b'))
  const built = [
    relative(join(a.repo, '.kovo'), join(a.nm, 'typescript/lib/lib.es2024.d.ts')),
    relative(join(a.repo, '.kovo'), join(a.wnm, 'zod/index.d.ts')),
    '../src/a.ts',
  ]
  write(
    join(a.repo, '.kovo/tsc.tsbuildinfo'),
    JSON.stringify({ version: '5.9.3', fileNames: built, options: {} }),
  )
  const seed = join(dir, 'cache', 'main.tsbuildinfo')
  const sha = 'a'.repeat(40)
  const pub = await exec(
    t,
    'node',
    [
      TSC_SEED,
      'publish',
      '--root',
      a.repo,
      '--from',
      join(a.repo, '.kovo/tsc.tsbuildinfo'),
      '--to',
      seed,
      '--sha',
      sha,
    ],
    dir,
    process.env,
  )
  assert.equal(pub.status, 0, pub.output)
  assert.equal(readFileSync(`${seed}.sha`, 'utf8'), `${sha}\n`)
  const origin = JSON.parse(readFileSync(`${seed}.origin.json`, 'utf8'))
  assert.equal(origin.nmReal, a.nm)
  const res = await exec(
    t,
    'node',
    [TSC_SEED, 'install', '--root', b.repo, '--local', join(b.repo, '.kovo/tsc.tsbuildinfo'), seed],
    dir,
    process.env,
  )
  assert.equal(res.status, 0, res.output)
  assert.equal(res.output.trim(), `installed=${seed}`)
  const local = JSON.parse(readFileSync(join(b.repo, '.kovo/tsc.tsbuildinfo'), 'utf8'))
  const bLocal = join(b.repo, '.kovo')
  assert.deepEqual(local.fileNames, [
    relative(bLocal, join(b.nm, 'typescript/lib/lib.es2024.d.ts')),
    relative(bLocal, join(b.wnm, 'zod/index.d.ts')),
    '../src/a.ts',
  ])
  assert.deepEqual(local.options, {}, 'non-fileNames payload preserved')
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
  shipGateSelector(repo)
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
  const plan = async (files: Record<string, string>, flags: readonly string[] = []) => {
    for (const [path, content] of Object.entries(files)) put(path, content)
    const res = await exec(
      t,
      'bash',
      ['scripts/worker-gate.sh', '--print-plan', ...flags],
      repo,
      env,
    )
    assert.equal(res.status, 0, res.output)
    return JSON.parse(res.stdout) as Record<string, unknown>
  }
  // Real (non-plan) gate run on a build/-less tree: PATH shims stub node check-* scripts and npm, and
  // node_modules/.bin stubs vite + tsc, so only the prebuild decision is observable (static checks may fail).
  const gate = async (files: Record<string, string>, flags: readonly string[] = []) => {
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
    const res = await exec(t, 'bash', ['scripts/worker-gate.sh', ...flags], repo, {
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

// Worker `--preflight` keeps the scripts-only lane; every other gate plans a scripts/tests/code diff through the graph
// lane (gate-lane-plan.mts), with the same tests-only / strict-scope flags. A package.json edit is FULL in both.
test('pure tests/** diffs classify as tests-only; any src/, scripts/, worker/ or package.json edit does not', async t => {
  const fooOnly = ['tests/foo.test.ts']
  const cases: [
    string,
    Record<string, string>,
    Record<string, unknown>,
    Record<string, unknown>,
  ][] = [
    [
      'tests/foo.test.ts only',
      { 'tests/foo.test.ts': 'export const changed = 1\n' },
      {
        mode: 'scripts-only',
        testsOnly: true,
        runStrictScope: false,
        fastTestMode: 'scoped',
        scopedTestFiles: fooOnly,
      },
      {
        mode: 'graph',
        testsOnly: true,
        runStrictScope: false,
        fastTestMode: 'scoped',
        scopedTestFiles: fooOnly,
      },
    ],
    [
      'nested tests plus a strict-scope type contract',
      {
        'tests/nested/a.test.ts': 'export {}\n',
        'tests/type-contracts/x.typecheck.ts': 'export {}\n',
      },
      { mode: 'scripts-only', testsOnly: true, runStrictScope: true },
      // A changed suite outside the fast universe still runs (`--file`); the type contract is strict-scope's.
      {
        mode: 'graph',
        testsOnly: true,
        runStrictScope: true,
        fastTestMode: 'scoped',
        scopedTestFiles: ['tests/nested/a.test.ts'],
      },
    ],
    [
      'tests + scripts/',
      { 'tests/foo.test.ts': '//\n', 'scripts/foo.mts': 'export {}\n' },
      { testsOnly: false, runStrictScope: true },
      { mode: 'graph', testsOnly: false, runStrictScope: true, scopedTestFiles: fooOnly },
    ],
    [
      'tests + src/',
      { 'tests/foo.test.ts': '//\n', 'src/a.ts': 'export {}\n' },
      { mode: 'full', testsOnly: false },
      { mode: 'graph', testsOnly: false, runStrictScope: true, scopedTestFiles: fooOnly },
    ],
    [
      'tests + worker/',
      { 'tests/foo.test.ts': '//\n', 'worker/a.ts': 'export {}\n' },
      { mode: 'full', testsOnly: false },
      { mode: 'graph', testsOnly: false, runStrictScope: true, scopedTestFiles: fooOnly },
    ],
    [
      'tests + package.json',
      { 'tests/foo.test.ts': '//\n', 'package.json': '{}\n' },
      { mode: 'full', testsOnly: false },
      { mode: 'full', testsOnly: false },
    ],
  ]
  // Independent repos so the cases run concurrently inside the Rung-1 budget.
  await Promise.all(
    cases.map(async ([name, files, preflight, graph]) => {
      const { plan } = planFixture(t)
      for (const [lane, flags, want] of [
        ['preflight', ['--preflight'], preflight],
        ['graph', [], graph],
      ] as const) {
        const got = await plan(files, flags)
        for (const [key, value] of Object.entries(want))
          assert.deepEqual(got[key], value, `${name} (${lane}): ${key} (${String(got.reason)})`)
      }
    }),
  )
})

test('tests/ui/** diffs still prebuild on a build/-less tree; a pure backend tests/** diff keeps the fast path', async t => {
  const prebuild = /== prebuild \(build\/ missing/
  const ui = { 'tests/ui/e2e-v9-realistic-blackbox.test.ts': 'export const ui = 1\n' }
  const backend = { 'tests/foo.test.ts': 'export const changed = 1\n' }
  // The graph lane of every non-preflight gate, and the worker --preflight scripts-only lane.
  const [uiGraph, backendGraph, uiPreflight, backendPreflight] = await Promise.all([
    planFixture(t).gate(ui),
    planFixture(t).gate(backend),
    planFixture(t).gate(ui, ['--preflight']),
    planFixture(t).gate(backend, ['--preflight']),
  ])
  // Every run must reach the verdict line, so the negative checks never pass on a truncated run.
  for (const out of [uiGraph, backendGraph])
    assert.match(out, /\nworker-gate: (?:PASS|FAIL)\b/, out)
  for (const out of [uiPreflight, backendPreflight])
    assert.match(out, /\nworker-gate: PREFLIGHT (?:PASS|FAIL)\b/, out)
  // The changed Playwright suite is outside the backend fast universe yet still runs, so the gate prebuilds for it.
  assert.match(
    uiGraph,
    /FAST_LANE=graph \(files=1, tests=1\/1; .*changed suites not graph-selected: tests\/ui\/e2e-v9-/,
    uiGraph,
  )
  assert.match(uiGraph, prebuild, uiGraph)
  assert.match(
    backendGraph,
    /FAST_LANE=graph \(files=1, tests=1\/1; gate graph-scoped: /,
    backendGraph,
  )
  assert.doesNotMatch(backendGraph, prebuild, backendGraph)
  // --preflight never builds (it defers build consumers); it keeps the tests-only label.
  for (const out of [uiPreflight, backendPreflight]) {
    assert.match(out, /FAST_LANE=tests-only \(files=1, tests=/, out)
    assert.doesNotMatch(out, prebuild, out)
  }
})
