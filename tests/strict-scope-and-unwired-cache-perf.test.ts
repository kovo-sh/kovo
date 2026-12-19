/**
 * CPU contracts of the static gate lanes:
 *   - `scripts/check-strict-scope.ts` runs both ratchet lanes (tsconfig.strict.json + tsconfig.scripts.json) on the
 *     native TypeScript 7 compiler (one full, non-incremental check per lane, no build info, no in-process TS program),
 *     counting per-file errors exactly (multi-line + global diagnostics) and failing closed on leaks / config errors;
 *   - `scripts/lib/gate-strict-scope.sh` seeds and republishes both lanes' build info + the closure record;
 *   - `scripts/lib/unwired-parse-cache.ts` accounts its disk ceiling with O(1) tracked counters (no directory walk),
 *     removing stale cache versions before the running one.
 */
import assert from 'node:assert/strict'
import { type SpawnSyncReturns, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  truncateSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  buildStrictScopeBaseline,
  DEFAULT_LANES,
  GLOBAL_DIAGNOSTIC_KEY,
  runStrictScope,
  type StrictScopeReport,
} from '../scripts/check-strict-scope.ts'
import { type OriginPaths, publishRaw } from '../scripts/lib/tsc-seed.mts'
import {
  createUnwiredParser,
  UNWIRED_PARSE_CACHE_MAX_BYTES,
} from '../scripts/lib/unwired-parse-cache.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'check-strict-scope.ts')
const GATE_STRICT_SCOPE = join(REPO_ROOT, 'scripts', 'lib', 'gate-strict-scope.sh')
const CHILD_TIMEOUT_MS = 30_000
/** Native tsc over a few-file fixture lane: TS 6 (in-process program) took seconds, native takes ~0.1s. */
const FIXTURE_LANE_BUDGET_MS = 2_000
/** Both repo lanes (~830 program files): ~0.7s native vs ~26s on TS 6; headroom for a loaded gate runner. */
const REPO_LANES_BUDGET_MS = 5_000
/** Seed fixtures only need a version tsc-seed.mts sees on both sides; any string works. */
const SEED_TS_VERSION = '7.1.1-rc'

const roots: string[] = []
after(() => {
  for (const dir of roots) rmSync(dir, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  roots.push(dir)
  return dir
}

function write(root: string, rel: string, text: string): void {
  const path = join(root, rel)
  mkdirSync(dirname(path), { recursive: true })
  writeFileSync(path, text)
}

const COMPILER_OPTIONS = {
  target: 'ES2022',
  module: 'ESNext',
  moduleResolution: 'bundler',
  lib: ['ES2022'],
  types: [],
  strict: true,
  incremental: true,
  noEmit: true,
}

/** A repo with both default lanes: the strict lane roots at src/main/** (reaching src/lib/**); the scripts lane a `.mjs`. */
function writeLaneRepo(root: string): void {
  write(
    root,
    'tsconfig.strict.json',
    JSON.stringify({
      compilerOptions: {
        ...COMPILER_OPTIONS,
        noUncheckedIndexedAccess: true,
        exactOptionalPropertyTypes: true,
        tsBuildInfoFile: '.kovo/tsc-strict.tsbuildinfo',
      },
      include: ['src/main/**/*.ts'],
    }),
  )
  write(
    root,
    'tsconfig.scripts.json',
    JSON.stringify({
      compilerOptions: {
        ...COMPILER_OPTIONS,
        allowJs: true,
        checkJs: true,
        tsBuildInfoFile: '.kovo/tsc-scripts.tsbuildinfo',
      },
      include: ['scripts/*.mjs'],
    }),
  )
  write(root, 'package.json', '{"type":"module"}\n')
  write(
    root,
    'src/main/a.ts',
    "import { dep } from '../lib/dep'\nimport { b } from '../lib/b'\nexport const a: number = dep + b\n",
  )
  write(root, 'src/lib/dep/index.ts', 'export const dep: number = 1\n')
  write(root, 'src/lib/b.ts', 'export const b: number = 2\n')
  write(root, 'scripts/tool.mjs', 'export const tool = 1\n')
  const empty = `${JSON.stringify(buildStrictScopeBaseline({}))}\n`
  for (const lane of DEFAULT_LANES) write(root, lane.baselinePath, empty)
}

const STRICT_LANE = DEFAULT_LANES[0]!

function cli(args: readonly string[]): SpawnSyncReturns<string> {
  return spawnSync(process.execPath, [STRICT_SCOPE, ...args], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    timeout: CHILD_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  })
}

describe('check-strict-scope: native TypeScript 7 lanes', () => {
  test('flagless CLI checks both lanes in one real process, writing no build info (perf budget recorded)', () => {
    const root = tempDir('kovo-strict-native-')
    writeLaneRepo(root)
    const res = cli(['--json', '--root', root])
    assert.equal(res.status, 0, res.stderr)
    const reports = JSON.parse(res.stdout) as StrictScopeReport[]
    assert.deepEqual(
      reports.map(r => [r.config, r.ok, r.roots, r.files]),
      [
        ['tsconfig.strict.json', true, 1, 3],
        ['tsconfig.scripts.json', true, 1, 1],
      ],
    )
    for (const r of reports) {
      assert.match(r.tsc, /^7\./, 'counts come from the native TypeScript 7 compiler')
      checkPerfBudget({
        file: import.meta.filename,
        name: `fixture-lane:${r.config}`,
        ms: r.elapsedMs,
        budgetMs: FIXTURE_LANE_BUDGET_MS,
      })
    }
    assert.equal(
      existsSync(join(root, '.kovo')),
      false,
      'a non-incremental check writes no build info',
    )
  })

  test('multi-line, global, and file diagnostics are counted per file exactly', () => {
    const root = tempDir('kovo-strict-counts-')
    writeLaneRepo(root)
    // exactOptionalPropertyTypes errors print indented continuation lines; each header counts once.
    write(
      root,
      'src/main/opt.ts',
      [
        'interface O { a?: string; b?: number }',
        'declare const s: string | undefined',
        'declare const n: number | undefined',
        'export const o1: O = { a: s }',
        'export const o2: O = { a: s, b: n }',
        'const xs: number[] = []',
        'export const x: number = xs[0]',
        '',
      ].join('\n'),
    )
    const report = runStrictScope({ rootDir: root, ...STRICT_LANE })
    assert.equal(report.ok, false)
    assert.deepEqual(report.counts, { 'src/main/opt.ts': 3 })
    assert.deepEqual(report.regressions, [{ file: 'src/main/opt.ts', baseline: 0, current: 3 }])
    assert.equal(report.rootsDiags, 3)

    write(
      root,
      STRICT_LANE.baselinePath,
      `${JSON.stringify(buildStrictScopeBaseline(report.counts))}\n`,
    )
    assert.equal(runStrictScope({ rootDir: root, ...STRICT_LANE }).ok, true, 'at baseline passes')

    write(
      root,
      'tsconfig.nolib.json',
      JSON.stringify({
        compilerOptions: { noLib: true, types: [], noEmit: true },
        include: ['src/lib/b.ts'],
      }),
    )
    const global = runStrictScope({
      rootDir: root,
      configPath: 'tsconfig.nolib.json',
      baselinePath: STRICT_LANE.baselinePath,
    })
    assert.equal(global.ok, false)
    assert.ok((global.counts[GLOBAL_DIAGNOSTIC_KEY] ?? 0) > 0, JSON.stringify(global.counts))
  })

  test('a host import of worker/analyzers leaks into the program and fails', () => {
    const root = tempDir('kovo-strict-leak-')
    writeLaneRepo(root)
    write(root, 'worker/analyzers.ts', 'export const analyzer: number = 1\n')
    write(root, 'src/main/leak.ts', "export { analyzer } from '../../worker/analyzers'\n")
    const res = cli([
      '--root',
      root,
      '--config',
      STRICT_LANE.configPath,
      '--baseline',
      STRICT_LANE.baselinePath,
    ])
    assert.equal(res.status, 1, res.stderr)
    assert.match(res.stdout, /FAIL \[leak\] worker\/analyzers\.ts/)
  })

  test('a config matching zero root files fails closed', () => {
    const root = tempDir('kovo-strict-noroots-')
    writeLaneRepo(root)
    write(root, 'tsconfig.empty.json', JSON.stringify({ include: ['nope/**/*.ts'] }))
    const res = cli(['--root', root, '--config', 'tsconfig.empty.json'])
    assert.equal(res.status, 1)
    assert.match(res.stderr, /FAIL \[config\] check-strict-scope: cannot parse .*TS18003/)
  })

  test('the repo lanes pass on native tsc (speed budget recorded)', () => {
    const started = Date.now()
    const res = cli(['--json'])
    const wallMs = Date.now() - started
    assert.equal(res.status, 0, res.stderr || res.stdout.slice(0, 2000))
    const reports = JSON.parse(res.stdout) as StrictScopeReport[]
    assert.deepEqual(
      reports.map(r => [r.config, r.ok, r.leakedFiles.length]),
      DEFAULT_LANES.map(l => [l.configPath, true, 0]),
    )
    checkPerfBudget({
      file: import.meta.filename,
      name: 'repo-lanes',
      ms: wallMs,
      budgetMs: REPO_LANES_BUDGET_MS,
    })
  })
})

describe('gate-strict-scope.sh seeds and republishes both lanes', () => {
  test('both host seeds + the closure record install, then republish on PASS', () => {
    const dir = tempDir('kovo-gate-strict-seed-')
    const repo = join(dir, 'repo')
    write(
      repo,
      'node_modules/typescript/package.json',
      JSON.stringify({ version: SEED_TS_VERSION }),
    )
    const origin: OriginPaths = {
      dir: '/origin/wt/.kovo',
      rootReal: '/origin/wt',
      nmReal: '/origin/wt/node_modules',
      wnmReal: null,
    }
    const strictCache = join(dir, 'cache', 'strict.tsbuildinfo')
    const scriptsCache = join(dir, 'cache', 'strict-scripts.tsbuildinfo')
    for (const [file, marker] of [
      [strictCache, 'strict'],
      [scriptsCache, 'scripts'],
    ] as const) {
      const seed = JSON.stringify({ version: SEED_TS_VERSION, fileNames: ['../source.ts'], marker })
      assert.ok(publishRaw(seed, file, origin, null).ok)
    }
    writeFileSync(`${strictCache}.closure.json`, '{"record":"from-cache"}\n')
    const bash = (fn: string) =>
      spawnSync(
        'bash',
        [
          '-c',
          `tsc_buildinfo_valid() { [[ -s "$1" ]]; }; source "$1" && ${fn}`,
          'gate',
          GATE_STRICT_SCOPE,
        ],
        {
          cwd: repo,
          encoding: 'utf8',
          timeout: CHILD_TIMEOUT_MS,
          killSignal: 'SIGKILL',
          env: {
            ...process.env,
            ROOT: repo,
            KOVO_STRICT_CACHE_FILE: strictCache,
            KOVO_STRICT_SCRIPTS_CACHE_FILE: scriptsCache,
          },
        },
      )
    const seeded = bash('strict_scope_seed')
    assert.equal(seeded.status, 0, seeded.stderr)
    assert.match(seeded.stdout, /seeded from strict\.tsbuildinfo/)
    assert.match(seeded.stdout, /seeded from strict-scripts\.tsbuildinfo/)
    const local = (name: string) => join(repo, '.kovo', name)
    assert.equal(JSON.parse(readFileSync(local('tsc-strict.tsbuildinfo'), 'utf8')).marker, 'strict')
    assert.equal(
      JSON.parse(readFileSync(local('tsc-scripts.tsbuildinfo'), 'utf8')).marker,
      'scripts',
    )
    assert.equal(
      readFileSync(local('tsc-strict.tsbuildinfo.closure.json'), 'utf8'),
      '{"record":"from-cache"}\n',
    )

    writeFileSync(local('tsc-strict.tsbuildinfo.closure.json'), '{"record":"from-pass"}\n')
    const promoted = bash('strict_scope_promote')
    assert.equal(promoted.status, 0, promoted.stderr)
    assert.equal(readFileSync(`${strictCache}.closure.json`, 'utf8'), '{"record":"from-pass"}\n')
    assert.equal(
      existsSync(`${scriptsCache}.closure.json`),
      false,
      'a lane without a record publishes none',
    )
    for (const cache of [strictCache, scriptsCache]) assert.ok(existsSync(`${cache}.origin.json`))
  })
})

describe('unwired parse cache: O(1) tracked disk ceiling', () => {
  const root = tempDir('kovo-unwired-ceiling-root-')
  const cacheRoot = join(tempDir('kovo-unwired-ceiling-cache-'), 'check-unwired-parse')
  let n = 0
  /** One parser run that misses (fresh content) and writes exactly one entry. */
  const runOnce = () => {
    n += 1
    write(root, 'src/x.ts', `export const x${n} = ${n}\n`)
    const parser = createUnwiredParser(root, cacheRoot)
    parser.parse('src/x.ts', false, false)
    return parser.finish()
  }
  const versionDirs = () => readdirSync(cacheRoot).filter(d => !d.startsWith('stale-'))
  const counter = (dir: string) => Number(readFileSync(join(dir, '.tracked-bytes'), 'utf8'))
  const entryBytes = (dir: string): number =>
    readdirSync(dir, { withFileTypes: true, recursive: true })
      .filter(e => e.isFile() && e.name.endsWith('.json'))
      .reduce((sum, e) => sum + statSync(join(e.parentPath, e.name)).size, 0)

  test('the counter tracks exactly the written entry bytes, never a directory walk', () => {
    const first = runOnce()
    assert.equal(first.writes, 1)
    const [version] = versionDirs()
    assert.ok(version)
    const current = join(cacheRoot, version)
    assert.equal(counter(current), entryBytes(current))
    // An untracked 600 MiB sparse file is invisible to O(1) accounting (a walk would reset the whole cache).
    mkdirSync(join(current, 'zz'), { recursive: true })
    writeFileSync(join(current, 'zz', 'planted.bin'), '')
    truncateSync(join(current, 'zz', 'planted.bin'), 600 * 1024 * 1024)
    const second = runOnce()
    assert.equal(second.resetAtBytes, null)
    assert.equal(second.staleVersionsRemoved, 0)
    assert.equal(counter(current), entryBytes(current))
    rmSync(join(current, 'zz'), { recursive: true, force: true })
  })

  test('over the ceiling, stale versions go first (legacy ones measured once), then the running version', () => {
    const [version] = versionDirs()
    const current = join(cacheRoot, version!)
    write(cacheRoot, 'stale-legacy/ab/old.json', 'x'.repeat(10))
    runOnce()
    assert.equal(
      counter(join(cacheRoot, 'stale-legacy')),
      10,
      'a counterless version is measured once',
    )
    write(cacheRoot, 'stale-big/.tracked-bytes', `${UNWIRED_PARSE_CACHE_MAX_BYTES}\n`)
    const pruned = runOnce()
    assert.equal(pruned.staleVersionsRemoved, 2)
    assert.equal(pruned.resetAtBytes, null)
    assert.deepEqual(readdirSync(cacheRoot), [version])
    writeFileSync(join(current, '.tracked-bytes'), `${UNWIRED_PARSE_CACHE_MAX_BYTES}\n`)
    const reset = runOnce()
    assert.ok(reset.resetAtBytes !== null && reset.resetAtBytes > UNWIRED_PARSE_CACHE_MAX_BYTES)
    assert.equal(existsSync(current), false, 'the running version alone over the ceiling is reset')
  })
})
