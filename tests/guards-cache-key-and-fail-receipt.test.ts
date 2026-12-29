/**
 * Guards cache key churn and the failed sharded pre-enqueue phase receipt:
 *
 *  1. The guard analyser's code identity (`guardAnalyzerId`) covers the scan module and its guard-logic leaves only:
 *     an edit to an unrelated `scripts/lib/` module (the selector, the fast-test job sizing, a new sibling) keeps it;
 *     an edit to the scan module, a guard-logic leaf, or a module a leaf imports changes it.
 *  2. Adding an unrelated fast test rebuilds the stored guards scan from its per-test entries (`extended`, no
 *     full rescan, equal to a cold scan); removing one drops it; a changed real guard input still misses fail closed.
 *  3. The derivation cache keeps one file per analyser: writing a new analyser's file leaves the others readable, and
 *     only the least recently used beyond the newest three are pruned (a read refreshes recency).
 *  4. A failed sharded pre-enqueue check reports the fanout's measured plan / tsc / static (`fanoutPhases`), so
 *     `setup_other` is only the coordinator's own unmeasured setup.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { formatPhaseFields, withSetupMs } from '../scripts/lib/pre-enqueue-phase-ms.mts'
import { fanoutPhases } from '../scripts/lib/pre-enqueue-plan-overlap.mts'
import { treeGraphCache } from '../scripts/lib/test-impact-graph-cache.mts'
import {
  extendRepoGuardScan,
  repoGuardTests,
  type RepoGuardScan,
} from '../scripts/lib/test-impact-repo-guards.mts'
import { guardAnalyzerId } from '../scripts/lib/test-impact-repo-guards-analyzer.mts'
import {
  readRepoGuardCache,
  repoGuardCachePath,
  writeRepoGuardCache,
} from '../scripts/lib/test-impact-repo-guards-cache.mts'
import { extendsOnly, type CacheEntry } from '../scripts/lib/test-impact-repo-guards-scan.mts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GIT_ENV = Object.fromEntries(
  Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
)
type Cleanup = { after: (fn: () => void) => void }

function tempDir(t: Cleanup, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function write(root: string, rel: string, content: string): void {
  const abs = join(root, rel)
  mkdirSync(dirname(abs), { recursive: true })
  writeFileSync(abs, content)
}

function git(root: string, ...args: string[]): void {
  const r = spawnSync(
    'git',
    ['-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', ...args],
    { cwd: root, encoding: 'utf8', env: GIT_ENV },
  )
  assert.equal(r.status, 0, r.stderr)
}

function captureStderr<T>(fn: () => T): { value: T; stderr: string } {
  const lines: string[] = []
  const original = process.stderr.write.bind(process.stderr)
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(String(chunk))
    return true
  }) as typeof process.stderr.write
  try {
    return { value: fn(), stderr: lines.join('') }
  } finally {
    process.stderr.write = original
  }
}

describe('guard analyser identity', () => {
  test('an unrelated scripts/lib edit keeps the digest; a guard-logic edit changes it', t => {
    const root = tempDir(t, 'kovo-guard-analyzer-')
    cpSync(join(REPO_ROOT, 'scripts/lib'), join(root, 'scripts/lib'), { recursive: true })
    const id = (): string => {
      const r = guardAnalyzerId(root)
      assert.equal(r.kind, 'id', JSON.stringify(r))
      return r.kind === 'id' ? r.id : ''
    }
    const base = id()
    const touch = (rel: string) => appendFileSync(join(root, 'scripts/lib', rel), '\n// edit\n')
    // The selector, the fast-test job sizing, the gate runner: imported by the scan module, but never deciding it.
    // The import graph builder too: the scan calls only its re-exported `isCodeFile` leaf.
    for (const unrelated of [
      'test-impact.ts',
      'preflight-test-select.ts',
      'atomic-json.mts',
      'test-impact-graph.ts',
    ])
      touch(unrelated)
    write(root, 'scripts/lib/new-unrelated-helper.mts', 'export const x = 1\n')
    assert.equal(id(), base, 'unrelated scripts/lib edits never churn the guards key')
    for (const decides of [
      'test-impact-repo-guards.mts',
      'test-impact-guard-rules.mts',
      'test-impact-repo-guards-scan.mts',
      'ts-unwrap-expression.mts',
      'test-impact-code-file.mts',
    ]) {
      const before = id()
      touch(decides)
      assert.notEqual(id(), before, `${decides} decides a derivation: the key changes`)
    }
  })

  test('a missing guard-logic module is a bypass (fail closed), never a stale id', t => {
    const root = tempDir(t, 'kovo-guard-analyzer-missing-')
    cpSync(join(REPO_ROOT, 'scripts/lib'), join(root, 'scripts/lib'), { recursive: true })
    rmSync(join(root, 'scripts/lib/test-impact-guard-syntax.mts'))
    const r = guardAnalyzerId(root)
    assert.equal(r.kind, 'bypass')
  })
})

describe('per-analyser derivation cache files', () => {
  const entry = (reason: string): CacheEntry => ({ reasons: [reason], edges: [], deps: {} })
  const id = (n: number): string => n.toString(16).padStart(64, '0')

  test('a new analyser never evicts another; only the least recently used beyond three are pruned', t => {
    const env = { KOVO_CACHE_DIR: tempDir(t, 'kovo-guard-cache-') }
    const at = (n: number): string => repoGuardCachePath(id(n), env)
    writeRepoGuardCache(at(1), id(1), { 'tests/main.test.ts': entry('main') })
    writeRepoGuardCache(at(2), id(2), { 'tests/branch.test.ts': entry('branch') })
    assert.deepEqual(readRepoGuardCache(at(1), id(1)), { 'tests/main.test.ts': entry('main') })
    assert.deepEqual(readRepoGuardCache(at(2), id(2)), { 'tests/branch.test.ts': entry('branch') })
    writeRepoGuardCache(at(2), id(2), { 'tests/more.test.ts': entry('more') })
    assert.deepEqual(Object.keys(readRepoGuardCache(at(2), id(2))).sort(), [
      'tests/branch.test.ts',
      'tests/more.test.ts',
    ])
    // Recency: 1 oldest, then 2, then 3; reading 1 refreshes it, so writing 4 prunes 2.
    writeRepoGuardCache(at(3), id(3), {})
    const old = new Date(Date.now() - 60_000)
    utimesSync(at(1), old, old)
    utimesSync(at(2), new Date(Date.now() - 30_000), new Date(Date.now() - 30_000))
    readRepoGuardCache(at(1), id(1))
    writeRepoGuardCache(at(4), id(4), {})
    assert.equal(existsSync(at(2)), false, 'the least recently used analyser file is pruned')
    for (const n of [1, 3, 4]) assert.equal(existsSync(at(n)), true, `analyser ${n} kept`)
    assert.equal(readdirSync(join(env.KOVO_CACHE_DIR, 'test-impact-repo-guards')).length, 3)
    assert.deepEqual(readRepoGuardCache(at(2), id(2)), {}, 'a pruned analyser re-derives')
  })

  test('the read-only directory fills in entries the own file lacks; a write leaves it and never copies it', t => {
    const own = repoGuardCachePath(id(1), { KOVO_CACHE_DIR: tempDir(t, 'kovo-guard-cache-own-') })
    const hostDir = tempDir(t, 'kovo-guard-cache-host-')
    const host = repoGuardCachePath(id(1), { KOVO_CACHE_DIR: hostDir })
    const env = { KOVO_TEST_IMPACT_READ_CACHE_DIR: hostDir }
    writeRepoGuardCache(host, id(1), {
      'tests/a.test.ts': entry('host'),
      'tests/b.test.ts': entry('host'),
    })
    const old = new Date(Date.now() - 60_000)
    utimesSync(host, old, old)
    assert.equal(Object.keys(readRepoGuardCache(own, id(1), env)).length, 2)
    writeRepoGuardCache(own, id(1), { 'tests/a.test.ts': entry('own') })
    assert.deepEqual(readRepoGuardCache(own, id(1), {}), { 'tests/a.test.ts': entry('own') })
    assert.deepEqual(readRepoGuardCache(own, id(1), env), {
      'tests/a.test.ts': entry('own'),
      'tests/b.test.ts': entry('host'),
    })
    assert.equal(statSync(host).mtimeMs, old.getTime(), 'neither written nor touched')
  })

  test('a file holding another analyser fails closed', t => {
    const env = { KOVO_CACHE_DIR: tempDir(t, 'kovo-guard-cache-mismatch-') }
    writeRepoGuardCache(repoGuardCachePath(id(1), env), id(1), {})
    assert.throws(() => readRepoGuardCache(repoGuardCachePath(id(1), env), id(2)), /not 0+2/)
    assert.throws(() => repoGuardCachePath('../x', env), /not a sha256/)
  })
})

const T = (body: string): string =>
  `import { test } from 'node:test'\n${body}\ntest('x', () => {})\n`

function gitFixture(t: Cleanup): string {
  const root = tempDir(t, 'kovo-guards-universe-')
  write(root, '.gitignore', 'node_modules/\n')
  write(root, 'src/a.ts', 'export const a = 1\n')
  write(root, 'tests/a.test.ts', T("import { a } from '../src/a.ts'\nvoid a"))
  write(
    root,
    'tests/reads.test.ts',
    T("import { readFileSync } from 'node:fs'\nreadFileSync('src/a.ts', 'utf8')"),
  )
  write(root, 'tests/other.test.ts', T(''))
  git(root, 'init', '-q')
  git(root, 'add', '-A')
  git(root, 'commit', '-qm', 'fixture')
  return root
}

const shape = (s: RepoGuardScan) => ({
  tests: s.tests,
  edges: [...s.edges],
  unboundedReach: s.unboundedReach,
  inputs: s.inputs,
  entries: s.entries,
})

describe('guards universe changes', () => {
  test('extendsOnly: only universe / unversioned moves extend; any dependency change rescans', () => {
    assert.equal(extendsOnly(['universe']), true)
    assert.equal(extendsOnly(['universe', 'unversioned']), true)
    assert.equal(extendsOnly([]), false)
    assert.equal(extendsOnly(['universe', 'src:tests/a.test.ts']), false)
    assert.equal(extendsOnly(['kind:src/a.ts']), false)
  })

  test('adding an unrelated test extends the stored scan; a real input change misses fail closed', t => {
    const root = gitFixture(t)
    const store = tempDir(t, 'kovo-guards-universe-store-')
    const env = { ...GIT_ENV, KOVO_CACHE_DIR: store, KOVO_FAST_TEST_JOBS: '1' }
    let scans = 0
    const guards = () =>
      captureStderr(() =>
        treeGraphCache(env, root).guards(root, () => {
          scans++
          return repoGuardTests(root, env)
        }),
      )
    const commitAll = (msg: string) => {
      git(root, 'add', '-A')
      git(root, 'commit', '-qm', msg)
    }
    assert.match(guards().stderr, /slot=guards outcome=miss/)
    assert.equal(scans, 1)

    write(root, 'tests/added.test.ts', T("import { a } from '../src/a.ts'\nvoid a"))
    commitAll('add an unrelated suite')
    const grown = guards()
    assert.match(grown.stderr, /slot=guards outcome=extended .*changed=".*universe/)
    assert.equal(scans, 1, 'no full rescan')
    assert.equal(grown.value.cache.misses, 1, 'only the added test is derived')
    assert.deepEqual(shape(grown.value), shape(repoGuardTests(root, env)), 'equal to a cold scan')
    assert.match(guards().stderr, /slot=guards outcome=hit/, 'the extended scan is stored back')

    rmSync(join(root, 'tests/other.test.ts'))
    commitAll('drop a suite')
    const shrunk = guards()
    assert.match(shrunk.stderr, /slot=guards outcome=extended/)
    assert.equal(shrunk.value.entries['tests/other.test.ts'], undefined)
    assert.deepEqual(shape(shrunk.value), shape(repoGuardTests(root, env)))
    assert.equal(scans, 1)

    // A new suite AND an edit to a file a derivation read: the dependency change rescans (never extends).
    write(root, 'tests/second.test.ts', T(''))
    write(root, 'tests/reads.test.ts', T("import { readdirSync } from 'node:fs'\nreaddirSync('.')"))
    commitAll('new suite plus a real guard input change')
    const changed = guards()
    assert.match(changed.stderr, /slot=guards outcome=miss .*src:tests\/reads\.test\.ts/)
    assert.equal(scans, 2, 'a changed guard input recomputes')
    assert.deepEqual(changed.value.tests, repoGuardTests(root, env).tests)
  })

  test('extendRepoGuardScan reuses kept entries verbatim and derives only the added test', t => {
    const root = gitFixture(t)
    const store = tempDir(t, 'kovo-guards-extend-store-')
    const env = { ...GIT_ENV, KOVO_CACHE_DIR: store, KOVO_FAST_TEST_JOBS: '1' }
    const prior = repoGuardTests(root, env)
    write(root, 'tests/added.test.ts', T(''))
    // A sibling host cache that never saw the new test: only it can miss.
    const extended = extendRepoGuardScan(root, prior, { ...env, KOVO_CACHE_DIR: tempDir(t, 'x-') })
    assert.equal(extended.cache.misses, 1)
    assert.equal(extended.cache.hits, prior.inputs.universe.length)
    assert.equal(extended.entries['tests/reads.test.ts'], prior.entries['tests/reads.test.ts'])
    assert.deepEqual(extended.tests, prior.tests)
  })
})

describe('failed sharded pre-enqueue phase receipt', () => {
  test('a failed fanout keeps its measured plan / tsc / static; setup_other is the coordinator setup alone', () => {
    const checks = { plan: 0, setup: 0, tsc: 20_000, static: 15_000, tests: 0 }
    const phases = fanoutPhases(checks, 30_000, 50_000)
    assert.deepEqual(phases, { plan: 10_000, setup: 0, tsc: 20_000, static: 15_000, tests: 20_000 })
    const settled = withSetupMs(phases, 52_000, { merge: 500, guards: 300 })
    assert.equal(settled.setupSplit.other, 1_200)
    const line = formatPhaseFields(settled)
    for (const field of ['plan_ms=10000', 'tsc_ms=20000', 'static_ms=15000', 'setup_other_ms=1200'])
      assert.ok(line.includes(` ${field}`), line)
    // The pre-fix receipt (the failing test-only shard's own: plan = tsc = static = 0) dumped it all into setup.
    const shardOwn = { plan: 0, setup: 0, tsc: 0, static: 0, tests: 8_000 }
    assert.equal(
      withSetupMs(shardOwn, 52_000, { merge: 500, guards: 300 }).setupSplit.other,
      43_200,
    )
  })

  test('a test shard failing before shard 1 checks settle charges the plan whole and the rest to tests', () => {
    const phases = fanoutPhases(null, 14_000, 40_000)
    assert.deepEqual(phases, { plan: 14_000, setup: 0, tsc: 0, static: 0, tests: 26_000 })
    assert.equal(withSetupMs(phases, 41_000, { merge: 600 }).setupSplit.other, 400)
  })

  test('checks that hide the whole plan charge no exposed plan wall', () => {
    const checks = { plan: 0, setup: 0, tsc: 9_000, static: 12_000, tests: 0 }
    assert.deepEqual(fanoutPhases(checks, 5_000, 30_000), {
      ...checks,
      plan: 0,
      tests: 18_000,
    })
  })
})
