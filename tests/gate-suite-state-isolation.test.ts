/**
 * GATE-HOST-ISOLATION: gate suites never see the host's live merge/review state.
 *
 * Resolver precedence (scripts/lib/kovo-state-dir.mts) plus a real-process guard: the actual
 * `scripts/run-fast-tests.sh` runs a tiny fixture suite while the runner's env points every state env at a seeded
 * "host" state dir (open P0 in the post-merge ledger, main-red.lock). The fixture fails if any state location
 * resolves into that host dir or if the ledger it resolves holds a record. HOME is a fixture home, never the real one.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  KOVO_STATE_LOCATIONS,
  resolveKovoStateDir,
  resolveKovoStatePath,
  suiteStateEnv,
  type KovoStateLocation,
} from '../scripts/lib/kovo-state-dir.mts'
import { resolveStateDir } from '../scripts/lib/post-merge-review-ledger.mts'
import { seedThisHostTrainRecord } from './helpers/merge-train-host-record.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const LOCATIONS = Object.keys(KOVO_STATE_LOCATIONS) as KovoStateLocation[]
const STATE_ENVS = ['KOVO_STATE_DIR', ...LOCATIONS.map(l => KOVO_STATE_LOCATIONS[l].env)]

function tempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('kovo-state-dir resolver', () => {
  test('every location: override env > KOVO_STATE_DIR (when it follows the root) > $HOME/.config/kovo', () => {
    const home = '/fixture-home'
    for (const loc of LOCATIONS) {
      const spec = KOVO_STATE_LOCATIONS[loc]
      const rootFallback = spec.followsStateRoot ? '/root-state' : join(home, '.config', 'kovo')
      assert.equal(
        resolveKovoStatePath(loc, { HOME: home }),
        join(home, '.config', 'kovo', spec.rel),
        loc,
      )
      assert.equal(
        resolveKovoStatePath(loc, { HOME: home, KOVO_STATE_DIR: '/root-state' }),
        join(rootFallback, spec.rel),
        loc,
      )
      assert.equal(
        resolveKovoStatePath(loc, {
          HOME: home,
          KOVO_STATE_DIR: '/root-state',
          [spec.env]: '/pinned',
        }),
        '/pinned',
        loc,
      )
      assert.equal(
        resolveKovoStatePath(loc, { HOME: home, KOVO_STATE_DIR: '/root-state', [spec.env]: '  ' }),
        join(rootFallback, spec.rel),
        `${loc}: blank override falls through`,
      )
    }
    assert.equal(resolveKovoStateDir({ HOME: home }), join(home, '.config', 'kovo'))
  })

  test('gate state never follows KOVO_STATE_DIR (ledger/lock writers use KOVO_GATE_STATE_DIR || ~/.config/kovo)', () => {
    assert.equal(KOVO_STATE_LOCATIONS.gate.followsStateRoot, false)
    assert.equal(
      resolveStateDir({ HOME: '/h', KOVO_STATE_DIR: '/sandbox' }),
      join('/h', '.config', 'kovo'),
    )
    assert.equal(
      resolveStateDir({ HOME: '/h', KOVO_STATE_DIR: '/sandbox', KOVO_GATE_STATE_DIR: '/g' }),
      '/g',
    )
    assert.equal(resolveStateDir({ HOME: '/h' }), join('/h', '.config', 'kovo'))
  })

  test('check-post-merge-review --fail-on-open reads the ledger merge-batch writes when only KOVO_STATE_DIR is set (real process)', t => {
    const home = tempDir(t, 'kss-backstop-')
    const host = seedHostState(home)
    const elsewhere = join(home, 'other-state')
    mkdirSync(elsewhere)
    const run = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'check-post-merge-review.mts'), '--fail-on-open', '--json'],
      {
        cwd: home,
        encoding: 'utf8',
        env: { PATH: process.env.PATH, HOME: home, KOVO_STATE_DIR: elsewhere },
        timeout: 4000,
      },
    )
    assert.equal(
      run.status,
      1,
      `backstop must see the open P0 in ${host}:\n${run.stdout}\n${run.stderr}`,
    )
    assert.equal(JSON.parse(run.stdout).openP0Count, 1)
  })

  test('suiteStateEnv pins the root and every override env inside the sandbox dir', () => {
    const env = suiteStateEnv('/sbx')
    assert.deepEqual(Object.keys(env).sort(), [...STATE_ENVS].sort())
    for (const loc of LOCATIONS) {
      const p = resolveKovoStatePath(loc, { HOME: '/h', ...env })
      assert.ok(p === '/sbx' || p.startsWith('/sbx/'), `${loc} -> ${p}`)
    }
  })

  test('merge queue CLI reads the state root, then the gate override, then the home default', t => {
    const home = tempDir(t, 'kss-queue-')
    const root = join(home, 'queue-root')
    const gate = join(home, 'queue-gate')
    const fallback = join(home, '.config', 'kovo')
    const script = join(REPO_ROOT, 'scripts', 'lib', 'merge-train-queue.mjs')
    const cases = [
      { dir: root, env: { KOVO_STATE_DIR: '~/queue-root', KOVO_GATE_STATE_DIR: gate } },
      { dir: root, env: { KOVO_STATE_DIR: '~/queue-root', KOVO_GATE_STATE_DIR: ' ' } },
      { dir: gate, env: { KOVO_STATE_DIR: ' ', KOVO_GATE_STATE_DIR: gate } },
      { dir: fallback, env: {} },
    ]
    for (const [index, { dir, env }] of cases.entries()) {
      const queue = {
        schema: 'kovo.merge-train-queue/v1',
        updatedAt: new Date(index * 1000).toISOString(),
        entries: [],
      }
      seedThisHostTrainRecord(dir) // the train-host record lives in the same resolved queue dir
      writeFileSync(join(dir, 'merge-train-queue.json'), JSON.stringify(queue))
      const result = spawnSync(process.execPath, [script, 'status'], {
        cwd: home,
        env: { HOME: home, ...env },
        encoding: 'utf8',
      })
      assert.equal(result.status, 0, result.stderr)
      assert.deepEqual(JSON.parse(result.stdout), queue, dir)
    }
  })
})

/** Fixture suite: fails if any state location resolves into the host state dir or the ledger has a record. */
function fixtureSuite(reportPath: string): string {
  const mod = (rel: string): string => JSON.stringify(pathToFileURL(join(REPO_ROOT, rel)).href)
  return `import assert from 'node:assert/strict'
import { existsSync, readdirSync, writeFileSync } from 'node:fs'
import { join, relative, isAbsolute } from 'node:path'
import { test } from 'node:test'
import { KOVO_STATE_LOCATIONS, resolveKovoStateDir, resolveKovoStatePath } from ${mod('scripts/lib/kovo-state-dir.mts')}
import { ledgerPath, readLedger, resolveStateDir } from ${mod('scripts/lib/post-merge-review-ledger.mts')}

test('suite cannot resolve the host state dir', () => {
  const host = join(process.env.HOME, '.config', 'kovo')
  const inside = (p, dir) => { const r = relative(dir, p); return r === '' || (!r.startsWith('..') && !isAbsolute(r)) }
  const root = resolveKovoStateDir()
  const seen = { root, env: {} }
  for (const [loc, spec] of Object.entries(KOVO_STATE_LOCATIONS)) {
    const p = resolveKovoStatePath(loc)
    seen.env[spec.env] = process.env[spec.env] ?? null
    assert.ok(!inside(p, host), loc + ' resolves into the host state dir: ' + p)
    assert.ok(inside(p, root), loc + ' escapes the suite state root: ' + p)
  }
  assert.ok(!inside(root, host), 'state root is the host state dir')
  assert.deepEqual(readdirSync(root), [], 'suite state root must start empty')
  assert.equal(readLedger(ledgerPath(resolveStateDir())).records.length, 0, 'host review ledger leaked')
  assert.equal(existsSync(join(resolveStateDir(), 'main-red.lock')), false, 'host main-red.lock leaked')
  writeFileSync(${JSON.stringify(reportPath)}, JSON.stringify(seen))
})
`
}

/** A merge host's state dir: an open P0 in the post-merge ledger and a held main-red.lock. */
function seedHostState(home: string): string {
  const host = join(home, '.config', 'kovo')
  mkdirSync(host, { recursive: true })
  const p0 = {
    kind: 'finding',
    id: 'f1',
    reviewId: 'rv-1',
    severity: 'P0',
    status: 'open',
    ts: '2026-12-10T07:47:00Z',
  }
  writeFileSync(join(host, 'post-merge-reviews.jsonl'), `${JSON.stringify(p0)}\n`)
  writeFileSync(join(host, 'main-red.lock'), 'held\n')
  return host
}

function hostLikeEnv(home: string, host: string, tmp: string): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: home,
    TMPDIR: tmp,
    KOVO_TMPDIR: tmp,
    KOVO_FAST_TEST_COMPILE_CACHE: '0',
    KOVO_FAST_TEST_TIMINGS: join(tmp, 'timings.json'),
    KOVO_NO_FLAKE_RETRY: '1',
    KOVO_AFFECTED_FIRST: '0',
  }
  // The merge host exports every state env at its live dir: the suite sandbox must override all of them.
  for (const [k, v] of Object.entries(suiteStateEnv(host))) env[k] = v
  return env
}

describe('run-fast-tests.sh suite state sandbox (real process)', () => {
  test('fixture suite under the gate suite env cannot reach the host state dir', (t: TestContext) => {
    const home = tempDir(t, 'kss-home-')
    const host = seedHostState(home)
    const tmp = tempDir(t, 'kss-tmp-')
    const testsDir = join(tmp, 'suite')
    mkdirSync(testsDir)
    const report = join(tmp, 'report.json')
    writeFileSync(join(testsDir, 'state-probe.test.ts'), fixtureSuite(report))

    // Negative control: the same suite with the host's env and no sandbox fails (the guard is not vacuous).
    const bare = spawnSync(process.execPath, ['--test', join(testsDir, 'state-probe.test.ts')], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      env: hostLikeEnv(home, host, tmp),
      timeout: 20_000,
    })
    assert.notEqual(bare.status, 0, 'unsandboxed fixture must fail against the seeded host state')
    assert.equal(existsSync(report), false)

    const suiteRoot = join(tmp, 'gate-suite-state')
    const run = spawnSync(
      'bash',
      [
        'scripts/run-fast-tests.sh',
        '--suites-only',
        '--tests-dir',
        testsDir,
        '--jobs',
        '1',
        '--json',
      ],
      {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: { ...hostLikeEnv(home, host, tmp), KOVO_SUITE_STATE_ROOT: suiteRoot },
        timeout: 60_000,
      },
    )
    assert.equal(run.status, 0, `runner failed:\n${run.stdout}\n${run.stderr}`)
    const seen = JSON.parse(readFileSync(report, 'utf8')) as {
      root: string
      env: Record<string, string | null>
    }
    assert.equal(
      dirname(seen.root),
      suiteRoot,
      'suite state root must sit under the per-gate-run root',
    )
    for (const name of STATE_ENVS.slice(1)) assert.ok(seen.env[name]?.startsWith(seen.root), name)
    assert.deepEqual(
      readdirSync(suiteRoot),
      [],
      'per-suite state dirs are removed after each suite',
    )
    assert.equal(
      readFileSync(join(host, 'main-red.lock'), 'utf8'),
      'held\n',
      'host state untouched',
    )
  })
})
