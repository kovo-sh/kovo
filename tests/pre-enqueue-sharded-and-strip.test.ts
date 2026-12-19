import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { canShardPreEnqueue } from '../scripts/lib/gate-batch-dispatch.mts'
import { EMPTY_QUARANTINE_JSON } from './helpers/pre-enqueue-fixture.ts'
import { parseTreeResult } from '../scripts/lib/pre-enqueue-check.mts'
// These cases pin the default impacted-suite runner path (KOVO_PRE_ENQUEUE_RUN_TESTS=0 is the static-only opt-out).
delete process.env.KOVO_PRE_ENQUEUE_RUN_TESTS

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const TREE = join(ROOT, 'scripts/lib/pre-enqueue-check.mts')
const TESTS = Array.from({ length: 201 }, (_, i) => `tests/fast-${i}.test.ts`)
const PASS = "import test from 'node:test'\ntest('passes', () => {})\n"
const ENUM = 'enum Shade { Clear }\n'

function fixture(t: TestContext) {
  mkdirSync(join(ROOT, '.kovo'), { recursive: true })
  const root = mkdtempSync(join(ROOT, '.kovo', 'pec-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    PATH: `${dirname(process.execPath)}:${process.env.PATH ?? ''}`,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_STATE_DIR: join(root, 'state'),
    KOVO_GATE_STATE_DIR: join(root, 'gate'),
    KOVO_POOL_LEASES_PATH: join(root, 'leases.json'),
    KOVO_FAST_TEST_TIMINGS: '0',
    KOVO_FAST_TEST_COMPILE_CACHE: '0',
    FAST_TEST_BATCH_SIZE: '0',
    FAST_TEST_FLAKE_RETRY: '0',
    GIT_AUTHOR_NAME: 'Fixture',
    GIT_AUTHOR_EMAIL: 'fixture@localhost',
    GIT_COMMITTER_NAME: 'Fixture',
    GIT_COMMITTER_EMAIL: 'fixture@localhost',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  for (const key of ['NODE_TEST_CONTEXT', 'GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE'])
    delete env[key]
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: root, env, encoding: 'utf8' }).trim()
  mkdirSync(join(root, 'tests'))
  git('init', '-q', '-b', 'main')
  symlinkSync(join(ROOT, 'scripts'), join(root, 'scripts'))
  symlinkSync(join(ROOT, 'node_modules'), join(root, 'node_modules'))
  writeFileSync(join(root, 'tests/QUARANTINE.json'), EMPTY_QUARANTINE_JSON)
  writeFileSync(join(root, 'package.json'), '{"type":"module"}')
  git('add', 'scripts', 'package.json', 'tests/QUARANTINE.json')
  const main = git('commit-tree', git('write-tree'), '-m', 'base')
  git('update-ref', 'refs/heads/main', main)
  return { root, env, main }
}

test('the shard threshold is strict and respects the opt-out', () => {
  assert.equal(canShardPreEnqueue(TESTS.slice(1), {}), false)
  assert.equal(canShardPreEnqueue(TESTS, {}), true)
  assert.equal(canShardPreEnqueue(TESTS, { KOVO_PRE_ENQUEUE_NO_SHARD: '1' }), false)
})

test('the tree CLI attests only native passes; a file the gate runtime cannot load fails', t => {
  const { root, env, main: sha } = fixture(t)
  // A tsx on PATH that would report a pass: the check must never consult a second runtime, because the
  // merge gate trusts `ran` instead of re-running it and its runner is native `node --test` only.
  const bin = join(root, 'bin')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'tsx'),
    `#!${process.execPath}\nconsole.log('ok 1 - rescued\\n# tests 1\\n# pass 1')\n`,
    { mode: 0o755 },
  )
  env.PATH = `${bin}:${env.PATH}`
  const file = 'tests/strip.test.ts'
  const invoke = (source: string) => {
    writeFileSync(join(root, file), source)
    const r = spawnSync(
      process.execPath,
      [TREE, 'tree', '--main', sha, '--tip', sha, '--files', JSON.stringify([file]), '--test-only'],
      { cwd: root, env, encoding: 'utf8' },
    )
    assert.match(r.stdout, /^PRE_ENQUEUE_RESULT /m, r.stderr)
    const receipt = parseTreeResult(r.stdout.trim().slice('PRE_ENQUEUE_RESULT '.length))
    assert.ok(receipt, r.stdout)
    return { r, receipt }
  }
  const native = invoke(PASS)
  assert.deepEqual(
    [native.r.status, native.receipt.sharded],
    [0, 0],
    JSON.stringify(native.receipt),
  )
  assert.ok(native.receipt.ok)
  assert.deepEqual(native.receipt.ran, [file])

  // Extensionless import of an enum module: tsc (bundler resolution) accepts it, native strip-only rejects it.
  writeFileSync(join(root, 'tests/shade.ts'), ENUM)
  const strip = invoke("import './shade'\n" + PASS)
  assert.equal(strip.r.status, 1, JSON.stringify(strip.receipt))
  assert.ok(!strip.receipt.ok, JSON.stringify(strip.receipt))
  assert.equal(strip.receipt.reason, 'fast-test')
  assert.deepEqual(strip.receipt.failedFiles, [file])
  assert.equal('ran' in strip.receipt, false)
})
