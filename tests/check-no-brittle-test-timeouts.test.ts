/**
 * scripts/check-no-brittle-test-timeouts.mts: sync subprocess calls in tests/ with a literal `timeout` < 15 000 ms are
 * flagged (wall-clock flakes on a contended gate host) unless annotated `// @intentional-short-timeout`; so are
 * spawning `it`/`test` blocks under a `{ timeout: < 25 000 }` case budget and paths built from the real home into
 * `~/.cache/kovo` / `~/.config/kovo`. The real repo stays at or below each rule's shrink-only per-file baseline, and the
 * CLI fails a temp tree that adds a site of any rule.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  findBrittleSpawningTests,
  findBrittleTimeouts,
  findHostStatePaths,
  scanBrittleTestTimeouts,
} from '../scripts/check-no-brittle-test-timeouts.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(ROOT, 'scripts/check-no-brittle-test-timeouts.mts')

test('flags short literal sync-spawn timeouts, spares safe ceilings, annotations and async spawns', () => {
  const src = [
    "spawnSync('node', [], { timeout: 4_500 })",
    "cp.execFileSync('git', [], { encoding: 'utf8', timeout: 5 * 1000 })",
    "execSync('true', { timeout: 30_000 })",
    '// @intentional-short-timeout: pins ETIMEDOUT handling itself',
    "spawnSync('sleep', ['9'], { timeout: 50 })",
    "spawn('node', [], { timeout: 100 })",
    "test('x', { timeout: 1_000 }, () => {})",
  ].join('\n')
  assert.deepEqual(
    findBrittleTimeouts('tests/x.test.ts', src).map(v => [v.line, v.callee, v.ms]),
    [
      [1, 'spawnSync', 4500],
      [2, 'execFileSync', 5000],
    ],
  )
})

test('flags spawning it/test blocks under a short case timeout, spares safe budgets, annotations and spawn-free cases', () => {
  const src = [
    "it('a', { timeout: 5_000 }, () => { spawnSync('node', []) })", // 1: flagged
    "test('b', { timeout: 20 * 1000 }, async t => { await spawnAsync(t, 'bash', [], { signal: t.signal }) })", // 2
    "t.test('c', { timeout: 4000 }, () => cp.execFileSync('git', []))", // 3: flagged (subtest)
    "it.only('d', { timeout: 1000 }, function () { spawn('x', []) })", // 4: flagged
    "it('safe budget', { timeout: 30_000 }, () => { spawnSync('node', []) })",
    "it('no spawn', { timeout: 1_000 }, () => { JSON.parse('{}') })",
    "it('no case timeout', () => { spawnSync('node', []) })",
    '// @intentional-short-timeout: pins the case-timeout path itself',
    "test('annotated', { timeout: 500 }, () => { execSync('sleep 9') })",
    "describe('suite', { timeout: 1_000 }, () => { spawnSync('node', []) })",
  ].join('\n')
  assert.deepEqual(
    findBrittleSpawningTests('tests/x.test.ts', src).map(v => [v.line, v.spawner, v.ms]),
    [
      [1, 'spawnSync', 5000],
      [2, 'spawnAsync', 20000],
      [3, 'execFileSync', 4000],
      [4, 'spawn', 1000],
    ],
  )
})

test('flags real-home kovo cache/state paths, spares the tmp scratch root, temp homes, prose and annotations', () => {
  const src = [
    "const a = join(homedir(), '.cache', 'kovo', 'merge-slots')", // 1: flagged
    'const b = `${process.env.HOME}/.config/kovo/main-red.lock`', // 2: flagged
    "const c = resolve(os.homedir(), '.cache/kovo/ssh-cm')", // 3: flagged
    "spawnSync('sh', ['-c', 'rm -f ~/.cache/kovo/tsc.lock'])", // 4: flagged (the shell expands ~)
    "const d = join(process.env.HOME ?? '', '.config', 'kovo')", // 5: flagged
    "const scratch = join(homedir(), '.cache', 'kovo', 'tmp')",
    "const e = join(tmpHome, '.cache', 'kovo')",
    "assert.ok(msg.includes('never ~/.config/kovo'))",
    "const f = join(homedir(), 'guardian-data')",
    "const g = join(homedir(), dynamicSeg, 'kovo')",
    '// @hermetic-home: HOME is the mkdtemp fixture home set above',
    "const h = join(process.env.HOME!, '.config', 'kovo')",
  ].join('\n')
  assert.deepEqual(
    findHostStatePaths('tests/x.test.ts', src).map(v => [v.line, v.path]),
    [
      [1, '~/.cache/kovo/merge-slots'],
      [2, '~/.config/kovo/main-red.lock'],
      [3, '~/.cache/kovo/ssh-cm'],
      [4, '~/.cache/kovo/tsc.lock'],
      [5, '~/.config/kovo'],
    ],
  )
})

test('the repo stays within the shrink-only baseline', () => {
  assert.deepEqual(scanBrittleTestTimeouts(ROOT).overBaseline, [])
})

test('the real CLI fails a tree that adds a brittle site and passes once it is annotated', () => {
  const root = mkdtempSync(join(tmpdir(), 'brittle-timeouts-'))
  try {
    mkdirSync(join(root, 'tests'))
    const file = join(root, 'tests', 'new.test.ts')
    writeFileSync(file, "spawnSync('node', ['x'], { timeout: 4000 })\n")
    const fail = spawnSync(process.execPath, [SCRIPT, '--root', root], {
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(fail.status, 1, fail.stdout + fail.stderr)
    assert.match(fail.stderr, /tests\/new\.test\.ts:1: spawnSync\(\{ timeout: 4000 \}\) < 15000ms/)
    writeFileSync(
      file,
      "spawnSync('node', ['x'], { timeout: 4000 }) // @intentional-short-timeout\n",
    )
    const pass = spawnSync(process.execPath, [SCRIPT, '--root', root], {
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(pass.status, 0, pass.stdout + pass.stderr)
    assert.match(pass.stdout, /PASS/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})

test('the real CLI fails a tree adding a spawning short-budget case or a host cache path, passes once fixed', () => {
  const root = mkdtempSync(join(tmpdir(), 'brittle-timeouts-'))
  try {
    mkdirSync(join(root, 'tests'))
    const file = join(root, 'tests', 'new.test.ts')
    const run = () =>
      spawnSync(process.execPath, [SCRIPT, '--root', root], { encoding: 'utf8', timeout: 30_000 })
    writeFileSync(
      file,
      [
        "it('x', { timeout: 5000 }, () => { spawnSync('node', ['x']) })",
        "const seed = join(homedir(), '.cache', 'kovo', 'tsc.tsbuildinfo')",
        '',
      ].join('\n'),
    )
    const fail = run()
    assert.equal(fail.status, 1, fail.stdout + fail.stderr)
    assert.match(
      fail.stderr,
      /tests\/new\.test\.ts:1: test block spawns a child process \(spawnSync\) under \{ timeout: 5000 \}/,
    )
    assert.match(
      fail.stderr,
      /tests\/new\.test\.ts:2: test reaches host state ~\/\.cache\/kovo\/tsc\.tsbuildinfo/,
    )
    assert.match(fail.stdout, /FAIL \(2 legacy\/brittle sites, 2 file\(s\) over baseline\)/)
    writeFileSync(
      file,
      [
        "it('x', async t => { await spawnAsync(t, 'node', ['x'], { cwd: '.', signal: t.signal }) })",
        "const seed = join(home, '.cache', 'kovo', 'tsc.tsbuildinfo')",
        '',
      ].join('\n'),
    )
    const pass = run()
    assert.equal(pass.status, 0, pass.stdout + pass.stderr)
    assert.match(pass.stdout, /PASS \(0 legacy/)
  } finally {
    rmSync(root, { recursive: true, force: true })
  }
})
