import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import {
  classifyFileRun,
  liveHandles,
  scopedConcurrency,
} from '../scripts/lib/fast-test-hang-classifier.mts'
import { spawnTestChild } from '../scripts/lib/fast-test-spawn.mts'
import { buildHermeticNodeTestArgs, buildHermeticTestEnv } from '../scripts/runtime-profile.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const ROOT = resolve(import.meta.dirname, '..')
const dir = mkdtempSync(join(tmpdir(), 'kovo-hang-'))
after(() => rmSync(dir, { recursive: true, force: true }))

function fixture(name: string, body: string): string {
  const path = join(dir, name)
  writeFileSync(
    path,
    `import test from 'node:test'\nimport assert from 'node:assert/strict'\n${body}\n`,
  )
  return path
}

async function runScoped(t: TestContext, args: string[]) {
  const t0 = Date.now()
  const r = await spawnAsync(t, 'bash', ['scripts/run-fast-tests.sh', ...args], {
    cwd: ROOT,
    timeout: 20_000,
  })
  return { status: r.status, out: `${r.stdout}\n${r.stderr}`, ms: Date.now() - t0 }
}

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    assert.equal((err as NodeJS.ErrnoException).code, 'ESRCH')
    return false
  }
}

/** A node:test file that reports one passing case, then blocks its event loop forever in a sync wait. */
const SYNC_WAIT_BODY = (pidFile: string) =>
  `import { writeFileSync } from 'node:fs'\n` +
  `test('reports', () => { writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); assert.ok(true) })\n` +
  `test('blocks', () => { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0) })`

const TAP_ALL_PASS = 'ok 1 - a\n1..1\n# tests 1\n# suites 0\n# pass 1\n# fail 0\n# cancelled 0\n'

describe('scoped fast-test runner (real process)', { concurrency: 4 }, () => {
  test('passing test with an open ref`d interval reports OPEN_HANDLE_HANG fast, no strays', async t => {
    const pidFile = join(dir, 'hang.pid')
    const file = fixture(
      'hang.test.mjs',
      `import { writeFileSync } from 'node:fs'\n` +
        `test('leaks', () => { writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); ` +
        `assert.equal(1, 1); setInterval(() => {}, 60_000) })`,
    )
    const r = await runScoped(t, ['--files', file, '--file-timeout-sec', '3'])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'interval-leak-wall-cap',
      ms: r.ms,
      budgetMs: 6000,
    })
    assert.equal(r.status, 1, r.out)
    assert.match(
      r.out,
      /OPEN_HANDLE_HANG \S+hang\.test\.mjs: all 1 test\(s\) passed but process stayed alive past 3s/,
    )
    assert.match(r.out, /live: Timeout/)
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('mid-test hang hits the wall cap as TEST_TIMEOUT and reaps grandchildren', async t => {
    const pidFile = join(dir, 'grandchild.pid')
    const file = fixture(
      'stuck.test.mjs',
      `import { spawn } from 'node:child_process'\nimport { writeFileSync } from 'node:fs'\n` +
        `test('stuck', async () => { const c = spawn('sleep', ['30'], { stdio: 'ignore' }); ` +
        `writeFileSync(${JSON.stringify(pidFile)}, String(c.pid)); await new Promise(() => setInterval(() => {}, 1000)) })`,
    )
    const r = await runScoped(t, [
      '--file',
      file,
      '--files',
      file.replace('stuck', 'missing'),
      '--file-timeout-sec',
      '2',
    ])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'stuck-suite-wall-cap',
      ms: r.ms,
      budgetMs: 6000,
    })
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /TEST_TIMEOUT \S+stuck\.test\.mjs: suite still running at the 2s wall cap/)
    assert.match(r.out, /TEST_FAIL \S+missing\.test\.mjs: file not found/)
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('a child blocked in Atomics.wait (deaf to SIGTERM) is SIGKILLed at the wall cap', async t => {
    const pidFile = join(dir, 'syncwait-scoped.pid')
    const file = fixture('syncwait.test.mjs', SYNC_WAIT_BODY(pidFile))
    const r = await runScoped(t, ['--files', file, '--file-timeout-sec', '2'])
    checkPerfBudget({
      file: import.meta.filename,
      name: 'atomics-wait-wall-cap',
      ms: r.ms,
      budgetMs: 6000,
    })
    assert.equal(r.status, 1, r.out)
    assert.match(
      r.out,
      /TEST_TIMEOUT \S+syncwait\.test\.mjs: suite still running at the 2s wall cap/,
    )
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('clean passing files exit 0; a failing assertion is TEST_FAIL', async t => {
    const ok = fixture(
      'ok.test.mjs',
      `test('fine', async () => { await new Promise(r => setTimeout(r, 5)); assert.ok(true) })`,
    )
    const pass = await runScoped(t, ['--files', `${ok},${ok}`, '--file-timeout-sec', '5'])
    assert.equal(pass.status, 0, pass.out)
    assert.match(
      pass.out,
      /concurrency 2, wall cap 5s\/file[\s\S]*PASS \S+ok\.test\.mjs: 1 test\(s\)[\s\S]*2 passed, 0 failed/,
    )
    const bad = fixture('bad.test.mjs', `test('boom', () => { assert.equal(1, 2) })`)
    const fail = await runScoped(t, ['--files', bad])
    assert.equal(fail.status, 1, fail.out)
    assert.match(fail.out, /TEST_FAIL \S+bad\.test\.mjs: 1 of 1 test\(s\) failed/)
  })

  test('a test process killed from outside the runner is INCONCLUSIVE (never TEST_FAIL)', async t => {
    const killed = fixture(
      'killed.test.mjs',
      `test('dies', () => { process.kill(process.pid, 'SIGKILL') })`,
    )
    const r = await runScoped(t, ['--files', killed, '--file-timeout-sec', '5'])
    assert.equal(r.status, 1, r.out)
    assert.match(
      r.out,
      /INCONCLUSIVE \S+killed\.test\.mjs: no verdict \(crash\): test process: killed by SIGKILL/,
    )
    assert.doesNotMatch(r.out, /TEST_FAIL \S+killed/)
  })
})

describe('spawnTestChild TAP-idle watch (real node --test child)', { concurrency: 4 }, () => {
  const spawnTest = (file: string, tapPath: string, idleMs: number) =>
    spawnTestChild(
      process.execPath,
      buildHermeticNodeTestArgs(file, [`--test-reporter-destination=${tapPath}`]),
      {
        env: buildHermeticTestEnv(dir),
        timeoutMs: 30_000,
        maxOutputBytes: 64 * 1024,
        idle: { progressPath: tapPath, idleMs },
      },
    )

  test('a child blocked in Atomics.wait is group-SIGKILLed by the idle watch, long before its wall clock', async () => {
    const pidFile = join(dir, 'syncwait-idle.pid')
    const file = fixture('syncwait-idle.test.mjs', SYNC_WAIT_BODY(pidFile))
    const res = await spawnTest(file, join(dir, 'syncwait-idle.tap'), 1500)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'atomics-wait-idle-kill',
      ms: res.ms,
      budgetMs: 4500,
    })
    assert.equal(res.idleHang?.idleMs, 1500)
    assert.equal(res.err?.killed, true, 'an idle kill is a timeout to every caller')
    assert.equal(
      res.err?.signal,
      'SIGKILL',
      'SIGKILL at once: a sync-wait-blocked child never runs its SIGTERM handler',
    )
    assert.match(
      res.err?.message ?? '',
      /^Command hung \(no TAP growth for 1500ms after \d+ byte\(s\)\)/,
    )
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('a quiet but progressing child is never idle-killed', async () => {
    const file = fixture(
      'slow-cases.test.mjs',
      `for (const n of [1, 2, 3, 4]) test('case ' + n, () => new Promise(r => setTimeout(r, 250)))`,
    )
    const res = await spawnTest(file, join(dir, 'slow-cases.tap'), 700)
    assert.equal(res.err, null, res.stderr)
    assert.equal(res.idleHang, null)
  })
})

describe('classifyFileRun', () => {
  const ok = { kind: 'exited', code: 0 } as const
  const wallCap = { kind: 'timed_out', detail: '60s wall cap' } as const
  const base = { file: 'tests/x.test.ts', exit: ok, openHandles: [], timeoutSec: 60 }
  test('wall-cap kill after a complete all-pass TAP is OPEN_HANDLE_HANG', () => {
    const r = classifyFileRun({ ...base, tapText: TAP_ALL_PASS, exit: wallCap })
    assert.equal(r.klass, 'OPEN_HANDLE_HANG')
    assert.match(
      r.line,
      /^OPEN_HANDLE_HANG tests\/x\.test\.ts: all 1 test\(s\) passed but process stayed alive past 60s — unclosed/,
    )
  })
  test('wall-cap kill is TEST_TIMEOUT even after a failed case; exits keep TEST_FAIL', () => {
    assert.equal(
      classifyFileRun({ ...base, tapText: 'ok 1 - a\n', exit: wallCap }).klass,
      'TEST_TIMEOUT',
    )
    const failing = TAP_ALL_PASS.replace('# fail 0', '# fail 1')
    assert.equal(
      classifyFileRun({ ...base, tapText: failing, exit: wallCap, openHandles: ['Timeout'] }).klass,
      'TEST_TIMEOUT',
    )
    const failedThenHung = classifyFileRun({
      ...base,
      tapText: 'not ok 1 - spawns a child\n',
      exit: wallCap,
    })
    assert.equal(
      failedThenHung.line,
      'TEST_TIMEOUT tests/x.test.ts: suite still running at the 60s wall cap (killed); ' +
        '1 case(s) failed before the kill: spawns a child',
    )
    assert.equal(classifyFileRun({ ...base, tapText: failing }).klass, 'TEST_FAIL')
    assert.equal(
      classifyFileRun({ ...base, tapText: TAP_ALL_PASS, exit: { kind: 'exited', code: 1 } }).klass,
      'TEST_FAIL',
    )
  })
  test('an externally killed child or a run with no TAP summary is INCONCLUSIVE, never TEST_FAIL', () => {
    const failing = TAP_ALL_PASS.replace('# fail 0', '# fail 1')
    for (const exit of [
      { kind: 'signaled', signal: 'SIGKILL' },
      { kind: 'spawn_error', message: 'EAGAIN' },
    ] as const) {
      for (const tapText of ['', 'ok 1 - a\n', TAP_ALL_PASS, failing]) {
        const r = classifyFileRun({ ...base, tapText, exit })
        assert.equal(r.klass, 'INCONCLUSIVE', `${exit.kind} ${JSON.stringify(tapText)}`)
      }
    }
    const crashed = classifyFileRun({
      ...base,
      tapText: 'ok 1 - a\n',
      exit: { kind: 'exited', code: 1 },
    })
    assert.equal(crashed.klass, 'INCONCLUSIVE')
    assert.match(crashed.line, /^INCONCLUSIVE tests\/x\.test\.ts: no verdict \(no_verdict\): /)
    assert.match(
      classifyFileRun({ ...base, tapText: '', exit: { kind: 'signaled', signal: 'SIGTERM' } }).line,
      /no verdict \(crash\): test process: killed by SIGTERM/,
    )
  })
  test('stdio pipes and pending fs requests are not open handles', () => {
    assert.deepEqual(
      liveHandles(['FSReqCallback', 'PipeWrap', 'TTYWrap', 'Timeout', 'TCPServerWrap']),
      ['Timeout', 'TCPServerWrap'],
    )
    assert.equal(classifyFileRun({ ...base, tapText: TAP_ALL_PASS }).klass, 'PASS')
  })
  test('concurrency never exceeds 4 or the file count', () => {
    assert.ok(scopedConcurrency(16, 10) <= 4)
    assert.equal(scopedConcurrency(16, 1), 1)
  })
})
