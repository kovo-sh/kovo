import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  classifyFileRun,
  liveHandles,
  scopedConcurrency,
} from '../scripts/lib/fast-test-hang-classifier.mts'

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

function runScoped(args: string[]): { status: number | null; out: string; ms: number } {
  const t0 = Date.now()
  const r = spawnSync('bash', ['scripts/run-fast-tests.sh', ...args], {
    cwd: ROOT,
    encoding: 'utf8',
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

const TAP_ALL_PASS = 'ok 1 - a\n1..1\n# tests 1\n# suites 0\n# pass 1\n# fail 0\n# cancelled 0\n'

describe('scoped fast-test runner (real process)', () => {
  test('passing test with an open ref`d interval reports OPEN_HANDLE_HANG fast, no strays', () => {
    const pidFile = join(dir, 'hang.pid')
    const file = fixture(
      'hang.test.mjs',
      `import { writeFileSync } from 'node:fs'\n` +
        `test('leaks', () => { writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); ` +
        `assert.equal(1, 1); setInterval(() => {}, 60_000) })`,
    )
    const r = runScoped(['--files', file, '--file-timeout-sec', '3'])
    assert.ok(r.ms < 6000, `took ${r.ms}ms`)
    assert.equal(r.status, 1, r.out)
    assert.match(
      r.out,
      /OPEN_HANDLE_HANG \S+hang\.test\.mjs: all 1 test\(s\) passed but process stayed alive past 3s/,
    )
    assert.match(r.out, /live: Timeout/)
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('mid-test hang hits the wall cap as TEST_TIMEOUT and reaps grandchildren', () => {
    const pidFile = join(dir, 'grandchild.pid')
    const file = fixture(
      'stuck.test.mjs',
      `import { spawn } from 'node:child_process'\nimport { writeFileSync } from 'node:fs'\n` +
        `test('stuck', async () => { const c = spawn('sleep', ['30'], { stdio: 'ignore' }); ` +
        `writeFileSync(${JSON.stringify(pidFile)}, String(c.pid)); await new Promise(() => setInterval(() => {}, 1000)) })`,
    )
    const r = runScoped([
      '--file',
      file,
      '--files',
      file.replace('stuck', 'missing'),
      '--file-timeout-sec',
      '2',
    ])
    assert.ok(r.ms < 6000, `took ${r.ms}ms`)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /TEST_TIMEOUT \S+stuck\.test\.mjs: suite still running at the 2s wall cap/)
    assert.match(r.out, /TEST_FAIL \S+missing\.test\.mjs: file not found/)
    assert.equal(alive(Number(readFileSync(pidFile, 'utf8'))), false)
  })

  test('clean passing files exit 0; a failing assertion is TEST_FAIL', () => {
    const ok = fixture(
      'ok.test.mjs',
      `test('fine', async () => { await new Promise(r => setTimeout(r, 5)); assert.ok(true) })`,
    )
    const pass = runScoped(['--files', `${ok},${ok}`, '--file-timeout-sec', '5'])
    assert.equal(pass.status, 0, pass.out)
    assert.match(
      pass.out,
      /concurrency 2, wall cap 5s\/file[\s\S]*PASS \S+ok\.test\.mjs: 1 test\(s\)[\s\S]*2 passed, 0 failed/,
    )
    const bad = fixture('bad.test.mjs', `test('boom', () => { assert.equal(1, 2) })`)
    const fail = runScoped(['--files', bad])
    assert.equal(fail.status, 1, fail.out)
    assert.match(fail.out, /TEST_FAIL \S+bad\.test\.mjs: 1 of 1 test\(s\) failed/)
  })
})

describe('classifyFileRun', () => {
  const base = { file: 'tests/x.test.ts', exitCode: 0, openHandles: [], timeoutSec: 60 }
  test('wall-cap kill after a complete all-pass TAP is OPEN_HANDLE_HANG', () => {
    const r = classifyFileRun({ ...base, tapText: TAP_ALL_PASS, timedOut: true, exitCode: null })
    assert.equal(r.klass, 'OPEN_HANDLE_HANG')
    assert.match(
      r.line,
      /^OPEN_HANDLE_HANG tests\/x\.test\.ts: all 1 test\(s\) passed but process stayed alive past 60s — unclosed/,
    )
  })
  test('wall-cap kill with an unfinished TAP is TEST_TIMEOUT; failures win over hangs', () => {
    assert.equal(
      classifyFileRun({ ...base, tapText: 'ok 1 - a\n', timedOut: true, exitCode: null }).klass,
      'TEST_TIMEOUT',
    )
    const failing = TAP_ALL_PASS.replace('# fail 0', '# fail 1')
    assert.equal(
      classifyFileRun({ ...base, tapText: failing, timedOut: true, openHandles: ['Timeout'] })
        .klass,
      'TEST_FAIL',
    )
    assert.equal(
      classifyFileRun({ ...base, tapText: TAP_ALL_PASS, timedOut: false, exitCode: 1 }).klass,
      'TEST_FAIL',
    )
  })
  test('stdio pipes and pending fs requests are not open handles', () => {
    assert.deepEqual(
      liveHandles(['FSReqCallback', 'PipeWrap', 'TTYWrap', 'Timeout', 'TCPServerWrap']),
      ['Timeout', 'TCPServerWrap'],
    )
    assert.equal(classifyFileRun({ ...base, tapText: TAP_ALL_PASS, timedOut: false }).klass, 'PASS')
  })
  test('concurrency never exceeds 4 or the file count', () => {
    assert.ok(scopedConcurrency(16, 10) <= 4)
    assert.equal(scopedConcurrency(16, 1), 1)
  })
})
