/**
 * A process a test left behind in its own process group (a detached server) outlives the group kill and holds the
 * test's pipes: neither test child runner may wait for it, and no byte the test wrote before its exit may be lost.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnTestChild } from '../scripts/lib/fast-test-spawn.mts'
import { spawnIsolatedFastTest } from '../scripts/lib/fast-test-worker-pool.mts'

const LEAK = /fast-test-spawn: leaked process: (.+) still held/

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'escaped-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/**
 * Source that starts the escaped process on `stdio` and notes its pid in `dir`. It ends by itself after 4 s, so a runner
 * that waits for it settles too, but only once it is gone.
 */
const leak = (dir: string, stdio: readonly string[]): string =>
  `import { spawn } from 'node:child_process'
import { writeFileSync } from 'node:fs'
const escaped = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 4_000)'],
  { detached: true, stdio: ${JSON.stringify(stdio)} })
escaped.unref()
writeFileSync(${JSON.stringify(join(dir, 'pid'))}, String(escaped.pid))
`

/** The runner did not wait: the escaped process is still there to be killed (ESRCH throws). */
function assertOutlived(dir: string): void {
  process.kill(Number(readFileSync(join(dir, 'pid'), 'utf8')), 'SIGKILL')
}

const run = (source: string, timeoutMs: number) =>
  spawnTestChild(process.execPath, ['--input-type=module', '-e', source], {
    env: process.env,
    timeoutMs,
    maxOutputBytes: 8 * 1024 * 1024,
    stuckMs: null,
    killGraceMs: 1_000,
  })

test('a passing child whose escaped process holds stderr settles without it and names the leak', async t => {
  const dir = scratch(t)
  const res = await run(`${leak(dir, ['ignore', 'ignore', 'inherit'])}process.exit(0)`, 20_000)
  assertOutlived(dir)
  assert.equal(res.err, null)
  assert.equal(LEAK.exec(res.stderr)?.[1], 'stderr')
  assert.equal(res.stderr.trim().split('\n').length, 1)
})

test('a timed-out child whose escaped process holds stderr settles and still reports the timeout', async t => {
  const dir = scratch(t)
  const source = `${leak(dir, ['ignore', 'ignore', 'inherit'])}setInterval(() => {}, 1e6)`
  const res = await run(source, 1_000)
  assertOutlived(dir)
  assert.equal(res.err?.killed, true)
  assert.match(res.err.message, /timed out after 1000ms/)
  assert.equal(LEAK.exec(res.stderr)?.[1], 'stderr')
})

test('output written right before the exit is complete while both pipes are held open', async t => {
  const dir = scratch(t)
  const source = `import { writeSync } from 'node:fs'
${leak(dir, ['ignore', 'inherit', 'inherit'])}
const writeAll = (fd, text) => {
  for (let rest = Buffer.from(text); rest.length > 0; ) {
    try { rest = rest.subarray(writeSync(fd, rest)) } catch (e) { if (e.code !== 'EAGAIN') throw e }
  }
}
writeAll(1, 'o'.repeat(3_000_000) + 'END')
writeAll(2, 'e'.repeat(50_000) + 'END')
process.exit(0)`
  const res = await run(source, 20_000)
  assertOutlived(dir)
  assert.equal(res.err, null)
  assert.equal(res.stdout.length, 3_000_003)
  assert.ok(res.stdout.endsWith('oEND'))
  assert.match(res.stderr, /^e{50000}END\n/)
  assert.equal(LEAK.exec(res.stderr)?.[1], 'stdout + stderr')
})

test('a child that leaves nothing behind reports no leak', async () => {
  const res = await run(`process.stderr.write('only this')`, 20_000)
  assert.equal(res.err, null)
  assert.equal(res.stderr, 'only this')
})

test('an isolated run of a file whose escaped process holds stdout settles with its verdict', async t => {
  const dir = scratch(t)
  const file = join(dir, 'leaky.test.mjs')
  const body = leak(dir, ['ignore', 'inherit', 'ignore'])
  writeFileSync(file, `import { test } from 'node:test'\n${body}test('leaks', () => {})\n`)
  const res = await spawnIsolatedFastTest(file, 20_000)
  assertOutlived(dir)
  assert.equal(res.kind, 'completed', JSON.stringify(res))
})
