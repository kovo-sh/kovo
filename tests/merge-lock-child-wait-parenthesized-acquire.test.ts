/**
 * QA shift-left n12: the merge-lock child-wait ratchet indexes callees behind parentheses, logical expressions and
 * member access. A DI acquire `(deps.acquireLock || acquireQueueLock)(…)` makes its enclosing function a locked
 * section, so a child wait it reaches fails the ratchet instead of passing vacuously. Real process: the real
 * `check-merge-lock-no-child-wait.mts --cwd <fixture> --json` on a fixture scripts/ tree (vulnerable + clean twin).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CHECK = join(ROOT, 'scripts/check-merge-lock-no-child-wait.mts')

const LOCK = 'export function acquireMergeLock(dir) { return { dir } }\n'
const WAIT = [
  "import type { ChildProcess } from 'node:child_process'",
  'export async function awaitStart(child: ChildProcess): Promise<void> {',
  "  await new Promise(r => child.once('spawn', r))",
  '}',
  '',
].join('\n')

function fixture(t: TestContext, callee: string, body: string): string {
  const dir = mkdtempSync(join(tmpdir(), 'merge-lock-child-wait-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'scripts/lib'), { recursive: true })
  writeFileSync(join(dir, 'scripts/lib/kovo-dispatch-merge-lock.mjs'), LOCK)
  writeFileSync(join(dir, 'scripts/lib/child-wait.mts'), WAIT)
  writeFileSync(
    join(dir, 'scripts/lib/merge-train-queue-store.mts'),
    [
      "import { awaitStart } from './child-wait.mts'",
      'export function acquireQueueLock(path, wait) { return { path, wait } }',
      'export async function drainRollingTrain(deps, child) {',
      `  const lock = ${callee}(deps.lockPath, 0)`,
      body,
      '  return lock',
      '}',
      '',
    ].join('\n'),
  )
  return dir
}

const check = (cwd: string) => {
  const r = spawnSync(process.execPath, [CHECK, '--cwd', cwd, '--json'], { encoding: 'utf8' })
  return { status: r.status, out: JSON.parse(r.stdout.trim() || '{}'), stderr: r.stderr }
}

for (const callee of [
  '(deps.acquireLock || acquireQueueLock)',
  '(deps.acquireLock ?? acquireQueueLock)',
  '(acquireQueueLock as typeof acquireQueueLock)',
  '(deps.ok ? acquireQueueLock : deps.acquireLock)',
]) {
  test(`a locked section acquired through ${callee} that awaits a child fails the ratchet`, t => {
    const r = check(fixture(t, callee, '  await awaitStart(child)'))
    assert.equal(r.status, 1, JSON.stringify(r))
    assert.equal(r.out.roots, 1, 'drainRollingTrain is a locked-section root')
    assert.ok(
      r.out.violations.some((v: { path: string[] }) => v.path.at(-1)?.endsWith('awaitStart')),
      JSON.stringify(r.out),
    )
  })
}

test('clean twin: the same DI acquire without a child wait passes (with its root counted)', t => {
  const r = check(fixture(t, '(deps.acquireLock || acquireQueueLock)', '  void child'))
  assert.equal(r.status, 0, JSON.stringify(r))
  assert.equal(r.out.roots, 1)
  assert.deepEqual(r.out.violations, [])
})
