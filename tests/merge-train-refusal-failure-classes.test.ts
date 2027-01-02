/**
 * Pre-enqueue refusals in the repeat-failure sweep (`merge-train-failure-classes.mts`): the refusal line names only the
 * kind of check, so unrelated failures read alike. They are classed by what the ledgered verdict says failed. Runs the
 * real ledger writer, admission, sweep and backlog on a temp state dir.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultBacklogPath, readBacklog } from '../scripts/lib/coord-backlog.mts'
import type { PreEnqueueFailure } from '../scripts/lib/pre-enqueue-check.mts'
import {
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { fileRepeatFailureClasses } from '../scripts/lib/merge-train-failure-classes.mts'
import { readLedger, LEDGER_FILE } from '../scripts/lib/merge-train-failure-ledger.mts'

const HOT = 'tests/hot.test.ts'
const fastTest = (...failedFiles: string[]): PreEnqueueFailure => ({
  reason: 'fast-test',
  detail: failedFiles.map(f => `FAIL ${f}`).join('\n'),
  failedFiles,
  firstError: 'AssertionError: 3 !== 4',
})
const staticFail = (firstError: string): PreEnqueueFailure => ({
  reason: 'static',
  detail: firstError,
  failedFiles: [],
  firstError,
})

/** One refused ticket per failure, swept once. `dropRows` removes the verdict rows before the sweep. */
function sweep(t: TestContext, failures: readonly PreEnqueueFailure[], dropRows = false) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-refusal-classes-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', stateDir, '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args],
      { encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null' } },
    ).trim()
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'main')
  const testedMain = git('rev-parse', 'HEAD')
  const nowMs = Date.now()
  const entries = failures.map((failure, i) => {
    const head = { branch: `agents/app-${i}`, sha: `${i}`.repeat(40) }
    const stats = { elapsedMs: 1, selected: 1, deferredBuild: 0, selection: 'impacted', testedMain }
    const askedAt = new Date(nowMs - 2000).toISOString()
    const result = { ok: false as const, ...failure, ...stats }
    recordPreEnqueueVerdict(stateDir, { ...head, result, askedAt })
    const standing = preEnqueueStanding(stateDir, head.branch, head.sha)
    assert.ok(standing.kind === 'refused')
    return {
      ...head,
      stream: `app-${i}`,
      state: 'failed',
      status: 'STATIC_COLLISION',
      updatedAt: new Date(nowMs - 1000).toISOString(),
      reason: standing.line,
    }
  })
  if (dropRows) rmSync(join(stateDir, 'pre-enqueue-verdicts'), { recursive: true })
  const env = { KOVO_STATE_DIR: stateDir }
  type Sweep = Parameters<typeof fileRepeatFailureClasses>[0]
  fileRepeatFailureClasses({
    queue: { entries } as unknown as Sweep['queue'],
    repo: resolve(import.meta.dirname, '..'),
    stateDir,
    env,
    nowMs,
    say: () => {},
  })
  return {
    items: readBacklog(defaultBacklogPath(env)),
    classes: readLedger(join(stateDir, LEDGER_FILE)).observations.map(o => o.classes),
  }
}

test('three refusals on different failing tests are not one failure class', t => {
  const files = ['tests/a.test.ts', 'tests/b.test.ts', 'tests/c.test.ts']
  const { items, classes } = sweep(
    t,
    files.map(f => fastTest(f)),
  )
  assert.deepEqual(items, [])
  assert.deepEqual(
    classes.map(cs => cs.map(c => [c.files, c.test])),
    files.map(f => [[[f], f]]),
  )
})

test('three refusals that share one failing test file that test, not the gate script', t => {
  const { items } = sweep(t, [fastTest(HOT, 'tests/a.test.ts'), fastTest(HOT), fastTest(HOT)])
  assert.deepEqual(
    items.map(i => i.files),
    [[HOT]],
  )
  assert.match(items[0]!.summary, /hit 3 branches in 24h .*check="fast-test" test="tests\/hot/)
})

test('refusals that name no file are classed by their first error', t => {
  const unwired = 'check-unwired: new export `x` has no caller'
  const apart = sweep(t, [
    staticFail(unwired),
    staticFail('check-layer-boundaries: a server module imports a script'),
    staticFail('check-strict-scope: a scope has no owner'),
  ])
  assert.deepEqual(apart.items, [])
  assert.deepEqual(
    apart.classes.map(cs => cs.length),
    [1, 1, 1],
  )
  const shared = sweep(t, [staticFail(unwired), staticFail(unwired), staticFail(unwired)])
  assert.deepEqual(
    shared.items.map(i => i.files),
    [['scripts/check-unwired.ts']],
  )
})

test('refusals without a readable verdict are recorded but never filed', t => {
  const { items, classes } = sweep(t, [fastTest(HOT), fastTest(HOT), fastTest(HOT)], true)
  assert.deepEqual(items, [])
  assert.deepEqual(classes, [[], [], []])
})
