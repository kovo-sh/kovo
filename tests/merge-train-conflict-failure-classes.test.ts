/**
 * Merge conflicts in the repeat-failure sweep (`merge-train-failure-classes.mts`): branches that conflict on different
 * files share no cause and file nothing; branches that conflict on one file file that file, whichever train step worded
 * the message. Runs the real sweep and backlog on a temp state dir, with the train's own message builders.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { defaultBacklogPath, readBacklog } from '../scripts/lib/coord-backlog.mts'
import { repairFailureFingerprint } from '../scripts/lib/kovo-dispatch-repair-brief.mts'
import {
  batchConflictMessage,
  beyondRegistryReason,
  composeConflictMessage,
  mainConflictMessage,
  recheckConflictMessage,
} from '../scripts/lib/merge-conflict-message.mts'
import { fileRepeatFailureClasses } from '../scripts/lib/merge-train-failure-classes.mts'

const STATUS = 'CONFLICT_DEFERRED'
const HOT = 'src/hot.ts'
const sha = (n: number): string => n.toString(16).repeat(12)
const recheck = (n: number, files: readonly string[]): string =>
  `queued recheck after landing ${sha(n)}: ${recheckConflictMessage(sha(n), files)}`

/** Sweeps one failed ticket per reason; returns the filed backlog items and the recorded observations. */
function sweep(t: TestContext, reasons: readonly string[]) {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-conflict-classes-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const env = { KOVO_STATE_DIR: stateDir }
  const nowMs = Date.now()
  const entries = reasons.map((reason, i) => ({
    branch: `agents/app-${i}`,
    stream: `app-${i}`,
    sha: `${i}`.repeat(40),
    state: 'failed',
    status: STATUS,
    updatedAt: new Date(nowMs - 1000).toISOString(),
    reason,
  }))
  type Sweep = Parameters<typeof fileRepeatFailureClasses>[0]
  fileRepeatFailureClasses({
    queue: { entries } as unknown as Sweep['queue'],
    repo: resolve(import.meta.dirname, '..'),
    stateDir,
    env,
    nowMs,
    say: () => {},
  })
  const ledger = JSON.parse(
    readFileSync(join(stateDir, 'merge-train-failure-classes.json'), 'utf8'),
  )
  return { items: readBacklog(defaultBacklogPath(env)), observations: ledger.observations }
}

test('queued-recheck conflicts on three different files are not one failure class', t => {
  const files = ['src/a.ts', 'scripts/b.mts', 'tests/c.test.ts']
  const { items, observations } = sweep(
    t,
    files.map((f, i) => recheck(i + 1, [f])),
  )
  assert.deepEqual(items, [])
  assert.deepEqual(
    observations.map((o: { classes: { files: string[]; test: string | null }[] }) =>
      o.classes.map(c => [c.files, c.test]),
    ),
    files.map(f => [[[f], null]]),
  )
})

test('three branches conflicting on one file file that file, across wordings and other files', t => {
  const { items } = sweep(t, [
    recheck(1, ['src/a.ts', HOT]),
    mainConflictMessage(sha(2), [HOT, 'src/b.ts']),
    composeConflictMessage(sha(3), beyondRegistryReason([HOT])),
  ])
  assert.deepEqual(
    items.map(i => i.files),
    [[HOT]],
  )
  assert.match(items[0]!.summary, /hit 3 branches in 24h \(.*conflict="src\/hot\.ts"\)$/)
})

test('conflict messages that name no file are recorded but never filed', t => {
  const unnamed = [1, 2, 3].map(n =>
    batchConflictMessage(`main ${sha(n)}`, 'non-manifest conflict'),
  )
  const { items, observations } = sweep(t, unnamed)
  assert.deepEqual(items, [])
  assert.deepEqual(
    observations.map((o: { classes: unknown[] }) => o.classes),
    [[], [], []],
  )
})

test("a repair fingerprint names the train's conflict files, not those a log tail quotes", () => {
  const print = (n: number, file: string) =>
    repairFailureFingerprint({
      detail: STATUS,
      merge: { line: recheck(n, [file]), summary: recheck(n, ['src/other-branch.ts']) },
    })
  assert.deepEqual(print(1, HOT).conflicts, [HOT])
  assert.equal(print(1, HOT).hash, print(2, HOT).hash)
  assert.notEqual(print(1, HOT).hash, print(1, 'src/a.ts').hash)
})
