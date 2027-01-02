/**
 * Merge conflicts in the repeat-failure sweep (`merge-train-failure-classes.mts`): branches that conflict on different
 * files share no cause and file nothing; branches that conflict on one file file that file, whichever train step worded
 * the message. Runs the real sweep and backlog on a temp state dir, with the train's own message builders.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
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
import {
  preEnqueueStanding,
  recordPreEnqueueVerdict,
} from '../scripts/lib/pre-enqueue-deferral.mts'
import { conflictFailure } from '../scripts/lib/pre-enqueue-merged-commit.mts'

const STATUS = 'CONFLICT_DEFERRED'
const HOT = 'src/hot.ts'
const sha = (n: number): string => n.toString(16).repeat(12)
const recheck = (n: number, files: readonly string[]): string =>
  `queued recheck after landing ${sha(n)}: ${recheckConflictMessage(sha(n), files)}`

/** The reason a queued ticket gets when its pre-enqueue check conflicts on `files`: the real ledger's refusal line. */
function refusal(t: TestContext, files: readonly string[]): string {
  const queueDir = mkdtempSync(join(tmpdir(), 'kovo-conflict-refusal-'))
  t.after(() => rmSync(queueDir, { recursive: true, force: true }))
  const git = (...args: string[]) =>
    execFileSync(
      'git',
      ['-C', queueDir, '-c', 'user.name=t', '-c', 'user.email=t@example.test', ...args],
      { encoding: 'utf8', env: { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null' } },
    ).trim()
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'main')
  const head = { branch: 'agents/app-a', sha: 'a'.repeat(40) }
  const result = {
    ok: false as const,
    ...conflictFailure(git('rev-parse', 'HEAD'), files, null),
    elapsedMs: 1,
    selected: 0,
    deferredBuild: 0,
    selection: 'none',
  }
  recordPreEnqueueVerdict(queueDir, { ...head, result, askedAt: new Date().toISOString() })
  const standing = preEnqueueStanding(queueDir, head.branch, head.sha)
  assert.ok(standing.kind === 'refused')
  return standing.line
}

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

test('pre-enqueue conflict refusals are classed by their files, never by the refusal wording', t => {
  const apart = sweep(
    t,
    [['src/a.ts', 'src/b.ts'], ['scripts/c.mts'], ['tests/d.test.ts']].map(f => refusal(t, f)),
  )
  assert.deepEqual(apart.items, [])
  assert.deepEqual(
    apart.observations.map((o: { classes: { files: string[] }[] }) =>
      o.classes.flatMap(c => c.files),
    ),
    [['src/a.ts', 'src/b.ts'], ['scripts/c.mts'], ['tests/d.test.ts']],
  )
  const shared = sweep(t, [refusal(t, [HOT, 'src/a.ts']), refusal(t, [HOT]), recheck(3, [HOT])])
  assert.deepEqual(
    shared.items.map(i => i.files),
    [[HOT]],
  )
})

test('a deferred conflict in no known wording files nothing', t => {
  const { items } = sweep(
    t,
    [1, 2, 3].map(n => `refused branch=agents/app-${n} reason=conflict main=${sha(n)}`),
  )
  assert.deepEqual(items, [])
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
