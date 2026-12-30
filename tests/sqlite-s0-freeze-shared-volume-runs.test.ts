/**
 * Two runs attached to one volume-backed SQLite stack freeze `S_0` at the same time (`<5s`, `$0`). Neither writes beside the
 * live file, and the live app stands still for one of them after the other, never for both at once: each run's forks
 * start from every committed row, those still in the WAL included. The real attach router and copy helpers run here over
 * host directories; only the engine CLI is replaced.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { attachedSqliteLab, openSqlite } from './helpers/attached-sqlite-lab.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'

const bodies = (db: ReturnType<typeof openSqlite>): unknown[] =>
  db
    .prepare('SELECT body FROM notes ORDER BY id')
    .all()
    .map(row => row.body)

test('two runs that freeze one shared volume at once each hold every row, and leave the live one as it was', async t => {
  const h = await attachedSqliteLab(t, 'run-a')
  const runs = ['run-a', 'run-b']
  const forks = await Promise.all(
    runs.map(async runId => {
      const outcome = await h.router
        .portFor(runId, h.origin)
        .fork(AbortSignal.timeout(10_000), FRESH_STATE)
      return outcome.kind === 'forked' ? outcome.fork : assert.fail(JSON.stringify(outcome))
    }),
  )
  assert.deepEqual(h.reads(), { pauses: 2, copies: 2 }, 'one S_0 for each run')
  const [first, second] = forks.map(fork => openSqlite(t, h.fileOf(fork.containerName)))
  assert.ok(first && second)
  for (const db of [first, second]) assert.deepEqual(bodies(db), ['a1', 'b1'])
  first.exec('DELETE FROM notes')
  assert.deepEqual(bodies(second), ['a1', 'b1'])
  assert.deepEqual(bodies(h.live), ['a1', 'b1'])
  await Promise.all(runs.map(runId => h.router.disposeRun(runId)))
  const { stored, besideLive, containers } = h.leaks()
  assert.deepEqual([stored, besideLive, containers], [[], [], []])
})
