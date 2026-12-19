/**
 * A failed persona login pauses the run (`persona.auth_failed`, `execution-lanes.ts`). Rung 1, hermetic, `$0`, < 5s.
 *   - `waitSynthRunTerminal` treats `paused` as terminal: it returns at once instead of waiting out the idle budget;
 *   - `classifyInfraLine` / `scanInfraErrors` count the `persona.auth_failed` event kind as `personaAuthFailed`
 *     (whole dotted token only);
 *   - `collectUpperBoundDiagnostics` surfaces the run's `persona.auth_failed` count and tags its `detail` with it.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { classifyInfraLine, scanInfraErrors } from '../scripts/lib/infra-error-counters.mts'
import { waitSynthRunTerminal } from '../scripts/lib/synth-llm/execution-harness.ts'
import { collectUpperBoundDiagnostics } from '../scripts/lib/upper-bound-diagnostics.ts'

const memoryStore = () => {
  const db = new DatabaseSync(':memory:')
  db.exec(
    'CREATE TABLE events (id INTEGER PRIMARY KEY, run_id TEXT, kind TEXT, detail TEXT);' +
      'CREATE TABLE broker_exchanges (run_id TEXT, persona_handle TEXT, method TEXT, path_and_query TEXT, ' +
      'status INTEGER, created_at INTEGER);',
  )
  return db
}

describe('paused runs fail fast and surface persona.auth_failed', () => {
  test('waitSynthRunTerminal returns a paused run immediately (never the 180s idle wait)', async () => {
    const db = memoryStore()
    const status = 'paused'
    const storage = { client: db, run: () => ({ id: 'r1', status }) } as unknown as Parameters<
      typeof waitSynthRunTerminal
    >[0]
    const started = Date.now()
    const run = await waitSynthRunTerminal(storage, 'r1', 180_000)
    assert.equal(run.status, 'paused')
    checkPerfBudget({
      file: import.meta.filename,
      name: 'paused-returns-at-once',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    db.close()
  })

  test('the persona.auth_failed event kind is a personaAuthFailed infra class (whole token only)', () => {
    assert.deepEqual(classifyInfraLine('event persona.auth_failed: Persona login failed'), [
      'personaAuthFailed',
    ])
    assert.deepEqual(classifyInfraLine('{"eventKinds":{"persona.auth_failed":1}}'), [
      'personaAuthFailed',
    ])
    for (const clean of ['persona.auth_failed_x', 'my.persona.auth_failed', 'persona auth failed'])
      assert.deepEqual(classifyInfraLine(clean), [], clean)
    const r = scanInfraErrors(['ok', 'persona.auth_failed', 'persona.auth_failed'])
    assert.equal(r.counts.personaAuthFailed, 2)
    assert.deepEqual(r.firstSeenClasses, ['personaAuthFailed'])
  })

  test('collectUpperBoundDiagnostics counts persona.auth_failed and tags the detail', () => {
    const db = memoryStore()
    const ev = db.prepare('INSERT INTO events (run_id, kind, detail) VALUES (?, ?, ?)')
    ev.run('r1', 'persona.auth_failed', '{"error":"401"}')
    ev.run('r2', 'persona.auth_failed', '{"error":"401"}')
    const unscored = { kind: 'unscored', reason: 'contract_not_run' } as const
    const paused = collectUpperBoundDiagnostics({ client: db }, 'r1', [], unscored)
    assert.equal(paused.personaAuthFailed, 1)
    assert.equal(paused.detail, 'persona.auth_failed=1 unscored reason=contract_not_run')
    const clean = collectUpperBoundDiagnostics({ client: db }, 'r3', [], unscored)
    assert.equal(clean.personaAuthFailed, 0)
    assert.equal(clean.detail, 'unscored reason=contract_not_run')
    db.close()
  })
})
