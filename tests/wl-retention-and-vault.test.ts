/**
 * Host-custody invariant with zero key-name guessing: retention GC protects every exchange id a run artifact cites,
 * whatever JSON key holds it (value membership against the run's real `broker_exchanges` ids), and never "protects"
 * ids the run does not own.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { StageError } from '../src/server/core/result/stage-result.ts'
import { listProtectedExchangeIdsForRun } from '../src/server/storage/repos/findings-queries.ts'

function retentionDb(): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec(`
    CREATE TABLE broker_exchanges (id TEXT PRIMARY KEY, run_id TEXT);
    CREATE TABLE findings (run_id TEXT, finding TEXT);
    CREATE TABLE replay_specs (run_id TEXT, spec TEXT, proof_receipt TEXT);
  `)
  const ex = db.prepare('INSERT INTO broker_exchanges VALUES (?, ?)')
  for (const id of ['ex-step-ref', 'ex-exchange-ref', 'ex-receipt-hop', 'ex-unreferenced'])
    ex.run(id, 'run-a')
  ex.run('ex-other-run', 'run-b')
  return db
}

test('retention GC protects exchange ids cited under arbitrary JSON keys (value membership)', () => {
  const db = retentionDb()
  db.prepare('INSERT INTO findings VALUES (?, ?)').run(
    'run-a',
    JSON.stringify({
      title: 'cross-tenant read',
      evidence: {
        steps: [{ ref: 'ex-step-ref', note: 'first hop' }],
        exchangeRef: 'ex-exchange-ref',
      },
      citations: ['ex-other-run'],
    }),
  )
  db.prepare('INSERT INTO replay_specs VALUES (?, ?, ?)').run(
    'run-a',
    '{}',
    JSON.stringify({ chain: { hops: [{ wire: { id: 'ex-receipt-hop' } }] } }),
  )
  const protectedIds = listProtectedExchangeIdsForRun(db, 'run-a')
  assert.deepEqual([...protectedIds].sort(), ['ex-exchange-ref', 'ex-receipt-hop', 'ex-step-ref'])
  assert.equal(protectedIds.has('ex-unreferenced'), false, 'uncited exchanges stay prunable')
  assert.equal(
    protectedIds.has('ex-other-run'),
    false,
    'ids owned by another run are not this run’s evidence',
  )
  assert.equal(
    protectedIds.has('cross-tenant read'),
    false,
    'non-id string leaves never enter the set',
  )
})

test('retention GC fails closed on citation JSON nested past the walk ceiling', () => {
  const db = retentionDb()
  let deep: unknown = 'ex-step-ref'
  for (let i = 0; i < 64; i++) deep = { next: deep }
  db.prepare('INSERT INTO findings VALUES (?, ?)').run('run-a', JSON.stringify(deep))
  assert.throws(
    () => listProtectedExchangeIdsForRun(db, 'run-a'),
    (err: unknown) => err instanceof StageError && err.stageCode === 'corrupt_reference',
  )
})

test('retention GC protects exchange ids cited by stored verification leads', () => {
  const db = retentionDb()
  db.exec(
    'CREATE TABLE verification_leads (run_id TEXT, exchange_ids_json TEXT, evidence_json TEXT)',
  )
  db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?)').run(
    'run-a',
    JSON.stringify(['ex-step-ref', 'ex-other-run']),
    JSON.stringify({ witness: { exchangeId: 'ex-receipt-hop' } }),
  )
  const protectedIds = listProtectedExchangeIdsForRun(db, 'run-a')
  assert.deepEqual([...protectedIds].sort(), ['ex-receipt-hop', 'ex-step-ref'])
  assert.equal(protectedIds.has('ex-unreferenced'), false, 'uncited exchanges stay prunable')
})

test('retention GC fails closed on corrupt verification lead citation JSON', () => {
  const db = retentionDb()
  db.exec(
    'CREATE TABLE verification_leads (run_id TEXT, exchange_ids_json TEXT, evidence_json TEXT)',
  )
  db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?)').run('run-a', '[ex-step-ref', '{}')
  assert.throws(
    () => listProtectedExchangeIdsForRun(db, 'run-a'),
    (err: unknown) => err instanceof StageError && err.stageCode === 'corrupt_reference',
  )
})
