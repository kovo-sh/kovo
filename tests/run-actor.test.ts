/**
 * Typed-code contract of settlement race classification: `classifyKnownSettlementRace` maps deleted-run races
 * from structured SQLite result codes (`errcode` 787) and `RunNotFoundError`, never from English constraint text.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'
import { classifyKnownSettlementRace } from '../src/server/run-disposers.ts'
import * as facade from '../src/server/run-actor.ts'

test('settlement race classifier keys deleted-run races on typed codes, not constraint text', () => {
  const fk = Object.assign(new Error('constraint failed'), {
    code: 'ERR_SQLITE_ERROR',
    errcode: 787,
  })
  assert.equal(classifyKnownSettlementRace(fk), 'run_not_found')
  assert.equal(classifyKnownSettlementRace(new RunNotFoundError()), 'run_not_found')
  assert.equal(
    classifyKnownSettlementRace(new Error('wrapped', { cause: new RunNotFoundError() })),
    'run_not_found',
  )
  // English constraint prose without the structured result code is no longer a classified race.
  assert.equal(classifyKnownSettlementRace(new Error('FOREIGN KEY constraint failed')), null)
  assert.equal(classifyKnownSettlementRace(new Error('no such run')), null)
  const otherConstraint = Object.assign(new Error('FOREIGN KEY constraint failed'), {
    errcode: 2067,
  })
  assert.equal(classifyKnownSettlementRace(otherConstraint), null)
})
