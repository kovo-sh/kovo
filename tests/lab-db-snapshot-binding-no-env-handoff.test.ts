/**
 * pmr-911cc7d2b678: no launcher writes a child-process DB snapshot scope handoff, so the binding module exposes no env
 * reader: a run's DB snapshot scope comes only from its own LabRunner or an attachable origin (`run-session.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import * as binding from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'

test('lab DB snapshot binding exports only the port binder (no unwritten env scope handoff reader)', () => {
  assert.deepEqual(Object.keys(binding).sort(), ['bindLabDbSnapshotPort'])
})
