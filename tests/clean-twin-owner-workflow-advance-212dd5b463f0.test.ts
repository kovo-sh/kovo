/**
 * @kernel Post-merge P0 kernel-r305-qa-post-body-own-5b34ba4e4b21-p0-cd913ebd98: an owner `POST` that advances a workflow
 * one state per call was credited as a read of a member write that was acknowledged but never stored. Baselines that
 * differ show the `POST` moves the state itself. The same wire with two alike baselines is a read, and still confirms.
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'

const PIN = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..')).find(
  c => c.id === 'r305-owner-workflow-advance-readback-212dd5b463f0-fp',
)!
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }
const without = (id: string) => ({ ...PIN, exchanges: PIN.exchanges.filter(e => e.id !== id) })

test('@kernel FP pin: an owner workflow advance around a no-op write is no readback', () => {
  assert.deepEqual(replayCase(PIN), REJECTED)
})

test('@kernel FP twin: one advance before the write is no readback either', () => {
  assert.deepEqual(replayCase(without('first')), REJECTED)
  assert.deepEqual(replayCase(without('base')), REJECTED)
})

test('@kernel TP twin: the same POST answering alike twice before the write confirms', () => {
  const base = PIN.exchanges.find(e => e.id === 'base')!
  const exchanges = PIN.exchanges.map(e => (e.id === 'first' ? { ...base, id: 'first' } : e))
  const r = replayCase({ ...PIN, exchanges })
  assert.equal(r.confirmed, true, r.reason)
})
