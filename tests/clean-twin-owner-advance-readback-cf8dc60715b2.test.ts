/**
 * @kernel P0 kernel-r305-qa-post-body-own-5b34ba4e4b21-p0-f73f9164f0: a bodyless owner `POST` action (toggle, advance)
 * beside an ignored terminal write is no readback, whether it is sent once on each side, its baselines already differ, or
 * a later repeat has converged. The same `POST` answering alike twice before the write still confirms. The clean-twin
 * fuzzer builds the class through `moveStateByOwnerPost` (Family BV).
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import { loadCorpus, replayCase } from '../scripts/lib/tp-invariance-replay.mts'

const PIN = loadCorpus(resolve(dirname(fileURLToPath(import.meta.url)), '..')).find(
  c => c.id === 'pmr-owner-advance-post-readback-cf8dc60715b2-fp',
)!
const REJECTED = { confirmed: false, reason: 'terminal_impact/terminal_impact_unproven' }
const without = (...ids: string[]) => ({
  ...PIN,
  exchanges: PIN.exchanges.filter(e => !ids.includes(e.id)),
})

test('@kernel FP pin: differing baselines and a converged later repeat are no readback', () => {
  assert.deepEqual(replayCase(PIN), REJECTED)
})

test('@kernel FP twins: each quoted shape of the owner action rejects on its own', () => {
  assert.deepEqual(replayCase(without('first', 'again')), REJECTED, 'one before and one after')
  assert.deepEqual(replayCase(without('again')), REJECTED, 'differing baselines')
  assert.deepEqual(replayCase(without('first')), REJECTED, 'converged later repeat')
})

test('@kernel TP twin: the same POST leaving the state alone before the write confirms', () => {
  const base = PIN.exchanges.find(e => e.id === 'base')!
  const twin = {
    ...PIN,
    exchanges: PIN.exchanges.map(e => (e.id === 'first' ? { ...base, id: 'first' } : e)),
  }
  const r = replayCase(twin)
  assert.equal(r.confirmed, true, r.reason)
})
