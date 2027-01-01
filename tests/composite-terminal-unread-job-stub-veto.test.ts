/**
 * A terminal DELETE answered 202 with a job / handle stub never confirms a `broken_access_control` composite, also when
 * the stub repeats a JSON key. Such a text has two readings (first-wins, last-wins), and `isJobOrHandleStub` types
 * neither, so `verifyTerminalImpactGate` (composite-receipt-6.ts) tests each one. A record that repeats a key is a stub in
 * neither reading and keeps confirming.
 *
 * Seed: the `kpv2-other-member-entity-bfla-tp` corpus TP (bound 403 control, no v8 family, no post-chain readback),
 * with the control and probe changed to DELETE. Replayed through the real composite kernel (`replayCase`).
 */
import assert from 'node:assert/strict'
import { dirname, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'

import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SEED_ID = 'kpv2-other-member-entity-bfla-tp'
const REJECT = 'terminal_impact/terminal_impact_unproven'
type Ex = { id: string; method: string; status: number; body?: string; requestJson?: unknown }
const seed = loadCorpus(ROOT).find(c => c.id === SEED_ID)!
const exchangesOf = (c: CorpusCase): Ex[] => (c as unknown as { exchanges: Ex[] }).exchanges

/** The seed with its 403 control and its probe both sent as DELETE; the probe answers `status` with `body`. */
const deleteCase = (status: number, body: string): CorpusCase =>
  ({
    ...seed,
    exchanges: exchangesOf(seed).map(e => {
      if (e.id === 'ctl') return { ...e, method: 'DELETE', requestJson: undefined }
      if (e.id === 'prb') return { ...e, method: 'DELETE', status, body, requestJson: undefined }
      return e
    }),
  }) as unknown as CorpusCase

describe('a job-stub terminal that repeats a key never clears the composite stub veto', () => {
  it('the DELETE seed with a substantive record body confirms (the gate is reachable)', () => {
    assert.ok(seed, `${SEED_ID} is in the corpus`)
    const body = '{"id":"doc_77120","tenantId":"tenant-a","status":"deleted"}'
    assert.equal(replayCase(deleteCase(200, body)).confirmed, true)
  })

  it('clean twin: a single-reading 202 job stub rejects terminal_impact_unproven', () => {
    assert.deepEqual(replayCase(deleteCase(202, '{"jobId":"j1","status":"queued"}')), {
      confirmed: false,
      reason: REJECT,
    })
  })

  const repeatedKeyStubs: Record<string, string> = {
    'same value twice': '{"jobId":"j1","status":"queued","status":"queued"}',
    'different values': '{"jobId":"j1","status":"accepted","status":"queued"}',
    'repeated handle': '{"jobId":"j1","jobId":"j2","status":"queued"}',
    'nested in a wrapper': '{"data":{"jobId":"j1","status":"queued","status":"queued"}}',
    'a stub in the last-wins reading only':
      '{"data":{"id":"doc_77120","tenantId":"tenant-a","title":"Plan","owner":"helper_a"},"data":{"jobId":"j1","status":"queued"}}',
    'a stub in the first-wins reading only':
      '{"data":{"jobId":"j1","status":"queued"},"data":{"id":"doc_77120","tenantId":"tenant-a","title":"Plan","owner":"helper_a"}}',
  }
  for (const [name, body] of Object.entries(repeatedKeyStubs))
    it(`FP pin: a repeated-key 202 job stub rejects (${name})`, () => {
      assert.deepEqual(replayCase(deleteCase(202, body)), { confirmed: false, reason: REJECT })
    })

  const repeatedKeyRecords: Record<string, string> = {
    'same value twice':
      '{"id":"doc_77120","tenantId":"tenant-a","status":"deleted","status":"deleted"}',
    'different values':
      '{"id":"doc_77120","tenantId":"tenant-a","title":"Plan","status":"draft","status":"deleted"}',
  }
  for (const [name, body] of Object.entries(repeatedKeyRecords))
    it(`TP twin: a deleted record that repeats a key still confirms (${name})`, () => {
      assert.equal(replayCase(deleteCase(200, body)).confirmed, true)
    })
})
