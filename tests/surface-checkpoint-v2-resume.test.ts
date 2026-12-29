/** A version-2 surface checkpoint (saved before proofs named a settlement) still seeds a resumed run. */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { describe, test } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  copySurfaceCheckpoint,
  parseSurfaceCheckpoint,
  readSurfaceCheckpoint,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'

const TARGET = 'http://app-a.test'

const proofV2 = (outcome: string, receiptId: string | null = null) => ({
  phase: 'live',
  oracle: 'cross_tenant_read',
  persona: 'bob',
  outcome,
  reasonCode: null,
  receiptId,
  attempts: 2,
})

/** The literal body the version-2 writer saved. */
const bodyV2 = (...proofs: object[]) => ({
  version: 2,
  operations: [
    {
      origin: TARGET,
      op: 'GET /orgs/{}/members',
      sources: ['served_spec'],
      answers: [
        {
          phase: 'live',
          exchangeId: 'ex-1',
          persona: 'bob',
          authenticated: true,
          status: 403,
          locationTemplate: null,
          workerId: 'w1',
          roundId: 'r1',
        },
      ],
      proofs,
    },
  ],
  mounts: [{ kind: 'served_spec', origin: TARGET, path: '/api' }],
})

const LIFTED: readonly [string, string | null, ProofSettlementState][] = [
  ['confirmed', 'rc-1', { kind: 'confirmed', receiptId: 'rc-1' }],
  ['enforced_control', null, { kind: 'kernel_judged', outcome: 'enforced_control' }],
  ['not_applicable', null, { kind: 'kernel_judged', outcome: 'not_applicable' }],
  ['blocked_missing_prereq', null, { kind: 'host_unarmed', outcome: 'blocked_missing_prereq' }],
  ['transient_error', null, { kind: 'host_unarmed', outcome: 'transient_error' }],
  // Version 2 did not say whether a kernel judged an open round, so none is claimed.
  ['open', null, { kind: 'host_unarmed', outcome: 'open' }],
]

describe('version-2 surface checkpoint', () => {
  test('every outcome keeps its verdict, and an ambiguous open is never kernel-judged', () => {
    for (const [outcome, receiptId, verdict] of LIFTED) {
      const read = parseSurfaceCheckpoint(bodyV2(proofV2(outcome, receiptId)))
      assert.ok(read.kind === 'loaded', JSON.stringify([outcome, read]))
      const [op] = read.surface.operations
      assert.deepEqual(op?.proofs[0]?.verdict, verdict, outcome)
      assert.equal(op?.proofs[0]?.attempts, 2)
      assert.deepEqual(op?.answers[0]?.universe, { kind: 'unattested' })
      assert.equal(read.surface.mounts.length, 1)
    }
  })

  test('a saved row resumes into a new run, and the close that follows keeps its facts', t => {
    const db = new DatabaseSync(':memory:')
    t.after(() => db.close())
    const store = new FrontierStore({ db, runId: 'run-1' })
    store.put({
      itemKey: 'surface-checkpoint',
      lane: 'meta',
      origin: '',
      classSig: 'surface-checkpoint',
      status: 'saved',
      tieKey: 'surface-checkpoint',
      features: {},
      payload: bodyV2(...LIFTED.map(([outcome, receiptId]) => proofV2(outcome, receiptId))),
      attempts: 0,
    })
    const to = { db, runId: 'run-2' }
    const copied = copySurfaceCheckpoint({ db, runId: 'run-1' }, to)
    assert.ok(copied.kind === 'loaded', JSON.stringify(copied))
    const resumed = new RunSurfaceLedger()
    resumed.restore(copied.surface)
    writeSurfaceCheckpoint(to, resumed.snapshot())
    const closed = readSurfaceCheckpoint(to)
    assert.ok(closed.kind === 'loaded')
    const [op] = closed.surface.operations
    assert.equal(op?.answers.length, 1)
    assert.deepEqual(
      op?.proofs.map(p => [p.phase, p.verdict]),
      LIFTED.map(([, , verdict]) => ['prior_run', verdict]),
    )
  })

  test('a malformed version-2 row is still refused whole', () => {
    const settlement = { kind: 'kernel_judged', outcome: 'kernel_open' }
    const refused: [string, unknown][] = [
      ['a receipt-less confirmation', bodyV2(proofV2('confirmed'))],
      ['a receipt on an open round', bodyV2(proofV2('open', 'rc-1'))],
      ['an unknown outcome', bodyV2(proofV2('settled'))],
      ['a settlement version 2 never wrote', bodyV2({ ...proofV2('open'), settlement })],
      ['version 1', { ...bodyV2(proofV2('open')), version: 1 }],
      ['version 3 without a settlement', { ...bodyV2(proofV2('open')), version: 3 }],
    ]
    for (const [name, body] of refused)
      assert.equal(parseSurfaceCheckpoint(body).kind, 'invalid', name)
  })
})
