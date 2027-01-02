/** The durable surface checkpoint: a lossless round trip, a fail-closed read, and a copy that never overwrites. */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  copySurfaceCheckpoint,
  parseSurfaceCheckpoint,
  readSurfaceCheckpoint,
  surfaceCheckpointOf,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { buildRunCoverageSummary } from '../src/server/orchestration/run-coverage-summary.ts'
import { FrontierStore } from '../src/server/storage/repos/frontier-store.ts'
import { FRONTIER_ITEMS_TABLE } from '../src/server/storage/schema-control-plane.ts'
import { judgedVerdictOf } from './helpers/proof-settlement.ts'

const TARGET = 'http://app-a.test'
const OTHER = 'http://svc-b.test:8080'

function recorded(): RunSurfaceLedger {
  const ledger = new RunSurfaceLedger()
  const discover = (origin: string, method: string, path: string) =>
    ledger.recordDiscovery({ source: 'served_spec', origin, method, path })
  discover(TARGET, 'GET', '/orgs/{orgId}/members')
  discover(OTHER, 'POST', '/graphql#gql:mutation:renameItem')
  discover(TARGET, 'POST', '/index.php?action=approve')
  ledger.recordExchange({
    origin: TARGET,
    method: 'GET',
    path: '/orgs/42/members',
    exchangeId: 'ex-1',
    universe: { kind: 'fork', forkId: 'fork-1', baselineEpoch: { kind: 'unread' } },
    persona: 'bob',
    authenticated: true,
    status: 403,
    locationTemplate: null,
    credentialBearing: { kind: 'none' } as const,
    wireObservedServedIdParams: [],
    attestedOwners: [],
    workerId: 'w1',
    roundId: 'r1',
    liveExemplar: null,
  })
  const prove = {
    origin: TARGET,
    method: 'GET',
    path: '/orgs/42/members',
    oracle: 'cross_tenant_read',
    reasonCode: null,
  }
  const settle = (persona: string, outcome: 'open' | 'enforced_control' | 'transient_error') =>
    ledger.recordProve({
      attestedOwners: [],
      wireObservedServedIdParams: [],
      ...prove,
      persona,
      verdict: judgedVerdictOf(outcome),
    })
  settle('bob', 'open')
  settle('bob', 'enforced_control')
  settle('eve', 'transient_error')
  ledger.recordMount({ kind: 'served_spec', origin: TARGET, path: '/api' })
  return ledger
}

function store(t: TestContext) {
  const db = new DatabaseSync(':memory:')
  t.after(() => db.close())
  return (runId: string) => ({ db, runId })
}

/** A checkpoint body as it comes back from disk, with `edit` applied. */
const tampered = (edit: (body: any) => void): unknown => {
  const body = JSON.parse(JSON.stringify(surfaceCheckpointOf(recorded().snapshot())))
  edit(body)
  return body
}

describe('surface checkpoint', () => {
  test('every fact survives the round trip, marked resumed', t => {
    const run = store(t)
    const before = recorded().snapshot()
    writeSurfaceCheckpoint(run('run-1'), before)
    const read = readSurfaceCheckpoint(run('run-1'))
    assert.ok(read.kind === 'loaded')
    const resumed = new RunSurfaceLedger()
    resumed.restore(read.surface)
    const after = resumed.snapshot()
    assert.deepEqual(after.mounts, before.mounts)
    assert.deepEqual(
      after.operations,
      before.operations.map(o => ({
        ...o,
        answers: o.answers.map(a => ({ ...a, phase: 'resumed' })),
        proofs: o.proofs.map(p => ({ ...p, phase: 'resumed' })),
      })),
    )
  })

  test('one meta row, never an obligation lead', t => {
    const run = store(t)
    writeSurfaceCheckpoint(run('run-1'), recorded().snapshot())
    writeSurfaceCheckpoint(run('run-1'), recorded().snapshot())
    const frontier = new FrontierStore(run('run-1'))
    assert.equal(frontier.count({ lane: 'meta' }), 1)
    assert.equal(frontier.count({ lane: 'lead' }), 0)
  })

  test('a run without one is absent; any tampered body is refused whole', t => {
    assert.deepEqual(readSurfaceCheckpoint(store(t)('run-1')), { kind: 'absent' })
    const refused: [string, unknown][] = [
      ['not a record', null],
      ['another version', tampered(b => (b.version = 1))],
      ['an unknown field', tampered(b => (b.operations[0].verdict = 'confirmed'))],
      ['a respelled key', tampered(b => (b.operations[0].op = 'GET /orgs/42/members'))],
      ['a non-canonical origin', tampered(b => (b.operations[0].origin = `${TARGET}/`))],
      ['a repeated operation', tampered(b => b.operations.push(b.operations[0]))],
      [
        'a receipt-less confirmation',
        tampered(b => (b.operations[0].proofs[0].verdict = { kind: 'confirmed' })),
      ],
      ['an answer without its universe', tampered(b => delete b.operations[0].answers[0].universe)],
      ['a mount off its origin', tampered(b => (b.mounts[0].origin = 'nowhere'))],
    ]
    for (const [name, body] of refused)
      assert.equal(parseSurfaceCheckpoint(body).kind, 'invalid', name)
    assert.equal(parseSurfaceCheckpoint(tampered(() => {})).kind, 'loaded', 'clean twin')
  })

  test('a row cut off mid-JSON is refused, never thrown, and is never copied', t => {
    const run = store(t)
    writeSurfaceCheckpoint(run('run-1'), recorded().snapshot())
    const { changes } = run('run-1')
      .db.prepare(
        `UPDATE ${FRONTIER_ITEMS_TABLE}
         SET payload_json = substr(payload_json, 1, length(payload_json) / 2) WHERE run_id = ?`,
      )
      .run('run-1')
    assert.equal(changes, 1)
    const malformed = { kind: 'invalid', reason: 'malformed_json' }
    assert.deepEqual(readSurfaceCheckpoint(run('run-1')), malformed)
    assert.deepEqual(copySurfaceCheckpoint(run('run-1'), run('run-2')), malformed)
    assert.deepEqual(readSurfaceCheckpoint(run('run-2')), { kind: 'absent' })
  })

  test('a mount whose valid URL is not spelled as its canonical origin is refused', () => {
    for (const origin of [`${TARGET}/`, `${TARGET}:80`, 'http://APP-A.test', `${TARGET}/api`])
      assert.deepEqual(
        parseSurfaceCheckpoint(tampered(b => (b.mounts[0].origin = origin))),
        { kind: 'invalid', reason: 'mount_origin_not_canonical' },
        origin,
      )
  })

  test('a version-3 row loads: its answers are unattested, its three verdict fields one verdict', () => {
    const v3 = (proof: object) =>
      parseSurfaceCheckpoint(
        tampered(b => {
          b.version = 3
          delete b.operations[0].answers[0].universe
          const {
            verdict: _v,
            attestedOwners: _o,
            wireObservedServedIdParams: _w,
            ...rest
          } = b.operations[0].proofs[0]
          b.operations[0].proofs = [{ ...rest, ...proof }]
        }),
      )
    const judged = (outcome: string) => ({ kind: 'kernel_judged', outcome })
    const unjudged = (gap: string) => ({ kind: 'unjudged', gap })
    const lifted: [string, object, string | null, ProofSettlementState][] = [
      ['confirmed', judged('confirmed'), 'rc-1', { kind: 'confirmed', receiptId: 'rc-1' }],
      ['open', judged('kernel_open'), null, judgedVerdictOf('open')],
      ['enforced_control', judged('enforced_control'), null, judgedVerdictOf('enforced_control')],
      ['open', unjudged('host_unarmed'), null, { kind: 'host_unarmed', outcome: 'open' }],
      ['transient_error', unjudged('transient_error'), null, judgedVerdictOf('transient_error')],
    ]
    for (const [outcome, settlement, receiptId, verdict] of lifted) {
      const read = v3({ outcome, settlement, receiptId })
      assert.ok(read.kind === 'loaded', JSON.stringify([outcome, read]))
      const [op] = read.surface.operations
      assert.deepEqual(op?.answers[0]?.universe, { kind: 'unattested' })
      assert.deepEqual(op?.proofs[0]?.verdict, verdict)
    }
    for (const [outcome, settlement, receiptId] of [
      ['confirmed', judged('confirmed'), null],
      ['confirmed', judged('kernel_open'), null],
      ['open', judged('kernel_open'), 'rc-1'],
      ['enforced_control', unjudged('host_unarmed'), null],
    ] as const)
      assert.equal(v3({ outcome, settlement, receiptId }).kind, 'invalid', outcome)
  })

  test("a copied fact is the prior run's: never counted as this run's verdict, however often it reopens", t => {
    const run = store(t)
    writeSurfaceCheckpoint(run('run-1'), recorded().snapshot())
    copySurfaceCheckpoint(run('run-1'), run('run-2'))
    const reopened = new RunSurfaceLedger()
    const copied = readSurfaceCheckpoint(run('run-2'))
    assert.ok(copied.kind === 'loaded')
    reopened.restore(copied.surface)
    const surface = reopened.snapshot()
    const { operations } = surface
    const phases = operations.flatMap(o => [...o.answers, ...o.proofs].map(f => f.phase))
    assert.deepEqual([...new Set(phases)], ['prior_run'])
    const facts = {
      routes: [],
      moduleRoutes: [],
      observed: [],
      secrets: [],
      stopReason: 'completed',
    }
    const { outcomes } = buildRunCoverageSummary({
      sensorHealth: { kind: 'not_recorded' },
      ...facts,
      checkpoint: { kind: 'loaded', surface },
    })
    assert.equal(outcomes.enforced_control + outcomes.transient_error + outcomes.open, 0)
  })

  test('a copy seeds a new run and never replaces what that run already holds', t => {
    const run = store(t)
    assert.equal(copySurfaceCheckpoint(run('run-1'), run('run-2')).kind, 'absent')
    writeSurfaceCheckpoint(run('run-1'), recorded().snapshot())
    assert.equal(copySurfaceCheckpoint(run('run-1'), run('run-2')).kind, 'loaded')
    writeSurfaceCheckpoint(run('run-2'), new RunSurfaceLedger().snapshot())
    assert.equal(copySurfaceCheckpoint(run('run-1'), run('run-2')).kind, 'kept')
    const own = readSurfaceCheckpoint(run('run-2'))
    assert.ok(own.kind === 'loaded' && own.surface.operations.length === 0)
  })

  test('the run report counts one outcome per judged (operation, oracle, persona): the strongest', () => {
    const surface = recorded().snapshot()
    const summary = buildRunCoverageSummary({
      sensorHealth: { kind: 'not_recorded' },
      routes: [],
      moduleRoutes: [],
      observed: [],
      checkpoint: { kind: 'loaded', surface },
      secrets: [],
      stopReason: 'completed',
    })
    assert.equal(summary.outcomes.enforced_control, 1, 'bob: open, then enforced')
    assert.equal(summary.outcomes.transient_error, 1)
    assert.equal(summary.outcomes.open, 0)
    assert.deepEqual(summary.settledByTier, { tier0: 0, tier1: 0, tier2: 1, unattributed: 0 })
  })
})
