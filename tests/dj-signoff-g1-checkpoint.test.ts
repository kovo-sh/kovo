/**
 * An operation that owes `input_execution` on undeclared fields still owes it after a pause (Rung 1, hermetic, `$0`): hops
 * through the surface adapter, verdicts on the ledger, and the real checkpoint row between sessions. The checkpoint holds
 * how many untested undeclared fields it dropped, never their names. No internal mock.
 */
import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProbedInput } from '../src/server/core/coverage/surface-ledger-types.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  asPriorRun,
  parseSurfaceCheckpoint,
  readSurfaceCheckpoint,
  surfaceCheckpointOf,
  writeSurfaceCheckpoint,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { sentParamsOf } from '../src/server/protocol/sent-params.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { CREDENTIAL_SLOT } from './helpers/closed-schema.ts'

const ORIGIN = 'http://app-a.test'
const db = new DatabaseSync(':memory:')
after(() => db.close())
let runs = 0

const named = (...names: string[]): ProbedInput => ({
  kind: 'params',
  params: names.map(name => ({ plane: 'body', name })),
})

/** One session on `POST /notes`, whose spec declares the body fields `declared` (and the credential, when named). */
function session(declared: readonly string[] = [], ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [{ id: 'bob', authenticated: true }],
  })
  const paramSlots = declared.map(name =>
    name === CREDENTIAL_SLOT.name ? CREDENTIAL_SLOT : { name, location: 'body' },
  )
  if (declared.length > 0)
    adapter.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/notes', paramSlots } as never])
  const savedCount = () =>
    surfaceCheckpointOf(ledger.snapshot()).operations.map(o => o.undeclaredSentCount)
  return {
    ...{ ledger, savedCount },
    send: (fields: Record<string, unknown>) => {
      const headers = { 'content-type': 'application/json' }
      const hop = tappedHop({
        ...{
          url: `${ORIGIN}/notes`,
          persona: 'bob',
          exchangeId: 'w0',
          method: 'POST',
          status: 201,
        },
        req: { headers, body: JSON.stringify(fields) },
      })
      adapter.recordHop(hop)
      const body = JSON.stringify(fields)
      adapter.recordSentParams(hop, sentParamsOf({ method: 'POST', path: '/notes', headers, body }))
    },
    /** One `xss_stored` refutation. */
    refute: (probedInput?: ProbedInput) => {
      const { kind } = ledger.recordProve({
        ...{ origin: ORIGIN, method: 'POST', path: '/notes', oracle: 'xss_stored', persona: 'bob' },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        ...{ reasonCode: 'public_operation_veto', probedInput },
      })
      assert.equal(kind, 'recorded')
    },
    /** Whether the row and the open-work counts, which must agree, still owe `input_execution`. */
    owes: (): boolean => {
      const { open, openWork } = adapter.tally()
      const [row, ...more] = open
      assert.ok(row !== undefined && more.length === 0)
      const owed = row.outstandingProofFamilies.includes('input_execution')
      assert.equal(openWork.unprovedInputExecutionCount, owed ? 1 : 0)
      return owed
    },
    /** Pause and resume through the saved row, which names none of `secret`. */
    resume: (...secret: string[]) => {
      const options = { db, runId: `run-${++runs}` }
      writeSurfaceCheckpoint(options, ledger.snapshot())
      const read = readSurfaceCheckpoint(options)
      assert.ok(read.kind === 'loaded')
      const saved = JSON.stringify(read.surface)
      for (const name of secret) assert.ok(!saved.includes(name), name)
      const next = new RunSurfaceLedger()
      next.restore(read.surface)
      return session(declared, next)
    },
  }
}

describe('undeclared fields across a checkpoint', () => {
  it('two of them and one verdict stay open across two pauses', () => {
    const first = session()
    first.send({ title: 'v', callback: 'v' })
    first.refute()
    assert.equal(first.owes(), true)
    const second = first.resume('title', 'callback')
    assert.equal(second.owes(), true)
    assert.deepEqual(second.savedCount(), [2])
    const third = second.resume('title', 'callback')
    assert.equal(third.owes(), true)
    assert.deepEqual(third.savedCount(), [2])
  })

  it('one beside a declared field stays open once a verdict named the declared one', () => {
    const s = session(['title'])
    s.send({ title: 'v', callback: 'v' })
    s.refute(named('title'))
    assert.equal(s.owes(), true)
    assert.equal(s.resume('callback').owes(), true)
    const unnamed = session(['title'])
    unnamed.send({ title: 'v', callback: 'v' })
    unnamed.refute()
    assert.equal(unnamed.resume('callback').owes(), true)
  })

  it('a sole refuted one stays open under a schema too, whether or not its verdict named it', () => {
    for (const probed of [undefined, named('title')]) {
      const schemaless = session()
      schemaless.send({ title: 'v' })
      schemaless.refute(probed)
      assert.equal(schemaless.owes(), true)
      const s = session([CREDENTIAL_SLOT.name])
      s.send({ title: 'v' })
      s.refute(probed)
      assert.equal(s.owes(), true, 'its other sinks are untried')
      const resumed = s.resume('title')
      assert.equal(resumed.owes(), true)
      assert.equal(resumed.resume('title').owes(), true)
    }
  })

  it('counts leaves only, less the tested ones, and adds what a later session drops', () => {
    const s = session()
    s.send({ meta: { region: 'v', locale: 'v' }, title: 'v' })
    assert.deepEqual(s.savedCount(), [3])
    s.refute(named('title'))
    assert.deepEqual(s.savedCount(), [2])
    const resumed = s.resume('region', 'locale', 'title')
    resumed.send({ callback: 'v' })
    assert.deepEqual(resumed.savedCount(), [3])
    assert.equal(resumed.owes(), true)
  })

  it('writes no count when nothing was dropped; an older row and another run hold none', () => {
    const clean = session(['title'])
    clean.send({ title: 'v' })
    assert.deepEqual(clean.savedCount(), [undefined])
    const s = session()
    s.send({ title: 'v', callback: 'v' })
    const body = JSON.parse(JSON.stringify(surfaceCheckpointOf(s.ledger.snapshot())))
    const read = parseSurfaceCheckpoint(body)
    assert.ok(read.kind === 'loaded')
    assert.deepEqual(
      asPriorRun(read.surface).operations.map(o => o.undeclaredSentCount),
      [0],
    )
    delete body.operations[0].undeclaredSentCount
    const older = parseSurfaceCheckpoint(body)
    assert.ok(older.kind === 'loaded')
    assert.equal(older.surface.operations[0]?.undeclaredSentCount, 0)
    body.operations[0].undeclaredSentCount = -1
    assert.equal(parseSurfaceCheckpoint(body).kind, 'invalid')
  })
})
