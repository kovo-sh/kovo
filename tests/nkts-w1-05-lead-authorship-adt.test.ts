/**
 * Every board lead names its author (`LeadAuthorship`): only a model-authored lead is stored as `board_lead`, the
 * source-review intake. Real board, emitter, refusal sink, `kovo-board` command, persistence binding and store.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type {
  LeadAuthorship,
  RuntimeSourceLead,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { parseCanonicalOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'

const SHAPE = '/api/items/:id'
const FORK = { kind: 'fork_available' } as const

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-authorship-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Lead authorship',
    seeds: ['https://lead-authorship.example'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Persist board leads.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 200,
    maxRpsPerOrigin: 30,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  const persist = bindSwarmLeadPersistence(store, store.run(runId), [])
  const emitted: RuntimeSourceLead[] = []
  const postSourceLead = (lead: RuntimeSourceLead): void => {
    emitted.push(lead)
    persist(lead)
  }
  const board = new SwarmBoard(() => {})
  const emitter = new SourceLeadEmitter({
    rt: { kernel: { postSourceLead } } as unknown as MinimalSwarmRuntime,
    board,
    workerId: 'w1',
    area: 'src',
    role: { kind: 'subworker', duty: 'prover', brief: 'read handlers' },
    plane: hostOnlyPlaneOf(dir),
    ledger: { sourceRoutes: new SourceRouteSink() },
  })
  const counters: string[] = []
  const frontier = new RefusedWriteFrontier()
  const sink = refusedWriteLeadSink(board, frontier, 'w1', n => {
    counters.push(n)
  })
  return {
    ...{ board, emitted, counters, frontier, sink },
    kovoBoard: (...argv: string[]) => {
      const out = emitter.runBoardCommand(argv, undefined)
      assert.equal(out.exitCode, 0, out.text)
    },
    sources: () => emitted.map(l => l.source),
    intake: () => store.listBoardLeads(runId).map(l => l.text),
  }
}

describe('LeadAuthorship decides the durable source of a board lead', () => {
  it('clean twin: a refused write is a frontier row, never a lead nor review intake', t => {
    const h = harness(t)
    h.sink.refusedWrite('DELETE', SHAPE, FORK)
    assert.deepEqual(h.sources(), [])
    assert.deepEqual(h.intake(), [])
    assert.equal(h.board.leads.rows().length, 0)
    assert.deepEqual(h.frontier.rows(), [{ method: 'DELETE', pathTemplate: SHAPE }])
  })

  it('TP: a kovo-board lead, and its attached route, stay board_lead review intake', t => {
    const h = harness(t)
    h.kovoBoard('lead', 'src', '--route', `DELETE ${SHAPE}`, 'no owner check')
    assert.deepEqual(h.sources(), ['board_lead'])
    assert.deepEqual(h.intake(), ['no owner check'])

    const { seq } = h.board.postLead('w1', 'src', 'unrouted', { kind: 'model_authored' }).event
    h.kovoBoard('attach', String(seq), '--route', `PATCH ${SHAPE}`)
    assert.deepEqual(h.sources(), ['board_lead', 'board_lead', 'board_lead'])
    assert.deepEqual(h.intake(), ['no owner check', 'unrouted'])
  })

  it('a host note never swallows a worker lead of the same text; an identical refusal is one frontier row', t => {
    const h = harness(t)
    h.sink.refusedWrite('DELETE', SHAPE, FORK)
    h.sink.refusedWrite('DELETE', SHAPE, FORK)
    assert.deepEqual(h.counters, Array(2).fill('board.refused_write_registered'))
    assert.equal(h.frontier.rows().length, 1)
    const text = 'the DELETE was refused'
    const route = parseCanonicalOperationKey(`DELETE ${SHAPE}`)
    const anchor = { origin: null, route, oracle: null }
    h.board.postLead('w1', SHAPE, text, { kind: 'host_refused_write' }, anchor)
    const own = h.board.postLead('w1', SHAPE, text, { kind: 'model_authored' }, anchor)
    assert.equal(own.kind, 'posted')
    assert.deepEqual(h.sources(), ['refused_write', 'board_lead'])
  })

  it('every authorship arm has its own source, and only model_authored is review intake', t => {
    const sourceOf = {
      model_authored: 'board_lead',
      host_refused_write: 'refused_write',
    } as const satisfies Record<LeadAuthorship['kind'], RuntimeSourceLead['source']>
    const h = harness(t)
    const kinds = Object.keys(sourceOf) as LeadAuthorship['kind'][]
    for (const kind of kinds) h.board.postLead('w1', 'src', `by ${kind}`, { kind })
    assert.deepEqual(h.sources(), Object.values(sourceOf))
    assert.deepEqual(h.intake(), ['by model_authored'])
  })
})
