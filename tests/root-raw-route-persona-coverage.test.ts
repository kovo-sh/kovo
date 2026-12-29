/**
 * Raw route coverage for the Root (Rung 1, hermetic, `$0`, < 5s):
 *
 *   - `RunSurfaceAdapter.coverage()` lists every named and sent operation once, with its raw answers; a prove retires none;
 *   - the footer and every `wait_for_workers` result carry the live route count and the `route-coverage.json` path;
 *   - `finish_scan` is accepted on the first call with every list open (zero forced continue, zero turn/phase gate).
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { RouteCoverageFacts } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RootHostSummary } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  RunSurfaceAdapter,
  type RunSurfaceAdapterOptions,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  EMPTY_COVERAGE,
  emptySurfaceHost,
  EMPTY_TALLY,
  surfaceRow,
} from './helpers/root-surface-host.ts'
import { discoveredRoutes, liveRoutes, sentRoutes } from './helpers/route-coverage.ts'

const TARGET = 'http://127.0.0.1:9'
const NOW = 1_000_000
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'route-probe-cov-'))
  dirs.push(d)
  return d
}

const PERSONAS: readonly RunSurfaceAdapterOptions['personas'][number][] = [
  { id: 'owner', authenticated: true },
  { id: 'peer', authenticated: true },
  { id: 'anon', authenticated: false },
]

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})
const confirm = (opId: string, oracle = 'cross_tenant_read') =>
  proveDispositionOf({ oracle, opId }, { confirmed: true, receiptId: 'rc' })

describe('RunSurfaceAdapter.coverage: raw route x persona facts', () => {
  it('lists every discovered and sent route with its raw answers; a prove retires none', () => {
    const ledger = new RunSurfaceAdapter({
      ledger: new RunSurfaceLedger(),
      target: TARGET,
      counter: () => {},
      personas: PERSONAS,
      onAnomaly: () => {},
    })
    const plane = tmp()
    const wireIndexFile = join(plane, 'wire-index.jsonl')
    const frame = (method: string, url: string, line: number) =>
      JSON.stringify({ method, url, persona: 'owner', status: 200, visit: 'v1', line })
    writeFileSync(
      wireIndexFile,
      `${[
        frame('GET', '/api/alpha/7', 1),
        frame('GET', '/api/beta', 2),
        frame('POST', '/api/gamma', 3),
      ].join('\n')}\n`,
    )
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      personaCount: 3,
      plane,
      exchanges: [
        ex('owner', 'GET', '/api/beta', 200),
        ex('owner', 'GET', '/api/delta/1', 404),
        ex('peer', 'GET', '/api/delta/2', 404),
        ex('anon', 'GET', '/api/eps', 404),
        ex('owner', 'GET', '/api/eps', 200),
      ],
    })
    ledger.foldWireIndex(wireIndexFile)
    const wire = (op: string) => ({ op, sources: ['wire_index'] })
    const drew = (persona: string, status: number) => ({ persona, status, locationTemplate: null })
    const seen = () => ({
      live: liveRoutes(ledger),
      sent: sentRoutes(ledger),
      discovered: discoveredRoutes(ledger),
    })
    const expected = {
      live: [
        { op: 'GET /api/beta', statuses: [200], liveExemplar: null },
        { op: 'GET /api/eps', statuses: [200], liveExemplar: null },
      ],
      sent: [
        { op: 'GET /api/beta', sightings: [drew('owner', 200)] },
        { op: 'GET /api/delta/:id', sightings: [drew('owner', 404), drew('peer', 404)] },
        { op: 'GET /api/eps', sightings: [drew('anon', 404), drew('owner', 200)] },
      ],
      // One row per operation: `GET /api/beta` was sent first and named by the browser frame later.
      discovered: [wire('GET /api/beta'), wire('GET /api/alpha/:id'), wire('POST /api/gamma')],
    }
    assert.deepEqual(seen(), expected)
    ledger.settleProve(confirm('GET /api/beta'))
    ledger.settleProve(confirm('POST /api/gamma'))
    assert.deepEqual(seen(), expected)
  })
})

function rootOf(routes: RouteCoverageFacts) {
  const counters: string[] = []
  const summaries: RootHostSummary[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async (_waitSec, hostSummary) => {
      summaries.push(hostSummary())
      return { text: '{}', reports: 0, openLeads: 0 }
    },
    provesRun: () => ({ authz: 5, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    surfaceTally: () => ({ ...EMPTY_TALLY, discovered: 1, wireSent: 1, unsent: 1, live: 1 }),
    routeCoverage: () => routes,
    spendUsd: () => 0.5,
    elapsedSec: () => 100,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 2, deadlineMs: NOW + 480_000, concurrencyTopology: { explicitOverride: 3 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const call = (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  return { root, counters, summaries, call }
}

const OPEN: RouteCoverageFacts = {
  ...EMPTY_COVERAGE,
  operations: [
    surfaceRow('GET /api/delta/:id', { state: 'sent', liveExemplar: '/api/delta/7' }),
    surfaceRow('POST /api/gamma', { sources: ['declared_spec'] }),
  ],
  anchoredDirs: ['src/admin/'],
  unvisitedDirs: [],
}

describe('Root dynamic observation: raw route summary, remaining wall time, free finish_scan', () => {
  it('carries the live route count, the file path and the open work, never a route no one was served', async () => {
    const { root, summaries, call } = rootOf(OPEN)
    const hostDir = tmp()
    root.bindSharedPlane({ hostDir, mountedAt: '/kovo-shared' })
    await root.flushRouteCoverage()
    const footer = root.hostFacts()
    assert.match(footer, /^left=\$1\.50 \(75%\) \/ 480s /)
    assert.match(
      footer,
      / unsent_operations=1 live_routes=1 verbs_sent\([^)]*\) declared_spec_ops=0 route_coverage=\/kovo-shared\/route-coverage\.json$/,
    )
    assert.doesNotMatch(footer, /must|should|before finishing|continue/i, 'zero coaching prose')

    await call('wait_for_workers', { waitSec: 1 })
    assert.deepEqual(summaries, [
      {
        activeChildren: 0,
        maxChildren: 2,
        liveRoutes: 1,
        getOnlyPaths: 0,
        unsentAllowedPaths: 0,
        routeCoverageFile: '/kovo-shared/route-coverage.json',
        verbsSent: {},
        spendUsd: 0.5,
        budgetUsd: 2,
        secondsLeft: 480,
        openWork: 'idle_worker_slots=2 unproved_served_2xx=0',
        unprovedServedWrites: [],
        unprovedServedReads: [],
        singlePersonaServedOps: [],
      },
    ])
    assert.deepEqual(JSON.parse(readFileSync(join(hostDir, 'route-coverage.json'), 'utf8')), OPEN)
  })

  it('accepts finish_scan on the very first call with every coverage list open', async () => {
    const { root, counters, call } = rootOf(OPEN)
    root.acknowledgeDeliveries()
    const out = await call('finish_scan', { disposition: 'inconclusive', summary: 'done' })
    assert.equal(out.kind, 'finished', 'zero forced continue, zero turn/phase gate')
    assert.ok(counters.includes('root.finish.inconclusive'))
  })
})
