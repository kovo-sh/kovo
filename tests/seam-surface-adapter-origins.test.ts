/**
 * Two contracts of the one surface ledger's engine side (hermetic, `$0`, < 5s):
 *   (a) an operation is its origin AND its route: the same path on two origins is two rows, two leads and two settlements;
 *   (b) a round still open when the workers settle is drained before the last coverage spill and the host summary.
 */
import { confirmedOn } from './helpers/attested-operation.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  ROUTE_LEDGER_FILE,
  RunSurfaceAdapter,
} from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { operationMatchesLeadRoute } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tappedHop } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
const OTHER = 'http://svc-b.test'
const OP = 'GET /api/docs/:id'

describe('(a) an operation is its origin and its route', () => {
  test('one path on two origins: two rows, two leads, each settled on its own origin', t => {
    const plane = mkdtempSync(join(tmpdir(), 'kovo-surface-origins-'))
    t.after(() => rmSync(plane, { recursive: true, force: true }))
    const posted: WireAnomaly[] = []
    const counters: string[] = []
    const adapter = new RunSurfaceAdapter({
      target: `${TARGET}/`,
      ledger: new RunSurfaceLedger(),
      counter: name => void counters.push(name),
      personas: [
        { id: 'alice', authenticated: true },
        { id: 'bob', authenticated: true },
      ],
      onAnomaly: a => void posted.push(a),
    })
    const exchanges = [TARGET, OTHER].flatMap(origin =>
      [
        ['alice', 200],
        ['bob', 403],
      ].map(([persona, status], i): ExploreScriptExchange => {
        const hop = tappedHop({
          url: `${origin}/api/docs/7`,
          persona: String(persona),
          status: Number(status),
          exchangeId: `${origin}#${i}`,
          round: 0,
        })
        adapter.recordHop(hop)
        return {
          exchangeId: hop.exchangeId,
          persona: hop.persona,
          method: 'GET',
          path: '/api/docs/7',
          status: hop.status,
          bytes: 2,
          preview: '{}',
          bodyDigest: `sha256:${i}`,
          universe: { kind: 'canonical' as const },
          foreignCanaryHits: [],
        }
      }),
    )
    adapter.foldExplore({ workerId: 'w1', roundId: 'r1', personaCount: 2, plane, exchanges })

    assert.deepEqual(
      adapter.coverage().operations.map(o => [o.origin, o.op, o.state, o.authEvidence.length]),
      [
        [TARGET, OP, 'acted', 2],
        [OTHER, OP, 'acted', 2],
      ],
    )
    assert.deepEqual(
      posted.map(a => [a.servedBy.origin, a.servedBy.target, a.route]),
      [
        [TARGET, true, OP],
        [OTHER, false, OP],
      ],
    )
    assert.equal(posted[1]!.servedBy.origin, 'http://svc-b.test')

    const { rows } = readLedgerRows(plane, 0, () => assert.fail(ROUTE_LEDGER_FILE))
    assert.deepEqual(
      rows.map(r => r.origin),
      [TARGET, TARGET, OTHER, OTHER],
    )
    assert.ok(
      rows.every(r => r.universe.kind !== 'unattested'),
      'a tapped hop attests its universe',
    )

    const confirmedAt = (probeOrigin: string) =>
      proveDispositionOf(
        { oracle: 'cross_tenant_read' },
        { ...confirmedOn(OP), probeOrigin },
      )
    const retired = () => counters.filter(c => c === 'wire_lead.retired.principal_split').length
    adapter.settleProve(confirmedAt(OTHER))
    assert.equal(retired(), 1, "the target's own split stands")
    adapter.settleProve(confirmedAt(TARGET))
    assert.equal(retired(), 2)
  })

  test('a lead naming its origin takes only an operation attested there', () => {
    const matches = (lead: string | null, attested: string | null) =>
      operationMatchesLeadRoute(
        { origin: lead, route: OP },
        { origin: attested, operationKey: 'GET /api/docs/7' },
      )
    assert.equal(matches(TARGET, TARGET), true)
    assert.equal(matches(TARGET, OTHER), false)
    assert.equal(matches(TARGET, null), false, 'an unattested origin proves nothing about it')
    assert.equal(matches(null, OTHER), true, 'a bare route names no origin')
  })
})

describe('(b) open rounds are drained first', () => {
  test('what a drained round records reaches the last spill and the host summary', async t => {
    const scratch = mkdtempSync(join(tmpdir(), 'kovo-surface-drain-'))
    t.after(() => rmSync(scratch, { recursive: true, force: true }))
    const surfaceLedger = new RunSurfaceLedger()
    const { rt, counters } = chaosRuntime({
      runId: 'surface-drain',
      target: TARGET,
      kernel: {
        observedForkBootMs: () => null,
        drainProofs: async () => {
          await new Promise(resolve => setImmediate(resolve))
          surfaceLedger.recordDiscovery({
            source: 'served_spec',
            origin: TARGET,
            method: 'GET',
            path: '/api/late',
          })
        },
      },
      llm: {
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async () => ({
          text: '',
          toolCalls: [
            {
              id: 'c1',
              type: 'function',
              function: {
                name: 'finish_scan',
                arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
              },
            },
          ],
          finishReason: 'tool_calls',
          model: 'fixture',
          usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        }),
      },
    })
    const engineRt: MinimalSwarmRuntime = { ...rt, surfaceLedger, runScratchDir: scratch }
    await codingSwarmEngine.run(engineRt, {
      target: TARGET,
      budgetUsd: 5,
      deadlineMs: undefined,
      signal: undefined,
    })
    assert.equal(counters.get('host_summary.surface.unsent_operations'), 1)
    const spill = readdirSync(scratch, { recursive: true, encoding: 'utf8' }).find(f =>
      f.endsWith('route-coverage.json'),
    )
    assert.ok(spill)
    const { operations } = JSON.parse(readFileSync(join(scratch, spill), 'utf8'))
    assert.deepEqual(
      operations.map((o: { op: string; state: string }) => [o.op, o.state]),
      [['GET /api/late', 'unsent']],
    )
  })
})
