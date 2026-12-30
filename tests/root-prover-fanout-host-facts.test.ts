/**
 * Operations no prove has reached stay in the Root's sight ahead of the unread-file counts (< 5s, `$0`):
 *   - over the production engine and a real code graph, every request extends the earlier one byte for byte while the
 *     `unproved_*` facts ride the newest message only, and `finish_scan` is accepted with all of them open;
 *   - over the real ledger and adapter, the three facts are exact: a kernel verdict closes an operation, a dead or
 *     single-persona answer opens none, and a collection is matched on its own origin and template alone.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { rmSync } from 'node:fs'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { writeCodeGraphCorpus } from './helpers/code-graph-corpus.ts'
import { bash, progressOf, runRootOverCorpus } from './helpers/code-graph-root-run.ts'
import { judgedVerdictOf } from './helpers/proof-settlement.ts'
import { readyCodeGraph } from './helpers/ready-code-graph.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TARGET = 'http://app-a.test'
const sha256 = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

describe('the Root over a real code graph', () => {
  it('reads unproved routes ahead of unvisited files on an append-only tail, and is never held by them', async t => {
    const repo = writeCodeGraphCorpus()
    t.after(() => rmSync(repo, { recursive: true, force: true }))
    const { seen, coverage } = await runRootOverCorpus(repo, [
      bash("kovo-board route - <<'EOF'\nGET /admin app/views.py:14\nEOF"),
      bash('ls /repos'),
      bash("kovo-board route - <<'EOF'\nGET /users/:id web/api.ts:4\nEOF"),
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ])
    assert.equal(seen.length, 4, 'finish_scan is accepted on its first call')
    for (const [i, messages] of seen.entries()) {
      if (i === 0) continue
      const prior = seen[i - 1]!
      assert.equal(sha256(messages.slice(0, prior.length)), sha256(prior), `turn ${i} prefix`)
    }
    const [, first, idle, second] = seen.map(progressOf)
    const at = (line: string, fact: string): number => {
      const i = line.indexOf(fact)
      assert.ok(i >= 0, `${fact} in ${line}`)
      return i
    }
    for (const [line, n] of [
      [first!, 1],
      [second!, 2],
    ] as const)
      assert.ok(at(line, ` unproved_source_routes=${n} `) < at(line, ' unvisited_graph_dirs='))
    // Nothing changed on this turn: the open counts and the coverage file pointer repeat, no other count does.
    at(idle!, ' route_coverage=')
    at(idle!, ' unproved_source_routes=1 ')
    assert.doesNotMatch(idle!, /unvisited_graph/)
    assert.deepEqual(
      coverage[3]!.unproved_source_routes.map(r => r.op),
      ['GET /admin', 'GET /users/:id'],
    )
  })
})

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger,
    counter: () => {},
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  return {
    adapter,
    answer: (method: string, path: string, persona: string, status: number, origin = TARGET) => {
      const exchangeId = `ex-${++n}`
      const by = {
        exchangeId,
        persona,
        authenticated: true,
        status,
        locationTemplate: null,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
      const universe = { kind: 'canonical' } as const
      const round = { universe, workerId: 'w1', roundId: `r${n}`, liveExemplar: null }
      const out = ledger.recordExchange({ origin, method, path, ...by, ...round })
      assert.equal(out.kind, 'recorded')
    },
    prove: (method: string, path: string, persona = 'alice') => {
      const verdict = judgedVerdictOf('open')
      const by = {
        oracle: 'intra_tenant_rbac',
        persona,
        verdict,
        reasonCode: 'public_operation_veto',
      }
      assert.equal(
        ledger.recordProve({
          attestedOwners: [],
          wireObservedServedIdParams: [],
          origin: TARGET,
          method,
          path,
          ...by,
        }).kind,
        'recorded',
      )
    },
  }
}

describe('the unproved facts', () => {
  it('source routes: a spec row is not one, a kernel verdict closes one', () => {
    const { adapter, prove } = surface()
    adapter.seedDeclaredRoutes([{ method: 'GET', pathTemplate: '/spec-only' }])
    adapter.declareSource([
      { method: 'GET', pathTemplate: '/orders/{id}' },
      { method: 'POST', pathTemplate: '/orders' },
    ])
    assert.equal(adapter.tally().unproved.sourceRoutes, 2)
    prove('GET', '/orders/7')
    assert.deepEqual(adapter.coverage().unproved_source_routes, [
      { op: 'POST /orders', origin: TARGET, wireObservedServedIdParams: [] },
    ])
  })

  it('cross-persona 2xx: two distinct personas, both 2xx, split into reads and writes', () => {
    const { adapter, answer, prove } = surface()
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders/7', persona, 200)
      answer('PATCH', '/orders/7', persona, 204)
      answer('GET', '/login', persona, 302)
    }
    answer('GET', '/mine', 'alice', 200)
    answer('GET', '/mine', 'bob', 403)
    const both = {
      origin: TARGET,
      wireObservedServedIdParams: [],
      personas: ['alice', 'bob'],
      refusedElsewhere: ['bob'],
    }
    assert.deepEqual(adapter.coverage().unproved_cross_persona_2xx, [
      { op: 'GET /orders/:id', access: 'read', ...both },
      { op: 'PATCH /orders/:id', access: 'write', ...both },
    ])
    const counts = () => {
      const { crossPersona2xx } = adapter.tally().unproved.rows
      return (['read', 'write'] as const).map(
        access => crossPersona2xx.filter(r => r.access === access).length,
      )
    }
    prove('PATCH', '/orders/7')
    assert.deepEqual(counts(), [1, 1], 'bob was served there too and never judged')
    prove('PATCH', '/orders/7', 'bob')
    assert.deepEqual(counts(), [1, 0])
  })

  it('collection 403 beside an item DELETE: the direct parent on the same origin only', () => {
    const { adapter, answer, prove } = surface()
    adapter.declareSource([
      { method: 'DELETE', pathTemplate: '/teams/{team}/keys/{key}' },
      { method: 'DELETE', pathTemplate: '/invoices/{id}' },
      { method: 'PATCH', pathTemplate: '/teams/{team}/keys/{key}' },
      { method: 'DELETE', pathTemplate: '/teams/{team}' },
    ])
    answer('GET', '/teams/4/keys', 'bob', 403)
    answer('GET', '/teams', 'bob', 200)
    answer('GET', '/invoices', 'bob', 403, 'http://app-b.test')
    assert.deepEqual(adapter.coverage().unproved_delete_beside_collection_403, [
      {
        op: 'DELETE /teams/:id/keys/:id',
        origin: TARGET,
        wireObservedServedIdParams: [],
        collection: '/teams/:id/keys',
        refusedPersonas: ['bob'],
      },
    ])
    prove('DELETE', '/teams/4/keys/9')
    assert.equal(adapter.tally().unproved.deleteBesideCollection403, 0)
  })

  it('render in priority order ahead of the graph counts, ride every delta while open, and state a zero once', () => {
    const { adapter, answer, prove } = surface()
    adapter.bindCodeGraph(() => readyCodeGraph(['src/a.x', 'src/b.x']))
    adapter.declareSource([{ method: 'DELETE', pathTemplate: '/keys/{id}' }])
    for (const persona of ['alice', 'bob']) answer('DELETE', '/keys/7', persona, 204)
    answer('GET', '/keys', 'bob', 403)
    const facts = (): RootFooterFacts => ({
      ...{ money: moneyLeft(10, 0), spendUsd: 0, secondsLeft: null },
      ...{ maxChildren: 0, activeChildren: 0, idleSlots: 0 },
      labCopy: { kind: 'idle' },
      openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
      servedLeads: [],
      uncollectedReports: 0,
      provesRun: { authz: 0, nonAuthz: 0 },
      confirmed: { authz: 0, nonAuthz: 0 },
      transportErrorUnresolved: 0,
      rejectSplit: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
      forbidden: { forbidden: 0, sends: 0 },
      ...{ personaExchanges: [], authenticatedSends: [], surfaceCollapse: '', boardLeads: 0 },
      ...{
        refusedWrites: 0,
        anchoredDirs: { anchored: 0, total: 1, unvisited: ['src/'] },
        routeCoverageFile: null,
      },
      surface: adapter.tally(),
    })
    const open =
      'unproved_source_routes=1 unproved_cross_persona_2xx=1 (reads=0 writes=1) ' +
      'unproved_delete_beside_collection_403=1 [DELETE /keys/:id]'
    // The collection only `GET` tried stands beside them: no verdict on the item closes it.
    const getOnly = 'get_only_paths=1'
    const first = renderRootFooterDelta(rootFooterSegments(facts()), FRESH_ROOT_FOOTER)
    assert.ok(first.text.includes(` ${open} ${getOnly} idle_worker_slots=0 `), first.text)
    assert.ok(first.text.indexOf(open) < first.text.indexOf('unvisited_graph_files=2/2'))
    const left = 'left=$10.00 (100%) / none'
    const again = renderRootFooterDelta(rootFooterSegments(facts()), first.state)
    // What is left to try rides every delta: the write until it is tried, the directory until it is read.
    const standing =
      'unproved_source_routes=1 unproved_cross_persona_2xx=1 (reads=0 writes=1) ' +
      'open_work(untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_input_execution=1 ' +
      'unproved_header_contract=1 untried_input_execution_writes=1 untried_header_contract_writes=1 unread_dirs=1)'
    assert.equal(again.text, `${left} ${standing}`)
    prove('DELETE', '/keys/7')
    prove('DELETE', '/keys/7', 'bob')
    const closed = renderRootFooterDelta(rootFooterSegments(facts()), again.state)
    const none = ['source_routes', 'cross_persona_2xx', 'delete_beside_collection_403']
    // Access control is settled; what its input reaches and its headers let through is still owed, and shown.
    const work =
      'open_work(unproved_input_execution=1 unproved_header_contract=1 untried_input_execution_writes=1 ' +
      'untried_header_contract_writes=1 unread_dirs=1)'
    assert.equal(closed.text, `${left} ${work} ${none.map(k => `unproved_${k}=none`).join(' ')}`)
    const last = renderRootFooterDelta(rootFooterSegments(facts()), closed.state)
    assert.equal(last.text, `${left} ${work}`)
  })
})
