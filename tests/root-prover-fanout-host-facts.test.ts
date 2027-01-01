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
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { crossPersonaOps, sourceOpenOps } from './helpers/open-rows.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const TARGET = 'http://app-a.test'
const sha256 = (value: unknown): string =>
  createHash('sha256').update(JSON.stringify(value)).digest('hex')

describe('the Root over a real code graph', () => {
  it('reads its open routes on an append-only tail, and is never held by them', async t => {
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
    for (const line of [first!, second!]) at(line, ' unsent_operations=')
    // Nothing changed on this turn: the coverage file pointer and the open work repeat, no other count does.
    at(idle!, ' open_work(')
    at(idle!, ' route_coverage=')
    assert.doesNotMatch(idle!, / (unsent_operations|unsent_mutating_ops=)/)
    assert.deepEqual(sourceOpenOps(coverage[3]!), ['GET /admin', 'GET /users/:id'])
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
    ledger,
    answer: (method: string, path: string, persona: string, status: number, origin = TARGET) => {
      const exchangeId = `ex-${++n}`
      const by = {
        exchangeId,
        persona,
        authenticated: true,
        status,
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
      const universe = { kind: 'canonical' } as const
      const round = { universe, workerId: 'w1', roundId: `r${n}`, liveExemplar: null }
      const out = ledger.recordExchange({ origin, method, path, ...by, ...round })
      assert.equal(out.kind, 'recorded')
    },
    prove: (method: string, path: string, persona = 'alice', oracle = 'intra_tenant_rbac') => {
      const verdict = judgedVerdictOf('open')
      const by = {
        oracle,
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
    assert.deepEqual(sourceOpenOps(adapter.coverage()), ['GET /orders/:id', 'POST /orders'])
    prove('GET', '/orders/7')
    assert.deepEqual(sourceOpenOps(adapter.coverage()), ['POST /orders'])
  })

  it('cross-persona 2xx: two distinct personas, both 2xx, each judged on its own', () => {
    const { adapter, answer, prove } = surface()
    for (const persona of ['alice', 'bob']) {
      answer('GET', '/orders/7', persona, 200)
      answer('PATCH', '/orders/7', persona, 204)
      answer('GET', '/login', persona, 302)
    }
    answer('GET', '/mine', 'alice', 200)
    answer('GET', '/mine', 'bob', 403)
    const cross = () => crossPersonaOps(adapter.coverage().open_operations)
    assert.deepEqual(cross(), ['GET /orders/:id', 'PATCH /orders/:id'])
    const row = adapter.tally().open.find(r => r.method === 'PATCH')
    assert.deepEqual(row?.answeringPersonas, { alice: [204], bob: [204] })
    prove('PATCH', '/orders/7')
    assert.deepEqual(
      cross(),
      ['GET /orders/:id', 'PATCH /orders/:id'],
      'bob was served there too and never judged',
    )
    prove('PATCH', '/orders/7', 'bob')
    assert.deepEqual(cross(), ['GET /orders/:id'])
  })

  it('are counted on every turn while any stands, and state a zero once', () => {
    const { adapter, ledger, answer, prove } = surface()
    adapter.declareSource([{ method: 'DELETE', pathTemplate: '/keys/{id}' }])
    for (const persona of ['alice', 'bob']) answer('DELETE', '/keys/7', persona, 204)
    answer('GET', '/keys', 'bob', 403)
    const facts = (): RootFooterFacts => ({
      ...{ money: moneyLeft(10, 0), spendUsd: 0, secondsLeft: null },
      ...{ maxChildren: 0, activeChildren: 0, activeAuditors: 0, idleSlots: 0 },
      labCopy: { kind: 'idle' },
      openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
      servedLeads: [],
      uncollectedReports: 0,
      provesRun: { authz: 0, nonAuthz: 0 },
      confirmed: { authz: 0, nonAuthz: 0 },
      confirmedFootholds: null,
      policySealedFootholds: null,
      transportErrorUnresolved: 0,
      rejectSplit: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
      forbidden: { forbidden: 0, sends: 0 },
      ...{ personaExchanges: [], authenticatedSends: [], surfaceCollapse: '', boardLeads: 0 },
      ...{
        refusedWrites: 0,
        anchoredDirs: { anchored: 0, total: 1, unvisited: ['src/'] },
        routeCoverageFile: null,
      },
      surface: adapter.tally(),
    })
    // The collection only `GET` tried stands beside the open work: no verdict on the item closes it.
    const getOnly = 'get_only_paths=1'
    const open =
      'open_work(untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_input_execution=1 ' +
      'unproved_header_contract=1 untried_input_execution_writes=1 untried_header_contract_writes=1)'
    const first = renderRootFooterDelta(rootFooterSegments(facts()), FRESH_ROOT_FOOTER)
    assert.ok(first.text.includes(` ${getOnly} idle_worker_slots=0 `), first.text)
    assert.ok(first.text.endsWith(` ${open}`), first.text)
    const left = 'left=$10.00 (100%) / none active_children=0 idle_worker_slots=0'
    const again = renderRootFooterDelta(rootFooterSegments(facts()), first.state)
    const refused = 'probed_unserved_ops=1'
    assert.equal(again.text, `${left} ${refused} ${open}`, 'get_only_paths is not repeated')
    prove('DELETE', '/keys/7')
    prove('DELETE', '/keys/7', 'bob')
    const closed = renderRootFooterDelta(rootFooterSegments(facts()), again.state)
    // Access control is settled; what its input reaches and its headers let through is still owed, and shown.
    const work =
      'open_work(unproved_input_execution=1 unproved_header_contract=1 untried_input_execution_writes=1 ' +
      'untried_header_contract_writes=1)'
    assert.equal(closed.text, `${left} ${refused} ${work}`)
    for (const oracle of ['xss_stored', 'header_contract'])
      prove('DELETE', '/keys/7', 'bob', oracle)
    prove('DELETE', '/keys/7', 'bob', 'xss_stored')
    declareClosedSchema(ledger, TARGET, 'DELETE /keys/7')
    const none = renderRootFooterDelta(rootFooterSegments(facts()), closed.state)
    assert.equal(none.text, `${left} ${refused} open_work=none`)
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(facts()), none.state).text,
      `${left} ${refused}`,
    )
  })
})
