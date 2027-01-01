/**
 * Raw mutating-method facts of the Root (Rung 1, hermetic, `$0`, < 5s), over the real surface ledger, adapter and footer
 * renderer: the unsent state-changing operations, the GET-only paths and the server-declared unsent methods stand in the
 * footer by origin until cleared, and `verbs_sent` carries the sends per method.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootFooterFactsOf,
  type RootSurface,
} from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const A = 'http://app-a.test'
const B = 'http://app-b.test'
const KEYS = ['unsent_mutating_ops', 'get_only_paths', 'unsent_allowed_methods'] as const

function harness() {
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  let seq = 0
  const surface: RootSurface = {
    host: {
      ...emptySurfaceHost(),
      activeChildren: () => 0,
      uncollectedReports: () => 0,
      provesRun: () => ({ authz: 0, nonAuthz: 0 }),
      confirmed: () => ({ authz: 0, nonAuthz: 0 }),
      unresolvedTransportErrorProves: () => 0,
      proveRejects: () => ({
        split: {
          policySealed: 0,
          notApplicable: 0,
          noRound: 0,
          hostUnarmed: 0,
          kernelOpen: 0,
          transient: 0,
        },
      }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      authenticatedPersonaSends: () => [],
      personaExchanges: () => [],
      surfaceTally: () => adapter.tally(),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 0,
      counter: () => {},
    },
    board: new SwarmBoard(),
    activeAuditors: 0,
    maxChildren: 0,
    secondsLeft: null,
    routeCoverageFile: null,
  }
  const facts = (): RootFooterFacts => rootFooterFactsOf(surface, [])
  return {
    adapter,
    surface,
    segments: () => rootFooterSegments(facts()),
    /** The three segments' texts, in render order. */
    shown: () =>
      rootFooterSegments(facts())
        .filter(s => KEYS.some(k => k === s.key))
        .map(s => s.text),
    declare: (method: string, pathTemplate: string) =>
      adapter.seedDeclaredRoutes([{ method, pathTemplate }]),
    hop: (method: string, url: string, status: number, headers: Record<string, string> = {}) =>
      adapter.recordHop(
        tappedHop({ url, persona: 'alice', exchangeId: `x${++seq}`, method, status, ...headers }),
      ),
  }
}

describe('unsent mutating operations, GET-only paths and unsent Allow methods', () => {
  it('render their counts, leave every row to the coverage file, and elide at zero', () => {
    const h = harness()
    assert.deepEqual(h.shown(), [])
    h.declare('GET', '/reports') // an unsent read is no mutating operation
    h.declare('POST', '/items')
    h.declare('DELETE', `${B}/jobs/{id}`)
    h.declare('PATCH', '/items/{id}')
    h.hop('GET', `${A}/items/7`, 200)
    h.hop('GET', `${A}/items/8`, 404)
    h.hop('GET', `${B}/jobs`, 200)
    h.hop('OPTIONS', `${A}/orders`, 204, { allow: 'GET, POST, OPTIONS' })
    assert.deepEqual(h.shown(), [
      'unsent_mutating_ops=3 (sibling_2xx=1)',
      'get_only_paths=2',
      'unsent_allowed_methods=1',
    ])
    const coverage = h.adapter.coverage()
    const { siblings } = h.adapter.tally()
    assert.deepEqual(
      coverage.get_only_paths.map(r => [r.origin, r.path, r.statuses]),
      [
        [A, '/items/:id', [200, 404]],
        [B, '/jobs', [200]],
      ],
    )
    assert.deepEqual(
      coverage.unsent_allowed_methods.map(r => [r.origin, r.path, r.methods]),
      [[A, '/orders', ['GET', 'POST']]],
    )
    const unowned = { siblingReadOwners: [], handlerFileSiblingsActed: [] }
    assert.deepEqual(coverage.unsent_mutating_ops, [
<<<<<<< HEAD
      {
        op: 'POST /items',
        origin: A,
        guardNotes: [],
        sibling2xxPersonas: [],
        siblingReadOwners: [],
      },
      {
        op: 'DELETE /jobs/:id',
        origin: B,
        guardNotes: [],
        sibling2xxPersonas: [],
        siblingReadOwners: [],
      },
      {
        op: 'PATCH /items/:id',
        origin: A,
        guardNotes: [],
        sibling2xxPersonas: ['alice'],
        siblingReadOwners: [],
      },
=======
      { op: 'POST /items', origin: A, sibling2xxPersonas: [], ...unowned },
      { op: 'DELETE /jobs/:id', origin: B, sibling2xxPersonas: [], ...unowned },
      { op: 'PATCH /items/:id', origin: A, sibling2xxPersonas: ['alice'], ...unowned },
>>>>>>> main
    ])
    assert.deepEqual(siblings.unsentMutating, coverage.unsent_mutating_ops)
    assert.deepEqual(siblings.getOnlyPaths, coverage.get_only_paths)
    assert.deepEqual(siblings.unsentAllowed, coverage.unsent_allowed_methods)
    assert.deepEqual(
      siblings.unsentMutating.map(r => r.op).sort(),
      coverage.operations
        .filter(o => o.state === 'unsent' && !o.op.startsWith('GET '))
        .map(o => o.op)
        .sort(),
    )
  })

  it('repeat the unsent writes alone while nothing changes, then read none once when the sends clear them', () => {
    const h = harness()
    h.declare('POST', '/items')
    h.hop('GET', `${A}/items`, 200)
    h.hop('PUT', `${A}/orders`, 405, { allow: 'POST' })
    const rows = h.shown()
    assert.equal(rows.length, 3)
    const first = renderRootFooterDelta(h.segments(), FRESH_ROOT_FOOTER)
    assert.ok(first.text.includes(` ${rows.join(' ')} `), first.text)
    const second = renderRootFooterDelta(h.segments(), first.state)
    const third = renderRootFooterDelta(h.segments(), second.state)
    const left = 'left=$1.00 (100%) / none active_children=0'
    const proofs = 'unproved_2xx_reads=1 unproved_input_execution=1 unproved_header_contract=1'
    const standing =
      `${left} unsent_mutating_ops=1 (sibling_2xx=1) idle_worker_slots=0 probed_unserved_ops=1 ` +
      `open_work(unsent_mutating_ops=1 ${proofs})`
    for (const { text } of [second, third]) assert.equal(text, standing)
    h.hop('POST', `${A}/items`, 403)
    h.hop('POST', `${A}/orders`, 403)
    const cleared = renderRootFooterDelta(h.segments(), third.state)
    assert.deepEqual(h.adapter.coverage().unsent_mutating_ops, [])
    for (const key of KEYS) assert.ok(cleared.text.includes(`${key}=none`), key)
    const after = renderRootFooterDelta(h.segments(), cleared.state)
    assert.equal(
      after.text,
      `${left} idle_worker_slots=0 probed_unserved_ops=3 open_work(${proofs})`,
    )
  })
})

describe('verbs_sent', () => {
  it('is the ledger tally of answered sends per method', () => {
    const h = harness()
    assert.deepEqual(h.adapter.tally().verbsSent, {})
    h.hop('GET', `${A}/items`, 200)
    h.hop('GET', `${A}/items`, 200)
    h.hop('DELETE', `${A}/items/7`, 403)
    assert.deepEqual(h.adapter.tally().verbsSent, { GET: 2, DELETE: 1 })
    const shown = h.segments().find(s => s.key === 'verbs_sent')?.text ?? ''
    assert.match(shown, /GET=2\b/)
    assert.match(shown, /DELETE=1\b/)
  })
})
