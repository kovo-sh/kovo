/**
 * Root `finish_scan` tier-0 gate dedup (< 5s, $0): a ledger confirmation mints tier-0 `variant_sweep` rows (every
 * actor) on the confirmed endpoint; those rows are duplicates of a confirmed finding and never hold `finish_scan`
 * (the run otherwise re-refuses `finish_scan` until the wall clock ends it `root_failed`). Unattempted rows on any
 * other endpoint (another method / path template / origin) keep holding it. Rows are minted by the real ledger
 * producer (`planConfirmedExpansion`) and keyed by the real ledger codec (`coverageObligationKey`).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  planConfirmedExpansion,
  type CoverageActor,
  type LedgerObligation,
} from '../src/server/core/coverage/coverage-summary.ts'
import { coverageObligationKey } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { CoverageObligationSignature } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  coverageKeyEndpoint,
  unattemptedTier0,
} from '../src/server/engine/coding-swarm/root-tier0-confirmed-dedup.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000
const ORIGIN = 'http://app.test'
const ACTORS: readonly CoverageActor[] = ['a', 'b', 'c', 'd', 'e', 'f'].map(r => ({
  role: `persona_${r}`,
  authenticated: true,
}))

function keyOf(sig: CoverageObligationSignature): string {
  const key = coverageObligationKey(sig)
  assert.ok(key !== null, `unkeyable signature ${JSON.stringify(sig)}`)
  return key
}

/** A ledger row as the host frontier hands it to the Root (a `LedgerObligation`). */
function row(
  sig: CoverageObligationSignature,
  o: { attempts?: number; parentKey?: string | null; outcome?: 'open' | 'confirmed' } = {},
): LedgerObligation {
  return {
    ...sig,
    key: keyOf(sig),
    tier: 0,
    outcome: o.outcome ?? 'open',
    attempts: o.attempts ?? 0,
    lastReasonCode: null,
    receiptId: o.outcome === 'confirmed' ? 'rcpt-1' : null,
    kind: o.parentKey ? 'variant_sweep' : 'blackbox_frontier',
    handlerRef: null,
    parentKey: o.parentKey ?? null,
  }
}

const sig = (
  method: string,
  pathTemplate: string,
  origin = ORIGIN,
): CoverageObligationSignature => ({
  origin,
  method,
  pathTemplate,
  actorRole: 'persona_owner',
  oracleFamily: 'idor',
  paramOrBodyShapeHash: 'shape-1',
})

/** The confirmed `GET /items/:id/edit` parent and its six real post-confirm `variant_sweep` duplicates. */
function confirmedEditSweeps(): LedgerObligation[] {
  const parent = row(sig('GET', '/items/:id/edit'), { attempts: 1, outcome: 'confirmed' })
  const sweeps = planConfirmedExpansion(parent, [], ACTORS).map(s =>
    row(s.signature, { parentKey: parent.key }),
  )
  assert.equal(sweeps.length, 6)
  return sweeps
}

const approve = () => row(sig('POST', '/orders/:id/approve'))

function harness(tier0Open: readonly RootFrontierLead[]) {
  const state = { spend: 4, proves: 0 }
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: state.proves, nonAuthz: 0 }),
    confirmed: () => ({ authz: 1, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open }),
    sourceModulesProgress: () => ({ inspected: 2, total: 9 }),
    spendUsd: () => state.spend,
    elapsedSec: () => 540,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1260 * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'finish_scan',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { state, counters, finish }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('finish_scan tier-0 gate: confirmed-endpoint duplicates', () => {
  it('six unattempted sweeps of the confirmed GET /items/:id/edit count 0 and never hold finish_scan', async () => {
    const counters: string[] = []
    const sweeps = confirmedEditSweeps()
    assert.deepEqual(
      unattemptedTier0({ tier0Open: sweeps }, { counter: n => counters.push(n) }),
      [],
    )
    assert.deepEqual(counters, ['root.finish.tier0_confirmed_endpoint_excluded'])

    const h = harness(sweeps)
    const reflection = textOf(await h.finish())
    assert.match(reflection, /one reflection per run/)
    assert.ok(
      reflection.endsWith('the next finish_scan call with an explicit disposition is accepted.'),
    )
    h.state.proves += 1
    h.state.spend = 4.2
    const accepted = await h.finish()
    assert.deepEqual(accepted, { kind: 'finished', disposition: 'inconclusive', summary: 'done' })
    assert.ok(!h.counters.includes('root.finish.refused_tier0_unattempted'), h.counters.join(','))
  })

  it('a distinct unconfirmed POST /orders/:id/approve beside them still counts 1 and holds', async () => {
    const tier0Open = [...confirmedEditSweeps(), approve()]
    const open = unattemptedTier0({ tier0Open }, { counter: () => {} })
    assert.deepEqual(
      open.map(l => `${l.method} ${l.pathTemplate}`),
      ['POST /orders/:id/approve'],
    )

    const h = harness(tier0Open)
    await h.finish()
    h.state.proves += 1
    h.state.spend = 4.2
    const held = textOf(await h.finish())
    assert.match(held, /^\[host facts\] finish_scan not applied: tier0_unattempted=1 /)
    assert.match(held, /tier0_unattempted: POST \/orders\/:id\/approve oracle=idor/)
    assert.doesNotMatch(held, /tier0_unattempted: .*GET \/items/)
    assert.ok(h.counters.includes('root.finish.refused_tier0_unattempted'))
  })

  it('the same method + path on another origin is a distinct endpoint and keeps holding', () => {
    const other = row(sig('GET', '/items/:id/edit', 'http://admin.app.test'))
    const open = unattemptedTier0(
      { tier0Open: [...confirmedEditSweeps(), other] },
      { counter: () => {} },
    )
    assert.deepEqual(open, [other])
  })

  it('without any post-confirm sweep row the unattempted set is unchanged (attempted rows excluded)', () => {
    const counters: string[] = []
    const rows = [approve(), row(sig('GET', '/a')), row(sig('GET', '/b'), { attempts: 1 })]
    const open = unattemptedTier0({ tier0Open: rows }, { counter: n => counters.push(n) })
    assert.deepEqual(open, rows.slice(0, 2))
    assert.deepEqual(counters, [])
  })

  it('an undecodable parent key keeps its row on the gate (fail closed) and is counted', () => {
    const counters: string[] = []
    const stray = { ...row(sig('GET', '/items/:id/edit')), parentKey: 'not-a-ledger-key' }
    const open = unattemptedTier0({ tier0Open: [stray] }, { counter: n => counters.push(n) })
    assert.deepEqual(open, [stray])
    assert.deepEqual(counters, ['root.finish.tier0_key_undecodable'])
  })

  it('decodes the endpoint through the ledger key codec (origin + upper-cased method normalized)', () => {
    const key = keyOf(sig(' get ', '/items/:id/edit', 'http://app.test/some/path?q=1'))
    assert.equal(coverageKeyEndpoint(key), JSON.stringify([ORIGIN, 'GET', '/items/:id/edit']))
    assert.equal(coverageKeyEndpoint('cov1:{"not":"an array"}'), null)
    assert.equal(coverageKeyEndpoint('cov1:[not json'), null)
  })
})
