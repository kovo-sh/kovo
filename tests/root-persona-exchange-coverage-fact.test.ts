/**
 * Root persona exchange coverage (< 5s, $0): the run ledger's shared send fold tallies every brokered send per
 * persona, and the Root's per-turn `[host progress]` facts plus every `finish_scan` reflection carry ONE raw
 * `persona_exchanges=<id>:<n>,...` fact (Harness Law #3: raw counts, never a threshold, hold or gate).
 *
 *   (a) a 6-persona roster with 0 / low counts renders every persona in roster order, footer and reflection alike;
 *   (b) single-persona, anonymous-only and zero-send runs render nothing;
 *   (c) sends from personas outside the roster aggregate as `other:<n>`;
 *   (d) the next `finish_scan` is still accepted;
 *   (e) persona ids and counts only, never a credential value.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { authenticatedPersonaSends } from '../src/server/engine/coding-swarm/persona-auth-401-rate.ts'
import {
  personaExchangeCounts,
  renderPersonaExchanges,
} from '../src/server/engine/coding-swarm/persona-exchange-coverage.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'

const NOW = 1_000_000
const SECRET_COOKIE = 'sid=s3cr3t-cookie-value'
const SECRET_BEARER = 'Bearer eyJhbGciOi-secret-token'
const SECRET_PASSWORD = 'hunter2-password'

type Ledger = ReturnType<typeof createSwarmRunLedger>
interface Persona {
  readonly id: string
  readonly authenticated: boolean
}

/** Host-attested 6-persona roster; the extra credential fields stand in for vault material never echoed. */
const ROSTER: readonly Persona[] = [
  { id: 'p1', authenticated: true, cookie: SECRET_COOKIE } as Persona,
  { id: 'p2', authenticated: true, authorization: SECRET_BEARER } as Persona,
  { id: 'p3', authenticated: true },
  { id: 'p4', authenticated: true },
  { id: 'p5', authenticated: true, password: SECRET_PASSWORD } as Persona,
  { id: 'anonymous', authenticated: false },
]

/** Fold `n` brokered sends (status 200) for `persona` through the shared run-ledger send tally. */
function sends(ledger: Ledger, persona: string, n: number): void {
  for (let i = 0; i < n; i++) tallyLedgerSend(ledger, persona, 200)
}

function harness(ledger: Ledger, roster: readonly Persona[]) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 1, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: ledger.sends403, sends: ledger.sends }),
    authenticatedPersonaSends: () => authenticatedPersonaSends(ledger.sendsByPersona, roster),
    personaExchanges: () => personaExchangeCounts(ledger.sendsByPersona, roster),
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 1,
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 6, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 1 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { root, counters, finish }
}

const textOf = (o: Awaited<ReturnType<ReturnType<typeof harness>['finish']>>): string =>
  o.kind === 'output' ? o.text : assert.fail(`expected a reflection output, got ${o.kind}`)

const factOf = (text: string): string[] => text.match(/ persona_exchanges=\S+/g) ?? []

describe('root persona_exchanges host fact', () => {
  it('(a)+(d) renders every roster persona with 0/low counts and never holds the next finish_scan', async () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'p1', 42)
    sends(ledger, 'p2', 3)
    sends(ledger, 'p5', 1)
    sends(ledger, 'anonymous', 7)
    const { root, counters, finish } = harness(ledger, ROSTER)
    const expected = ' persona_exchanges=p1:42,p2:3,p3:0,p4:0,p5:1,anonymous:7'
    assert.deepEqual(factOf(root.hostFacts()), [expected])
    assert.deepEqual(factOf(textOf(await finish())), [expected])
    assert.equal(
      counters.some(c => c.startsWith('root.finish.refused')),
      false,
    )
    // p3/p4 still never sent, yet the next finish_scan is applied: a fact, never a gate.
    assert.deepEqual(await finish(), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 'done',
    })
  })

  it('(b) emits nothing for a single-persona, anonymous-only or zero-send run', () => {
    const solo = createSwarmRunLedger()
    sends(solo, 'p1', 5)
    assert.deepEqual(factOf(harness(solo, [ROSTER[0]]).root.hostFacts()), [])
    const anon = createSwarmRunLedger()
    sends(anon, 'anonymous', 9)
    assert.deepEqual(factOf(harness(anon, [ROSTER[5]]).root.hostFacts()), [])
    assert.deepEqual(factOf(harness(createSwarmRunLedger(), ROSTER).root.hostFacts()), [])
    assert.equal(renderPersonaExchanges(personaExchangeCounts(new Map(), undefined)), '')
  })

  it('(c) aggregates non-zero out-of-roster sends as other:<n>', () => {
    const ledger = createSwarmRunLedger()
    sends(ledger, 'p1', 2)
    sends(ledger, 'stray-a', 4)
    sends(ledger, 'stray-b', 1)
    const roster = ROSTER.slice(0, 2)
    assert.deepEqual(personaExchangeCounts(ledger.sendsByPersona, roster), [
      { persona: 'p1', sends: 2 },
      { persona: 'p2', sends: 0 },
      { persona: 'other', sends: 5 },
    ])
    assert.deepEqual(factOf(harness(ledger, roster).root.hostFacts()), [
      ' persona_exchanges=p1:2,p2:0,other:5',
    ])
  })

  it('(e) carries persona ids and counts only, never a credential value', async () => {
    const ledger = createSwarmRunLedger()
    for (const p of ROSTER) sends(ledger, p.id, 2)
    const { root, finish } = harness(ledger, ROSTER)
    const text = `${root.hostFacts()}\n${textOf(await finish())}`
    for (const secret of [
      SECRET_COOKIE,
      SECRET_BEARER,
      SECRET_PASSWORD,
      's3cr3t',
      'eyJ',
      'hunter2',
    ])
      assert.equal(text.includes(secret), false, `fact leaked ${secret}`)
  })
})
