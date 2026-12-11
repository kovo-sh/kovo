/**
 * C49 Move 6B Rung-1 gate (< 5s): universal 1-shot reflection + explicit remaining runway.
 *
 *   (a) the FIRST `finish_scan` gets ONE non-blocking raw-fact reflection whenever budget and time remain, EVEN WHEN
 *       `confirmed >= 1` (no class / share threshold); the second `finish_scan` is accepted once the tier-0 lead was attempted after it
 *       (or at once on an unbounded runway);
 *   (b) no reflection once the budget or the window is exhausted (the first call is accepted at once);
 *   (c) the `[host progress]` footer facts report `left=$<usd> (<pct>%) / <sec>s` (unbounded / no-deadline forms);
 *   (d) the reflection wording stays neutral (no nudge toward quitting).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'

const NOW = 1_000_000
const EXIT_NUDGE = /finish_scan again|to finish|or continue|stop now|wrap up/

interface Facts {
  readonly confirmed?: number
  readonly spendUsd?: number
  readonly budgetUsd?: number
  readonly secondsLeft?: number | null
}

function orchestrator(f: Facts) {
  const counters: string[] = []
  let landed = 0
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 3 + landed, nonAuthz: 2 }),
    confirmed: () => ({ authz: f.confirmed ?? 1, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({
      tier0Open: [
        {
          key: 'k-a',
          parentKey: null,
          method: 'GET',
          pathTemplate: '/api/a',
          oracleFamily: 'idor',
          handlerRef: null,
          attempts: landed > 0 ? 1 : 0,
          outcome: 'open',
        },
      ],
    }),
    sourceModulesProgress: () => ({ inspected: 4, total: 4 }),
    spendUsd: () => f.spendUsd ?? 1.44,
    elapsedSec: () => 310,
    counter: name => void counters.push(name),
  }
  const secondsLeft = f.secondsLeft === undefined ? 890 : f.secondsLeft
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: f.budgetUsd ?? 6,
      deadlineMs: secondsLeft === null ? undefined : NOW + secondsLeft * 1000,
      concurrencyTopology: { explicitOverride: 1 },
    },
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
        arguments: JSON.stringify({ disposition: 'verified', summary: 'done' }),
      },
    })
  /** The Root proves the listed tier-0 lead (work between two `finish_scan` calls). */
  const prove = (): void => void (landed += 1)
  return { root, counters, finish, prove }
}

describe('C49 6B (a)+(d): universal one-shot reflection', () => {
  it('reflects once even with confirmed >= 1, then accepts the second finish_scan', async () => {
    const { root, counters, finish, prove } = orchestrator({ confirmed: 2 })
    const first = await finish()
    assert.equal(first.kind, 'output')
    const text = first.kind === 'output' ? first.text : ''
    assert.match(
      text,
      /^\[host facts\] finish_scan not applied yet \(one reflection per run\): spend=\$1\.44\/\$6\.00 /,
    )
    assert.match(text, / left=\$4\.56 \(76%\) \/ 890s /)
    assert.match(text, / proves_run=5 \(authz=3 non_authz=2\) confirmed=2 \(authz=2 non_authz=0\) /)
    assert.match(text, /\n\[host facts\] tier0_open: GET \/api\/a oracle=idor\n/)
    assert.doesNotMatch(text, /unprobed_sink_leads/)
    assert.doesNotMatch(text, EXIT_NUDGE)
    assert.equal(root.disposition, null)
    prove()
    assert.deepEqual(await finish(), { kind: 'finished', disposition: 'verified', summary: 'done' })
    assert.equal(root.disposition, 'verified')
    assert.deepEqual(
      counters.filter(c => c.startsWith('root.finish.')),
      ['root.finish.reflection', 'root.finish.reflection.confirmed', 'root.finish.verified'],
    )
  })

  it('reflects on an unbounded budget without a deadline', async () => {
    const { finish } = orchestrator({ budgetUsd: 0, secondsLeft: null })
    const first = await finish()
    assert.equal(first.kind, 'output')
    assert.match(first.kind === 'output' ? first.text : '', / left=unbounded \/ none /)
    assert.equal((await finish()).kind, 'finished')
  })
})

describe('C49 6B (b): no reflection once the runway is exhausted', () => {
  for (const [label, facts] of [
    ['budget spent', { spendUsd: 6 }],
    ['window over', { secondsLeft: 0 }],
  ] as const) {
    it(`accepts the first finish_scan at once: ${label}`, async () => {
      const { root, counters, finish } = orchestrator(facts)
      assert.deepEqual(await finish(), {
        kind: 'finished',
        disposition: 'verified',
        summary: 'done',
      })
      assert.equal(root.disposition, 'verified')
      assert.equal(counters.includes('root.finish.reflection'), false)
    })
  }
})

describe('C49 6B (c): [host progress] reports the explicit remaining runway', () => {
  it('renders left=$<usd> (<pct>%) / <sec>s ahead of the raw coverage facts', () => {
    const { root } = orchestrator({})
    assert.equal(
      root.hostFacts(),
      'left=$4.56 (76%) / 890s active_children=0 idle_worker_slots=0 max_children=0 proves_run=5 (authz=3 non_authz=2) ' +
        'confirmed=1 (authz=1 non_authz=0) tier0_open=1 source_modules=4/4',
    )
  })

  it('clamps an overspent budget at $0.00 (0%) and renders the no-deadline / unbounded forms', () => {
    assert.match(orchestrator({ spendUsd: 7 }).root.hostFacts(), /^left=\$0\.00 \(0%\) \/ 890s /)
    assert.match(
      orchestrator({ secondsLeft: null }).root.hostFacts(),
      /^left=\$4\.56 \(76%\) \/ none /,
    )
    assert.match(orchestrator({ budgetUsd: 0 }).root.hostFacts(), /^left=unbounded \/ 890s /)
  })
})
