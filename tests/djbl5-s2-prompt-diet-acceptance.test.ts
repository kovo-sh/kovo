/**
 * DJ-BL5 S2 acceptance (Rung 1, hermetic, `$0`): the engine prompt diet, the KV-shared static head, the typed Root
 * footer legend + delta footer, the worker-events legend and the session prompt token pins.
 *
 *   1. every reusable doctrine line rides the run-invariant static head (system prompt, before the per-worker
 *      `Your area` / `Worker id`); the opening tail is a one-line kicker; the deleted hunting hints are gone;
 *   2. `renderRootProgressLegend()` documents every `RootFooterKey` the footer renders (1:1, compile-time exhaustive);
 *   3. the Root footer delta: a session's first footer carries every segment (minus the duplicate `left` runway),
 *      later ones only changed segments, a dropped segment reads `<key>=none`;
 *   4. the `spawn_worker` schema documents every row and field of a `[worker events]` push;
 *   5. the token pins hold, through the real script process;
 *   6. the live Flash eval (`scripts/flash-dx-evals/decision-points.mts`) asks its Root decisions under exactly the
 *      dieted prompt: live static head, one-line tail, no deleted hint.
 */
import assert from 'node:assert/strict'
import { dirname, join } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { SPAWN_WORKER_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import {
  renderRootProgressLegend,
  ROOT_FOOTER_KEYS,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type { RootEventPush } from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { renderWorkerEvents } from '../src/server/engine/coding-swarm/root-session.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { OpenWorkRow } from '../src/server/engine/coding-swarm/open-work-rows.ts'
import { renderOpeningTurn } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  checkSessionPromptTokenBudget,
  estimatePromptTokens,
  SESSION_PROMPT_TOKEN_CEILINGS,
} from '../scripts/lib/session-prompt-token-budget.mts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import decisionPoints from '../scripts/flash-dx-evals/decision-points.mts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

const REPO_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const KINDS: readonly SwarmSessionKind[] = ['root', 'root_solo', 'child_auditor', 'child_prover']
const ROOT_KINDS: readonly SwarmSessionKind[] = ['root', 'root_solo']

const runtime: WorkerPromptRuntime = {
  allowedOrigins: ['https://app-a.test'],
  personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'owner' }],
  kernel: { listOracles: () => [] },
  telemetry: { recordCounter: () => {} },
}
const headOf = (kind: SwarmSessionKind): string => {
  const prompt = buildWorkerSystemPrompt(runtime, 'https://app-a.test/', kind)
  return prompt.slice(0, prompt.indexOf('\nRun facts:\n'))
}
const openingOf = (kind: SwarmSessionKind): string =>
  renderOpeningTurn(
    {
      area: 'src/routes',
      workerId: 'w1',
      checkpointHeader: '',
      sharedPlaneFacts: 'Run-shared plane: /kovo-shared',
      surface: 'Observed surface: none recorded yet.',
      kind,
      brief: 'brief',
    },
    [],
  )

/** Deleted per-worker hunting hints (DJ-BL5): none may return to a tail or a head. */
const DELETED_HINTS = [
  'A 403/404 for one persona settles only its (tenant, role) stratum',
  'On redirect / returnTo / next sinks',
  'Settle every non-owner or lower-privilege live 2xx',
]

describe('KV-shared static head, one-line opening tail', () => {
  test('doctrine lines ride the static head; the tail after the lease / worker id is one short line', () => {
    for (const kind of KINDS) {
      const head = headOf(kind)
      const opening = openingOf(kind)
      const tail = SESSION_OPENING_TAIL[kind]
      assert.ok(opening.indexOf('Your area:') < opening.indexOf(tail), kind)
      assert.equal(tail.includes('\n'), false, kind)
      // The Root tail carries the conditional spawn-or-solo opening; the token pin covers its exact size.
      if (!ROOT_KINDS.includes(kind))
        assert.ok(
          estimatePromptTokens(tail) < 40,
          `${kind} tail: ${estimatePromptTokens(tail)} tokens`,
        )
      // An auditor sends no request, so it carries no line about safe writes.
      assert.equal(
        head.includes('global settings'),
        kind !== 'child_auditor',
        `${kind}: settings-write safety line`,
      )
      for (const hint of DELETED_HINTS) {
        assert.equal(head.includes(hint), false, `${kind} head: ${hint}`)
        assert.equal(opening.includes(hint), false, `${kind} opening: ${hint}`)
      }
      // No static doctrine leaks into the per-worker (uncached) opening turn.
      for (const line of [renderRootProgressLegend(), 'kovo-board fact'])
        assert.equal(opening.includes(line), false, `${kind} opening: ${line.slice(0, 40)}`)
    }
    for (const kind of ['child_auditor', 'child_prover'] as const) {
      assert.ok(headOf(kind).includes('kovo-board fact'), kind)
    }
    for (const kind of ROOT_KINDS)
      assert.ok(headOf(kind).includes(renderRootProgressLegend()), kind)
  })

  test('the session prompt token pins hold (in process and through the real script)', async t => {
    assert.deepEqual(checkSessionPromptTokenBudget(), { ok: true, violations: [] })
    assert.deepEqual(Object.keys(SESSION_PROMPT_TOKEN_CEILINGS), KINDS)
    const res = await spawnAsync(
      t,
      process.execPath,
      ['scripts/lib/session-prompt-token-budget.mts'],
      {
        cwd: REPO_ROOT,
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /^PASS session prompt tokens /)
  })
})

const origin = toCanonicalOrigin('http://app-a.test')!

/** Every footer segment present (none elided). */
const refusedRow: OpenWorkRow = {
  ...{ method: 'GET', pathTemplate: '/f', origin, wireObservedServedIdParams: [] },
  ...{ answeringPersonas: { alice: [403] }, personaCoverage: 'unserved' },
  ...{ anonymousCarriers: [], anonymousSplits: [], handlers: [], guardNotes: [] },
  ...{ actedBasis: { kind: 'not_acted' }, redirectLocations: [], proveAttempts: 0 },
  ...{
    proberOwnerPairs: [],
    servedOwners: [],
    params: { kind: 'undeclared', sentCount: 0, unreadRequests: 0, triedInputOracles: [] },
  },
  ...{ outstandingProofFamilies: ['authz'], untriedProofFamilies: ['authz'] },
  ...{ siblingActedPersonas: [], siblingReadOwners: [], siblingWrites: [] },
  untestedPersonas: ['bob'],
}

const fullFacts: RootFooterFacts = {
  money: moneyLeft(10, 2.5),
  spendUsd: 2.5,
  secondsLeft: 300,
  activeChildren: 2,
  activeAuditors: 1,
  openLeads: { authz: 1, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 4,
  labCopy: { kind: 'preparing', elapsedSec: 12 },
  idleSlots: 2,
  uncollectedReports: 1,
  provesRun: { authz: 2, nonAuthz: 1 },
  confirmed: { authz: 1, nonAuthz: 0 },
  confirmedFootholds: 'confirmed_footholds=1 [r1 w1 GET /y/:id (bola)]',
  policySealedFootholds: 'policy_sealed_footholds=1 [w2:p1 GET /x/:id]',
  transportErrorUnresolved: 2,
  rejectSplit: {
    policySealed: 0,
    notApplicable: 1,
    noRound: 0,
    hostUnarmed: 1,
    kernelOpen: 1,
    transient: 0,
  },
  forbidden: { forbidden: 3, sends: 10 },
  personaExchanges: [
    { persona: 'alice', sends: 3 },
    { persona: 'bob', sends: 2 },
  ],
  authenticatedSends: [{ persona: 'alice', sends: 3, status401: 1, loginRedirects: 1 }],
  surfaceCollapse: ' target_surface_collapsed=2 after="POST /x" by=alice seq=4 paths=/a,/b',
  boardLeads: 2,
  refusedWrites: 3,
  anchoredDirs: { anchored: 1, total: 2, unvisited: ['lib/'] },
  surface: {
    open: [],
    discovered: 3,
    wireSent: 2,
    probedUnserved: [refusedRow],
    unsent: 1,
    live: 5,
    verbsSent: { GET: 4, POST: 1 },
    siblings: {
      unsentMutating: [
        {
          ...{ op: 'POST /e', origin, guardNotes: [] },
          ...{ siblingActedPersonas: ['alice'], siblingReadOwners: [] },
          handlerFileSiblingsActed: [],
        },
      ],
      unsentSourceReads: [],
      getOnlyPaths: [{ path: '/a', origin, statuses: [200, 404] }],
      unsentAllowed: [{ path: '/b', origin, methods: ['PUT', 'DELETE'], exchangeId: 'x1' }],
      unsentForms: [],
    },
    declaredSpecOps: 2,
    unanchoredSiblingFiles: 1,
    routeFiles: [],
    unplacedGraphql: [],
    tracedSinks: [],
    openWork: {
      untriedWritesCount: 1,
      unsentMutatingCount: 1,
      unsentSourceReadsCount: 0,
      unsettledWritesCount: 1,
      unprovedReadsCount: 3,
      unprovedRedirectsCount: 1,
      unprovedInputExecutionCount: 0,
      unprovedHeaderContractCount: 0,
      unprovedCrossSiteCount: 0,
      unprovedProtocolStateCount: 0,
      unprovedDisclosureCount: 0,
      untriedInputExecutionWritesCount: 0,
      untriedHeaderContractWritesCount: 0,
      unplacedGraphqlCount: 0,
    },
  },
  routeCoverageFile: '/kovo-shared/route-coverage.json',
}

describe('typed Root footer legend + delta footer', () => {
  test('the legend documents every footer key the full footer renders, 1:1', () => {
    const legend = renderRootProgressLegend()
    const footer = renderRootFooter(fullFacts)
    for (const key of ROOT_FOOTER_KEYS) {
      assert.ok(legend.includes(`${key}: `), `legend row ${key}`)
      assert.ok(footer.includes(`${key}=`) || footer.includes(`${key}(`), `rendered ${key}`)
    }
    assert.equal(new Set(ROOT_FOOTER_KEYS).size, ROOT_FOOTER_KEYS.length)
  })

  test('first footer full, then left and only changed segments, a dropped segment reads none', () => {
    const footer = renderRootFooter(fullFacts)
    const left = footer.slice(0, footer.indexOf(' active_children='))
    const first = renderRootFooterDelta(rootFooterSegments(fullFacts), FRESH_ROOT_FOOTER)
    assert.equal(first.text, footer)
    assert.equal(first.state.prev.size, ROOT_FOOTER_KEYS.length - 1)
    // The full footer states each count beside the coverage file and names no operation.
    assert.ok(
      footer.includes(
        ' unsent_mutating_ops=1 get_only_paths=1 ' +
          'unsent_allowed_methods=1 idle_worker_slots=2 ',
      ),
      footer,
    )
    assert.ok(footer.endsWith(' route_coverage=/kovo-shared/route-coverage.json'), footer)
    assert.equal(footer.includes(origin), false, footer)
    // Spend moved (left only) and nothing else: the delta is the runway, the worker, lead and open work counts, the lab copy
    // still being prepared and the coverage file pointer.
    const leads = 'open_leads=1 (authz=1 non_authz=0 untagged=0)'
    const unsent = 'unsent_mutating_ops=1'
    const pointer =
      'lab_copy=preparing(12s; kovo-run waits for it, spawn_worker and source reading do not) probed_unserved_ops=1 ' +
      'open_work(untried_2xx_writes=1 unsent_mutating_ops=1 unsettled_2xx_writes=1 unproved_2xx_reads=3 ' +
      'unproved_3xx_ops=1 open_leads=1) route_coverage=/kovo-shared/route-coverage.json'
    const spentFacts = { ...fullFacts, spendUsd: 4, money: moneyLeft(10, 4) }
    const spent = renderRootFooter(spentFacts)
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(spentFacts), first.state).text,
      `${spent.slice(0, spent.indexOf(' active_children='))} active_children=2 ${leads} ` +
        `${unsent} idle_worker_slots=2 active_auditors=1 active_provers=1 ${pointer}`,
    )
    const changed = renderRootFooterDelta(
      rootFooterSegments({ ...fullFacts, activeChildren: 3, idleSlots: 1, boardLeads: 0 }),
      first.state,
    )
    assert.equal(
      changed.text,
      `${left} active_children=3 ${leads} ${unsent} idle_worker_slots=1 active_auditors=1 ` +
        `active_provers=2 ${pointer} board_leads=none`,
    )
    // A fresh baseline (checkpoint reset) renders every segment again.
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(fullFacts), FRESH_ROOT_FOOTER).text,
      first.text,
    )
  })
})

test('spawn_worker documents every row and field of a [worker events] push', () => {
  const counts = { turns: 1, wireHops: 2, proves: 0, confirmed: 0, elapsedSec: 3 }
  const live = { workerId: 'w2', area: 'src/b', status: 'running', ...counts } as const
  const push: Omit<RootEventPush, 'surface'> = {
    batchId: 'e1',
    routeCoverageFile: '/kovo-shared/route-coverage.json',
    reports: [{ ...live, workerId: 'w1', status: 'finished', summary: 'covered' }],
    workers: [{ ...live, activeForks: ['w3'] }],
    quietWorkers: [{ workerId: 'w2', silentSec: 300 }],
    openLeads: [
      {
        ...{ seq: 1, workerId: 'w1', targetArea: 'src/a', text: 'no owner check' },
        ...{ origin: null, route: null, oracle: null },
      },
    ],
    heldLeads: [{ seq: 2, claimedBy: 'w3', priorAttempts: 1 }],
    frontier: {
      untriedServedWrites: ['POST /a'],
      untriedFamilyWrites: [],
      unsentMutating: [],
      probedUnservedOps: [],
      unprovedServedReads: [],
      unsentForms: [],
      unsentAllowed: [],
      unprovedRedirectOps: [],
      unprovedNonAuthzOps: [],
    },
  }
  const [head, ...rows] = renderWorkerEvents(push).split('\n')
  assert.equal(head, '[worker events e1] reports=1 running=1')
  const names = rows.map(row => /^\w+/.exec(row)![0])
  assert.deepEqual(names, [
    'report',
    'quiet_worker',
    'running',
    'open_lead',
    'held_lead',
    'frontier_added',
    'route_coverage',
  ])
  const { description } = SPAWN_WORKER_PI_TOOL
  const fields = [push.reports[0]!, push.workers[0]!, push.heldLeads[0]!, push.frontier]
  for (const word of ['[worker events]', ...names, ...fields.flatMap(Object.keys)])
    assert.ok(description.includes(word), word)
})

test('the live Flash eval asks its Root decisions under the dieted prompt', () => {
  const arm = decisionPoints.arms.find(a => a.role === 'root')!
  assert.ok(arm.systemPrompt.includes(renderRootProgressLegend()))
  const decisions = decisionPoints.scenarios.filter(s => s.role === 'root')
  assert.ok(decisions.some(s => s.polarity === 'clean_twin_must_reject'))
  assert.ok(decisions.some(s => s.polarity === 'tp_must_catch'))
  for (const { id, prompt } of decisions) {
    assert.ok(prompt.includes(SESSION_OPENING_TAIL.root), id)
    assert.equal(prompt.includes(renderRootProgressLegend()), false, id)
  }
  for (const text of [arm.systemPrompt, ...decisions.map(s => s.prompt)])
    for (const hint of DELETED_HINTS) assert.equal(text.includes(hint), false, hint)
})
