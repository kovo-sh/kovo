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
const KINDS: readonly SwarmSessionKind[] = ['root', 'child_verify']

const runtime: WorkerPromptRuntime = {
  allowedOrigins: ['https://app-a.test'],
  personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'owner' }],
  repo: null,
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
      if (kind !== 'root')
        assert.ok(
          estimatePromptTokens(tail) < 40,
          `${kind} tail: ${estimatePromptTokens(tail)} tokens`,
        )
      assert.ok(head.includes('global settings'), `${kind}: settings-write safety line`)
      for (const hint of DELETED_HINTS) {
        assert.equal(head.includes(hint), false, `${kind} head: ${hint}`)
        assert.equal(opening.includes(hint), false, `${kind} opening: ${hint}`)
      }
      // No static doctrine leaks into the per-worker (uncached) opening turn.
      for (const line of [renderRootProgressLegend(), 'kovo-board fact'])
        assert.equal(opening.includes(line), false, `${kind} opening: ${line.slice(0, 40)}`)
    }
    for (const kind of ['child_verify'] as const) {
      assert.ok(headOf(kind).includes('kovo-board fact'), kind)
    }
    assert.ok(headOf('root').includes(renderRootProgressLegend()))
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
const fullFacts: RootFooterFacts = {
  money: moneyLeft(10, 2.5),
  spendUsd: 2.5,
  secondsLeft: 300,
  activeChildren: 2,
  openLeads: { authz: 1, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 4,
  labCopy: { kind: 'preparing', elapsedSec: 12 },
  idleSlots: 2,
  uncollectedReports: 1,
  provesRun: { authz: 2, nonAuthz: 1 },
  confirmed: { authz: 1, nonAuthz: 0 },
  transportErrorUnresolved: 2,
  rejectSplit: { notApplicable: 1, noRound: 0, hostUnarmed: 1, kernelOpen: 1, transient: 0 },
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
    unproved: {
      sourceRoutes: 4,
      deleteBesideCollection403: 1,
      rows: {
        partlyJudged: [],
        open: [],
        sourceRoutes: ['GET /a', 'GET /b', 'POST /c', 'DELETE /d/:id'].map(op => ({
          op,
          origin,
          wireObservedServedIdParams: [],
        })),
        crossPersona2xx: [
          {
            op: 'GET /a',
            origin,
            wireObservedServedIdParams: [],
            access: 'read',
            personas: ['alice', 'bob'],
            refusedElsewhere: [],
          },
          {
            op: 'GET /b',
            origin,
            wireObservedServedIdParams: [],
            access: 'read',
            personas: ['alice', 'bob'],
            refusedElsewhere: [],
          },
          {
            op: 'POST /c',
            origin,
            wireObservedServedIdParams: [],
            access: 'write',
            personas: ['alice', 'bob'],
            refusedElsewhere: [],
          },
        ],
        singlePersona2xx: [
          {
            op: 'GET /f',
            origin,
            wireObservedServedIdParams: [],
            access: 'read',
            personas: ['alice'],
            otherPersonas: [],
            refusedElsewhere: [],
          },
        ],
        redirectOnly: [
          {
            op: 'POST /g',
            origin,
            wireObservedServedIdParams: [],
            access: 'write',
            personas: ['alice'],
            locations: ['/g/:id'],
          },
        ],
        deleteBesideCollection403: [
          {
            op: 'DELETE /d/:id',
            origin,
            wireObservedServedIdParams: [],
            collection: '/d',
            refusedPersonas: ['bob'],
          },
        ],
      },
    },
    discovered: 3,
    wireSent: 2,
    unsent: 1,
    live: 5,
    verbsSent: { GET: 4, POST: 1 },
    getOnlyPaths: 1,
    unsentAllowedPaths: 1,
    siblings: {
      unsentMutating: [{ op: 'POST /e', origin, sibling2xxPersonas: ['alice'] }],
      getOnlyPaths: [{ path: '/a', origin, statuses: [200, 404] }],
      unsentAllowed: [{ path: '/b', origin, methods: ['PUT', 'DELETE'], exchangeId: 'x1' }],
      unsentForms: [],
    },
    declaredSpecOps: 2,
    unanchoredSiblingFiles: 1,
    codeGraph: { unvisitedDirs: 1, indexedDirs: 2, unvisitedFiles: 3, indexedFiles: 4 },
    unplacedGraphql: [],
    tracedSinks: [],
    openWork: {
      untriedWritesCount: 1,
      unsentMutatingCount: 1,
      unsettledWritesCount: 1,
      unprovedReadsCount: 3,
      unprovedRedirectsCount: 1,
      unprovedInputExecutionCount: 0,
      unprovedHeaderContractCount: 0,
      untriedInputExecutionWritesCount: 0,
      untriedHeaderContractWritesCount: 0,
      unplacedGraphqlCount: 0,
      unreadSiblingsTotal: 3,
      unreadSiblingDirCount: 2,
      unreadDirsCount: 1,
      partlyReadDirsCount: 0,
      unreadHandlersCount: 0,
    },
    partlyReadDirs: [],
    unreadHandlers: [],
    unreadSiblingDirs: [
      { dir: 'src/a/', unreadCount: 2, sample: 'src/a/b.ts', served2xxRoutes: 1 },
      { dir: 'src/c/', unreadCount: 1, sample: 'src/c/d.ts', served2xxRoutes: 0 },
    ],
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

  test('first footer full, then left, the open counts and only changed segments, a dropped segment reads none', () => {
    const footer = renderRootFooter(fullFacts)
    const left = footer.slice(0, footer.indexOf(' active_children='))
    const first = renderRootFooterDelta(rootFooterSegments(fullFacts), FRESH_ROOT_FOOTER)
    assert.equal(first.text, footer)
    assert.equal(first.state.prev.size, ROOT_FOOTER_KEYS.length - 1)
    // The full footer states each count beside the coverage file and names only the refused-collection DELETEs.
    assert.ok(
      footer.includes(
        ' unproved_source_routes=4 unproved_cross_persona_2xx=3 (reads=2 writes=1) ' +
          'unproved_single_persona_2xx=1 (reads=1 writes=0 untried_by_others=1) ' +
          'unproved_redirect_only=1 (reads=0 writes=1) ' +
          'unproved_delete_beside_collection_403=1 [DELETE /d/:id] ' +
          'unsent_mutating_ops=1 (sibling_2xx=1) get_only_paths=1 ' +
          'unsent_allowed_methods=1 idle_worker_slots=2 ',
      ),
      footer,
    )
    assert.ok(footer.endsWith(' route_coverage=/kovo-shared/route-coverage.json'), footer)
    assert.equal(footer.includes(origin), false, footer)
    // Spend moved (left only) and nothing else: the delta is the runway, the lab copy still being prepared,
    // the open-surface counts and the coverage file pointer.
    const open =
      'unproved_source_routes=4 unproved_cross_persona_2xx=3 (reads=2 writes=1) ' +
      'unproved_single_persona_2xx=1 (reads=1 writes=0 untried_by_others=1) ' +
      'unproved_redirect_only=1 (reads=0 writes=1) unsent_mutating_ops=1 (sibling_2xx=1)'
    const pointer =
      'lab_copy=preparing(12s; kovo-run waits for it, spawn_worker and source reading do not) ' +
      'open_work(untried_2xx_writes=1 unsent_mutating_ops=1 unsettled_2xx_writes=1 unproved_2xx_reads=3 ' +
      'unproved_3xx_ops=1 unread_siblings=3 in 2 dirs unread_dirs=1 open_leads=1) ' +
      'route_coverage=/kovo-shared/route-coverage.json'
    const spentFacts = { ...fullFacts, spendUsd: 4, money: moneyLeft(10, 4) }
    const spent = renderRootFooter(spentFacts)
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(spentFacts), first.state).text,
      `${spent.slice(0, spent.indexOf(' active_children='))} ${open} ${pointer}`,
    )
    const changed = renderRootFooterDelta(
      rootFooterSegments({ ...fullFacts, activeChildren: 3, idleSlots: 1, boardLeads: 0 }),
      first.state,
    )
    assert.equal(
      changed.text,
      `${left} active_children=3 ${open} idle_worker_slots=1 ${pointer} board_leads=none`,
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
  const push: RootEventPush = {
    batchId: 'e1',
    reports: [{ ...live, workerId: 'w1', status: 'finished', summary: 'covered' }],
    workers: [live],
    quietWorkers: [{ workerId: 'w2', silentSec: 300 }],
    openLeads: [
      {
        ...{ seq: 1, workerId: 'w1', targetArea: 'src/a', text: 'no owner check' },
        ...{ origin: null, route: null, oracle: null },
      },
    ],
    frontier: {
      untriedServedWrites: ['POST /a'],
      untriedFamilyWrites: [],
      unreadSiblingDirs: [
        { dir: 'src/a/', unreadCount: 1, sample: 'src/a/b.ts', served2xxRoutes: 0 },
      ],
      unprovedServedReads: [],
      singlePersonaServedOps: [],
      unsentMutatingOps: ['POST /e'],
      unprovedRedirectOps: [],
      unplacedGraphqlOps: [],
      unprovedNonAuthzOps: [],
    },
    gapDigest: '[surface gap digest] active_children=0 open_work(untried_2xx_writes=1)',
  }
  const [head, ...rows] = renderWorkerEvents(push).split('\n')
  assert.equal(head, '[worker events e1] reports=1 running=1')
  assert.equal(rows.pop(), push.gapDigest, 'the digest closes the push')
  assert.ok(!renderWorkerEvents({ ...push, gapDigest: null }).includes('surface gap digest'))
  const names = rows.map(row => /^\w+/.exec(row)![0])
  assert.deepEqual(names, ['report', 'quiet_worker', 'running', 'open_lead', 'frontier'])
  const { description } = SPAWN_WORKER_PI_TOOL
  const fields = [push.reports[0]!, push.frontier, push.frontier.unreadSiblingDirs[0]!]
  for (const word of [
    '[worker events]',
    '[surface gap digest]',
    ...names,
    ...fields.flatMap(Object.keys),
  ])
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
