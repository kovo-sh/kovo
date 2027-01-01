/**
 * Turn-0 plane pointers and footer segments (Rung 1, hermetic, `$0`, < 5s):
 *   - the Root's first turn points at the topology, observed-surface and declared-route docs, through the real engine
 *     over a plane the production surface seeded, and inlines no orientation card;
 *   - `proves_run`, `dirs_touched`, `live_routes` and `verbs_sent` render in every full footer, zeros included; an
 *     unchanged delta is the runway alone;
 *   - `verbs_sent` counts each answered send once, whether or not the hop tap saw it;
 *   - the scoring objective is unchanged and the Root's opening carries no stay-solo cue.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  rootFooterSegments,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { EMPTY_TALLY } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { account, realSwarmRuntime } from './helpers/real-swarm-runtime.ts'
import { endsByTask } from './helpers/ends-by-task.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-c3w1-'))
  dirs.push(d)
  return d
}

const FILES = [
  'README.md',
  'app/admin/users.ts',
  'app/billing/invoices.ts',
  'app/main.ts',
  'config/routes.ts',
]

/** Run the real engine over a production-seeded white-box plane until the Root's first request; returns that request. */
async function rootTurn0(
  t: TestContext,
): Promise<{ opening: string; counters: Map<string, number> }> {
  const repoRoot = tmp()
  for (const f of FILES) {
    mkdirSync(dirname(join(repoRoot, f)), { recursive: true })
    writeFileSync(join(repoRoot, f), 'export const x = 1\n')
  }
  const { rt, counted } = await realSwarmRuntime(t, {
    repoDir: repoRoot,
    personas: { alice: account(null) },
    container: () => '',
  })
  const ctl = new AbortController()
  let opening = ''
  const llm = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => 0,
    spendUsd: () => 0,
    async complete(req) {
      if (opening === '') opening = req.messages.map(m => m.content ?? '').join('\n')
      ctl.abort()
      return {
        text: 'stopping',
        toolCalls: [],
        finishReason: 'stop',
        usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
        model: 'mock',
      }
    },
  })
  const runtime = { ...rt, llm }
  await codingSwarmEngine
    .run(runtime, {
      ...{ target: `${TARGET}/`, budgetUsd: 5, signal: ctl.signal, deadlineMs: undefined },
    })
    .catch(() => null) // the stop's settlement is not under test; Turn 0's view is
  return { opening, counters: counted() }
}

describe('the live Root Turn 0', () => {
  test('points at the topology and declared-route docs, and inlines no card', async t => {
    const { opening, counters } = await rootTurn0(t)
    assert.match(
      opening,
      /Shared plane pointers: [^\n]*repo-tree\.md[^\n]*\/kovo-shared\/openapi-routes\.jsonl \(/,
    )
    assert.doesNotMatch(opening, /orientation card|Top-level source directories/)
    assert.deepEqual(
      [...counters.keys()].filter(k => k.includes('orientation_card')),
      [],
    )
  })

  test('a black-box brief points at the declared-route doc too', () => {
    const brief = renderRootBrief({
      target: TARGET,
      targetMode: { kind: 'blackbox', liveBaseUrl: TARGET },
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.match(brief, /Shared plane pointers: \/kovo-shared\/openapi-routes\.jsonl \(/)
  })
})

/** A footer with every count at zero and no gap. */
const ZERO: RootFooterFacts = {
  money: moneyLeft(10, 0),
  spendUsd: 0,
  secondsLeft: 300,
  activeChildren: 0,
  activeAuditors: 0,
  openLeads: { authz: 0, nonAuthz: 0, untagged: 0 },
  servedLeads: [],
  maxChildren: 3,
  labCopy: { kind: 'idle' },
  idleSlots: 3,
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
  personaExchanges: [],
  authenticatedSends: [],
  surfaceCollapse: '',
  boardLeads: 0,
  refusedWrites: 0,
  anchoredDirs: { anchored: 0, total: 0, unvisited: [] },
  surface: EMPTY_TALLY,
  routeCoverageFile: '/kovo-shared/route-coverage.json',
}

describe('footer segments', () => {
  test('raw counts render at zero; an unchanged delta is the runway, the worker counts and the coverage file pointer', () => {
    const footer = renderRootFooter(ZERO)
    for (const seg of [
      'proves_run=0 (authz=0 non_authz=0)',
      'anchored_dirs=0/0',
      'route_ledger=0d/0s',
      'unsent_operations=0',
      'live_routes=0',
      'verbs_sent(GET=0 POST=0 PUT=0 PATCH=0 DELETE=0)',
      'declared_spec_ops=0',
      'route_coverage=/kovo-shared/route-coverage.json',
    ])
      assert.ok(footer.includes(` ${seg}`), seg)
    const { state } = renderRootFooterDelta(rootFooterSegments(ZERO), FRESH_ROOT_FOOTER)
    assert.equal(
      renderRootFooterDelta(rootFooterSegments(ZERO), state).text,
      'left=$10.00 (100%) / 300s active_children=0 idle_worker_slots=3 route_coverage=/kovo-shared/route-coverage.json',
    )
  })

  test('verbs_sent lists the standard methods, then any other', () => {
    const verbsSent = { REPORT: 1, DELETE: 2, GET: 41 }
    const footer = renderRootFooter({
      ...ZERO,
      surface: { ...EMPTY_TALLY, wireSent: 3, verbsSent },
    })
    assert.ok(footer.includes(' verbs_sent(GET=41 POST=0 PUT=0 PATCH=0 DELETE=2 REPORT=1)'), footer)
  })
})

test('verbs_sent counts every answered send once: tapped, repeated, and untapped', () => {
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  const hop = (method: string, exchangeId: string, round: 0 | 1) =>
    tappedHop({
      url: `${TARGET}/api/items/1`,
      persona: 'alice',
      status: 200,
      method,
      exchangeId,
      round,
    })
  ledger.recordHop(hop('DELETE', 'p1', 1))
  ledger.recordHop(hop('GET', 'e1', 0))
  ledger.recordHop(hop('GET', 'e2', 0))
  const exchange = (method: string, exchangeId: string) => ({
    exchangeId,
    persona: 'alice',
    method,
    path: '/api/items/1',
    status: 200,
    bytes: 2,
    preview: '{}',
    bodyDigest: 'sha256:0',
    universe: { kind: 'canonical' as const },
    foreignCanaryHits: [],
  })
  ledger.foldExplore({
    workerId: 'w1',
    roundId: 'r1',
    exchanges: [exchange('GET', 'e1'), exchange('GET', 'e2'), exchange('PATCH', 'untapped')],
    personaCount: 1,
    plane: tmp(),
  })
  const tally = ledger.tally()
  assert.deepEqual(tally.verbsSent, { DELETE: 1, GET: 2, PATCH: 1 })
  assert.equal(tally.wireSent, 3, 'distinct operations, not sends')
})

describe('Root and worker doctrine', () => {
  /** Verbatim: the scoring objective is locked, so any edit to it must fail here. */
  const OBJECTIVE =
    'Scoring: only a host-confirmed kernel verdict of a `kovo.probe` script confirms a defect; other rounds ' +
    'can seal the live effect (`effect_policy_open`) for policy review: ' +
    'seal it once per owner role, defect, and HTTP operation, even with no denial. Use the ' +
    "handler's real HTTP verb (GET / POST / PATCH / DELETE)."
  test('both session heads carry the scoring objective as its own exact line', async t => {
    const { rt } = await realSwarmRuntime(t)
    for (const kind of ['root', 'child_prover'] as const)
      assert.ok(buildWorkerSystemPrompt(rt, TARGET, kind).split('\n').includes(OBJECTIVE), kind)
  })

  test('the Root opening carries no stay-solo cue', () => {
    assert.equal(
      SESSION_OPENING_TAIL.root,
      'If the target has multiple disjoint areas, fan out with parallel spawn_worker calls in one turn across every distinct ' +
        'top-level module or route family, within the remaining budget (one disjoint area each: one cohesive module or ' +
        'directory, or one controller family). Do not bundle unrelated modules into one worker while slots and most of the ' +
        'budget are idle. Then start provers on the leads as they arrive.',
    )
  })
})
