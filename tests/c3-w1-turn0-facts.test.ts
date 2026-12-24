/**
 * Turn-0 repository facts and standing footer segments (Rung 1, hermetic, `$0`, < 5s):
 *   - the Root's first turn names every top-level source directory and the declared-route doc, through the real engine
 *     over a plane the production surface seeded; a tight byte share drops small directories first and counts them;
 *   - `proves_run`, `dirs_touched`, `redirected_writes` and `verbs_sent` ride every footer and every delta, zeros
 *     included, and an untouched source directory alone keeps the `route_coverage` pointer (a fact, never a gate);
 *   - `verbs_sent` counts each answered send once, whether or not the hop tap saw it;
 *   - the scoring objective is unchanged and the Root's opening carries no stay-solo cue.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { REPO_FILES_DOC, topDirectoryRows } from '../src/server/discovery/repo-topology.ts'
import { createCodingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  renderRootProgressLegend,
  STANDING_FOOTER_KEYS,
} from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooter,
  renderRootFooterDelta,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { createSeamSurface } from '../src/server/engine/coding-swarm/seam-surface.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { tappedHop } from './helpers/route-hops.ts'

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

describe('Turn-0 top-level directory rows', () => {
  test('one row per top-level directory, largest first; root files and deeper paths never render', () => {
    assert.deepEqual(topDirectoryRows(FILES), [
      'app/ files=3 subdirs=2',
      'config/ files=1 subdirs=0',
    ])
    assert.deepEqual(topDirectoryRows(['b/x.ts', 'a/x.ts', 'main.ts']), [
      'a/ files=1 subdirs=0',
      'b/ files=1 subdirs=0',
    ])
    assert.deepEqual(topDirectoryRows([]), [])
  })

  const card = (files: readonly string[] | null, whitebox: boolean, maxBytes = 64 * 1024) => {
    const planeHostDir = tmp()
    if (files !== null) writeFileSync(join(planeHostDir, REPO_FILES_DOC), `${files.join('\n')}\n`)
    return buildRootOrientationCard({
      whitebox,
      planeHostDir,
      observed: [],
      bootEvidence: [],
      authPaths: [],
      floorSummary: 'floor ok',
      personas: [],
      maxBytes,
    })
  }

  test('a tight byte share keeps the largest directories and counts the dropped ones', () => {
    const wide = Array.from({ length: 300 }, (_, i) => `area-${i}/x.ts`)
    const c = card([...wide, 'zz-large/a.ts', 'zz-large/b.ts'], true, 1500)
    assert.ok(c.bytes <= 1500, `${c.bytes}`)
    assert.match(c.text, /^Top-level source directories \(301; files = whole subtree\):$/m)
    assert.ok(c.text.includes('\nzz-large/ files=2 subdirs=0\n'), c.text)
    assert.ok(c.sourceDirectoryRows > 0 && c.omittedLines > 0)
    assert.equal(c.sourceDirectoryRows + c.omittedLines, 301)
    assert.match(c.text, /omitted \(opening byte share\); full doc: repo-tree\.md on the plane/)
  })

  test('a black-box run and an absent file list render no directory section', () => {
    for (const c of [card(FILES, false), card(null, true)]) {
      assert.equal(c.sourceDirectoryRows, 0)
      assert.equal(c.text.includes('Top-level source directories'), false)
    }
  })
})

/** Run the real engine over a production-seeded white-box plane until the Root's first request; returns that request. */
async function rootTurn0(): Promise<{ opening: string; counters: Map<string, number> }> {
  const repoRoot = tmp()
  for (const f of FILES) {
    mkdirSync(dirname(join(repoRoot, f)), { recursive: true })
    writeFileSync(join(repoRoot, f), 'export const x = 1\n')
  }
  const counters = new Map<string, number>()
  const bump = (name: string, delta = 1) =>
    void counters.set(name, (counters.get(name) ?? 0) + delta)
  const surface = createSeamSurface({
    runtime: liveHostRuntime,
    repoRoot,
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump,
  })
  const session = {
    shellExec: async () => ({ exitCode: 0, stdout: '', stderr: '', truncated: false as const }),
  }
  const sandbox = createSeamSandbox({
    leaseMode: 'sticky_workspace',
    pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
    bump,
    seedSharedPlane: (dir, signal) => surface.seedSharedPlane(dir, signal),
  })
  const ctl = new AbortController()
  let opening = ''
  const llm: SwarmLlmPort = {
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
  }
  const rt = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    llm,
    openWorkspace: sandbox.openWorkspace,
    runScratchDir: tmp(),
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 404, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async (input: { oracle: string }) => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: surface.port,
    repo: { rootDir: repoRoot, readSlice: async () => '' },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: bump,
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
  } as unknown as MinimalSwarmRuntime
  try {
    await createCodingSwarmEngine('skip')
      .run(rt, { target: `${TARGET}/`, budgetUsd: 5, signal: ctl.signal })
      .catch(() => null) // the stop's settlement is not under test; Turn 0's view is
  } finally {
    await surface.drainCodeGraph()
    await sandbox.dispose()
  }
  return { opening, counters }
}

describe('the live Root Turn 0', () => {
  test('names the top-level directories and the declared-route doc', async () => {
    const { opening, counters } = await rootTurn0()
    assert.ok(
      opening.includes(
        'Top-level source directories (2; files = whole subtree):\napp/ files=3 subdirs=2\nconfig/ files=1 subdirs=0\n',
      ),
      opening,
    )
    assert.match(opening, /Shared plane pointers: [^\n]*\/kovo-shared\/openapi-routes\.jsonl \(/)
    assert.equal(counters.get('coding_swarm.opening.source_directory_rows'), 2)
  })

  test('a black-box brief points at the declared-route doc too', () => {
    const brief = renderRootBrief({
      target: TARGET,
      targetMode: { kind: 'blackbox', liveBaseUrl: TARGET },
      orientationCard: 'card',
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.match(brief, /Shared plane pointers: \/kovo-shared\/openapi-routes\.jsonl \(/)
  })
})

/** A footer with every count at zero and no gap. */
const ZERO: RootFooterFacts = {
  budgetUsd: 10,
  spendUsd: 0,
  secondsLeft: 300,
  activeChildren: 0,
  activeModes: { finder: 0, prover: 0 },
  unassignedLeads: 0,
  maxChildren: 3,
  uncollectedReports: 0,
  provesRun: { authz: 0, nonAuthz: 0 },
  confirmed: { authz: 0, nonAuthz: 0 },
  transportErrorUnresolved: 0,
  rejectSplit: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
  forbidden: { forbidden: 0, sends: 0 },
  personaExchanges: [],
  authenticatedSends: [],
  surfaceCollapse: '',
  boardLeads: 0,
  tier0Open: 0,
  sourceModules: { inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 },
  routeLedger: { discovered: 0, wireSent: 0, verbsSent: {} },
  unprobedRouteFamilies: 0,
  unproved2xxOps: 0,
  untestedStrataOps: 0,
  unprobedRoutes: 0,
  unprobedWriteRoutes: 0,
  redirectedWrites: 0,
  notFoundOnlyRoutes: 0,
  noWriteSiblingOps: 0,
  topThrash: null,
  routeCoverageFile: '/kovo-shared/route-coverage.json',
}

describe('standing footer segments', () => {
  const STANDING_ZEROS = [
    'proves_run=0 (authz=0 non_authz=0)',
    'dirs_touched=0/0',
    'redirected_writes=0',
    'verbs_sent(GET=0 POST=0 PUT=0 PATCH=0 DELETE=0)',
  ]

  test('render at zero, and on every unchanged delta', () => {
    const footer = renderRootFooter(ZERO)
    for (const seg of STANDING_ZEROS) assert.ok(footer.includes(` ${seg}`), seg)
    let { state } = renderRootFooterDelta(footer, FRESH_ROOT_FOOTER)
    for (let turn = 0; turn < 3; turn++) {
      const delta = renderRootFooterDelta(footer, state)
      assert.equal(
        delta.text,
        `left=$10.00 (100%) / 300s idle_worker_slots=3 ${STANDING_ZEROS.join(' ')}`,
      )
      state = delta.state
    }
  })

  test('the legend names every standing segment', () => {
    assert.ok(renderRootProgressLegend().includes(`only left, ${STANDING_FOOTER_KEYS.join(', ')}`))
  })

  test('verbs_sent lists the standard methods, then any other; an unbound ledger says so', () => {
    const verbsSent = { REPORT: 1, DELETE: 2, GET: 41 }
    const footer = renderRootFooter({
      ...ZERO,
      routeLedger: { discovered: 0, wireSent: 3, verbsSent },
    })
    assert.ok(footer.includes(' verbs_sent(GET=41 POST=0 PUT=0 PATCH=0 DELETE=2 REPORT=1)'), footer)
    assert.match(renderRootFooter({ ...ZERO, routeLedger: null }), / verbs_sent=unbound/)
  })

  test('an untouched source directory alone keeps the route_coverage pointer', () => {
    const at = (dirsTouched: number) =>
      renderRootFooter({
        ...ZERO,
        sourceModules: { inspected: 1, total: 2, dirsTouched, dirsTotal: 2 },
      })
    assert.match(at(1), / dirs_touched=1\/2 .* route_coverage=\/kovo-shared\/route-coverage\.json$/)
    assert.doesNotMatch(at(2), /route_coverage=/)
    assert.doesNotMatch(renderRootFooter(ZERO), /route_coverage=/)
  })
})

test('verbs_sent counts every answered send once: tapped, repeated, and untapped', () => {
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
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
    'Scoring: only a host-confirmed kernel verdict of a `kovo.prove` script counts; source reading alone scores zero. A ' +
    "guard that looks strict in source is unverified until the live wire shows it: send the handler's real HTTP verb " +
    '(GET / POST / PATCH / DELETE).'
  const rt: WorkerPromptRuntime = {
    allowedOrigins: [TARGET],
    personas: [],
    repo: null,
    kernel: { listOracles: () => [] },
    telemetry: { recordCounter: () => {} },
  }

  test('both session heads carry the scoring objective as its own exact line', () => {
    for (const kind of ['root', 'child_verify'] as const)
      assert.ok(buildWorkerSystemPrompt(rt, TARGET, kind).split('\n').includes(OBJECTIVE), kind)
  })

  test('the Root opening carries no stay-solo cue', () => {
    assert.equal(
      SESSION_OPENING_TAIL.root,
      'If your orientation card lists multiple disjoint areas and idle_worker_slots > 0, make THIS turn several ' +
        'spawn_worker calls (one disjoint area each, mode finder) with no bash read first; then spawn a prover per ' +
        'kovo-board lead worth proving.',
    )
  })
})
