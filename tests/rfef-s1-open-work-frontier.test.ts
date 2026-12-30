/**
 * Open work the Root can finish (Rung 1, `$0`, < 5s, no LLM): `open_work` counts only what an action retires, over the
 * real surface ledger, Tree-sitter code graph, source-route sink, footer delta, worker-events push and
 * `finish_scan` dispatch.
 *   - it repeats every turn as counts alone while anything is left, and each worker-events push names the rows;
 *   - one kernel verdict retires an untried write (a round the host never armed does not), reading a file retires it, and
 *     a write or read stays counted until its access claim is settled;
 *   - nothing here gates: `finish_scan` is accepted on its first call either way.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import {
  readCodeGraphIndex,
  stageCodeGraph,
} from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { FINISH_SCAN_PI_TOOL } from '../src/server/engine/coding-swarm/coordinator-tool-surface.ts'
import { renderWorkerEventsLegend } from '../src/server/engine/coding-swarm/host-facts.ts'
import {
  FRESH_ROOT_FOOTER,
  renderRootFooterDelta,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { ROOT_RUNWAY_FRAMING } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { pushedFrontier } from './helpers/worker-events.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

const A = 'http://app-a.test'
const CLASS = (name: string) => `<?php\nclass ${name} {\n  function run() { return 1; }\n}\n`
const FILES: Readonly<Record<string, string>> = {
  'modules/Billing/InvoiceController.php': CLASS('InvoiceController'),
  'modules/Billing/Invoice.php': CLASS('Invoice'),
  'modules/Billing/Refund.php': CLASS('Refund'),
  'modules/Billing/README.md': '# billing\n',
  'modules/Accounts/AccountController.php': CLASS('AccountController'),
  'modules/Accounts/Account.php': CLASS('Account'),
}
const UNREAD = [
  'modules/Accounts/Account.php',
  'modules/Billing/Invoice.php',
  'modules/Billing/Refund.php',
]
const FINISH = { disposition: 'verified', summary: 'done' }
const SEALED: ProofSettlementState = { kind: 'policy_sealed', outcome: 'open' }
const REFUTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }
/** The counts of the two other families over `appA`, whose rounds are all access-control ones. */
const OTHER_FAMILIES =
  'unproved_input_execution=3 unproved_header_contract=3 ' +
  'untried_input_execution_writes=2 untried_header_contract_writes=2'
const UNARMED: ProofSettlementState = { kind: 'host_unarmed', outcome: 'open' }

/** The surface's counts, on a run without a board lead. */
const openWorkOf = (adapter: RunSurfaceAdapter): string | null =>
  renderOpenWorkCounts({ ...adapter.tally().openWork, openLeadsCount: 0 })

const opOf = (op: string) => {
  const [method = '', path = ''] = op.split(' ')
  return { origin: A, method, path, attestedOwners: [], wireObservedServedIdParams: [] }
}

async function rootOver(t: TestContext, files = FILES) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rfef-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repoRoot, hostDir] = [join(dir, 'repo'), join(dir, 'shared')]
  mkdirSync(hostDir)
  for (const [path, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repoRoot, path)), { recursive: true })
    writeFileSync(join(repoRoot, path), text)
  }
  await stageCodeGraph(repoRoot, hostDir, () => {}, t.signal, UNRECORDED_TURN0)
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true, role: 'member' })),
    onAnomaly: () => {},
  })
  adapter.bindCodeGraph(() => readCodeGraphIndex(hostDir, name => assert.fail(name)))
  const sink = new SourceRouteSink()
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  sink.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })

  let n = 0
  const answer = (op: string, persona: string, status: number): void => {
    const id = `ex-${++n}`
    const by = { persona, authenticated: true, status, locationTemplate: null }
    const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
    const universe = { kind: 'canonical' } as const
    const out = ledger.recordExchange({ ...opOf(op), ...by, ...round, universe })
    assert.equal(out.kind, 'recorded')
  }
  const prove = (
    op: string,
    persona: string,
    verdict: ProofSettlementState,
    reasonCode: string,
    oracle = 'intra_tenant_rbac',
  ): void => {
    const by = { oracle, persona, verdict, reasonCode }
    assert.equal(ledger.recordProve({ ...opOf(op), ...by }).kind, 'recorded')
  }
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('the host starts no worker'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => 0,
  })
  const call = (name: string, args: object) =>
    root.dispatch({
      id: name,
      type: 'function',
      function: { name, arguments: JSON.stringify(args) },
    })
  let footer = FRESH_ROOT_FOOTER
  return {
    adapter,
    ledger,
    answer,
    prove,
    finish: () => call('finish_scan', FINISH),
    register: (rows: readonly string[]) =>
      assert.equal(sink.registerRoutes('w1', rows.join('\n')).kind, 'registered'),
    read: (path: string) => sink.noteShellCommand(['cat', `/repos/${path}`]),
    /** The next turn's `[host progress]` delta. */
    progress: (): string => {
      const next = renderRootFooterDelta(root.footerSegments(), footer)
      footer = next.state
      return next.text
    },
    frontier: () => pushedFrontier(root),
  }
}

/** Two served writes, one of them sealed for review, a served read, and three unread files beside two handlers. */
async function appA(t: TestContext) {
  const s = await rootOver(t)
  s.register([
    'POST /invoices modules/Billing/InvoiceController.php:3',
    'PATCH /accounts/:id modules/Accounts/AccountController.php:3',
  ])
  s.answer('POST /invoices', 'mia', 201)
  s.answer('PATCH /accounts/7', 'mia', 200)
  s.answer('GET /invoices', 'mia', 200)
  s.prove('PATCH /accounts/7', 'mia', SEALED, 'effect_policy_open')
  return s
}

describe('open_work', () => {
  it('repeats its counts every turn while work is left, and the pushed frontier names the rows', async t => {
    const { adapter, progress, frontier, finish } = await appA(t)
    const counts =
      'untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 ' +
      `${OTHER_FAMILIES} unread_siblings=3 in 2 dirs partly_read_dirs=2`
    assert.equal(openWorkOf(adapter), counts)
    for (let turn = 0; turn < 3; turn += 1) {
      const line = progress()
      assert.ok(line.includes(` open_work(${counts})`), line)
      assert.ok(!/modules|\.php|\/invoices|\/accounts/.test(line), line)
    }
    const s = frontier()
    assert.deepEqual(s.untriedServedWrites, ['POST /invoices'])
    assert.deepEqual(s.untriedFamilyWrites, [
      'PATCH /accounts/:id (input_execution,header_contract)',
    ])
    assert.deepEqual(s.unreadSiblingDirs, [
      { dir: 'modules/Accounts/', unreadCount: 1, sample: UNREAD[0], served2xxRoutes: 1 },
      { dir: 'modules/Billing/', unreadCount: 2, sample: UNREAD[1], served2xxRoutes: 1 },
    ])
    assert.deepEqual(await finish(), { kind: 'finished', ...FINISH }, 'a fact, never a gate')
  })

  it('an unarmed round leaves a write untried, a verdict retires it, and nothing is left once all is settled', async t => {
    const { adapter, ledger, prove, read, progress, frontier, finish } = await appA(t)
    assert.match(progress(), / open_work\(/)
    prove('POST /invoices', 'mia', UNARMED, 'missing_host_victim_canary')
    assert.match(openWorkOf(adapter) ?? '', /^untried_2xx_writes=1 unsettled_2xx_writes=1 /)
    assert.deepEqual(frontier().untriedServedWrites, ['POST /invoices'], 'no kernel saw it')
    const judged: ProofSettlementState = { kind: 'kernel_judged', outcome: 'open' }
    prove('POST /invoices', 'mia', judged, 'missing_host_victim_canary')
    for (const path of UNREAD) read(path)
    const left = `unsettled_2xx_writes=1 unproved_2xx_reads=1 ${OTHER_FAMILIES}`
    assert.equal(openWorkOf(adapter), left, 'tried, and its access claim still open')
    assert.ok(progress().includes(` open_work(${left})`))
    const s = frontier()
    assert.deepEqual(
      [s.untriedServedWrites, s.unreadSiblingDirs, s.unprovedServedReads],
      [[], [], ['GET /invoices']],
    )
    const { unproved_single_persona_2xx: open } = adapter.coverage()
    assert.deepEqual(
      open.map(r => r.op),
      ['POST /invoices', 'GET /invoices'],
      'an open verdict settles nothing; the sealed write left',
    )
    prove('POST /invoices', 'mia', SEALED, 'effect_policy_open')
    prove('GET /invoices', 'mia', SEALED, 'effect_policy_open')
    assert.equal(openWorkOf(adapter), OTHER_FAMILIES, 'an access seal settles no other family')
    const ops = ['POST /invoices', 'PATCH /accounts/7', 'GET /invoices']
    declareClosedSchema(ledger, A, ...ops)
    for (const op of ops)
      for (const oracle of ['xss_stored', 'header_contract'])
        prove(op, 'mia', REFUTED, 'public_operation_veto', oracle)
    assert.equal(openWorkOf(adapter), null)
    assert.match(progress(), / open_work=none$/, 'the drop is stated once')
    assert.doesNotMatch(progress(), /open_work/)
    assert.deepEqual(await finish(), { kind: 'finished', ...FINISH })
  })

  it('counts a directory as unread until one of its files is read, then as partly read until all are', async t => {
    const { adapter, read } = await rootOver(t, {
      'lib/a.php': CLASS('A'),
      'lib/b.php': CLASS('B'),
    })
    assert.equal(openWorkOf(adapter), 'unread_dirs=1')
    read('lib/b.php')
    assert.equal(openWorkOf(adapter), 'partly_read_dirs=1')
    read('lib/a.php')
    assert.equal(openWorkOf(adapter), null)
  })
})

describe('served2xxRoutes', () => {
  const [ACCOUNTS, BILLING] = ['modules/Accounts/', 'modules/Billing/']
  const servedOf = (s: Awaited<ReturnType<typeof rootOver>>) =>
    s.frontier().unreadSiblingDirs.map(d => [d.dir, d.served2xxRoutes])
  const register = (s: Awaited<ReturnType<typeof rootOver>>) =>
    s.register([
      'GET /accounts modules/Accounts/AccountController.php:3',
      'GET /users modules/Billing/InvoiceController.php:3',
    ])

  it('counts an operation answered under a served mount once, whoever it answered', async t => {
    const s = await rootOver(t)
    register(s)
    s.adapter.seedServedSpecDocuments([{ bodyDigest: 'spec-0', mount: '/api' }])
    s.answer('GET /accounts', 'mia', 404)
    s.answer('GET /users', 'mia', 404)
    const before = s.progress()
    assert.deepEqual(servedOf(s), [
      [ACCOUNTS, 0],
      [BILLING, 0],
    ])
    s.answer('GET /api/users', 'mia', 200)
    const joined = [
      [ACCOUNTS, 0],
      [BILLING, 1],
    ]
    assert.deepEqual(servedOf(s), joined, 'path order, the unserved directory first')
    s.answer('GET /api/users', 'max', 200)
    assert.deepEqual(servedOf(s), joined)
    s.register(['GET /api/users modules/Billing/InvoiceController.php:3'])
    assert.deepEqual(servedOf(s), joined, 'both spellings of one route are one operation')
    for (const line of [before, s.progress()]) {
      assert.match(
        line,
        / open_work\((unproved_2xx_reads=1 unproved_input_execution=1 unproved_header_contract=1 )?unread_siblings=3 in 2 dirs partly_read_dirs=2\)/,
      )
      assert.doesNotMatch(line, /served2xx|modules/)
    }
  })

  it('stays 0 without an answer, on a 404, and on a 2xx no observed mount joins', async t => {
    const s = await rootOver(t)
    register(s)
    const none = [
      [ACCOUNTS, 0],
      [BILLING, 0],
    ]
    assert.deepEqual(servedOf(s), none, 'nothing sent')
    s.answer('GET /accounts', 'mia', 404)
    s.answer('GET /users', 'mia', 404)
    s.answer('GET /api/users', 'mia', 200)
    assert.deepEqual(servedOf(s), none, 'the app named no mount')
  })

  it('is defined in the worker-events legend, with what 0 means', () => {
    assert.match(
      renderWorkerEventsLegend(),
      /served2xxRoutes: .*; 0: no 2xx answer was joined to the directory, never proof that it is unserved\)/,
    )
  })
})

describe('wait wording', () => {
  it('the worker-events legend parks the Root and never says it sleeps', () => {
    const legend = renderWorkerEventsLegend()
    assert.ok(legend.includes('park at no cost; never run bash sleep to wait for workers'), legend)
    assert.ok(!legend.includes('you sleep'), legend)
  })
})

describe('finish wording', () => {
  it('the Root framing and finish_scan both point at open_work and the rows behind it', () => {
    for (const text of [ROOT_RUNWAY_FRAMING, FINISH_SCAN_PI_TOOL.description]) {
      for (const name of ['open_work', 'untriedServedWrites', 'unreadSiblingDirs'])
        assert.ok(text.includes(name), `${name}: ${text}`)
      assert.doesNotMatch(text, /finishing at once is expected/)
      assert.doesNotMatch(text, /never call it early|end the scan early/)
    }
    assert.match(renderWorkerEventsLegend(), /unreadSiblingDirs \(/)
  })
})
