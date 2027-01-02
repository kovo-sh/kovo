/**
 * Open work the Root can finish (Rung 1, `$0`, < 5s, no LLM): `open_work` counts only what an action retires, over the
 * real surface ledger, source-route sink, footer delta, worker-events push and
 * `finish_scan` dispatch.
 *   - it is stated as counts alone, again only when one changed, and each worker-events push names the rows;
 *   - one kernel verdict retires an untried write (a round the host never armed does not), and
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
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { pushedFrontier } from './helpers/worker-events.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { servedOpenOps } from './helpers/open-rows.ts'

const A = 'http://app-a.test'
const CLASS = (name: string) => `<?php\nclass ${name} {\n  function run() { return 1; }\n}\n`
const FILES: Readonly<Record<string, string>> = {
  'modules/Billing/InvoiceController.php': CLASS('InvoiceController'),
  'modules/Accounts/AccountController.php': CLASS('AccountController'),
}
const FINISH = { disposition: 'verified', summary: 'done' }
const SEALED: ProofSettlementState = {
  ...{ kind: 'policy_sealed', outcome: 'open' },
  ...{ sealed: { kind: 'unnamed' }, rounds: [] },
}
/** The counts of the two other families over `appA`, whose rounds are all access-control ones. */
const OTHER_FAMILIES =
  'unproved_input_execution=3 unproved_header_contract=3 unproved_disclosure=1 ' +
  'untried_input_execution_writes=2 untried_header_contract_writes=2'
const UNARMED: ProofSettlementState = { kind: 'host_unarmed', outcome: 'open' }

/** The surface's counts, on a run without a board lead. */
const openWorkOf = (adapter: RunSurfaceAdapter): string | null =>
  renderOpenWorkCounts({ ...adapter.tally().openWork, openLeadsCount: 0 })

const opOf = (op: string) => {
  const [method = '', path = ''] = op.split(' ')
  return { origin: A, method, path, attestedOwners: [], wireObservedServedIdParams: [] }
}

function rootOver(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-rfef-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [repoRoot, hostDir] = [join(dir, 'repo'), join(dir, 'shared')]
  mkdirSync(hostDir)
  for (const [path, text] of Object.entries(FILES)) {
    mkdirSync(dirname(join(repoRoot, path)), { recursive: true })
    writeFileSync(join(repoRoot, path), text)
  }
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max'].map(id => ({ id, authenticated: true, role: 'member' })),
    onAnomaly: () => {},
  })
  const sink = new SourceRouteSink()
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  sink.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })

  let n = 0
  const answer = (op: string, persona: string, status: number): void => {
    const id = `ex-${++n}`
    const by = {
      persona,
      authenticated: true,
      status,
      locationTemplate: null,
      credentialBearing: { kind: 'none' } as const,
    }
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
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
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
    /** The next turn's `[host progress]` delta. */
    progress: (): string => {
      const next = renderRootFooterDelta(root.footerSegments(), footer)
      footer = next.state
      return next.text
    },
    frontier: () => pushedFrontier(root),
  }
}

/** Two served writes, one of them sealed for review, and a served read. */
function appA(t: TestContext) {
  const s = rootOver(t)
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
  it('states its counts on every turn while any stands, and the pushed frontier names the rows', async t => {
    const { adapter, progress, frontier, finish } = appA(t)
    const counts = `untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 ${OTHER_FAMILIES}`
    assert.equal(openWorkOf(adapter), counts)
    const line = progress()
    assert.ok(line.includes(` open_work(${counts})`), line)
    assert.ok(!/modules|\.php|\/invoices|\/accounts/.test(line), line)
    for (let turn = 0; turn < 2; turn += 1)
      assert.ok(progress().includes(` open_work(${counts})`), 'unchanged and still stated')
    const s = frontier()
    assert.deepEqual(s.untriedServedWrites, ['POST /invoices'])
    assert.deepEqual(s.untriedFamilyWrites, [
      'POST /invoices (input_execution,header_contract)',
      'PATCH /accounts/:id (input_execution,header_contract)',
    ])
    assert.deepEqual(
      await finish(),
      { kind: 'finished', ...FINISH, disposition: 'inconclusive' },
      'a fact, never a gate',
    )
  })

  it('an unarmed round leaves a write untried, a verdict retires it, and nothing is left once all is settled', async t => {
    const { adapter, ledger, prove, progress, frontier, finish } = appA(t)
    assert.match(progress(), / open_work\(/)
    prove('POST /invoices', 'mia', UNARMED, 'missing_host_victim_canary')
    assert.match(openWorkOf(adapter) ?? '', /^untried_2xx_writes=1 unsettled_2xx_writes=1 /)
    assert.deepEqual(frontier().untriedServedWrites, ['POST /invoices'], 'no kernel saw it')
    const judged: ProofSettlementState = { kind: 'kernel_judged', outcome: 'open' }
    prove('POST /invoices', 'mia', judged, 'missing_host_victim_canary')
    const left = `unsettled_2xx_writes=1 unproved_2xx_reads=1 ${OTHER_FAMILIES}`
    assert.equal(openWorkOf(adapter), left, 'tried, and its access claim still open')
    assert.ok(progress().includes(` open_work(${left})`))
    const s = frontier()
    assert.deepEqual([s.untriedServedWrites, s.unprovedServedReads], [[], ['GET /invoices']])
    assert.deepEqual(
      servedOpenOps(adapter.coverage().open_operations),
      ['POST /invoices', 'GET /invoices'],
      'an open verdict settles nothing; the sealed write left',
    )
    prove('POST /invoices', 'mia', SEALED, 'effect_policy_open')
    prove('GET /invoices', 'mia', SEALED, 'effect_policy_open')
    assert.equal(openWorkOf(adapter), OTHER_FAMILIES, 'an access seal settles no other family')
    const ops = ['POST /invoices', 'PATCH /accounts/7', 'GET /invoices']
    declareClosedSchema(ledger, A, ...ops)
    for (const op of ops)
      for (const oracle of ['xss_stored', 'header_contract', 'sensitive_disclosure']) {
        const { verdict, reasonCode } = closingVerdictOf(oracle)
        prove(op, 'mia', verdict, reasonCode, oracle)
      }
    assert.equal(openWorkOf(adapter), null)
    assert.match(progress(), / open_work=none$/, 'the drop is stated once')
    assert.doesNotMatch(progress(), /open_work/)
    assert.deepEqual(await finish(), { kind: 'finished', ...FINISH, disposition: 'inconclusive' })
  })
})

describe('wait wording', () => {
  it('the worker-events legend parks the Root and never says it sleeps', () => {
    const legend = renderWorkerEventsLegend()
    assert.ok(
      legend.includes(
        'park at zero cost: while active_children > 0, never run bash sleep to wait for workers',
      ),
      legend,
    )
    assert.ok(!legend.includes('you sleep'), legend)
  })
})

describe('finish wording', () => {
  it('the Root framing and finish_scan both point at open_work and the rows behind it', () => {
    for (const text of [ROOT_RUNWAY_FRAMING, FINISH_SCAN_PI_TOOL.description]) {
      for (const name of ['open_work', 'untriedServedWrites', 'unsent_mutating_ops'])
        assert.ok(text.includes(name), `${name}: ${text}`)
      assert.doesNotMatch(text, /finishing at once is expected/)
      assert.doesNotMatch(text, /never call it early|end the scan early/)
    }
    assert.match(renderWorkerEventsLegend(), /untriedServedWrites \(/)
  })
})
