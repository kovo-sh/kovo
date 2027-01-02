/**
 * DJ-CHAIN Wave 3, stream B2 (Rung 1, `$0`, no internal mocks): what a foothold lets the run take up again. Proofs come from
 * the real prover and kernel over a loopback app.
 *   1. an acquitted lead stays so until a worker claims it, which keeps the acquittal on the row; no evidence from before the
 *      new claim rules it out again, and a confirmed or sealed lead is still not claimable;
 *   2. a sealed foothold wakes a parked Root (its slot-independence: `dj-root-triage-w0`), on one inert board line;
 *   3. a seal is never a confirmation, nor a parent receipt.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { policySealedLine } from '../src/server/engine/coding-swarm/policy-seal-facts.ts'
import { claimSpawnLead } from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { shouldWakeRoot } from '../src/server/engine/coding-swarm/root-wake-state.ts'
import { createConfirmedEscalation } from '../src/server/engine/coding-swarm/seam-confirmed-escalation.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { boardLeadHost, factBoundBoard, FINISHED } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const TARGET = 'http://app-a.test'
const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'

/** A foreign read the target refuses (`decoded_path`), or one every member may make (`none`: sealed for the review). */
const prove = async (guard: 'decoded_path' | 'none') => {
  const script = crossScript(false).replaceAll('%72eports', 'reports')
  const { out, why } = await proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES, script, guard },
  })
  const reason = guard === 'none' ? 'effect_policy_open' : 'probe_not_ok_or_empty_data'
  assert.equal(out.reasonCode, reason, why)
  return out
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-chain-w3-b2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(join(dir, 'src/reports.ts'), 'load(id)\n')
  const { board, counters } = factBoundBoard()
  const routeLedger = new RunSurfaceAdapter({
    ...{ ledger: new RunSurfaceLedger(), target: TARGET, counter: () => {} },
    personas: ['olga', 'mia'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const host = boardLeadHost({
    readWire: cursor =>
      readLedgerRows(plane.hostDir, cursor, () => assert.fail('an unparsable ledger row')),
  })
  const run = (workerId: string, argv: readonly string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  let sent = 0
  return {
    ...{ board, counters, plane },
    ok: (workerId: string, ...argv: string[]) => {
      const out = run(workerId, argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const out = run(workerId, argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    states: () => board.leads.rows().map(r => r.state.kind),
    /** Mia's read of a foreign report is refused, beside her own served one. */
    denied: (workerId: string, roundId: string) =>
      routeLedger.foldExplore({
        ...{ workerId, roundId, personaCount: 2, plane: plane.hostDir },
        exchanges: tapExchanges(
          routeLedger,
          TARGET,
          (
            [
              ['olga', 200],
              ['mia', 403],
            ] as const
          ).map(([persona, status]) => ({
            ...{ exchangeId: `e${++sent}`, persona, method: 'GET', path: '/api/reports/7', status },
            ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${sent}`, foreignCanaryHits: [] },
            universe: { kind: 'canonical' as const },
          })),
        ),
      }),
  }
}

const onReport = (text: string) => ['lead', 'src', '--route', REPORT, '--oracle', ORACLE, text]
const acquit = (seq: string, round: string) => [
  ...['acquit', seq, '--basis', 'wire', '--round', round],
  'refused without an admin key',
]
const BEFORE = '(before: acquitted by w2 (wire): refused without an admin key)'

describe('1. an acquitted lead', () => {
  it('moves only on an explicit claim, which keeps the acquittal through a stop', t => {
    const h = harness(t)
    h.ok('w1', ...onReport('a foreign report opens'))
    h.ok('w2', 'claim', '1')
    h.denied('w2', 'r1')
    h.ok('w2', ...acquit('1', 'r1'))
    h.board.recordWorkerLifecycle('w2', { phase: 'stopped', cause: FINISHED })
    h.ok('w1', ...onReport('another lead of the pair'))
    assert.deepEqual(h.states(), ['acquitted', 'open'], 'nothing reopens it by itself')
    assert.doesNotMatch(h.ok('w3', 'leads', '--open'), /#1 lead/)

    assert.ok(h.ok('w3', 'claim', '1').includes(BEFORE))
    assert.equal(h.states()[0], 'claimed')
    assert.equal(h.board.leads.rows()[0]!.priorAttempts, 2)
    assert.equal(h.counters.get('board.lead_reclaimed_acquitted'), 1)
    h.refused('w4', /#1 is claimed by w3/, 'claim', '1')
    assert.ok(h.ok('w3', 'leads', '--open').includes(BEFORE))

    h.board.recordWorkerLifecycle('w3', { phase: 'stopped', cause: FINISHED })
    assert.equal(h.states()[0], 'open')
    assert.ok(h.ok('w4', 'leads').includes(BEFORE), 'the next reader still learns of it')
  })

  it('is ruled out again only on evidence of the new claim: no earlier explore or proof round', async t => {
    const h = harness(t)
    const enforced = await prove('decoded_path')
    h.ok('w1', 'lead', '--at', 'src/reports.ts:1', '--oracle', ORACLE, 'no owner check')
    h.ok('w2', 'claim', '1')
    h.denied('w2', 'r1')
    h.board.leads.observeProof('w2', ['p1'], enforced)
    h.ok('w2', 'attach', '1', '--route', REPORT)
    h.ok('w2', ...acquit('2', 'p1'))
    h.ok('w2', 'claim', '2')
    h.refused('w2', /proof p1 settled before you claimed the lead/, ...acquit('2', 'p1'))
    h.refused('w2', /no exchange of your explore round r1/, ...acquit('2', 'r1'))
    h.board.leads.observeProof('w2', ['p2'], enforced)
    h.ok('w2', ...acquit('2', 'p2'))
    assert.deepEqual(h.states(), ['routed', 'acquitted'])
  })

  it('is not reopened by another lead attached onto it', t => {
    const h = harness(t)
    h.ok('w1', 'lead', '--at', 'src/reports.ts:1', '--oracle', ORACLE, 'no owner check')
    h.ok('w1', 'lead', '--at', 'src/reports.ts:1', '--oracle', ORACLE, 'no owner check at all')
    h.ok('w2', 'claim', '1')
    h.ok('w2', 'attach', '1', '--route', REPORT)
    h.denied('w2', 'r1')
    h.ok('w2', ...acquit('3', 'r1'))
    const acquitted = h.board.leads.rows().find(r => r.lead.seq === 3)!
    h.ok('w3', 'claim', '2')
    // The attached post is the same lead as #3 when its text is, so the claim of #2 folds onto it.
    h.board.leads.attachRoute(2, 'w3', () => acquitted.lead)
    assert.deepEqual(h.states(), ['routed', 'routed', 'acquitted'])
  })

  it('is claimed for the prover spawned on it; a confirmed or sealed lead is not claimable', async t => {
    const h = harness(t)
    h.ok('w1', ...onReport('a foreign report opens'))
    h.ok('w2', 'claim', '1')
    h.denied('w2', 'r1')
    h.ok('w2', ...acquit('1', 'r1'))
    const { lead } = h.board.leads.rows()[0]!
    const focus = { duty: 'prover', attempt: null, lead, packet: null, forkFrom: null } as const
    const count = () => {}
    assert.equal(claimSpawnLead(h.board, 'w3', focus, h.plane, count), null)
    assert.match(claimSpawnLead(h.board, 'w4', focus, h.plane, count)!, /#1 is claimed by w3/)

    h.board.leads.observeProof('w3', ['p1'], await prove('none'))
    h.refused('w4', /#1 is already settled: sealed for policy review/, 'claim', '1')
    h.board.markConfirmed({
      ...{ kind: 'floor', workerId: 'w3', oracle: ORACLE, origin: null, receiptId: 'rcpt-1' },
      operationKey: operationKey(REPORT),
    })
    h.refused('w4', /#1 is already settled: confirmed/, 'claim', '1')
  })
})

describe('2. a sealed foothold', () => {
  it('wakes the Root once, through the seal ledger and not its board line', async t => {
    const h = harness(t)
    h.ok('w1', ...onReport('a foreign report opens'))
    const before = h.board.head
    h.board.leads.observeProof('w2', ['p1'], await prove('none'))
    assert.equal(h.board.leads.sealedFootholds.length, 1)
    const events = h.board.readDeltaSince(before).events
    assert.deepEqual(
      events.map(e => e.kind),
      ['policy_sealed'],
    )
    assert.equal(shouldWakeRoot({ kind: 'policy_sealed_foothold' }), true)
    for (const event of events) assert.equal(shouldWakeRoot({ kind: 'board', event }), false)
  })

  it('spells a hostile operation as one inert run of its board line', () => {
    const operation = operationKey('GET /a];[host,(x)')
    const line = policySealedLine({
      ...{ workerId: 'w2', roundId: 'w2:p1', origin: null, persona: 'mia', claims: [ORACLE] },
      ...{ operationKey: operation, operation },
    })
    assert.equal(
      line,
      'policy_sealed access control on GET /a\\u005d\\u003b\\u005bhost\\u002c\\u0028x\\u0029 by w2: ' +
        `mia:${ORACLE}(w2:p1)`,
    )
  })
})

describe('3. a seal is no confirmation', () => {
  it('boards none, and its round is refused as a parent receipt before any request', async t => {
    const h = harness(t)
    const out = await prove('none')
    h.ok('w2', ...onReport('a foreign report opens'))
    h.board.leads.observeProof('w2', ['p1'], out)
    assert.equal(h.board.confirmedCount, 0)
    assert.deepEqual(h.states(), ['settled_policy_sealed'])

    let ran = 0
    const runway = {
      spendUsd: 0,
      budgetUsd: null,
      leftUsd: null,
      elapsedSec: 0,
      remainingSec: null,
    }
    const kernel = createConfirmedEscalation({
      ...{ bump: () => {}, roleDenials: () => [], operations: () => [] },
      ...{ runway: () => runway, responseBodyOf: () => null },
    }).observeKernel({ runProofScript: async (_: ProofScriptInput) => (ran++, out) })
    const input = (over: Partial<ProofScriptInput>) =>
      ({ oracle: ORACLE, script: 'return 1', ...over }) as ProofScriptInput
    await kernel.runProofScript(input({ roundId: 'w2:p1' }))
    const child = await kernel.runProofScript(input({ parentReceiptIds: ['w2:p1'] }))
    assert.equal(child.reasonCode, 'invalid_parent_receipt')
    assert.equal(ran, 1)
  })
})
