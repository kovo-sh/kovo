/**
 * Flash W1 (`flash-w1-leads-and-wire-loop`): the D1–D7 lead pipeline and the closed wire-anomaly -> board-lead loop.
 *   1. D1–D7: an audit child's final reply enters the live board on its spawn area (persisted once), a label area falls
 *      back to the poster's spawn area, leads reach only overlapping non-audit workers, identical leads dedupe, only a
 *      confirmation of the lead's exact route (+ oracle) settles it (an unrelated one in the same area never does),
 *      and `openLeads` rows carry the lead text;
 *   2. `SwarmRouteLedger` folds `status_split` (with attested auth tags), `multi_persona_write`, `foreign_canary`,
 *      `redirect_canary`, browser `unexplored_template` and auto-matrix `wire_leak_unconfirmed` anomalies;
 *   3. unbound anomalies fail closed (`wire_lead.unbound`), bound ones post once with a `--from r<N>` handle (host
 *      `wire_fact` lead + durable source lead), and `proveDispositionOf` verdicts retire them run-wide.
 */
import assert from 'node:assert/strict'
import { appendFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'

import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptExchange,
  RuntimeSourceLead,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  boardLeadClaims,
  openBoardLeadsSince,
} from '../src/server/engine/coding-swarm/board-lead-claims.ts'
import type { SwarmConfirmationInput } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import {
  postWireFactLead,
  SourceLeadEmitter,
} from '../src/server/engine/coding-swarm/source-leads.ts'
import {
  renderSwarmBoardEvent,
  SwarmBoard,
  type SwarmBoardEvent,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/worker-activity.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const tmp = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'flash-w1-'))
  dirs.push(d)
  return d
}

const newBoard = (): { board: SwarmBoard; counters: string[] } => {
  const counters: string[] = []
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  board.bindFactPlane({
    scrubber: { exactValues: 0, scrub: t => t },
    count: n => void counters.push(n),
    mirror: () => {},
  })
  return { board, counters }
}

const confirm = (workerId: string, receiptId: string, op: string): SwarmConfirmationInput => ({
  kind: 'agentic',
  workerId,
  oracle: 'bola',
  receiptId,
  operationKey: op,
  proof: { kind: 'worker_script', scriptSource: 'return 1' },
})

const leadsOf = (events: readonly SwarmBoardEvent[]) =>
  events.filter(e => e.kind === 'note' && e.audience === 'lead')

describe('D1–D7 lead pipeline', () => {
  it('D1: an audit final reply enters the live board on its spawn area and persists exactly once', () => {
    const { board } = newBoard()
    const durable: RuntimeSourceLead[] = []
    const rt = { kernel: { postSourceLead: (l: RuntimeSourceLead) => void durable.push(l) } }
    board.recordWorkerLifecycle('a1', { phase: 'spawned', mode: 'audit', area: 'src/api' })
    const emitter = new SourceLeadEmitter({
      rt: rt as unknown as MinimalSwarmRuntime,
      board,
      workerId: 'a1',
      area: 'src/api',
      role: { kind: 'child', mode: 'audit', brief: 'read handlers' },
    })
    emitter.finalReply('orders handler skips the owner check')
    const [lead] = leadsOf(board.readDeltaSince(0).events)
    assert.ok(lead?.kind === 'note' && lead.audience === 'lead')
    assert.equal(lead.targetArea, 'src/api')
    assert.equal(emitter.runBoardCommand(['note', 'later'], undefined).exitCode, 0)
    assert.deepEqual(
      durable.map(l => l.source),
      ['final_reply'],
      'the live final-reply lead is never re-persisted as a board_lead',
    )
    // A verify child's final reply is its report (wait_for_workers), never a live lead.
    const verify = new SourceLeadEmitter({
      rt: rt as unknown as MinimalSwarmRuntime,
      board,
      workerId: 'w2',
      area: 'src/web',
      role: { kind: 'child', mode: 'verify', brief: 'verify' },
    })
    verify.finalReply('done')
    assert.equal(leadsOf(board.readDeltaSince(0).events).length, 1)
  })

  it('D3 + D5: a label area falls back to the spawn area; an identical lead dedupes', () => {
    const { board, counters } = newBoard()
    board.recordWorkerLifecycle('a1', { phase: 'spawned', mode: 'audit', area: 'src/billing' })
    const first = board.postLead('a1', 'billing refunds flow', 'refund lacks tenant scope')
    assert.equal(first.kind, 'posted')
    assert.ok(first.event.kind === 'note' && first.event.audience === 'lead')
    assert.equal(first.event.targetArea, 'src/billing')
    assert.deepEqual(
      counters.filter(c => c.startsWith('board.lead')),
      ['board.lead_area_fallback'],
    )
    const again = board.postLead('w9', './src//billing', '  refund lacks   tenant scope ')
    assert.equal(again.kind, 'duplicate')
    assert.equal(again.event.seq, first.event.seq)
    assert.ok(counters.includes('board.lead_duplicate'))
    const routed = board.postLead('w9', 'src/billing', 'refund lacks tenant scope', {
      route: 'post /refunds/42',
      oracle: null,
    })
    assert.equal(routed.kind, 'posted', 'a different route is a different lead')
    assert.ok(routed.event.kind === 'note' && routed.event.audience === 'lead')
    assert.equal(routed.event.route, 'POST /refunds/:id')
  })

  it('D4: a lead reaches only overlapping non-audit workers (the Root reads the full board)', () => {
    const { board } = newBoard()
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/api' })
    board.recordWorkerLifecycle('w2', { phase: 'spawned', mode: 'verify', area: 'web' })
    board.recordWorkerLifecycle('a1', { phase: 'spawned', mode: 'audit', area: 'src' })
    board.postLead('w9', 'src/api/orders', 'owner check')
    const got = (id: string) => leadsOf(board.readScopedDeltaFor(id, 0).events).length
    assert.equal(got('w1'), 1)
    assert.equal(got('w2'), 0, 'unrelated area')
    assert.equal(got('a1'), 0, 'an audit worker cannot verify a lead')
    assert.equal(got('w9'), 0, 'never echoed to its poster')
    assert.equal(leadsOf(board.readDeltaSince(0).events).length, 1)
  })

  it('D6: kovo-board lead --route/--oracle; only the exact operation settles it', () => {
    const { board } = newBoard()
    const argv = [
      'lead',
      'src/api',
      '--route',
      'PATCH /items/7',
      '--oracle',
      'bola',
      'no',
      'owner',
      'check',
    ]
    const out = runKovoBoardCommand(board, 'w9', argv, undefined)
    assert.equal(out.exitCode, 0, out.text)
    const lines = board.readDeltaSince(0).events.map(renderSwarmBoardEvent)
    assert.deepEqual(lines, ['#1 lead (w9) -> src/api [PATCH /items/:id bola]: no owner check'])
    assert.equal(
      runKovoBoardCommand(board, 'w9', ['lead', 'a', '--route', 'items', 'x'], undefined).exitCode,
      2,
    )
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/api' })
    const claim = () => boardLeadClaims(board.readDeltaSince(0).events)[0]!.claim.kind
    board.markConfirmed(confirm('w1', 'r1', 'GET /items/:id'))
    board.markConfirmed(confirm('w1', 'r2', 'PATCH /users/:id'))
    board.markConfirmed(confirm('w1', 'r3', '/items/{id}'))
    assert.equal(claim(), 'covering', 'unrelated confirmations in the same area never settle')
    board.markConfirmed({ ...confirm('w1', 'r4', 'PATCH /items/9'), oracle: 'mass_assignment' })
    assert.equal(claim(), 'covering', 'a different oracle never settles an oracle-anchored lead')
    board.markConfirmed(confirm('w1', 'r5', 'PATCH /items/9'))
    assert.equal(claim(), 'settled')
  })

  it('D6: a route-less lead is never settled by a confirmation; D7 openLeads carry the text', () => {
    const { board } = newBoard()
    board.postLead('w9', 'src/billing', 'tenant id flows unchecked')
    board.recordWorkerLifecycle('w1', { phase: 'spawned', mode: 'verify', area: 'src/billing' })
    board.markConfirmed(confirm('w1', 'r1', 'GET /billing'))
    board.recordWorkerLifecycle('w1', { phase: 'stopped', reason: 'finished', proveCalls: 1 })
    assert.deepEqual(openBoardLeadsSince(board.readDeltaSince(0).events, 0).openLeads, [
      {
        seq: 1,
        workerId: 'w9',
        targetArea: 'src/billing',
        route: null,
        oracle: null,
        text: 'tenant id flows unchecked',
      },
    ])
  })
})

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
  extra: Partial<ExploreScriptExchange> = {},
): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona,
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
  ...extra,
})

const ledgerHarness = () => {
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'principal_b', authenticated: true, tenant: null, role: null },
      { id: 'principal_a', authenticated: true, tenant: null, role: null },
      { id: 'anon', authenticated: false, tenant: null, role: null },
    ],
    onAnomaly: a => void posted.push(a),
  })
  const plane = tmp()
  const fold = (exchanges: ExploreScriptExchange[], roundId = 'r1', workerId = 'w1') =>
    ledger.foldExplore({ workerId, roundId, exchanges, personaCount: 3, plane })
  return { ledger, counters, posted, fold, plane }
}

describe('SwarmRouteLedger wire-anomaly index', () => {
  it('folds status_split with attested auth tags and multi_persona_write, each bound to exchange ids', () => {
    const { fold, posted, counters } = ledgerHarness()
    fold([ex('principal_b', 'GET', '/api/docs/12', 200), ex('anon', 'GET', '/api/docs/12', 401)])
    fold([ex('principal_a', 'PATCH', '/api/docs/3', 200)], 'r2')
    fold([ex('principal_b', 'PATCH', '/api/docs/4', 204)], 'r3', 'w2')
    assert.deepEqual(
      posted.map(a => [a.kind, `${a.method} ${a.pathTemplate}`]),
      [
        ['status_split', 'GET /api/docs/:id'],
        ['multi_persona_write', 'PATCH /api/docs/:id'],
      ],
    )
    assert.match(
      posted[0]!.detail,
      /principal_b:auth 200 w1:r1 ex=e\d+, anon:unauth 401 w1:r1 ex=e\d+/,
    )
    assert.equal(posted[0]!.exchangeIds.length, 2)
    assert.deepEqual(posted[1]!.origin, { kind: 'round', workerId: 'w2', roundId: 'r3' })
    assert.equal(counters['wire_lead.posted'], 2)
  })

  it('folds foreign_canary and redirect_canary per exchange (posted once per kind and route)', () => {
    const { fold, posted } = ledgerHarness()
    const hit = {
      relation: 'foreign_canary' as const,
      source: 'round_mint' as const,
      persona: 'principal_a',
      offset: 3,
      snippet: 'x',
    }
    fold([
      ex('principal_b', 'GET', '/api/notes/5', 200, { foreignCanaryHits: [hit] }),
      ex('principal_b', 'GET', '/api/notes/6', 200, { foreignCanaryHits: [hit] }),
      ex('anon', 'GET', '/login', 302, { redirectCanaryOrigin: 'http://canary.invalid' }),
    ])
    assert.deepEqual(
      posted.map(a => a.kind),
      ['foreign_canary', 'redirect_canary'],
    )
    assert.match(
      posted[0]!.detail,
      /actor=principal_b:auth status=200 foreign_canary_owners=principal_a\(round_mint\)/,
    )
    assert.match(posted[1]!.detail, /redirect_canary_origin=http:\/\/canary\.invalid/)
  })

  it('folds browser unexplored_template lines and auto-matrix wire_leak_unconfirmed rows', () => {
    const { ledger, fold, posted, counters } = ledgerHarness()
    const wire = join(tmp(), 'wire-index.jsonl')
    fold([ex('principal_b', 'GET', '/api/files/1', 200)])
    const visit = '/kovo-shared/v1.jsonl'
    const line = (url: string, n: number) =>
      `${JSON.stringify({ method: 'GET', url: `${TARGET}${url}`, persona: 'principal_b', status: 200, visit, line: n })}\n`
    writeFileSync(
      wire,
      line('/api/files/9', 1) + line('/api/exports/3', 2) + '{"method":"GET","url":"/partial',
    )
    const rows: ExploreAutoMatrixRow[] = [
      {
        owner: 'principal_a',
        replay: { trigger: 'canary_bytes' },
        url: `${TARGET}/api/files/1`,
        endpoint: `GET ${TARGET}/api/files/:id`,
        verdict: {
          kind: 'rejected',
          oracle: 'tenancy_read',
          reasonCode: 'no_owner_binding',
          witness: { kind: 'wire_leak_unconfirmed', note: 'leaked cells=1' },
          leakCells: [],
        },
      },
    ]
    ledger.foldRound({ workerId: 'w1', roundId: 'r1', autoMatrix: rows, wireIndexFile: wire })
    assert.deepEqual(
      posted.map(a => [a.kind, a.pathTemplate]),
      [
        ['wire_leak_unconfirmed', '/api/files/:id'],
        ['unexplored_template', '/api/exports/:id'],
      ],
      'the explored /api/files template is never an unexplored lead',
    )
    assert.deepEqual(posted[1]!.exchangeIds, ['/kovo-shared/v1.jsonl#L2'])
    assert.equal(counters['wire_lead.browser_unexplored'], 1)
    appendFileSync(wire, '"}\n')
    ledger.foldRound({ workerId: 'w1', roundId: 'r2', autoMatrix: [], wireIndexFile: wire })
    assert.equal(
      counters['wire_lead.unbound'],
      1,
      'the completed partial line folds once, and fails closed (no capture ref)',
    )
    assert.equal(posted.length, 2, 'every anomaly posts once')
  })
})

describe('wire leads: bind, post once, retire', () => {
  it('unbound facts fail closed; a bound one posts a host wire_fact lead with --from r<N>', () => {
    const { board } = newBoard()
    const durable: RuntimeSourceLead[] = []
    const rt = { kernel: { postSourceLead: (l: RuntimeSourceLead) => void durable.push(l) } }
    const sink = {
      rt: rt as unknown as MinimalSwarmRuntime,
      board,
      workerId: 'host',
      area: 'whole-target',
    }
    const counters: Record<string, number> = {}
    const ledger = new SwarmRouteLedger({
      target: TARGET,
      counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
      personas: [{ id: 'principal_b', authenticated: true, tenant: null, role: null }],
      onAnomaly: a => postWireFactLead(sink, a),
    })
    const plane = tmp()
    const hit = {
      relation: 'foreign_canary' as const,
      source: 'round_mint' as const,
      persona: 'principal_a',
      offset: 0,
      snippet: '',
    }
    ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r4',
      personaCount: 2,
      plane,
      exchanges: [
        ex('principal_b', 'GET', '/api/a/1', 200, { exchangeId: ' ', foreignCanaryHits: [hit] }),
      ],
    })
    assert.equal(counters['wire_lead.unbound'], 1)
    assert.equal(board.head, 0)
    for (const round of ['r5', 'r6'])
      ledger.foldExplore({
        workerId: 'w1',
        roundId: round,
        personaCount: 2,
        plane,
        exchanges: [ex('principal_b', 'GET', '/api/a/2', 200, { foreignCanaryHits: [hit] })],
      })
    assert.equal(counters['wire_lead.posted'], 1)
    const [lead] = leadsOf(board.readDeltaSince(0).events)
    assert.ok(lead?.kind === 'note' && lead.audience === 'lead')
    assert.equal(lead.workerId, 'host')
    assert.equal(lead.route, 'GET /api/a/:id')
    assert.match(
      lead.text,
      /^\[wire_fact foreign_canary\] GET \/api\/a\/:id .* exchanges=e\d+ .*--from r5$/,
    )
    assert.deepEqual(
      durable.map(l => [l.workerId, l.source]),
      [['host', 'wire_fact']],
    )
  })

  it('proveDispositionOf retires run-wide settledOps (method-exact); a settled op never posts', () => {
    const { ledger, fold, posted, counters } = ledgerHarness()
    fold([ex('principal_b', 'PUT', '/api/x/1', 200), ex('principal_a', 'PUT', '/api/x/2', 200)])
    assert.equal(posted.length, 1)
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'bola', opId: 'GET /api/x/1' },
        { confirmed: true, receiptId: 'r' },
      ),
    )
    ledger.settleProve(
      proveDispositionOf({ oracle: 'bola', opId: 'PUT /api/x/1' }, { confirmed: false }),
    )
    assert.equal(
      counters['wire_lead.retired.multi_persona_write'],
      undefined,
      'GET / transient never retire PUT',
    )
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'bola', opId: 'PUT /api/x/3' },
        { confirmed: true, receiptId: 'r9' },
      ),
    )
    assert.equal(counters['wire_lead.retired.multi_persona_write'], 1)
    fold([ex('principal_b', 'PUT', '/api/x/4', 500)], 'r2')
    assert.equal(posted.length, 1, 'a status split on the settled PUT operation is never posted')
    assert.equal(counters['wire_lead.settled_before_post'], 1)
  })
})
