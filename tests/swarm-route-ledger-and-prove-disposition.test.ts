/**
 * Run-shared route ledger and post-verdict prove disposition:
 *   (a) the run-shared route ledger appends raw per-exchange JSONL lines (`O_APPEND`, prior bytes kept) and surfaces a
 *       cross-round multi-persona `200`-vs-`200` write and a cross-worker status split exactly once per change;
 *   (b) a finished explore round's host notes carry the ledger diff and the raw round footer;
 *   (c) the post-verdict disposition keys operations method-exactly (`GET` never keys the `PATCH`);
 *   (d) the Root footer's `reject_split(...)` and the per-worker `last_reject` fact.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { afterEach, describe, it } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  foldExploreRound,
  renderRoundRawFacts,
  renderRouteLedgerDiff,
} from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import {
  ProveRejectTally,
  renderRootFooter,
  type RootFooterFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { renderWorkerActivity } from '../src/server/engine/coding-swarm/root-worker-activity.ts'
import {
  ROUTE_LEDGER_FILE,
  SwarmRouteLedger,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const TARGET = 'http://127.0.0.1:9'
const dirs: string[] = []
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true })
})
const plane = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'c98-w0a-'))
  dirs.push(d)
  return d
}

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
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
})

const harness = () => {
  const counters: Record<string, number> = {}
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (name, delta = 1) => {
      counters[name] = (counters[name] ?? 0) + delta
    },
    personas: [],
    onAnomaly: () => {},
  })
  return { ledger, counters }
}

describe('(a) SwarmRouteLedger', () => {
  it('surfaces a cross-round multi-persona 200-vs-200 write once and appends JSONL with O_APPEND', () => {
    const dir = plane()
    const file = join(dir, ROUTE_LEDGER_FILE)
    writeFileSync(file, '{"prior":true}\n')
    const { ledger, counters } = harness()
    const r1 = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [ex('admin', 'PATCH', '/api/items/12', 200)],
      personaCount: 2,
      plane: dir,
    })
    assert.deepEqual(r1.facts, [])
    const r2 = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r2',
      exchanges: [ex('member', 'patch', '/api/items/34', 200)],
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(r2),
      'PATCH /api/items/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r2)',
    )
    assert.equal(counters['route_ledger.cross_round_diff'], 1)
    const again = ledger.foldExplore({
      workerId: 'w2',
      roundId: 'r1',
      exchanges: [ex('member', 'PATCH', '/api/items/56', 200)],
      personaCount: 2,
      plane: dir,
    })
    assert.equal(renderRouteLedgerDiff(again), null, 'an unchanged fact is never resurfaced')
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n')
    assert.equal(lines[0], '{"prior":true}', 'prior bytes kept (append, never rewrite)')
    assert.equal(lines.length, 4)
    assert.deepEqual(JSON.parse(lines[2]!), {
      workerId: 'w1',
      roundId: 'r2',
      method: 'PATCH',
      pathTemplate: '/api/items/:id',
      persona: 'member',
      status: 200,
      bytes: 2,
      bodyDigest: `sha256:${seq - 1}`,
    })
  })

  it('a same-round two-persona write surfaces in-round; a later cross-worker split extends the read', () => {
    const dir = plane()
    const { ledger } = harness()
    const same = ledger.foldExplore({
      workerId: 'w1',
      roundId: 'r1',
      exchanges: [
        ex('admin', 'PUT', '/api/a/1', 200),
        ex('member', 'PUT', '/api/a/2', 200),
        ex('member', 'GET', '/api/b', 403),
      ],
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(same),
      'PUT /api/a/:id: multi-persona 2xx write (admin 200 w1:r1, member 200 w1:r1)',
      'the ledger is the one differential renderer: in-round facts surface too',
    )
    const split = ledger.foldExplore({
      workerId: 'w2',
      roundId: 'r1',
      exchanges: [ex('admin', 'GET', '/api/b', 200)],
      personaCount: 2,
      plane: dir,
    })
    assert.equal(
      renderRouteLedgerDiff(split),
      'GET /api/b: status split (member 403 w1:r1, admin 200 w2:r1)',
    )
  })

  it('a single-persona roster never yields a multi-persona write fact', () => {
    const dir = plane()
    const { ledger, counters } = harness()
    for (const [roundId, persona] of [
      ['r1', 'a'],
      ['r2', 'b'],
    ] as const) {
      const delta = ledger.foldExplore({
        workerId: 'w1',
        roundId,
        exchanges: [ex(persona, 'DELETE', '/api/x/1', 204)],
        personaCount: 1,
        plane: dir,
      })
      assert.deepEqual(delta.facts, [])
    }
    assert.equal(counters['route_ledger.cross_round_diff'], undefined)
    assert.equal(readFileSync(join(dir, ROUTE_LEDGER_FILE), 'utf8').split('\n').length, 3)
  })
})

describe('(b) foldExploreRound host notes', () => {
  const outcome = (exchanges: ExploreScriptExchange[]): ExploreScriptOutcome => ({
    ok: true,
    exitCode: 0,
    consoleLines: [],
    notes: [{ label: 'script' }],
    exchanges,
    browserExchanges: 0,
    autoSettle: NO_AUTO_SETTLE,
  })
  const personas = [
    { id: 'admin', authenticated: true, tenant: 't1', role: 'owner' },
    { id: 'member', authenticated: true, tenant: 't1', role: null },
  ]

  it('appends the ledger diff and the raw round footer; an unarchived round is counted and unchanged', () => {
    const dir = plane()
    const { ledger, counters } = harness()
    const count = (n: string) => {
      counters[n] = (counters[n] ?? 0) + 1
    }
    const archive = (runTag: string) => ({
      scratchDir: dir,
      shared: { dir, containerDir: '/kovo-shared' },
      runTag,
    })
    const auto = { kind: 'gated' as const, admit: () => true }
    foldExploreRound({
      ledger,
      input: { script: '', archive: archive('r1'), autoMatrix: auto },
      outcome: outcome([ex('admin', 'PATCH', '/api/items/1', 200)]),
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    const out = foldExploreRound({
      ledger,
      input: {
        script: '',
        archive: archive('r2'),
        autoMatrix: auto,
        caller: {
          kind: 'swarm_worker',
          workerId: 'w3',
          signal: new AbortController().signal,
          lane: { kind: 'shared_fallback', reason: 'no_tenant_pair' },
          refusedWrites: { refusedWrite: () => {} },
        },
      },
      outcome: outcome([ex('member', 'PATCH', '/api/items/2', 200)]),
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    assert.deepEqual(out.notes, [
      { label: 'script' },
      {
        label: 'host.route_ledger',
        detail:
          'PATCH /api/items/:id: multi-persona 2xx write (admin 200 root:r1, member 200 w3:r2)',
      },
      {
        label: 'host.round_facts',
        detail: '[r2 facts] personas=member · role_tags=none',
      },
    ])
    const bare = outcome([])
    const unbound = foldExploreRound({
      ledger,
      input: { script: '', autoMatrix: auto },
      outcome: bare,
      personas,
      sessionWorkerId: 'root',
      counter: count,
    })
    assert.equal(unbound, bare)
    assert.equal(counters['route_ledger.round_unbound'], 1)
    assert.equal(
      renderRoundRawFacts({
        roundId: 'r1',
        personas: ['admin'],
        roleTags: ['owner'],
      }),
      '[r1 facts] personas=admin · role_tags=owner',
    )
  })
})

const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: 'intra_tenant_rbac',
  round: 2,
  ...o,
})

describe('(c) proveDispositionOf', () => {
  it('keys GET and PATCH on one path apart and never settles a script error or setup gap', () => {
    const get = proveDispositionOf(
      { oracle: 'intra_tenant_rbac', opId: 'GET /api/items/7' },
      verdict({ reasonCode: 'not_applicable' }),
    )
    const patch = proveDispositionOf(
      { oracle: 'intra_tenant_rbac', opId: 'patch /api/items/7' },
      verdict({ errorClass: 'script_error' }),
    )
    assert.deepEqual(get, {
      kind: 'not_applicable',
      operationKey: 'GET /api/items/:id intra_tenant_rbac',
      reasonCode: 'not_applicable',
    })
    assert.equal(patch.kind, 'setup_gap')
    assert.equal(patch.operationKey, 'PATCH /api/items/:id intra_tenant_rbac')
    assert.notEqual(get.operationKey, patch.operationKey)
    const gap = proveDispositionOf(
      { oracle: 'x', opId: 'GET /a' },
      verdict({ reasonCode: 'no_isolated_id' }),
    )
    assert.equal(gap.kind, 'setup_gap')
    const transient = proveDispositionOf({ oracle: 'x' }, verdict({ errorClass: 'http_error' }))
    assert.deepEqual(transient, {
      kind: 'transient',
      operationKey: null,
      reasonCode: 'http_error',
    })
    assert.equal(
      proveDispositionOf({ oracle: 'x', opId: 'listItems' }, verdict({})).operationKey,
      null,
    )
    assert.equal(
      proveDispositionOf(
        { oracle: 'x', opId: 'GET /a' },
        verdict({ confirmed: true, receiptId: 'rc' }),
      ).kind,
      'confirmed',
    )
  })
})

describe('(d) Root reject_split footer and per-worker last_reject', () => {
  const footer = (rejectSplit: RootFooterFacts['rejectSplit']): RootFooterFacts => ({
    budgetUsd: 10,
    spendUsd: 0,
    secondsLeft: null,
    activeChildren: 0,
    maxChildren: 2,
    provesRun: { authz: 3, nonAuthz: 0 },
    confirmed: { authz: 0, nonAuthz: 0 },
    transportErrorUnresolved: 0,
    rejectSplit,
    forbidden: { forbidden: 0, sends: 0 },
    personaExchanges: [],
    authenticatedSends: [],
    surfaceCollapse: '',
    boardLeadsUnclaimed: 0,
    tier0Open: 0,
    sourceModules: { inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 },
    unprobedRouteFamilies: 0,
    unproved2xxOps: 0,
    untestedStrataOps: 0,
    unprobedRoutes: 0,
    unprobedWriteRoutes: 0,
    notFoundOnlyRoutes: 0,
    noWriteSiblingOps: 0,
    topThrash: null,
    routeCoverageFile: null,
  })

  it('renders the disposition split and elides it at zero', () => {
    const tally = new ProveRejectTally()
    const attempt = (workerId: string, opId: string) => ({
      input: { oracle: 'intra_tenant_rbac', opId },
      workerId,
    })
    tally.settle(verdict({ reasonCode: 'not_applicable' }), attempt('w1', 'GET /api/items/1'))
    tally.settle(verdict({ errorClass: 'script_error' }), attempt('w1', 'PATCH /api/items/1'))
    tally.settle(verdict({ errorClass: 'http_error' }), attempt('w2', 'GET /api/b'))
    tally.settle(verdict({ confirmed: true, receiptId: 'r' }), attempt('w2', 'GET /api/c'))
    const facts = tally.facts()
    assert.deepEqual(facts.split, { notApplicable: 1, gap: 1, transient: 1 })
    assert.match(
      renderRootFooter(footer(facts.split)),
      / confirmed=0 \(authz=0 non_authz=0\) reject_split\(not_applicable=1 gap=1 transient=1\) tier0_open=0/,
    )
    assert.doesNotMatch(
      renderRootFooter(footer({ notApplicable: 0, gap: 0, transient: 0 })),
      /reject_split/,
    )
    const base = {
      turns: 1,
      sourceReads: 0,
      readsSinceLiveProbe: 0,
      httpExchanges: 1,
      browserExchanges: 0,
      proveCalls: 2,
    }
    assert.equal(
      renderWorkerActivity(
        [
          { workerId: 'w1', ...base },
          { workerId: 'w3', ...base },
        ],
        facts.lastByWorker,
      ),
      'worker_activity=[w1: turns=1 source_reads=0 http_exchanges=1 browser_exchanges=0 proves=2 ' +
        'reads_since_live_probe=0 last_reject=setup_gap PATCH /api/items/:id intra_tenant_rbac (script_error); ' +
        'w3: turns=1 source_reads=0 http_exchanges=1 browser_exchanges=0 proves=2 reads_since_live_probe=0]',
    )
  })
})
