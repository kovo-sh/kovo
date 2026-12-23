/**
 * RECALL-UNLOCK S1 (Rung 1, hermetic, `$0`, < 5s):
 *
 *   (a) the Root brief carries no audit-vs-verify lane-role split (DJBLH S2a) while the KV-shared session prompts stay
 *       at their pinned token counts;
 *   (b) on a spec-less app (no discovered unsent route) a live-`2xx` `GET /:id` with no write sent on its shape is a
 *       raw `observed_read_only_id_route` gap (counted by `no_write_sibling`); an
 *       update AND a delete sent on the shape, or a discovered unsent route, keeps it off;
 *   (c) the orientation card names `declared_routes=0` as "no static spec";
 *   (d) a `shared_recon_destructive_refused` refusal on a swarm worker's hop records an open, route-anchored board lead
 *       (`method`, `routeShape`); any other refusal records nothing.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { REPO_FILES_DOC } from '../src/server/discovery/repo-topology.ts'
import { OPENAPI_ROUTES_DOC } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import type {
  ExploreScriptExchange,
  RuntimeRoundCaller,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  recordSharedReconRefusal,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import {
  noWriteSiblingOpCount,
  observedReadOnlyIdRoutesOf,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { buildRootOrientationCard } from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import {
  measureSessionPromptTokens,
  SESSION_PROMPT_TOKEN_CEILINGS,
} from '../scripts/lib/session-prompt-token-budget.mts'

const FORKABLE = { kind: 'fork_available' } as const

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-s1-'))
  dirs.push(d)
  return d
}

describe('(a) multi-class white-box audit mandate', () => {
  test('the Root brief carries no lane-role split (DJBLH S2a); session prompts keep their pins', () => {
    const origin = 'http://app-a.test'
    const brief = renderRootBrief({
      target: origin,
      targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin },
      orientationCard: 'card',
      maxChildren: 4,
      wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
    })
    assert.equal(
      brief.split('\n').some(l => l.startsWith('Lane roles:')),
      false,
      'no audit-vs-verify lane split',
    )
    assert.deepEqual(measureSessionPromptTokens(), SESSION_PROMPT_TOKEN_CEILINGS)
  })
})

let seq = 0
const ex = (method: string, path: string, status: number): ExploreScriptExchange => ({
  exchangeId: `e${(seq += 1)}`,
  persona: 'alice',
  method,
  path,
  status,
  bytes: 2,
  preview: '{}',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})

function ledgerOver(exchanges: ExploreScriptExchange[]): SwarmRouteLedger {
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
    onAnomaly: () => {},
  })
  ledger.foldExplore({
    workerId: 'w1',
    roundId: 'r1',
    exchanges,
    personaCount: 1,
    plane: tempDir(),
  })
  return ledger
}

describe('(b) wire-observed read-only id routes (spec-less)', () => {
  test('a live-2xx GET /:id with no write sent is a raw gap, counted', () => {
    const ledger = ledgerOver([
      ex('GET', '/api/notes/7', 200),
      ex('GET', '/api/notes', 200),
      ex('GET', '/api/gone/3', 404),
    ])
    const cov = { ...ledger.coverage(), thrashRoutes: [], untouchedDirs: [] }
    assert.deepEqual(cov.unprobedRoutes, [])
    const observed = observedReadOnlyIdRoutesOf(cov)
    assert.equal(observed.length, 1, JSON.stringify(cov.routeStrataGaps))
    assert.ok(observed[0]!.startsWith('GET /api/notes/'), observed[0])
    assert.equal(noWriteSiblingOpCount(cov), 1, 'no_write_sibling is no longer vacuously 0')
  })

  test('an update and a delete sent on the id shape keep the route off the fact', () => {
    const ledger = ledgerOver([
      ex('GET', '/api/notes/7', 200),
      ex('PATCH', '/api/notes/8', 403),
      ex('DELETE', '/api/notes/9', 403),
    ])
    assert.deepEqual(observedReadOnlyIdRoutesOf(ledger.coverage()), [])
  })

  test('a discovered (declared) write keeps the spec-less fact off its own shape only', () => {
    const ledger = ledgerOver([ex('GET', '/api/notes/7', 200), ex('POST', '/api/tags', 201)])
    ledger.seedDeclaredRoutes([{ method: 'POST', pathTemplate: '/api/tags' }])
    assert.deepEqual(ledger.coverage().unprobedRoutes, [])
    assert.deepEqual(observedReadOnlyIdRoutesOf(ledger.coverage()), ['GET /api/notes/:id'])
    ledger.seedDeclaredRoutes([{ method: 'PATCH', pathTemplate: '/api/notes/{noteId}' }])
    assert.deepEqual(observedReadOnlyIdRoutesOf(ledger.coverage()), [])
  })
})

describe('(c) declared_routes=0 orientation note', () => {
  const card = (rows: string): string => {
    const dir = tempDir()
    writeFileSync(join(dir, REPO_FILES_DOC), 'src/app.ts\n')
    writeFileSync(join(dir, OPENAPI_ROUTES_DOC), rows)
    return buildRootOrientationCard({
      whitebox: true,
      planeHostDir: dir,
      observed: [],
      bootEvidence: [],
      authPaths: [],
      floorSummary: 'floor ok',
      personas: [],
      maxBytes: 64 * 1024,
    }).text
  }

  test('an empty declared-route doc names the missing static spec', () => {
    assert.ok(
      card('').includes('declared_routes=0 (no static spec — map /repos entrypoints & sinks)'),
    )
  })

  test('a declared route keeps the bare count', () => {
    const text = card(`${JSON.stringify({ opKey: 'GET /x', method: 'GET', pathTemplate: '/x' })}\n`)
    assert.ok(text.includes('declared_routes=1'), text)
    assert.equal(text.includes('no static spec'), false)
  })
})

describe('(d) shared-recon destructive refusal -> open board obligation', () => {
  const callerOf = (board: SwarmBoard, counters: string[]): RuntimeRoundCaller => ({
    kind: 'swarm_worker',
    workerId: 'w2',
    signal: new AbortController().signal,
    lane: { kind: 'shared_fallback', reason: 'no_tenant_pair' },
    refusedWrites: refusedWriteLeadSink(
      board,
      new RefusedWriteFrontier(),
      'w2',
      n => void counters.push(n),
    ),
  })
  const origin = 'http://127.0.0.1:4013'

  test('the refusal records one route-anchored lead (method + routeShape), deduplicated', () => {
    const board = new SwarmBoard(() => assert.fail('no truncation expected'))
    const counters: string[] = []
    const caller = callerOf(board, counters)
    const refusal = new SeamBrokerRefusal(
      'BROKER_DENIED',
      origin,
      'shared_recon_destructive_refused',
    )
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/entries/7', FORKABLE)
    recordSharedReconRefusal(refusal, caller, 'DELETE', '/api/entries/7', FORKABLE)
    const leads = board
      .readDeltaSince(0)
      .events.filter(e => e.kind === 'note' && e.audience === 'lead')
    assert.equal(leads.length, 1)
    const lead = leads[0]!
    assert.ok(lead.kind === 'note' && lead.audience === 'lead')
    assert.equal(lead.route, 'DELETE /api/entries/{id}')
    assert.ok(lead.text.includes('shared_recon_destructive_refused'))
    assert.ok(lead.text.includes('kovo-run --prove'))
    assert.deepEqual(counters, ['board.refused_write_posted', 'board.refused_write_duplicate'])
  })

  test('any other refusal or a non-worker caller records nothing', () => {
    const board = new SwarmBoard(() => assert.fail('no truncation expected'))
    const caller = callerOf(board, [])
    recordSharedReconRefusal(
      new SeamBrokerRefusal('BROKER_DENIED', origin, 'forbidden_header'),
      caller,
      'POST',
      '/api/x',
      FORKABLE,
    )
    recordSharedReconRefusal(
      new SeamBrokerRefusal('BROKER_DENIED', origin, 'shared_recon_destructive_refused'),
      { kind: 'run_session' },
      'POST',
      '/api/x',
      FORKABLE,
    )
    assert.equal(board.readDeltaSince(0).events.length, 0)
  })
})
