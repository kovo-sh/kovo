/**
 * RECALL-UNLOCK S1 (Rung 1, hermetic, `$0`, < 5s):
 *
 *   (a) the Root brief carries no audit-vs-verify lane-role split (DJBLH S2a) while the KV-shared session prompts stay
 *       at their pinned token counts;
 *   (d) a `shared_recon_destructive_refused` refusal on a swarm worker's hop records an open, route-anchored board lead
 *       (`method`, `routeShape`); any other refusal records nothing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  recordSharedReconRefusal,
  SeamBrokerRefusal,
} from '../src/server/engine/coding-swarm/broker-refusal.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  measureSessionPromptTokens,
  SESSION_PROMPT_TOKEN_CEILINGS,
} from '../scripts/lib/session-prompt-token-budget.mts'

const FORKABLE = { kind: 'fork_available' } as const

describe('(a) multi-class white-box audit mandate', () => {
  test('the Root brief carries no lane-role split (DJBLH S2a); session prompts keep their pins', () => {
    const origin = 'http://app-a.test'
    const brief = renderRootBrief({
      target: origin,
      targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: origin },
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

describe('(d) shared-recon destructive refusal -> open board obligation', () => {
  const callerOf = (board: SwarmBoard, counters: string[]): RuntimeRoundCaller => ({
    kind: 'swarm_worker',
    workerId: 'w2',
    signal: new AbortController().signal,
    sessionEnd: new AbortController().signal,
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
