/**
 * P29 truth hygiene (Fixes 1 & 2):
 *  1. A refused shared-explore write's board lead advises `kovo.fork()` only while the host attests a forkable
 *     universe; an unbound universe or a checkout answering `unavailable` (`engine_unforkable`) surfaces the raw
 *     `fork unavailable (<reason>)` host fact and points straight at `kovo.prove(...)`.
 *  2. The advisory `literal id` lint reuses the ONE shared numeric mount-prefix helper (`sharedNumericPrefixesOf`), so
 *     a static numeric mount prefix the round roots unrelated trees under is never linted as an object id.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { RefusedWriteForkFact } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  forkFactOf,
  recordingForkUniverse,
  RefusedWriteFrontier,
  refusedWriteLeadSink,
} from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  literalIdLintOf,
  type RecordedProveExchange,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type {
  ProveEvidenceBinding,
  ProveForkRefusal,
  ProveForkUniversePort,
} from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { forkableAtS0, refusedAtS0 } from './helpers/forkable-at-s0.ts'
import { NO_FORK_DB, NO_WARM_RESET } from './helpers/fork-db-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

/** Post one refusal through the real sink + board and return the lead's text. */
function leadTextFor(fork: RefusedWriteForkFact): string {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const counters: string[] = []
  const sink = refusedWriteLeadSink(board, new RefusedWriteFrontier(), 'w1', n => {
    counters.push(n)
  })
  sink.refusedWrite('DELETE', '/api/items/{id}', fork)
  assert.deepEqual(counters, ['board.refused_write_posted'])
  const leads = board
    .readDeltaSince(0)
    .events.filter(e => e.kind === 'note' && e.audience === 'lead')
  assert.equal(leads.length, 1)
  const lead = leads[0]!
  assert.ok(lead.kind === 'note')
  return lead.text
}

/** A bound fork universe whose every checkout answers `outcome` (the outer process edge: the lab's fork port). */
function boundUniverse(
  outcome: { kind: 'unavailable'; reason: ProveForkRefusal } | { kind: 'forked' },
): ProveForkUniversePort {
  return {
    kind: 'bound',
    port: {
      forkability: outcome.kind === 'forked' ? forkableAtS0 : refusedAtS0(outcome.reason),
      fork: async () =>
        outcome.kind === 'forked'
          ? {
              kind: 'forked',
              fork: {
                forkId: 'f1',
                origin: ORIGIN,
                fsSentinel: { kind: 'not_mounted' },
                warmReset: NO_WARM_RESET,
                dbSnapshots: NO_FORK_DB,
                dispose: async () => {},
              },
            }
          : outcome,
    },
  }
}

describe('refused-write lead: honest host fork fact', () => {
  test('a forkable universe keeps the kovo-run --prove / kovo.fork() alternative', async () => {
    const universe = boundUniverse({ kind: 'forked' })
    assert.deepEqual(forkFactOf(universe), { kind: 'fork_available' }) // no checkout yet
    const recorded = recordingForkUniverse(universe, () => assert.fail('no refusal'))
    assert.ok(recorded.kind === 'bound')
    assert.equal((await recorded.port.fork(new AbortController().signal)).kind, 'forked')
    assert.deepEqual(forkFactOf(universe), { kind: 'fork_available' })
    const text = leadTextFor(forkFactOf(universe))
    assert.ok(text.includes('shared_recon_destructive_refused'))
    assert.ok(text.includes('kovo-run --prove'))
    assert.ok(text.includes('kovo.fork()'))
    assert.ok(!text.includes('fork unavailable'))
  })

  test('a bound universe whose checkout answers engine_unforkable surfaces the raw fact + kovo.prove(...)', async () => {
    const persisted: string[] = []
    const universe = boundUniverse({ kind: 'unavailable', reason: 'engine_unforkable' })
    const recorded = recordingForkUniverse(universe, reason => void persisted.push(reason))
    assert.ok(recorded.kind === 'bound')
    const out = await recorded.port.fork(new AbortController().signal)
    assert.equal(out.kind, 'unavailable')
    assert.deepEqual(forkFactOf(universe), {
      kind: 'fork_unavailable',
      reason: 'engine_unforkable',
    })
    assert.deepEqual(persisted, ['engine_unforkable'])
    const text = leadTextFor(forkFactOf(universe))
    assert.ok(text.includes('fork unavailable (engine_unforkable)'))
    assert.ok(text.includes('kovo.prove(...)'))
    assert.ok(!text.includes('kovo.fork()'))
  })

  test('an unbound universe (and an undeclared one) is fork unavailable with its own reason', () => {
    const text = leadTextFor(forkFactOf({ kind: 'unavailable', reason: 'run_no_lab_runner' }))
    assert.ok(text.includes('fork unavailable (run_no_lab_runner)'))
    assert.ok(text.includes('kovo.prove(...)'))
    assert.ok(!text.includes('kovo.fork()'))
    assert.deepEqual(forkFactOf(undefined), {
      kind: 'fork_unavailable',
      reason: 'seam_fork_universe_undeclared',
    })
  })

  test('a thrown checkout records checkout failed and rethrows', async () => {
    const persisted: string[] = []
    const universe: ProveForkUniversePort = {
      kind: 'bound',
      port: {
        forkability: forkableAtS0,
        fork: async () => {
          throw new Error('launch refused')
        },
      },
    }
    const recorded = recordingForkUniverse(universe, reason => void persisted.push(reason))
    assert.ok(recorded.kind === 'bound')
    await assert.rejects(recorded.port.fork(new AbortController().signal), /launch refused/)
    assert.deepEqual(forkFactOf(universe), {
      kind: 'fork_unavailable',
      reason: 'checkout failed: launch refused',
    })
    assert.deepEqual(persisted, ['checkout failed: launch refused'])
  })
})

function exchange(seq: number, path: string, responseBody = '{}'): RecordedProveExchange {
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody,
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

/** No run-wide evidence: the round's own paths decide. */
const NO_FACT_LOG: ProveEvidenceBinding = { kind: 'unbound', reason: 'test_no_fact_log' }

describe('literalIdLintOf: shared numeric mount prefix', () => {
  const script = [
    "await kovo.http('alice', { method: 'GET', url: '/en/123/users/me' })",
    "await kovo.http('alice', { method: 'GET', url: '/en/123/items/42' })",
  ].join('\n')

  test('a shared mount prefix is not linted while the literal object id still is', () => {
    const lint = literalIdLintOf(
      script,
      [exchange(1, '/en/123/users/me'), exchange(2, '/en/123/items/42')],
      NO_FACT_LOG,
    )
    assert.deepEqual(
      lint.map(l => l.segment),
      ['42'],
    )
    assert.deepEqual(lint[0], { step: 2, segment: '42', path: '/en/123/items/42' })
  })

  test('with one recorded tree the slot stays a candidate (no prefix evidence, still linted)', () => {
    const lint = literalIdLintOf(script, [exchange(1, '/en/123/items/42')], NO_FACT_LOG)
    assert.deepEqual(
      lint.map(l => l.segment),
      ['123', '42'],
    )
  })
})
