/**
 * Rung-1 (<5s, `$0`): a board post is read on every origin that may serve its route, and a protocol-state sub-oracle is
 * a contract of its own. Each guard has its twin: what may not silence a post, and what still must.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { parseSourceOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { postWireFactLead } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { boardOriginOf } from '../src/server/verify/policy-corroboration/board-origin.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  asksSameQuestion,
  refutesQuestion,
  reviewedQuestionOf,
  settlesReviewOf,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import { leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { post, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const A = requireCanonicalOrigin('http://app-a.test')
const B = requireCanonicalOrigin('http://app-b.test')
const C = requireCanonicalOrigin('http://app-c.test')
const OP = 'GET /api/docs/:id'
const RBAC = 'intra_tenant_rbac'
const at = (origin: string, pathTemplate = '/api/docs/:id', method = 'GET') => ({
  ...{ origin, method, pathTemplate },
})
const BOTH = { approvedOrigins: [A, B], routes: [at(A), at(B)] }
const settledOn = (origin: string, vulnClass = RBAC) => ({ origin, operationKey: OP, vulnClass })

/** Each board decision: an exclusion reason, or the origin, class and claims of the case. */
const decide = (boardLeads: readonly BoardLeadPost[], source: Partial<SourceReviewFactsOfRun>) =>
  selectUnifiedReviewCandidates(
    {
      leads: [],
      witnessesOf: () => leadWitnessesOf([]),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, ...BOTH, ...source, boardLeads },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).map(d => {
    if (d.kind === 'excluded') return d.reason
    assert.ok(d.kind === 'source_review' && d.case.origin.kind === 'board_lead')
    return [d.case.subject.origin, d.case.vulnClass, d.case.origin.claims.length]
  })

describe('boardOriginOf', () => {
  const read = (
    facts: Parameters<typeof boardOriginOf>[2],
    posted: Parameters<typeof boardOriginOf>[0] = null,
    path = '/api/docs/:id',
  ) => boardOriginOf(posted, { method: 'GET', path }, facts)

  test('one serving origin is unique, several are ambiguous, none falls back to the approved ones', () => {
    assert.deepEqual(read({ approvedOrigins: [A, B], routes: [at(B), at(B)] }), {
      kind: 'unique',
      origin: B,
    })
    assert.deepEqual(read(BOTH), { kind: 'ambiguous', candidates: [A, B] })
    assert.deepEqual(read({ approvedOrigins: [A, B], routes: [] }), {
      kind: 'ambiguous',
      candidates: [A, B],
    })
    assert.deepEqual(read({ approvedOrigins: [A], routes: [] }), { kind: 'unique', origin: A })
    assert.deepEqual(read({ approvedOrigins: [], routes: [] }), { kind: 'none' })
  })

  test('a multiplexed operation is read on the origins serving its URL', () => {
    const facts = { approvedOrigins: [A, B, C], routes: [at(B, '/graphql'), at(C, '/graphql')] }
    assert.deepEqual(read(facts, null, '/graphql#query:docs'), {
      kind: 'ambiguous',
      candidates: [B, C],
    })
  })

  test('a posted origin stands alone when the run knows it, and is no origin otherwise', () => {
    assert.deepEqual(read(BOTH, B), { kind: 'unique', origin: B })
    assert.deepEqual(read(BOTH, C), { kind: 'none' })
  })
})

describe('a post naming no origin, on a route two origins serve', () => {
  const claim = post(OP, null)

  test('TP twin: settled on one origin only, it is argued on the other', () => {
    for (const key of ['proved', 'corroborated', 'reviewed'] as const) {
      assert.deepEqual(decide([claim], { [key]: [settledOn(A)] }), [[B, RBAC, 1]], key)
      assert.deepEqual(decide([claim], { [key]: [settledOn(B)] }), [[A, RBAC, 1]], key)
    }
  })

  test('clean twin: settled on every origin it may speak about, it is excluded once', () => {
    const proved = [settledOn(A), settledOn(B)]
    assert.deepEqual(decide([claim], { proved }), ['already_proved'])
    const routes = [at(A)]
    assert.deepEqual(decide([claim], { proved: [settledOn(A)], routes }), ['already_proved'])
  })

  test('open on both, it is one case; a post naming its origin is read on that origin alone', () => {
    assert.deepEqual(decide([claim, post(OP, null, 'post-2')], {}), [[A, RBAC, 2]])
    const onA = { ...claim, origin: A }
    assert.deepEqual(decide([onA], { proved: [settledOn(A)] }), ['already_proved'])
    assert.deepEqual(decide([{ ...claim, origin: B }], { proved: [settledOn(A)] }), [[B, RBAC, 1]])
    assert.deepEqual(decide([{ ...claim, origin: C }], {}), ['no_approved_origin'])
  })

  test('posts of one group open on different origins are each argued, none is dropped', () => {
    // Object 1 is refuted on A only, object 2 nowhere.
    const wireVetoes = vetoesOf(publicObject('/api/docs/1'))
    assert.deepEqual(
      wireVetoes.map(v => v.origin),
      [A],
    )
    const posts = [post(OP, '/api/docs/1'), post(OP, '/api/docs/2', 'post-2')]
    assert.deepEqual(decide(posts, { wireVetoes }), [
      [A, RBAC, 1],
      [B, RBAC, 1],
    ])
    const onB = wireVetoes.map(v => ({ ...v, origin: B }))
    assert.deepEqual(decide([posts[0]!], { wireVetoes: [...wireVetoes, ...onB] }), [
      'refuted_on_wire',
    ])
  })
})

describe('a protocol-state sub-oracle is its own contract', () => {
  const NAMED = [
    ...['jwt_oauth_bypass', 'csrf_bypass', 'serial_twin_race', 'mixed_op_race'],
    ...['authority_twin_mass_assign', 'step_up_bypass', 'prerequisite_omission'],
    ...['forced_session_invalidation', 'credential_redemption'],
  ]
  const meets = (a: string, b: string) => [
    refutesQuestion(reviewedQuestionOf(a), reviewedQuestionOf(b)),
    settlesReviewOf(a, b),
    asksSameQuestion(a, b),
  ]

  test('each names its sub, and the family name alone is unspecified', () => {
    for (const sub of NAMED)
      assert.deepEqual(reviewedQuestionOf(sub), {
        kind: 'defect',
        contract: { kind: 'protocol_state', sub },
      })
    assert.deepEqual(reviewedQuestionOf('protocol_state'), {
      kind: 'defect',
      contract: { kind: 'protocol_state', sub: 'unspecified' },
    })
  })

  test('a sub-oracle meets itself alone; the unspecified family never meets a named one', () => {
    const all = [...NAMED, 'protocol_state']
    for (const a of all)
      for (const b of all) assert.deepEqual(meets(a, b), Array(3).fill(a === b), `${a} -> ${b}`)
  })

  test('a race veto leaves a step-up post open and still refutes the race post', () => {
    const [veto] = vetoesOf(publicObject('/api/docs/1'))
    assert.ok(veto)
    const facts = (vulnClass: string) => ({ routes: [at(A)], wireVetoes: [{ ...veto, vulnClass }] })
    const claims = (oracle: string) => [{ ...post(OP, '/api/docs/1'), oracle }]
    for (const vetoed of ['serial_twin_race', 'protocol_state'])
      assert.deepEqual(
        decide(claims('step_up_bypass'), facts(vetoed)),
        [[A, 'step_up_bypass', 1]],
        vetoed,
      )
    assert.deepEqual(decide(claims('serial_twin_race'), facts('serial_twin_race')), [
      'refuted_on_wire',
    ])
  })

  test('two sub-oracles posted on one operation are two cases', () => {
    const posts = ['step_up_bypass', 'mixed_op_race'].map((oracle, i) => ({
      ...post(OP, null, `post-${i}`),
      oracle,
    }))
    assert.deepEqual(decide(posts, { routes: [at(A)] }), [
      [A, 'step_up_bypass', 1],
      [A, 'mixed_op_race', 1],
    ])
  })
})

describe('the origin of a lead survives its hand-off', () => {
  test('a wire anomaly on a secondary origin keeps its origin and route', () => {
    const durable: RuntimeSourceLead[] = []
    const rt = { kernel: { postSourceLead: (l: RuntimeSourceLead) => void durable.push(l) } }
    const board = new SwarmBoard(() => {})
    const sink = {
      rt: rt as unknown as MinimalSwarmRuntime,
      ...{ board, workerId: 'host', area: 'whole-target', sources: new SourceRouteSink() },
    }
    const route = parseSourceOperationKey(OP)
    assert.ok(route)
    const anomaly: WireAnomaly = {
      kind: 'principal_split',
      servedBy: { origin: B, target: false },
      route,
      exchangeIds: ['e1'],
      origin: { kind: 'round', workerId: 'w1', roundId: 'r1' },
      detail: 'statuses differ',
    }
    postWireFactLead(sink, anomaly)
    assert.deepEqual(
      durable.map(l => [l.source, l.origin, l.route]),
      [['wire_fact', B, OP]],
    )
  })

  test('the store keeps a posted origin, reads a legacy row as none, and drops one redaction alters', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-board-origin-'))
    const store = new Store(dir)
    t.after(() => {
      store.close()
      rmSync(dir, { recursive: true, force: true })
    })
    const { runId } = await setupApprovedRun(store, { seeds: [A] })
    const secrets = [{ value: 'synthetic-host-7f3a', placeholder: '[persona:a:token]' }]
    const persist = bindSwarmLeadPersistence(store, store.run(runId), secrets)
    const base = {
      source: 'board_lead',
      ...{ workerId: 'w1', mode: 'child', area: 'src' },
      ...{ targetArea: null, attachedFrom: null, routePath: null, oracle: RBAC, text: 'claim' },
    } as const
    const origins = [B, null, requireCanonicalOrigin('http://synthetic-host-7f3a.test')]
    for (const [i, origin] of origins.entries())
      persist({ ...base, origin, route: OP, boardSeq: i + 1 })
    persist({ ...base, origin: null, route: null, boardSeq: 4 })
    persist({ ...base, origin: B, route: OP, boardSeq: 5, attachedFrom: 4 })
    assert.deepEqual(
      store.listBoardLeads(runId).map(l => l.origin),
      [B, null, null, B],
    )
  })
})
