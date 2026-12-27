/**
 * Rung-1 (<5s, `$0`): the closed `ReviewQuestion` union. An absent or unknown class is its own `unspecified` arm, whose
 * fact set is undetermined (a class the host stored still reads as access control), `mass_assignment` / `csrf` stay their own `defect` contracts, and the
 * anonymous public veto (`publicServeRefutes`) is a separate axis read off the sealed capsule.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { BoardLeadHost } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  answersQuestion,
  factScopeOf,
  refutesQuestion,
  reviewTermsOf,
  reviewedQuestionOf,
  settledQuestionOf,
  settlesReviewOf,
  type ReviewQuestion,
} from '../src/server/verify/policy-corroboration/verdict-facts-shared.ts'
import {
  probedObjectServedAnonymously,
  publicServeRefutes,
} from '../src/server/verify/policy-corroboration/wire-facts.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { nonAuthzTwinHarness, type TwinPair } from './helpers/non-authz-twins.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ACCESS = { scope: { kind: 'known', scope: 'access_control' }, contract: 'access_control' }

describe('the three arms', () => {
  test('access_control: authorization, authentication and disclosure aliases, with the actors they name', () => {
    for (const [c, actor] of [
      ['bola', 'cross_tenant'],
      ['intra_tenant_rbac', 'same_tenant'],
      ['auth_bypass', 'unscoped'],
      ['missing-authentication', 'unscoped'],
      ['info_disclosure', 'unscoped'],
    ] as const) {
      assert.deepEqual(reviewedQuestionOf(c), { kind: 'access_control', actor }, c)
      assert.deepEqual(reviewTermsOf(reviewedQuestionOf(c)), { ...ACCESS, actor }, c)
    }
  })

  test('defect: the class keeps its own contract, however it is spelled', () => {
    for (const [c, contract] of [
      ['mass-assignment', 'mass_assignment'],
      ['csrf', 'csrf'],
      ['deserialization', 'deserialization'],
      ['query_differential', 'query_differential'],
    ] as const) {
      const question = reviewedQuestionOf(c)
      assert.deepEqual(question, { kind: 'defect', contract: { kind: 'class', id: contract } }, c)
      const scope = { kind: 'known', scope: 'not_access_control' }
      const terms = { scope, contract, actor: 'unscoped' }
      assert.deepEqual(reviewTermsOf(question), terms, c)
    }
  })

  test('unspecified: an absent or unknown class says so, and leaves its fact set undetermined', () => {
    for (const c of [null, '', 'unspecified', 'nonsense', 'explore_unproved']) {
      assert.deepEqual(reviewedQuestionOf(c), { kind: 'unspecified' }, String(c))
      assert.deepEqual(
        reviewTermsOf(reviewedQuestionOf(c)),
        { scope: { kind: 'undetermined' }, contract: 'unspecified', actor: 'unscoped' },
        String(c),
      )
    }
    // The two readings such a claim may be stored under never settle each other.
    const readings = ['unspecified', 'unspecified_input_handling'] as const
    assert.deepEqual(readings.map(factScopeOf), ['access_control', 'not_access_control'])
    assert.equal(settlesReviewOf(...readings), false)
  })

  test('an arm outside the union throws instead of reading a default scope', () => {
    const rogue = { kind: 'tenancy' } as unknown as ReviewQuestion
    assert.throws(() => reviewTermsOf(rogue), /ReviewQuestion/)
  })

  test('an unspecified claim is no access-control claim until its access-control review asks it', () => {
    const [bola, none] = ['bola', null].map(reviewedQuestionOf) as [ReviewQuestion, ReviewQuestion]
    assert.deepEqual([answersQuestion(bola, none), refutesQuestion(none, bola)], [false, false])
  })

  test('a class the host stored under no known name meets every access-control review and no defect one', () => {
    const [none, bola, csrf] = ['unspecified', 'bola', 'csrf'].map(settledQuestionOf) as [
      ReviewQuestion,
      ReviewQuestion,
      ReviewQuestion,
    ]
    assert.deepEqual([answersQuestion(bola, none), answersQuestion(none, bola)], [true, true])
    assert.deepEqual([answersQuestion(csrf, none), answersQuestion(none, csrf)], [false, false])
    // Directional: a refuted cross-tenant read says nothing about a claim naming no actors.
    assert.deepEqual([refutesQuestion(bola, none), refutesQuestion(none, bola)], [false, true])
  })
})

test('kovo-board lead echoes the scope its class resolves to', () => {
  const { board } = factBoundBoard()
  const host: BoardLeadHost = {
    repoRoot: () => null,
    readWire: cursor => ({ rows: [], cursor }),
    recordAcquittal: () => assert.fail('nothing is acquitted'),
  }
  const both = 'access_control and not_access_control'
  for (const [oracle, scopes] of [
    [null, both],
    ['nonsense', both],
    ['bola', 'access_control'],
    ['csrf', 'not_access_control'],
    ['mass_assignment', 'not_access_control'],
  ] as const) {
    const flag = oracle === null ? [] : ['--oracle', oracle]
    const argv = ['lead', 'src', '--route', 'PATCH /items/:id', ...flag, `claim ${oracle}`]
    const out = runKovoBoardCommand(board, 'w1', argv, undefined, new SourceRouteSink(), host)
    assert.equal(out.exitCode, 0, out.text)
    const echoed = /; reviewed_as=(.*)$/.exec(out.text)?.[1]
    const suffix = oracle === null ? ' (no --oracle)' : ''
    assert.equal(echoed, `${scopes}${suffix}`, String(oracle))
  }
})

describe('the anonymous public veto is its own axis', () => {
  const served = (exchangeId: string, seq: number, persona: string): KisFact => ({
    exchangeId,
    seq,
    origin: 'http://app-a.test',
    method: 'GET',
    path: '/api/items/7',
    status: 200,
    responseBody: '{"id":7,"title":"notes"}',
    actorPersona: persona,
    actorTenant: persona === 'member' ? 'tenant-a' : null,
  })
  const probe = served('probe', 1, 'member')
  const gapOf = (oracle: string) =>
    captureHostGapSnapshot({
      oracle,
      reasonCode: 'causal_write_unarmed',
      reason: 'host rejected the round',
      missingFact: null,
      facts: [probe, served('anon', 2, 'anonymous')],
      claims: {
        probe: 'probe',
        anonControls: ['anon'],
        controls: [],
        transcript: ['probe', 'anon'],
      },
      canaries: [],
    })
  const refuted = (oracle: string): boolean => {
    const gap = gapOf(oracle)
    assert.equal(probedObjectServedAnonymously(gap, probe), publicServeRefutes(gap), oracle)
    return publicServeRefutes(gap)
  }

  test('clean twin: a public object refutes a tenancy, role or unknown claim (0 FP)', () => {
    for (const c of ['tenancy_canary', 'intra_tenant_rbac', 'no_such_route'])
      assert.equal(refuted(c), true, c)
  })

  test('TP twin: it never refutes a claim that stands on its own custody', () => {
    for (const c of ['protocol_state', 'query_differential', 'missing_authentication'])
      assert.equal(refuted(c), false, c)
  })

  test('neither axis follows from the other', () => {
    assert.equal(factScopeOf('missing_authentication'), 'access_control')
    assert.equal(factScopeOf('economic_conservation'), 'not_access_control')
    assert.equal(refuted('economic_conservation'), true)
  })
})

const FIELDS: TwinPair = {
  name: 'review-question-fields',
  oracle: 'mass_assignment',
  method: 'PATCH',
  unsafe: ['  return db.items.update(req.params.id, req.body)'],
  safe: ['  const { title } = req.body', '  return db.items.update(req.params.id, { title })'],
  protection: 'const { title } = req.body',
}
const { convictAlways } = nonAuthzTwinHarness([FIELDS])

test('production pass, reviewer always convicting: a defect no live effect was sealed for is never argued', async () => {
  for (const twin of ['unsafe', 'safe'] as const) {
    const run = await convictAlways(FIELDS, twin, 'json')
    assert.deepEqual([run.judged, run.briefs], [[], []], twin)
    assert.deepEqual(run.summary.outcomes, { 'source_excluded.unwitnessed_source_only': 1 }, twin)
  }
})
