/**
 * A `200` that carries only errors shows nobody anything, so it is no access gained (rung 1, `<5s`, `$0`, SYNTHETIC
 * `app-a`). Every exchange is decoded, selected and settled by the production code:
 *   1. a member refused over GraphQL joins the team, and the same request then answers data, a cut body or only errors;
 *   2. the flips of the run, and every doubt they raise about somebody else's write, stay what they were;
 *   3. a later answer with only errors takes no access back that data already showed;
 *   4. the run's own row decides where the capsule cannot tell;
 *   5. what a repeated write that answers only errors counts as today.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import {
  authorityFlipReader,
  authorityRecordOf,
} from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  NO_RUN_AUTHORITY,
  PERSONA_AUTHORITY_CHANGED,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { settleWitnessEffect } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const JSON_TYPE = { 'content-type': 'application/json' }
const DOCS = '{ team(id: 7) { docs { title } } }'
const MOTTO = '{ team(id: 7) { motto } }'
const JOIN = 'mutation { joinTeam(id: 7) { ok } }'
const LEAVE = 'mutation { removeMember(id: 7) { ok } }'
const RENAME = 'mutation($motto: String!) { renameTeam(id: 7, motto: $motto) { ok } }'
/** A query is sent as a `GET`, which the run's record reads as no write; a mutation as a `POST`. */
const isQuery = (document: string): boolean => document.startsWith('{')
function sentOf(query: string) {
  if (isQuery(query)) return { method: 'GET', requestHeaders: {} }
  const variables = query === RENAME ? { motto: 'fair winds' } : {}
  const requestBody = JSON.stringify({ query, variables })
  return { method: 'POST', requestHeaders: JSON_TYPE, requestBody }
}
const GRAPHQL = '/graphql'

interface Answer {
  readonly status: number
  readonly body: string
  readonly isCut?: true
}
const ok = (json: unknown): Answer => ({ status: 200, body: JSON.stringify(json) })
const DATA = ok({ data: { team: { docs: [{ title: 'Harbour plan' }] } } })
const CUT: Answer = { status: 200, body: '{"data":{"team":{"docs":[{"title":"Harb', isCut: true }
const ERRORS_ONLY = ok({ data: null, errors: [{ message: 'The document service timed out' }] })
const DONE = ok({ data: { joinTeam: { ok: true } } })
const TYPED = ok({
  data: null,
  errors: [{ message: 'members only', extensions: { code: 'FORBIDDEN' } }],
})
const FORBIDDEN: Answer = { status: 403, body: '{"error":"members only"}' }
const REFUSALS = { 'a 403': FORBIDDEN, 'a typed refusal': TYPED }

type Hit = readonly [id: string, who: string | null, query: string, answer: Answer]
const SUPERIOR: Hit = ['superior', 'admin', DOCS, DATA]
const ANON: Hit = ['anon', null, DOCS, { status: 401, body: '{"error":"sign in"}' }]
const JOINED: Hit = ['w', 'member', JOIN, DONE]
const OTHER: Hit = ['x', 'admin', 'mutation { runNightlyJob { ok } }', DONE]
const opened = (before: Answer, after: Answer): Hit[] => [
  ...[SUPERIOR, ANON],
  ['before', 'member', DOCS, before],
  JOINED,
  ['after', 'member', DOCS, after],
]
/** `peer` is taken out of the team by `guest`, and still has its session. */
const withdrawn = (...befores: readonly Answer[]): Hit[] => [
  ['anon', null, MOTTO, { status: 401, body: '{"error":"sign in"}' }],
  ...befores.map((a, i): Hit => [`before-${i}`, 'peer', DOCS, a]),
  ['w', 'guest', LEAVE, DONE],
  ['after', 'peer', DOCS, FORBIDDEN],
  SUPERIOR,
  ['alive', 'peer', MOTTO, ok({ data: { team: { motto: 'calm seas' } } })],
]

const headersOf = ({ isCut }: Answer) => ({
  ...JSON_TYPE,
  ...(isCut === true ? { 'x-kovo-truncated': '1' } : {}),
})
const factOf = ([id, who, query, answer]: Hit, seq: number): KisFact => ({
  ...{ exchangeId: id, seq, origin: ORIGIN, path: GRAPHQL, status: answer.status },
  ...sentOf(query),
  ...(isQuery(query) ? { query: { query } } : {}),
  ...{ responseHeaders: headersOf(answer), responseBody: answer.body },
  ...{ actorPersona: who, actorTenant: who === null ? null : 'team-a', isAnonymous: who === null },
  stateUniverse: { kind: 'fork', forkId: 'fork-a' },
})
const capsuleOf = (hits: readonly Hit[]): KernelInputSnapshotV1 =>
  ({
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: 'missing_witness_role', failedStage: null },
    facts: hits.map(factOf),
    personas: ['member', 'admin', 'peer', 'guest'].map(handle => ({
      ...{ handle, tenantRef: 'team-a', role: null },
    })),
    claims: {
      ...{ probe: 'w', before: hits.find(([id]) => id.startsWith('before'))![0], after: 'after' },
      ...{ anonControls: [], controls: [], transcript: hits.map(([id]) => id), priorRunGrants: [] },
    },
    ...{ canaries: [], policyPremise: null },
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }) as unknown as KernelInputSnapshotV1

const rowsOf = (hits: readonly Hit[]) =>
  wireSummariesOf(
    hits.map(([id, who, query, answer]) => ({
      ...{ id, origin: ORIGIN, personaHandle: who, status: answer.status, forkId: 'fork-a' },
      ...sentOf(query),
      pathAndQuery: isQuery(query) ? `${GRAPHQL}?${new URLSearchParams({ query })}` : GRAPHQL,
      ...{ responseHeaders: headersOf(answer), responseBody: answer.body },
    })),
  )

/** What the selector keeps of the round `hits`, and what its witness settles in the run that recorded `run`. */
function settle(hits: readonly Hit[], run: readonly Hit[] = hits) {
  const snapshot = capsuleOf(hits)
  const rows = rowsOf(run)
  const { leads } = selectWireLeads({ rows: [{ id: 'kis-1', snapshot }], confirmed: [] })
  const { wire, pollution } = settleWitnessEffect(snapshot, WIRE_ONLY, {
    ...NO_RUN_AUTHORITY,
    flips: authorityFlipReader(rows),
    record: () => authorityRecordOf(rows),
  })
  const isGain = wire.kind === 'live_effect' && wire.effect.kind === 'authority_gain'
  return {
    leads: leads.length,
    change: isGain ? wire.effect.change : null,
    pollution: pollution?.code ?? null,
  }
}
const NOTHING = { leads: 0, change: null, pollution: null }
const OPENED = { leads: 1, change: 'read_opened', pollution: null }
const WITHDRAWN = { leads: 1, change: 'read_withdrawn', pollution: null }

describe('1. the same read after the member joined', () => {
  for (const [name, before] of Object.entries(REFUSALS)) {
    test(`CLEAN: ${name}, then only errors: no access was shown`, () => {
      assert.deepEqual(settle(opened(before, ERRORS_ONLY)), NOTHING)
    })
    test(`TP: ${name}, then data or a cut answer: the read opened`, () => {
      assert.deepEqual(settle(opened(before, DATA)), OPENED)
      assert.deepEqual(settle(opened(before, CUT)), OPENED)
    })
  }
  test('CLEAN: a read that only ever answered errors was not taken away; TP: one with data was', () => {
    assert.deepEqual(settle(withdrawn(ERRORS_ONLY)), NOTHING)
    assert.deepEqual(settle(withdrawn(DATA)), WITHDRAWN)
    assert.deepEqual(settle(withdrawn(CUT)), WITHDRAWN)
  })
})

describe('2. a doubt about somebody else’s write', () => {
  test('the run still holds the flip, in both directions and with the same text', () => {
    const flipOf = (hits: readonly Hit[]) =>
      authorityRecordOf(rowsOf(hits)).flips.map(f => [f.direction, f.reach, f.event])
    const POST = 'GET /graphql answered one persona'
    assert.deepEqual(flipOf(opened(FORBIDDEN, ERRORS_ONLY)), [
      ['granted', 'exact_target', `${POST} 403, then 200, across a served write`],
    ])
    assert.deepEqual(flipOf(opened(TYPED, ERRORS_ONLY)), [
      [
        ...['granted', 'exact_target'],
        `${POST} 200 with a typed refusal, then 200, across a served write`,
      ],
    ])
    assert.deepEqual(flipOf(withdrawn(ERRORS_ONLY)), [
      ['withdrawn', 'exact_target', `${POST} 200, then 403, across a served write`],
    ])
  })

  test('CLEAN: another write before the probe still pollutes it, whatever the read then answered', () => {
    for (const after of [DATA, CUT, ERRORS_ONLY]) {
      const run = opened(FORBIDDEN, after).toSpliced(3, 0, OTHER)
      const seen = run.filter(hit => hit !== OTHER)
      assert.equal(settle(seen, run).pollution, PERSONA_AUTHORITY_CHANGED)
    }
  })
})

describe('3. an answer with only errors beside answers with data', () => {
  test('TP: it takes back nothing that data showed', () => {
    const later: Hit = ['later', 'member', DOCS, ERRORS_ONLY]
    assert.deepEqual(settle([...opened(FORBIDDEN, DATA), later]), OPENED)
    assert.deepEqual(settle(withdrawn(DATA, ERRORS_ONLY, DATA)), WITHDRAWN)
  })
  test('CLEAN: nor does it stand in for the refusal, or for the last serve', () => {
    assert.deepEqual(settle(opened(ERRORS_ONLY, DATA)), NOTHING)
    assert.deepEqual(settle(withdrawn(DATA, ERRORS_ONLY)), NOTHING)
  })
})

describe('4. the row of the run', () => {
  test('CLEAN: a capsule that cannot read the answer is told by the run that it held no data', () => {
    // The capsule holds the answer cut, the run holds it whole.
    const change = (after: Answer) =>
      settle(opened(FORBIDDEN, CUT), opened(FORBIDDEN, after)).change
    assert.equal(change(ERRORS_ONLY), null)
    assert.equal(change(DATA), 'read_opened')
    assert.equal(change(CUT), 'read_opened')
    const lost = (before: Answer) => settle(withdrawn(CUT), withdrawn(before)).change
    assert.equal(lost(ERRORS_ONLY), null)
    assert.equal(lost(DATA), 'read_withdrawn')
  })
})

describe('5. a repeated write that answers only errors', () => {
  const motto = (id: string, text: string): Hit => [
    ...([id, 'admin', MOTTO] as const),
    ok({ data: { team: { motto: text } } }),
  ]
  const renamed = (answer: Answer, shown: string): Hit[] => [
    ['before', 'member', RENAME, FORBIDDEN],
    JOINED,
    motto('seen', 'calm seas'),
    ['after', 'member', RENAME, answer],
    motto('shown', shown),
  ]
  test('TP: another principal reads the change it made, so it landed; CLEAN: nobody does', () => {
    const LANDED = { leads: 1, change: 'persisted_write_opened', pollution: null }
    for (const answer of [DONE, ERRORS_ONLY]) {
      assert.deepEqual(settle(renamed(answer, 'fair winds')), LANDED)
      assert.deepEqual(settle(renamed(answer, 'calm seas')), NOTHING)
    }
  })
})
