/**
 * Tier 2 admission and fork-scoped pollution (rung 1, `<5s`, `$0`, unmocked). SYNTHETIC capsules on a generic app.
 *   1. an access-control reject with a sealed effect is selected whether the prover, the host or the evidence fell short;
 *      a refutation, a tainted capsule, an already admitted class and an attempt with no sealed effect keep their class;
 *   2. a role change on another fork pollutes a witness only when the witness rests on a rank read there.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { LeadRejectClass } from '../src/lead.ts'
import { selectionClassOf } from '../src/server/verify/leads/lead-admission-control-gap.ts'
import { grantFactOf } from './helpers/earlier-grants.ts'
import { admissibleKindOf } from './helpers/admissible-effect.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import {
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureHostGapSnapshot } from '../src/server/verify/replay/kis-host-gap-capsule.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

type Universe = NonNullable<KisFact['stateUniverse']>
const A: Universe = { kind: 'fork', forkId: 'fork-a' }
const B: Universe = { kind: 'fork', forkId: 'fork-b' }
const C: Universe = { kind: 'fork', forkId: 'fork-c' }
const LIVE: Universe = { kind: 'canonical' }
const UNATTESTED: Universe = { kind: 'unattested' }

const MINT = 'kovo-Planted-7f1C09d2E4'
const DOC = '/api/docs/41'
const PERSONAS = [
  { handle: 'member-a', tenantRef: 'tenant-a', role: 'member' },
  { handle: 'admin-a', tenantRef: 'tenant-a', role: 'admin' },
  { handle: 'owner-b', tenantRef: 'tenant-b', role: 'member' },
]

interface Hop extends Partial<KisFact> {
  readonly body?: unknown
}
const hop = (
  exchangeId: string,
  who: string,
  method: string,
  path: string,
  status: number,
  { body = {}, ...over }: Hop = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: {},
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: who,
  actorTenant: who === 'owner-b' ? 'tenant-b' : 'tenant-a',
  isAnonymous: false,
  stateUniverse: A,
  ...over,
})

type Claims = Partial<KernelInputSnapshotV1['claims']>
interface Round {
  readonly facts: readonly KisFact[]
  readonly runWide?: readonly KisFact[]
  readonly claims?: Claims
  readonly oracle?: string
  readonly reasonCode?: string
}
const roundOf = ({
  facts,
  runWide = [],
  claims = {},
  oracle = 'tenancy_canary',
  reasonCode = 'host_gap',
}: Round): KernelInputSnapshotV1 =>
  captureHostGapSnapshot(
    {
      oracle,
      reasonCode,
      reason: 'host rejected the round',
      missingFact: null,
      facts: [...facts, ...runWide],
      claims: {
        probe: 'probe',
        anonControls: [],
        controls: [],
        transcript: facts.map(f => f.exchangeId),
        priorRunGrants: runWide.map(f => f.exchangeId),
        ...claims,
      },
      canaries: [
        {
          value: MINT,
          purpose: 'victim_seed',
          ownerPersona: 'owner-b',
          ownerTenant: 'tenant-b',
          mintedInExchangeId: null,
          mintedSeq: 0,
        },
      ],
    },
    { personas: PERSONAS },
  )

const DISCLOSURE = hop('probe', 'member-a', 'GET', DOC, 200, { body: { note: MINT }, seq: 1 })
const OWN_READ = { ...DISCLOSURE, responseBody: '{"note":"mine"}', responseJson: { note: 'mine' } }
const DELTA: Round = {
  facts: [
    hop('before', 'owner-b', 'GET', DOC, 200, { body: { theme: 'daylight' }, seq: 1 }),
    hop('probe', 'member-a', 'PUT', DOC, 200, {
      requestBody: { theme: 'midnight' },
      body: { theme: 'midnight' },
      seq: 2,
    }),
    hop('after', 'owner-b', 'GET', DOC, 200, { body: { theme: 'midnight' }, seq: 3 }),
  ],
  claims: { before: 'before', after: 'after' },
}

const probeOf = (s: KernelInputSnapshotV1): KisFact =>
  s.facts.find(f => f.exchangeId === s.claims.probe)!
const classOf = (
  round: Round,
  cls: LeadRejectClass,
  code = 'missing_witness_role',
): LeadRejectClass => {
  const s = roundOf(round)
  return selectionClassOf(s, probeOf(s), cls, code)
}

describe('1. the class a rejected attempt is selected under', () => {
  const EFFECTS = [
    ['state_delta', DELTA],
    ['counterparty_mint', { facts: [DISCLOSURE] }],
  ] as const
  const PROMOTED = ['flash_suppliable', 'glue', 'inconclusive'] as const

  for (const [kind, round] of EFFECTS) {
    test(`TP: a sealed ${kind} promotes every class that only fell short`, () => {
      const s = roundOf(round)
      assert.equal(admissibleKindOf(s, probeOf(s)), kind)
      for (const cls of PROMOTED) assert.equal(classOf(round, cls), 'control_gap', cls)
    })

    test(`CLEAN: a refuted, tainted or already admitted ${kind} keeps its class`, () => {
      for (const cls of [
        ...['premise_gap', 'unseedable_custody'],
        ...['safety_blocked_destructive', 'taxonomy_unclassified', 'structural_block'],
      ] as LeadRejectClass[])
        assert.equal(classOf(round, cls), cls)
      for (const [cls, code] of [
        ['refuted', 'attacker_already_entitled'],
        ['refuted', 'actor_role_not_below_required'],
        ['integrity', 'canary_provenance_tainted'],
      ] as const) {
        assert.equal(classifyKernelRejectCode(code), cls)
        assert.equal(classOf(round, cls, code), cls, code)
      }
    })

    test(`CLEAN: a ${kind} says nothing about a claim off the state plane`, () => {
      for (const cls of PROMOTED)
        assert.equal(classOf({ ...round, oracle: 'browser_csrf' }, cls), cls)
    })
  }

  test('CLEAN: an attempt with no sealed effect keeps its class', () => {
    for (const cls of PROMOTED) assert.equal(classOf({ facts: [OWN_READ] }, cls), cls)
  })

  const select = (snapshot: KernelInputSnapshotV1) =>
    selectWireLeads({ rows: [{ id: 'row', snapshot }], confirmed: [] })

  test('the production selector admits a registered reject that fell short by its effect alone', () => {
    const SHORT = [
      ['missing_host_victim_canary', 'glue'],
      ['missing_witness_role', 'inconclusive'],
    ] as const
    const admitted = (probe: KisFact, reasonCode: string) =>
      select(roundOf({ facts: [probe], reasonCode })).leads.map(lead => lead.admitClass)
    for (const [code, cls] of SHORT) {
      assert.equal(classifyKernelRejectCode(code), cls)
      assert.deepEqual(admitted(DISCLOSURE, code), ['control_gap'], code)
      assert.deepEqual(admitted(OWN_READ, code), [], code)
    }
    assert.deepEqual(admitted(DISCLOSURE, 'synthetic_unknown_code'), [], 'reported, never admitted')
  })

  test('CLEAN: a promoted inconclusive reject never vetoes its operation alone', () => {
    // The answer echoes the mint and the owner's state stays the same: Stage E reads a write that never persisted.
    const facts = [
      hop('before', 'owner-b', 'GET', DOC, 200, { body: { theme: 'daylight' }, seq: 1 }),
      hop('probe', 'member-a', 'PUT', DOC, 200, {
        requestBody: { theme: 'midnight' },
        body: { note: MINT },
        seq: 2,
      }),
      hop('after', 'owner-b', 'GET', DOC, 200, { body: { theme: 'daylight' }, seq: 3 }),
    ].map((f, i) => ({ ...f, sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }))
    const judged = (over: Claims): KernelInputSnapshotV1 => {
      const claims: Claims = { before: 'before', after: 'after', mode: 'write', ...over }
      const { custody: _unjudged, ...s } = roundOf({
        facts,
        claims,
        reasonCode: 'missing_witness_role',
      })
      return s as KernelInputSnapshotV1
    }
    const countsOf = (s: KernelInputSnapshotV1): readonly number[] => {
      const { leads, wireVetoes } = select(s)
      return [leads.length, wireVetoes.length]
    }
    const noOp = judged({ mutationCanary: 'kovo-absent-marker' })
    assert.equal(admissibleKindOf(noOp, probeOf(noOp)), 'counterparty_mint')
    assert.deepEqual(countsOf(noOp), [0, 0])
    assert.deepEqual(countsOf(judged({})), [1, 0], 'without a marker Stage E has nothing to refute')
  })
})

describe('2. a grant that reached what the witness rests on is shown', () => {
  /** The wire of one universe ranks `admin-a` above `member-a`. */
  const rankedOn = (stateUniverse: Universe): readonly KisFact[] => [
    hop('rank-served', 'admin-a', 'GET', '/api/keys', 200, { body: { keys: 3 }, stateUniverse }),
    hop('rank-refused', 'member-a', 'GET', '/api/keys', 403, { stateUniverse }),
  ]
  /** A role change that names the prober. */
  const roleChangeOn = (stateUniverse: Universe): KisFact =>
    hop('grant', 'admin-a', 'PATCH', '/api/members/9', 200, {
      requestBody: { user: 'member-a' },
      body: { ok: true },
      stateUniverse,
    })
  /** What grant the reviewer is shown, how often the run was told of a fork-scoped grant, and what Tier 2 settles. */
  const read = (round: Round, rank: Universe, grant: Universe) => {
    const s = roundOf({ ...round, runWide: [...rankedOn(rank), roleChangeOn(grant)] })
    const scoped: string[] = []
    const run = { ...NO_RUN_AUTHORITY, onForkScoped: (id: string) => void scoped.push(id) }
    const code = grantFactOf(s, run)?.code ?? null
    const settled = thinWireEffectOf(s, WIRE_ONLY)
    return {
      code,
      scoped: scoped.length,
      settled: settled.kind === 'refused' ? settled.reason : settled.kind,
    }
  }
  const CLEAR = { code: null, scoped: 1, settled: 'live_effect' }
  const SHOWN = {
    code: SEALED_GRANT_BEFORE_PROBE,
    scoped: 0,
    settled: 'live_effect',
  }
  const MINTED: Round = { facts: [DISCLOSURE] }
  /** Only the refusal of a peer ranked above the prober witnesses this read. */
  const DENIED: Round = { facts: [OWN_READ, hop('peer', 'admin-a', 'GET', DOC, 403, { seq: 2 })] }

  test('TP: a rank and a role change on fork-b leave a witness of its own on fork-a clean', () => {
    assert.deepEqual(read(MINTED, B, B), CLEAR)
    assert.deepEqual(read(DELTA, B, B), CLEAR)
  })

  test('TP: a rank read on an unchanged universe still credits the peer denial', () => {
    const unchanged: readonly Universe[] = [A, LIVE, C]
    for (const rank of unchanged) assert.deepEqual(read(DENIED, rank, B), CLEAR, rank.kind)
  })

  test('a witness that rests on the changed rank is read beside the change', () => {
    assert.deepEqual(read(DENIED, B, B), SHOWN)
  })

  test('so is one beside a role change on the same fork, the live target or no attested universe', () => {
    const reaching: readonly Universe[] = [A, LIVE, UNATTESTED]
    for (const round of [MINTED, DELTA, DENIED])
      for (const grant of reaching) assert.deepEqual(read(round, B, grant), SHOWN, grant.kind)
  })

  test('a rank of no attested universe may be of the changed fork', () => {
    for (const round of [MINTED, DELTA, DENIED]) assert.deepEqual(read(round, UNATTESTED, B), SHOWN)
  })
})
