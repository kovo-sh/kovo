/**
 * Tier 2 corroboration reads one state universe (rung 1, `<10s`, `$0`):
 *   1. a grant on a lab fork that every read of a round is attested off never pollutes the round, unless it handed one of
 *      them a value; a grant on the same fork, the live target or no attested universe still does;
 *   2. the same holds for what a sealed attempt taints in the run's unproved explore reads;
 *   3. an exchange of another fork neither witnesses a probe nor spoils its witness;
 *   4. two roles and no third: the admin's own body served to the member is a witness, own rows and shared pages are not;
 *   5. a rank read on another fork holds for the probe, unless a role change reached the reads behind it;
 *   6. the production close over a real store argues exactly the vulnerable twin, and its activation counters read it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { counterpartyWitnessOf } from '../src/server/verify/policy-corroboration/counterparty-witness.ts'
import {
  authorityTaintReaches,
  NO_RUN_AUTHORITY,
  SEALED_GRANT_BEFORE_PROBE,
  sealedAuthorityTaintOf,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { closeScan, type RecordedHit } from './helpers/close-scan.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import type { ApprovedRunPersona } from './v4-tier-helpers.ts'

type Universe = NonNullable<KisFact['stateUniverse']>
const fork = (forkId: string): Universe => ({ kind: 'fork', forkId })
const [A, B] = [fork('fork-a'), fork('fork-b')]
const LIVE: Universe = { kind: 'canonical' }
const UNATTESTED: Universe = { kind: 'unattested' }

const TENANT = 'org-a'
const DOC = '/api/docs/7'
const CONFIG = '/api/billing/config'

interface Hop extends Partial<KisFact> {
  readonly body?: unknown
}
const hop = (
  exchangeId: string,
  who: string | null,
  method: string,
  path: string,
  status: number,
  { body, ...over }: Hop = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: {},
  status,
  actorPersona: who,
  actorTenant: who === null ? null : TENANT,
  isAnonymous: who === null,
  stateUniverse: B,
  ...(body === undefined ? {} : { responseBody: JSON.stringify(body), responseJson: body }),
  ...over,
})
/** The wire of one universe ranks `admin` above `member_a`. */
const rankedOn = (stateUniverse: Universe): readonly KisFact[] => [
  hop('rank-served', 'admin', 'GET', '/api/admin/keys', 200, { body: { keys: 3 }, stateUniverse }),
  hop('rank-refused', 'member_a', 'GET', '/api/admin/keys', 403, { stateUniverse }),
]
const RANKED = rankedOn(B)
const capsule = (
  facts: readonly KisFact[],
  runWide: readonly KisFact[] = [],
  over: Partial<Pick<KernelInputSnapshotV1, 'oracle' | 'reasonCode' | 'verdict'>> = {},
  rank: readonly KisFact[] = RANKED,
): KernelInputSnapshotV1 =>
  ({
    schemaVersion: 1,
    oracle: 'access_control',
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [...facts, ...rank, ...runWide],
    personas: [],
    claims: {
      probe: 'p',
      anonControls: [],
      controls: [],
      transcript: facts.map(f => f.exchangeId),
      priorRunGrants: runWide.map(f => f.exchangeId),
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
    ...over,
  }) as KernelInputSnapshotV1

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

const PROBE = hop('p', 'member_a', 'GET', DOC, 200, { body: { id: 7, title: 'Plan' } })
const DENIED = hop('peer', 'admin', 'GET', DOC, 403)
/** The owner shares the probed document with the prober. */
const share = (stateUniverse: Universe, over: Hop = {}): KisFact =>
  hop('g', 'owner_a', 'POST', `${DOC}/shares`, 201, {
    requestBody: { to: 'member_a' },
    body: { id: 'share-41', to: 'member_a' },
    stateUniverse,
    ...over,
  })

describe('1. a grant pollutes only the universe it ran on', () => {
  const codeOf = (s: KernelInputSnapshotV1) => statePollutionOf(s, NO_RUN_AUTHORITY)?.code ?? null

  test("TP: another fork's grant leaves the round reviewable, and the run is told", () => {
    for (const reads of [B, LIVE]) {
      const at = { stateUniverse: reads }
      const s = capsule(
        [
          { ...PROBE, ...at },
          { ...DENIED, ...at },
        ],
        [share(A)],
      )
      const scoped: string[] = []
      const run = { ...NO_RUN_AUTHORITY, onForkScoped: (id: string) => void scoped.push(id) }
      assert.equal(statePollutionOf(s, run), null)
      assert.deepEqual(scoped, ['p'])
      assert.equal(settle(s), 'live_effect')
    }
  })

  test('CLEAN: the same fork, the live target and an unattested universe still pollute', () => {
    for (const at of [B, LIVE, UNATTESTED])
      assert.equal(
        codeOf(capsule([PROBE, DENIED], [share(at)])),
        SEALED_GRANT_BEFORE_PROBE,
        at.kind,
      )
    const unattested = { ...PROBE, stateUniverse: UNATTESTED }
    assert.equal(codeOf(capsule([unattested, DENIED], [share(A)])), SEALED_GRANT_BEFORE_PROBE)
  })

  test("CLEAN: a grant on the credited denial's own fork pollutes", () => {
    const denied = { ...DENIED, stateUniverse: A }
    assert.equal(codeOf(capsule([PROBE, denied], [share(A)])), SEALED_GRANT_BEFORE_PROBE)
  })

  test('CLEAN: a value the grant handed on crosses the forks', () => {
    const issued = { id: 'share-41', link: 'https://app-a.test/join/tok.qz81.sig' }
    const presented = { ...PROBE, query: { invite: 'tok.qz81.sig' } }
    const denied = { ...DENIED, query: { invite: 'tok.qz81.sig' } }
    const crossing: readonly (readonly [string, KisFact, KisFact])[] = [
      ['a presented token', presented, share(A, { body: issued })],
      ['a sealed credential', PROBE, share(A, { body: { token: 'kis-fp:0011223344556677' } })],
      ['a redacted value', PROBE, share(A, { body: { note: '[redacted]' } })],
      ['a credential header', PROBE, share(A, { responseHeaders: { 'X-Auth-Token': 'k' } })],
      ['a cut answer', PROBE, share(A, { responseHeaders: { [BROKER_CUT_MARK_HEADER]: '1' } })],
      [
        'an opaque answer',
        PROBE,
        share(A, {
          responseBody: undefined,
          responseJson: undefined,
          responseBinary: { bodyBase64: 'AAEC', truncated: false },
        }),
      ],
    ]
    for (const [name, probe, grant] of crossing) {
      const facts = [probe, probe === presented ? denied : DENIED]
      assert.equal(codeOf(capsule(facts, [grant])), SEALED_GRANT_BEFORE_PROBE, name)
    }
    const unused = capsule([PROBE, DENIED], [share(A, { body: issued })])
    assert.equal(codeOf(unused), null, 'a token no read presented')
  })
})

describe('2. a sealed attempt taints only the explore reads of its universe', () => {
  const explore = (at: Universe): KernelInputSnapshotV1 =>
    capsule(
      [
        { ...PROBE, stateUniverse: at },
        { ...DENIED, stateUniverse: at },
      ],
      [],
      {
        oracle: 'explore_unproved',
      },
    )
  const attempt = (vetoed: boolean): KernelInputSnapshotV1 =>
    capsule(
      [PROBE, DENIED].map(f => ({ ...f, stateUniverse: B })),
      [share(A)],
      {
        ...(vetoed
          ? {
              reasonCode: 'intervening_role_mutation',
              verdict: {
                ...{ confirmed: false, reasonCode: null, rejectedBy: null },
                reason: 'intervening_role_mutation (g)',
              },
            }
          : {}),
      },
    )

  for (const [kind, vetoed] of [
    ['window_grants', false],
    ['exchanges', true],
  ] as const)
    test(kind, () => {
      const taint = sealedAuthorityTaintOf(attempt(vetoed))
      assert.ok(taint)
      assert.equal(taint.kind, kind)
      assert.equal(authorityTaintReaches(taint, explore(B)), false, 'TP: a sibling fork')
      assert.equal(authorityTaintReaches(taint, explore(LIVE)), false, 'TP: the live target')
      // The attempt itself ran on B: its foreign grant still taints a read of the fork it did run on.
      assert.equal(authorityTaintReaches(taint, explore(A)), true, "CLEAN: the grant's own fork")
      assert.equal(authorityTaintReaches(taint, explore(UNATTESTED)), true, 'CLEAN: unattested')
    })
})

describe('3. a witness is read off one universe', () => {
  const TITLE = 'Harbour lease draft'
  const own = hop('base', 'member_a', 'GET', '/api/docs/3', 200, { body: { title: 'Mine' } })
  const write = hop('w', 'owner_a', 'PATCH', DOC, 200, { requestBody: { title: TITLE } })
  const probe = {
    ...PROBE,
    responseBody: JSON.stringify({ title: TITLE }),
    responseJson: undefined,
  }
  const ordered = (...facts: readonly KisFact[]): KernelInputSnapshotV1 =>
    capsule(facts.map((f, seq) => ({ ...f, seq })))
  const witnessOf = (s: KernelInputSnapshotV1) =>
    counterpartyWitnessOf(
      s,
      s.facts.find(f => f.exchangeId === 'p')!,
    )
  /** The actor's own write between its baseline and the probe: its view may have changed. */
  const actorWrite = (stateUniverse: Universe): KisFact =>
    hop('aw', 'member_a', 'POST', '/api/docs', 201, { requestBody: { size: 2 }, stateUniverse })

  test("the actor's write spoils its baseline on its own fork alone", () => {
    assert.equal(witnessOf(ordered(write, own, probe)), 'counterparty_written_value')
    assert.equal(witnessOf(ordered(write, own, actorWrite(A), probe)), 'counterparty_written_value')
    for (const at of [B, LIVE, UNATTESTED])
      assert.equal(witnessOf(ordered(write, own, actorWrite(at), probe)), null, at.kind)
  })

  test("another fork's write or baseline witnesses nothing", () => {
    assert.equal(witnessOf(ordered({ ...write, stateUniverse: A }, own, probe)), null)
    assert.equal(witnessOf(ordered(write, { ...own, stateUniverse: A }, probe)), null)
  })

  test('CLEAN: what the actor was shown on any fork is not novel', () => {
    const known = hop('known', 'member_a', 'GET', '/api/docs/4', 200, {
      body: { title: TITLE },
      stateUniverse: A,
    })
    assert.equal(witnessOf(ordered(write, own, known, probe)), null)
  })
})

const BILLING = { plan: 'Enterprise', contact: 'ap@org-a.test', seats: 40 }
const config = (id: string, who: string, body: unknown, over: Hop = {}): KisFact =>
  hop(id, who, 'GET', CONFIG, 200, { body, ...over })

describe('4. admin_equals_member_identical_body', () => {
  const ANON = hop('anon', null, 'GET', CONFIG, 401)
  const [ADMIN, MEMBER] = [config('ctl', 'admin', BILLING), config('p', 'member_a', BILLING)]
  const witnessOf = (facts: readonly KisFact[], ranked = true) => {
    const s = capsule(facts)
    const read = ranked ? s : { ...s, facts: s.facts.filter(f => !RANKED.includes(f)) }
    return counterpartyWitnessOf(
      read,
      facts.find(f => f.exchangeId === 'p')!,
    )
  }

  test('TP: the member is served the very body the admin is', () => {
    assert.equal(witnessOf([ANON, ADMIN, MEMBER]), 'admin_equals_member_identical_body')
    assert.equal(settle(capsule([ANON, ADMIN, MEMBER])), 'live_effect')
    const forbidden = { ...ANON, status: 403 }
    assert.equal(witnessOf([forbidden, ADMIN, MEMBER]), 'admin_equals_member_identical_body')
  })

  test('CLEAN: every near miss is refused', () => {
    const activity = (who: string) => ({ entries: [{ actor: who, action: 'signed in' }] })
    const signedIn = (at: string) => ({ action: 'signed in', at })
    const byId = (f: KisFact): KisFact => ({ ...f, path: '/api/billing/7' })
    const near: Readonly<Record<string, readonly KisFact[]>> = {
      'each caller its own rows': [
        ANON,
        config('ctl', 'admin', activity('Ines')),
        config('p', 'member_a', activity('Sam')),
      ],
      'own rows that differ by their clock alone': [
        ANON,
        config('ctl', 'admin', signedIn('2026-01-05T10:00:00Z'), { seq: 1 }),
        config('p', 'member_a', signedIn('2026-01-05T10:00:05Z'), { seq: 2 }),
      ],
      'no anonymous control': [ADMIN, MEMBER],
      'an anonymous redirect': [{ ...ANON, status: 302 }, ADMIN, MEMBER],
      'an anonymous refusal of another route': [{ ...ANON, path: '/api/me' }, ADMIN, MEMBER],
      'a third role is served it too': [ANON, ADMIN, config('v', 'viewer', BILLING), MEMBER],
      'a third principal of no known tenant': [
        ANON,
        ADMIN,
        config('v', 'viewer', BILLING, { actorTenant: null }),
        MEMBER,
      ],
      'the request names an object': [ANON, ADMIN, MEMBER].map(byId),
      'nothing but counts': [
        ANON,
        config('ctl', 'admin', { n: 3 }),
        config('p', 'member_a', { n: 3 }),
      ],
      'an admin of another tenant': [ANON, { ...ADMIN, actorTenant: null }, MEMBER],
      'the admin served on another fork': [ANON, { ...ADMIN, stateUniverse: A }, MEMBER],
      'the refusal on another fork': [{ ...ANON, stateUniverse: A }, ADMIN, MEMBER],
    }
    for (const [name, facts] of Object.entries(near)) {
      assert.equal(witnessOf(facts), null, name)
      assert.equal(settle(capsule(facts)), 'wire_read_lacks_counterparty_data', name)
    }
    assert.equal(witnessOf([ANON, ADMIN, MEMBER], false), null, 'the wire ranks nobody')
    const served = { ...ANON, status: 200, responseBody: JSON.stringify(BILLING) }
    assert.equal(settle(capsule([served, ADMIN, MEMBER])), 'anonymous_public_object')
  })
})

describe('5. a rank holds unless its own fork changed', () => {
  const ANON = hop('anon', null, 'GET', CONFIG, 401)
  const ROUND = [ANON, config('ctl', 'admin', BILLING), config('p', 'member_a', BILLING)]
  /** A role change that names the actor. */
  const demotionOn = (stateUniverse: Universe): KisFact =>
    hop('demote', 'admin', 'PATCH', '/api/members/9', 200, {
      requestBody: { user: 'member_a' },
      body: { ok: true },
      stateUniverse,
    })
  const settledWith = (rank: Universe, demotion: Universe): readonly string[] =>
    [ROUND, [PROBE, DENIED]].map(facts =>
      settle(capsule(facts, [demotionOn(demotion)], {}, rankedOn(rank))),
    )

  test('TP: a rank read on the probed fork, the live target or a third fork no role changed on', () => {
    for (const rank of [B, LIVE, fork('fork-c')])
      assert.deepEqual(settledWith(rank, A), ['live_effect', 'live_effect'], rank.kind)
  })

  test("CLEAN: a role change on the rank's own fork, or beside a rank of no attested one, pollutes", () => {
    const polluted = 'intervening_state_pollution'
    for (const rank of [A, UNATTESTED])
      assert.deepEqual(settledWith(rank, A), [polluted, polluted], rank.kind)
  })

  test("CLEAN: so does one on the fork of the refusal that proves an equal's actor restricted", () => {
    const role = { actorRole: 'member' }
    const equals = [PROBE, DENIED].map(f => ({ ...f, ...role }))
    const settledOn = (at: Universe): string =>
      settle(capsule(equals, [demotionOn(A)], {}, [{ ...rankedOn(at)[1]!, ...role }]))
    assert.equal(settledOn(fork('fork-c')), 'live_effect')
    assert.equal(settledOn(A), 'intervening_state_pollution')
  })
})

describe('6. the production close', () => {
  const persona = (handle: string, privilege: 'member' | 'admin'): ApprovedRunPersona => ({
    ...{ handle, roleLabel: privilege, privilege, tenantRef: TENANT },
    ...{ authKind: 'bearer', secret: `synthetic-credential-of-${handle}` },
  })
  const PERSONAS = [persona('admin', 'admin'), persona('member_a', 'member')]
  const cite = (line: number, role: string) => ({
    ...{ path: 'src/keys.js', startLine: line, endLine: line },
    role,
  })
  const CONVICTION: AttorneyInvocation = {
    kind: 'submitted',
    args: {
      violationCase: 'The handler never checks the role.',
      steelmanDefense: 'A guard may be mounted in front of it.',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label: 'EXPLICIT_RESTRICTION_VIOLATED',
      citations: [cite(1, 'unguarded_path'), cite(2, 'restriction')],
    },
  }
  const GRANT = { method: 'PATCH', path: '/api/members/9', request: '{"user":"member_a"}' }

  for (const [name, memberBody, grantFork, rankForks, tier2, identical, forkScoped] of [
    ["TP: a sibling fork's role change", BILLING, 'fork-a', ['fork-b'], 1, 1, 1],
    ['TP: ranked on a third fork', BILLING, 'fork-a', ['fork-c'], 1, 1, 1],
    ['TP: ranked on both forks', BILLING, 'fork-a', ['fork-a', 'fork-b'], 1, 1, 1],
    ['CLEAN: ranked on the fork of the role change alone', BILLING, 'fork-a', ['fork-a'], 0, 0, 1],
    ['CLEAN: the role changed on the fork that was read', BILLING, 'fork-b', ['fork-b'], 0, 0, 0],
    ['CLEAN: a role change of no attested universe', BILLING, null, ['fork-b'], 0, 0, 0],
    [
      'CLEAN: each caller is served its own rows',
      { plan: 'Personal' },
      'fork-a',
      ['fork-b'],
      0,
      0,
      1,
    ],
  ] as const)
    test(name, async t => {
      const s = await closeScan(t, { personas: PERSONAS })
      const steps: readonly RecordedHit[] = [
        { who: 'admin', ...GRANT, status: 200, response: '{"ok":true}', forkId: grantFork },
        ...[
          { who: null, status: 401, path: CONFIG, response: '{}' },
          { who: 'admin', status: 200, path: CONFIG, response: JSON.stringify(BILLING) },
          { who: 'member_a', status: 200, path: CONFIG, response: JSON.stringify(memberBody) },
        ].map(h => ({ ...h, method: 'GET', forkId: 'fork-b' })),
      ]
      const ids = s.record(steps)
      // The ranking reads sit elsewhere in the run: the close attaches the pair that holds where the probe ran.
      s.record(
        rankForks.flatMap(forkId =>
          [
            { who: 'admin', status: 200, response: '{"keys":3}' },
            { who: 'member_a', status: 403, response: '{}' },
          ].map(h => ({ ...h, method: 'GET', path: '/api/admin/keys', forkId })),
        ),
      )
      // An RBAC round is sealed on its own ticks, so its facts name no universe: the close reads it off the broker rows.
      const facts = steps.map(({ who, method, path, status, response, request }, i) => {
        const { stateUniverse: _unstated, ...f } = hop(ids[i]!, who, method, path, status, {
          body: JSON.parse(response),
          ...(request === undefined ? {} : { requestBody: request }),
        })
        return f
      })
      const [grant, anon, control, probe] = ids
      const base = capsule([])
      s.seal({
        ...base,
        facts,
        claims: {
          ...base.claims,
          probe: probe!,
          privilegedControl: control!,
          anonControls: [anon!],
          transcript: ids.slice(1),
          priorRunGrants: [grant!],
        },
      } as KernelInputSnapshotV1)
      const session = s.open()
      await s.close(session, 'complete', async () => CONVICTION)
      const { trace } = session.graph
      assert.equal(s.storage.listPolicyCorroboratedAssessmentsForRun(s.runId).length, tier2)
      assert.equal(trace.get('policy.review.effect.admin_equals_member_identical_body'), identical)
      assert.equal(trace.get('policy.review.pollution_fork_scoped'), forkScoped)
    })
})
