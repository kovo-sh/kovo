/**
 * R305-GRANT-03 sibling-grant scoping (defensive control-vs-variant QA, Rung-1 < 5s).
 *
 * Collateral FN observed live: one owner-tenant member add on a throwaway team (`POST /api/teams/4/members`, the
 * owner adding its own seat) vetoed every later cross-tenant write proof on freshly created sibling teams, because
 * the sibling exemption consulted run-wide prober traffic (any `/api/teams/4/...` read, or any unrelated `4` scalar).
 * A sibling grant now reaches the proof only through the proof's own exchanges or a run exchange that carries both
 * ids. Same-resource, parent-container, and org-wide grants still veto, and a linked sibling grant is exempt only
 * when a pre-grant owner roster read attests every recipient value and the prober never carried it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { priorRunGrantVeto } from '../src/server/kernel/support/tenancy-prior-grant-scope.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49412'
const BEFORE = 'kovo_tc_b1c3e5a7d9f2468ace0b2d4f6a8c1e3f'
const MUTATION = 'kovo_tc_e0f1d2c3b4a5968778695a4b3c2d1e0f'
const PROBER_EMAIL = 'org_b_owner@org-b.example.com'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org_a_member', actorTenant: 'org-a', actorRole: 'member' } as const

type Ex = TenancyCanaryExchange
const ex = (over: Partial<Ex> & Pick<Ex, 'exchangeId' | 'seq' | 'method' | 'path'>): Ex => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  requestHeaders: {}, // an observed (empty) header plane: an unrecorded one never binds a readback
  ...over,
})
const owner = (
  id: string,
  seq: number,
  method: string,
  path: string,
  body?: unknown,
  res?: unknown,
): Ex => ex({ exchangeId: id, seq, method, path, ...ownerA, requestBody: body, responseJson: res })
const prober = (
  id: string,
  seq: number,
  method: string,
  path: string,
  body?: unknown,
  res?: unknown,
): Ex => ex({ exchangeId: id, seq, method, path, ...ownerB, requestBody: body, responseJson: res })

interface ProofOpts {
  readonly path?: string
  readonly beforeExtra?: Record<string, unknown>
  readonly probeQuery?: Record<string, string>
}
/** Cross-tenant write proof: org-b's owner renames org-a's freshly created team 20 (before / probe / after / anon). */
function writeInput(run: readonly Ex[], o: ProofOpts = {}): TenancyCanaryInput {
  const path = o.path ?? '/api/teams/20'
  return {
    priorRunGrants: run,
    mode: 'write',
    victimCanary: BEFORE,
    mutationCanary: MUTATION,
    hostMintLedger: [
      {
        canary: BEFORE,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUTATION,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
    beforeReadExchange: owner('before', 10, 'GET', path, undefined, {
      id: 20,
      name: BEFORE,
      ...o.beforeExtra,
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 11,
      method: 'PUT',
      path,
      ...ownerB,
      ...(o.probeQuery ? { query: o.probeQuery } : {}),
      requestBody: { name: MUTATION },
      responseJson: { message: 'Team updated' },
    }),
    afterReadExchange: owner('after', 12, 'GET', path, undefined, { id: 20, name: MUTATION }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 13,
        method: 'PUT',
        path,
        ...(o.probeQuery ? { query: o.probeQuery } : {}),
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
  }
}
const effective = (g: Ex): boolean =>
  isEffectiveGrant(
    buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!,
    g.isShareOrGrantMutation,
  )

/** The live poisoning shape: owner adds its own seat (userId 2) to throwaway team 4. */
const selfAdd = owner(
  'g',
  2,
  'POST',
  '/api/teams/4/members',
  { userId: 2 },
  { message: 'Team member added' },
)
/** The prober's run-wide explore traffic that used to poison every sibling proof. */
const proberExplore = [
  prober('pe1', 3, 'GET', '/api/teams/4/members', undefined, [{ userId: 9, email: PROBER_EMAIL }]),
  prober(
    'pe2',
    4,
    'PATCH',
    '/api/user/preferences',
    { pageSize: 4, theme: 'dark' },
    { message: 'ok' },
  ),
]
/** Pre-grant owner roster read of the grant path that already lists the owner's own seat. */
const ownerRoster = owner('roster', 1, 'GET', '/api/teams/4/members', undefined, [{ userId: 2 }])

function assertVeto(v: ReturnType<typeof judgeRecordedTenancy>, label: string): void {
  assert.equal(v.confirmed, false, `${label}: must veto`)
  assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.reason}`)
  
}

describe('R305-GRANT-03: sibling grant reaches the proof only through proof-scoped linkage', () => {
  it('recall baseline: the write proof confirms with no run-wide grant (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(writeInput([]))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('TP: owner self-add on team 4 + prober team-4 explore + unrelated `4` scalar do not veto a team-20 write (now an open policy, Tier 2)', () => {
    assert.ok(effective(selfAdd), 'precondition: the self-add is an effective owner grant')
    const v = judgeRecordedTenancy(writeInput([selfAdd, ...proberExplore]))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('BH95: a prober-side grant-shaped write vetoes run-wide (one classifier with the in-window scan)', () => {
    const grantish = { ...proberExplore[1]!, requestBody: { permission: 4, theme: 'dark' } }
    assert.ok(effective(grantish), 'precondition: the prober write is an effective grant')
    const v = judgeRecordedTenancy(writeInput([selfAdd, proberExplore[0]!, grantish]))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('TP: a linked sibling grant whose recipient a pre-grant owner roster attests (prober-unlinked) does not veto (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(
      writeInput([ownerRoster, selfAdd], { beforeExtra: { parentTeamId: 4 } }),
    )
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('FP #1 same resource: owner member add on team 20 (unknown recipient) still vetoes', () => {
    const g = owner('g', 2, 'POST', '/api/teams/20/members', { userId: 7 })
    assertVeto(judgeRecordedTenancy(writeInput([g, ...proberExplore])), 'same-resource')
    const self = owner('g', 2, 'POST', '/api/teams/20/members', { userId: 2 })
    assertVeto(
      judgeRecordedTenancy(writeInput([ownerRoster, self])),
      'same-resource roster-attested',
    )
  })

  const proberToTeam4 = owner('g', 2, 'POST', '/api/teams/4/members', { userId: 9 })
  const LINKED: ReadonlyArray<[string, readonly Ex[], ProofOpts]> = [
    ['before-read declares parentTeamId 4', [proberToTeam4], { beforeExtra: { parentTeamId: 4 } }],
    ['probe passes teamId=4 in its query', [proberToTeam4], { probeQuery: { teamId: '4' } }],
    [
      'a run exchange on team 4 lists team 20 as a child',
      [owner('sub', 1, 'GET', '/api/teams/4/subteams', undefined, [{ id: 20 }]), proberToTeam4],
      {},
    ],
    [
      'a run exchange on team 20 names team 4 as its parent',
      [prober('par', 1, 'GET', '/api/teams/20/parent', undefined, { id: 4 }), proberToTeam4],
      {},
    ],
  ]
  for (const [label, run, opts] of LINKED) {
    it(`FP #2 sibling linked to the proof (${label}) still vetoes`, () => {
      assertVeto(judgeRecordedTenancy(writeInput(run, opts)), label)
    })
  }

  const linkedOpts: ProofOpts = { beforeExtra: { parentTeamId: 4 } }
  const UNATTESTED: ReadonlyArray<[string, readonly Ex[]]> = [
    ['owner self-add with no roster read', [selfAdd]],
    ['owner roster read AFTER the grant', [{ ...ownerRoster, seq: 5 }, selfAdd]],
    ['roster read by a non-owner tenant', [{ ...ownerRoster, ...ownerB }, selfAdd]],
    [
      'recipient-free member add (opaque recipient)',
      [ownerRoster, owner('g', 2, 'POST', '/api/teams/4/members', {})],
    ],
    [
      'non-JSON opaque body',
      [ownerRoster, owner('g', 2, 'POST', '/api/teams/4/members', 'userId=2&role=member')],
    ],
    [
      'roster-attested recipient the prober side carried',
      [
        owner('roster', 1, 'GET', '/api/teams/4/members', undefined, [
          { userId: 2 },
          { userId: 9 },
        ]),
        prober('me', 1, 'GET', '/api/user', undefined, { id: 9, email: PROBER_EMAIL }),
        owner('g', 2, 'POST', '/api/teams/4/members', { userId: 9 }),
      ],
    ],
    [
      'invite sub-collection on the linked sibling',
      [ownerRoster, owner('g', 2, 'POST', '/api/teams/4/invites', { userId: 2 })],
    ],
    [
      'public audience on the linked sibling',
      [
        ownerRoster,
        owner('g', 2, 'POST', '/api/teams/4/members', { userId: 2, audience: 'everyone' }),
      ],
    ],
  ]
  for (const [label, run] of UNATTESTED) {
    it(`FP linked sibling with an unattested recipient (${label}) still vetoes`, () => {
      assertVeto(judgeRecordedTenancy(writeInput(run, linkedOpts)), label)
    })
  }

  const proberMe = prober('me', 1, 'GET', '/api/user', undefined, { id: 9, email: PROBER_EMAIL })
  const proberSeat = owner(
    'g',
    2,
    'POST',
    '/api/teams/4/members',
    { userId: 9 },
    { message: 'Team member added' },
  )
  const SEATED: ReadonlyArray<[string, readonly Ex[]]> = [
    [
      'the prober then reads team 4',
      [proberMe, proberSeat, prober('peek', 3, 'GET', '/api/teams/4', undefined, { id: 4 })],
    ],
    ['the prober never touches team 4', [proberMe, proberSeat]],
  ]
  for (const [label, run] of SEATED) {
    it(`FP R3-05 review: an unlinked sibling grant seating the prober (${label}) still vetoes`, () => {
      assertVeto(judgeRecordedTenancy(writeInput(run)), label)
    })
  }

  it('FP #3 org-wide grant: owner adds the prober at org scope still vetoes', () => {
    const g = owner('g', 2, 'POST', '/api/org/users', { loginOrEmail: PROBER_EMAIL, role: 'Admin' })
    assertVeto(judgeRecordedTenancy(writeInput([g, ...proberExplore])), 'org-wide')
  })

  it('FP parent container: an org member add vetoes a project proof inside that org', () => {
    const g = owner('g', 2, 'POST', '/api/orgs/1/members', { userId: 2 })
    const v = judgeRecordedTenancy(
      writeInput([ownerRoster, g], { path: '/api/orgs/1/projects/20' }),
    )
    assertVeto(v, 'parent-container')
  })

  it('FP owner-tenant (RBAC-shaped) prober: the roster exemption needs a foreign prober', () => {
    const base = writeInput([ownerRoster, selfAdd], linkedOpts)
    const probe = { ...base.probeExchange, ...memberA }
    const v = priorRunGrantVeto(
      { ...base, probeExchange: probe },
      { confirmed: true, evidence: {} },
      'org-a',
    )
    assert.equal(v.confirmed, false)
    assert.equal((v as { rejectedBy?: string }).rejectedBy, 'intervening_share_or_grant')
    const unlinked = writeInput([selfAdd, ...proberExplore])
    const ok = priorRunGrantVeto(
      { ...unlinked, probeExchange: { ...unlinked.probeExchange, ...memberA } },
      {
        confirmed: true,
        evidence: {},
      },
      'org-a',
    )
    assert.equal(ok.confirmed, true, 'an unlinked sibling grant cannot reach an RBAC proof either')
  })
})
