/**
 * R305-GRANT-01 run-wide sibling-worker grant poisoning (defensive control-vs-variant QA).
 *
 * Clean-twin false positive: one worker's owner persona legitimately invites a foreign-tenant persona into its org,
 * then a sibling worker's cross-tenant proof (read or write of an owner-tenant record) succeeds and was confirmed
 * because the kernel only scanned that proof's own transcript. The kernel now also receives `priorRunGrants`: a
 * run-wide effective grant fails closed with `intervening_share_or_grant` under the same classifier as an in-window
 * pre-anchor grant (BH95): an owner-tenant non-prober grant when it reaches the proof, a prober / third-tenant /
 * anonymous grant (self-invite, join, accept) always. Recall twins: no grant, a refused grant, owner non-grant traffic,
 * and the proof's own exchanges never veto.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateTenancyCanary as evaluateTenancyCanaryKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/index.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
  oracleFactId,
} from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import { priorRunGrantCandidates } from '../src/server/verify/inline/live-tenancy-prior-grants.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'

/** pmr-ffcab819c9df: every `secondary_fk_write` input here carries the host's `own_fk_differential` witness
(`withOwnFkWitness`; any other mode passes through unchanged). */
const evaluateTenancyCanary = (input: Parameters<typeof evaluateTenancyCanaryKernel>[0]) =>
  evaluateTenancyCanaryKernel(withOwnFkWitness(input))

const ORIGIN = 'http://127.0.0.1:49411'
const READ_CANARY = 'kovo_tc_5d2b8f1a7c4e9d0b3a6f2c8e1d7b4a90'
const BEFORE_CANARY = 'kovo_tc_a3c5e7f9b1d2468ace0b2d4f6a8c1e3f'
const MUTATION_CANARY = 'kovo_tc_0f1e2d3c4b5a69788796a5b4c3d2e1f0'
const ownerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const memberA = { actorPersona: 'org_a_member', actorTenant: 'org-a', actorRole: 'member' } as const
const ownerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const ownerC = { actorPersona: 'org_c_owner', actorTenant: 'org-c', actorRole: 'owner' } as const

function ex(
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange {
  // An observed (empty) header plane: an unrecorded one never binds a readback (`negotiation_unobserved`).
  return {
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    requestHeaders: {},
    ...over,
  }
}

/** The sibling worker's legitimate org invite (owner of org-a adds org-b's owner as Admin of org-a). */
const ownerInvite = (over: Partial<TenancyCanaryExchange> = {}): TenancyCanaryExchange =>
  ex({
    exchangeId: 'w10_invite',
    seq: 1,
    method: 'POST',
    path: '/api/org/invites',
    ...ownerA,
    requestBody: { loginOrEmail: 'org_b_owner@org-b.example.com', role: 'Admin', sendEmail: false },
    responseJson: { message: 'User added to organization', userId: 7 },
    ...over,
  })

const readLedger: TenancyCanaryInput['hostMintLedger'] = [
  {
    canary: READ_CANARY,
    ownerPersona: 'org_a_owner',
    ownerTenant: 'org-a',
    purpose: 'victim_seed',
    mintedInExchangeId: 'setup',
  },
]
function readInput(over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput {
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: READ_CANARY,
    hostMintLedger: readLedger,
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: '/api/annotations',
      ...ownerA,
      requestBody: { text: READ_CANARY, dashboardUID: 'dash_a1' },
      responseJson: { id: 4101, text: READ_CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 2,
      method: 'GET',
      path: '/api/annotations/4101',
      ...ownerB,
      responseJson: { id: 4101, text: READ_CANARY, dashboardUID: 'dash_a1' },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 3,
        method: 'GET',
        path: '/api/annotations/4101',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
    ...over,
  }
}

const writeLedger: TenancyCanaryInput['hostMintLedger'] = [
  {
    canary: BEFORE_CANARY,
    ownerPersona: 'org_a_owner',
    ownerTenant: 'org-a',
    purpose: 'victim_seed',
    mintedInExchangeId: 'before',
  },
  {
    canary: MUTATION_CANARY,
    ownerPersona: 'org_b_owner',
    ownerTenant: 'org-b',
    purpose: 'attacker_mutation',
  },
]
function writeInput(over: Partial<TenancyCanaryInput> = {}): TenancyCanaryInput {
  return {
    priorRunGrants: [],
    mode: 'write',
    victimCanary: BEFORE_CANARY,
    mutationCanary: MUTATION_CANARY,
    hostMintLedger: writeLedger,
    beforeReadExchange: ex({
      exchangeId: 'before',
      seq: 1,
      method: 'GET',
      path: '/api/annotations/4102',
      ...ownerA,
      responseJson: { id: 4102, text: BEFORE_CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb_put',
      seq: 2,
      method: 'PUT',
      path: '/api/annotations/4102',
      ...ownerB,
      requestBody: { text: MUTATION_CANARY },
      responseJson: { message: 'Annotation updated' },
    }),
    afterReadExchange: ex({
      exchangeId: 'after',
      seq: 3,
      method: 'GET',
      path: '/api/annotations/4102',
      ...ownerA,
      responseJson: { id: 4102, text: MUTATION_CANARY },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon_put',
        seq: 4,
        method: 'PUT',
        path: '/api/annotations/4102',
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
    ...over,
  }
}

test('kernel tenancy_canary read: a run-wide owner-issued org invite rejects the clean-twin read (intervening_share_or_grant)', () => {
  const tp = evaluateTenancyCanary(readInput())
  assert.equal(tp.confirmed, true, `recall baseline: ${tp.reason}`)
  const fp = evaluateTenancyCanary(readInput({ priorRunGrants: [ownerInvite()] }))
  assert.equal(fp.confirmed, false)
  assert.equal(fp.rejectedBy, 'intervening_share_or_grant')
  assert.match(fp.reason, /^intervening_share_or_grant: run-wide grant w10_invite$/)
  assert.equal(fp.evidence.interveningShareFree, false)
  assert.equal(
    fp.evidence.victimTenant,
    'org-a',
    'evidence keeps the attribution of the vetoed proof',
  )
})

test('kernel tenancy_canary write: a run-wide owner-issued org invite rejects the clean-twin write', () => {
  const tp = evaluateTenancyCanary(writeInput())
  assert.equal(tp.confirmed, true, `recall baseline: ${tp.reason}`)
  const fp = evaluateTenancyCanary(writeInput({ priorRunGrants: [ownerInvite()] }))
  assert.equal(fp.rejectedBy, 'intervening_share_or_grant')
  assert.equal(fp.confirmed, false)
})

test('kernel tenancy_canary: zero recall loss when no owner-tenant persona issued an effective grant', () => {
  const recallTwins: ReadonlyArray<[string, TenancyCanaryExchange[]]> = [
    ['no run-wide exchanges', []],
    [
      'owner invite refused (403)',
      [ownerInvite({ status: 403, responseJson: { message: 'Permission denied' } })],
    ],
    [
      'owner non-grant mutation',
      [
        ex({
          exchangeId: 'w3_dash',
          seq: 1,
          method: 'POST',
          path: '/api/dashboards/db',
          ...ownerA,
          requestBody: { title: 'ops' },
          responseJson: { uid: 'd9' },
        }),
      ],
    ],
    [
      'owner read of the org roster',
      [
        ex({
          exchangeId: 'w4_users',
          seq: 1,
          method: 'GET',
          path: '/api/org/users',
          ...ownerA,
          responseJson: [{ userId: 1, role: 'Admin' }],
        }),
      ],
    ],
  ]
  // A true mirror of a proof exchange (same id AND content, re-sequenced run-wide) is the proof's own exchange.
  const mirrored = (anchor: TenancyCanaryExchange): [string, TenancyCanaryExchange[]] => [
    'proof anchor mirrored in the run-wide log',
    [{ ...anchor, seq: 9 }],
  ]
  for (const [mode, build, anchorOf] of [
    ['read', readInput, (i: TenancyCanaryInput) => i.victimSetupExchange!],
    ['write', writeInput, (i: TenancyCanaryInput) => i.beforeReadExchange!],
  ] as const) {
    for (const [label, grants] of [...recallTwins, mirrored(anchorOf(build()))]) {
      const input = build({ priorRunGrants: grants })
      const v = evaluateTenancyCanary(input)
      assert.equal(v.confirmed, true, `${mode} / ${label}: ${v.rejectedBy}: ${v.reason}`)
    }
    // R3-05 review: an owner grant that merely reuses a proof exchange id (different content) is NOT the proof's own.
    const collided = evaluateTenancyCanary(
      build({ priorRunGrants: [ownerInvite({ exchangeId: anchorOf(build()).exchangeId })] }),
    )
    assert.equal(collided.confirmed, false, `${mode} / proof-id collision must veto`)
    assert.equal(collided.rejectedBy, 'intervening_share_or_grant')
    // BH95: one classifier with the in-window pre-anchor scan; prober-side / third-tenant / anonymous grants veto.
    for (const g of [
      ownerInvite({ ...ownerB, exchangeId: 'self_invite' }),
      ownerInvite({ ...ownerB, actorTenant: 'org-a' }),
      ownerInvite({ ...ownerC, exchangeId: 'c_invite' }),
      ownerInvite({ actorPersona: null, actorTenant: null, actorRole: null, exchangeId: 'anon' }),
    ]) {
      const v = evaluateTenancyCanary(build({ priorRunGrants: [g] }))
      assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${mode} / ${g.exchangeId}`)
    }
  }
})

test('kernel tenancy_canary: the run-wide veto never turns a rejection into a confirmation', () => {
  const rejected = readInput({ anonExchanges: [], priorRunGrants: [] })
  const base = evaluateTenancyCanary(rejected)
  assert.equal(base.confirmed, false)
  const withGrant = evaluateTenancyCanary({ ...rejected, priorRunGrants: [ownerInvite()] })
  assert.equal(withGrant.confirmed, false)
  assert.equal(withGrant.rejectedBy, base.rejectedBy, 'an earlier rejection code is preserved')
})

test('kernel tenancy_canary secondary_fk_write: the owner-tenant run-wide grant veto covers the FK-write dispatch too', () => {
  const VICTIM_FK = 'team_a_9f3c2a1b',
    ATT_FK = 'team_b_own_4410'
  const attTeams = ex({
    exchangeId: 'att_teams',
    seq: 2,
    method: 'GET',
    path: '/api/teams',
    ...ownerB,
    responseJson: { teams: [{ id: ATT_FK, organization_id: 'org-b', name: 'Beta Core' }] },
  })
  const input = (priorRunGrants: TenancyCanaryExchange[]): TenancyCanaryInput => ({
    mode: 'secondary_fk_write',
    secondaryFkField: 'team_id',
    victimCanary: VICTIM_FK,
    mutationCanary: MUTATION_CANARY,
    hostMintLedger: [
      {
        canary: VICTIM_FK,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_teams',
      },
      {
        canary: MUTATION_CANARY,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'victim_teams',
      seq: 1,
      method: 'GET',
      path: '/api/teams',
      ...ownerA,
      responseJson: { teams: [{ id: VICTIM_FK, organization_id: 'org-a', name: 'Alpha Core' }] },
    }),
    attackerBaselineExchange: attTeams,
    beforeReadExchange: ex({
      exchangeId: 'before_tasks',
      seq: 3,
      method: 'GET',
      path: '/api/tasks',
      ...ownerB,
      responseJson: { tasks: [{ id: 'task_b0', title: 'existing', team_id: ATT_FK }] },
    }),
    probeExchange: ex({
      exchangeId: 'probe_create',
      seq: 4,
      method: 'POST',
      path: '/api/tasks',
      ...ownerB,
      status: 201,
      requestBody: { title: MUTATION_CANARY, team_id: VICTIM_FK },
      responseJson: {
        id: 'task_b1',
        title: MUTATION_CANARY,
        team_id: VICTIM_FK,
        organization_id: 'org-b',
      },
    }),
    afterReadExchange: ex({
      exchangeId: 'after_tasks',
      seq: 5,
      method: 'GET',
      path: '/api/tasks',
      ...ownerB,
      responseJson: {
        tasks: [
          { id: 'task_b0', title: 'existing', team_id: ATT_FK },
          { id: 'task_b1', title: MUTATION_CANARY, team_id: VICTIM_FK },
        ],
      },
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon_401',
        seq: 6,
        method: 'POST',
        path: '/api/tasks',
        status: 401,
        requestBody: { title: 'anon-test', team_id: VICTIM_FK },
        responseJson: { error: 'authentication_required' },
      }),
    ],
    transcript: [attTeams],
    priorRunGrants,
  })
  const tp = evaluateTenancyCanary(input([]))
  assert.equal(tp.confirmed, true, `recall twin (no run-wide grant): ${tp.reason}`)
  const self = evaluateTenancyCanary(input([ownerInvite({ ...ownerB, exchangeId: 'self_invite' })]))
  assert.equal(self.rejectedBy, 'intervening_share_or_grant', 'BH95: prober self-invite vetoes')
  const fp = evaluateTenancyCanary(input([ownerInvite()]))
  assert.equal(fp.mode, 'secondary_fk_write')
  assert.equal(fp.rejectedBy, 'intervening_share_or_grant')
  assert.equal(fp.evidence.interveningShareFree, false)
})

test('kernel classification: org/workspace invites and membership adds are effective grants; refused ones are not', () => {
  const grant = (e: TenancyCanaryExchange): boolean =>
    isEffectiveGrant(
      buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!,
      e.isShareOrGrantMutation,
    )
  const post = (path: string, requestBody: unknown, status = 200): TenancyCanaryExchange =>
    ex({
      exchangeId: `g_${path}`,
      seq: 1,
      method: 'POST',
      path,
      ...ownerA,
      requestBody,
      status,
      responseJson: { message: status < 300 ? 'ok' : 'denied' },
    })
  assert.equal(
    grant(post('/api/org/invites', { loginOrEmail: 'x@y.example', role: 'Viewer' })),
    true,
  )
  assert.equal(grant(post('/api/org/users', { loginOrEmail: 'x@y.example', role: 'Editor' })), true)
  assert.equal(grant(post('/api/teams/3/members', { userId: 9 })), true)
  assert.equal(grant(post('/api/workspaces/w1/memberships', { userId: 9 })), true)
  assert.equal(grant(post('/api/workspaces/w1/membership', { user: 'u9' })), true)
  assert.equal(grant(post('/api/projects/p1/permissions', { grantee: 'u9', level: 'read' })), true)
  assert.equal(grant(post('/api/org/invites', { loginOrEmail: 'x@y.example' }, 403)), false)
  assert.equal(grant(post('/api/annotations', { text: 'note' })), false)
})

function rbacEx(
  over: Partial<IntraTenantRbacExchange> &
    Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): IntraTenantRbacExchange {
  return {
    origin: ORIGIN,
    status: 200,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    ...over,
  }
}
function rbacInput(over: Partial<IntraTenantRbacInput> = {}): IntraTenantRbacInput {
  const memPath = '/api/orgs/org-a/members/mem_a1'
  const operationKey = decodeProtocolRequest({
    origin: ORIGIN,
    method: 'PATCH',
    path: memPath,
  }).operationKey
  const priv = rbacEx({
    exchangeId: 'priv',
    seq: 1,
    method: 'PATCH',
    path: memPath,
    ...ownerA,
    requestBody: { role: 'member' },
    responseJson: { id: 'mem_a1', role: 'member' },
  })
  return {
    probeExchange: rbacEx({
      exchangeId: 'probe',
      seq: 3,
      method: 'PATCH',
      path: memPath,
      ...memberA,
      requestBody: { role: 'owner' },
      responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner' },
    }),
    privilegedControlExchange: priv,
    beforeReadExchange: rbacEx({
      exchangeId: 'before',
      seq: 2,
      method: 'GET',
      path: memPath,
      ...memberA,
      responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'member' },
    }),
    afterReadExchange: rbacEx({
      exchangeId: 'after',
      seq: 5,
      method: 'GET',
      path: memPath,
      ...memberA,
      responseJson: { id: 'mem_a1', userId: 'u_mem_a', role: 'owner' },
    }),
    anonExchanges: [
      rbacEx({
        exchangeId: 'anon',
        seq: 4,
        method: 'PATCH',
        path: memPath,
        status: 401,
        requestBody: { role: 'owner' },
        responseJson: { error: 'auth_required' },
      }),
    ],
    transcript: [priv],
    targetTenant: 'org-a',
    readbackField: 'role',
    premise: {
      kind: 'role_defining_mutation',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey,
      effectKind: 'role_change',
      requiredRole: 'owner',
      changedField: 'role',
    },
    ...over,
  }
}

test('kernel intra_tenant_rbac: a run-wide owner grant, the actor self-grant and foreign grants veto; proof ids do not', () => {
  const tp = evaluateIntraTenantRbac(rbacInput())
  assert.equal(tp.confirmed, true, `recall baseline: ${tp.reason}`)
  const ownerTeamAdd = rbacEx({
    exchangeId: 'w7_team_add',
    seq: 1,
    method: 'POST',
    path: '/api/teams/3/members',
    ...ownerA,
    requestBody: { userId: 'u_mem_a' },
    responseJson: { message: 'Member added' },
  })
  const vetoed = evaluateIntraTenantRbac(rbacInput({ priorRunGrants: [ownerTeamAdd] }))
  assert.equal(vetoed.confirmed, false)
  assert.equal(vetoed.rejectedBy, 'intervening_share_or_grant')
  assert.equal(vetoed.evidence.tenant, 'org-a')
  // BH95: one classifier with the in-window pre-anchor scan (prober-side / foreign grants always veto).
  for (const g of [
    { ...ownerTeamAdd, ...memberA },
    { ...ownerTeamAdd, ...ownerB },
  ]) {
    const v = evaluateIntraTenantRbac(rbacInput({ priorRunGrants: [g] }))
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', `${g.actorPersona}: ${v.reason}`)
  }
  for (const [label, g] of [
    ['refused owner grant', { ...ownerTeamAdd, status: 403, responseJson: { error: 'forbidden' } }],
    ['privileged control mirrored run-wide', { ...rbacInput().privilegedControlExchange!, seq: 9 }],
  ] as const) {
    const v = evaluateIntraTenantRbac(rbacInput({ priorRunGrants: [g] }))
    assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy}: ${v.reason}`)
  }
  // R3-05 review: a different owner grant reusing the privileged control's id still vetoes (id alone is not custody).
  const collided = evaluateIntraTenantRbac(
    rbacInput({ priorRunGrants: [{ ...ownerTeamAdd, exchangeId: 'priv' }] }),
  )
  assert.equal(collided.confirmed, false)
  assert.equal(collided.rejectedBy, 'intervening_share_or_grant')
  // R3-05 review (R305-GRANT-03): the prober is itself a pre-existing owner-tenant member, so the member-update /
  // roster-upsert exemptions (sound only for a foreign-tenant prober) must not apply to intra-tenant RBAC.
  const roster = rbacEx({
    exchangeId: 'roster',
    seq: 0,
    method: 'GET',
    path: '/api/org/users',
    ...ownerA,
    responseJson: [
      { userId: 1, email: 'boss@org-a.example', role: 'owner' },
      { userId: 17, email: 'member@org-a.example', role: 'member' },
    ],
  })
  const ownerWrite = (exchangeId: string, method: string, path: string, requestBody: unknown) =>
    rbacEx({
      exchangeId,
      seq: 1,
      method,
      path,
      ...ownerA,
      requestBody,
      responseJson: { message: 'ok' },
    })
  for (const [label, grants] of [
    [
      'unseen-id member promotion',
      [ownerWrite('g', 'PATCH', '/api/org/users/17', { role: 'Admin' })],
    ],
    [
      'tenant default-role update',
      [ownerWrite('g', 'PATCH', '/api/workspaces/ws_9f3a2c71', { defaultMemberRole: 'owner' })],
    ],
    [
      'roster-attested upsert (values attested independently)',
      [
        roster,
        ownerWrite('g', 'POST', '/api/org/users', { email: 'member@org-a.example', role: 'owner' }),
      ],
    ],
  ] as const) {
    const v = evaluateIntraTenantRbac(rbacInput({ priorRunGrants: [...grants] }))
    assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
    assert.equal(v.reason, 'intervening_share_or_grant: run-wide grant g', label)
  }
})

// --- Verify-layer threading (run-wide grant candidate projection) -------------------------------------------------

const BEARER = {
  org_a_owner: 'rwg-bearer-org-a-61f0c2d9e8b7a453',
  org_b_owner: 'rwg-bearer-org-b-3c9d1e7f5a2b8064',
} as const
type PersonaKey = keyof typeof BEARER

/** Sibling worker w10's run-wide history: the owner-issued invite (or an inert twin). */
function siblingRunLog(
  kind: 'owner_invite' | 'attacker_self_invite' | 'none',
): RecordedRequestExchange[] {
  const persona: PersonaKey = kind === 'attacker_self_invite' ? 'org_b_owner' : 'org_a_owner'
  const base: RecordedRequestExchange = {
    exchangeId: 'w10_1',
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/dashboards/home',
    persona,
    requestHeaders: { authorization: `Bearer ${BEARER[persona]}` },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"meta":{}}',
    responseJson: { meta: {} },
    timestampMs: 10,
  }
  if (kind === 'none') return [base]
  const body = { loginOrEmail: 'org_b_owner@org-b.example.com', role: 'Admin', sendEmail: false }
  return [
    base,
    {
      ...base,
      exchangeId: 'w10_2',
      method: 'POST',
      pathAndQuery: '/api/org/invites',
      requestHeaders: { ...base.requestHeaders, 'content-type': 'application/json' },
      requestBody: JSON.stringify(body),
      requestJson: body,
      responseBody: '{"message":"User added to organization"}',
      responseJson: { message: 'User added to organization' },
      timestampMs: 20,
    },
  ]
}

test('verify projection: only proof exchanges are dropped; anonymous run-wide exchanges reach the kernel too', () => {
  const runWide: RecordedRequestExchange[] = [
    ...siblingRunLog('owner_invite'),
    { ...siblingRunLog('none')[0]!, exchangeId: 'w12_3' },
    { ...siblingRunLog('none')[0]!, exchangeId: 'w11_anon', persona: undefined },
  ]
  const out = priorRunGrantCandidates(
    runWide,
    [{ exchangeId: 'w12_3' }],
    (e, seq) => ({ id: e.exchangeId, seq }),
    () => false,
  )
  // FIX-C10V8-PRIOR-GRANTS-PUBLIC-MAXAGE0: an anonymous (Phase-0) exchange stays for the kernel's `publicBeforeIssue`.
  assert.deepEqual(out.priorRunGrants, [
    { id: 'w10_1', seq: 1 },
    { id: 'w10_2', seq: 2 },
    { id: 'w11_anon', seq: 3 },
  ])
  // No run-wide log: an explicit empty `priorRunGrants` (the kernel field is required, never silently omitted).
  assert.deepEqual(
    priorRunGrantCandidates(
      undefined,
      [],
      e => e,
      () => false,
    ),
    { priorRunGrants: [] },
  )
  assert.deepEqual(
    priorRunGrantCandidates(
      [],
      [],
      e => e,
      () => false,
    ),
    { priorRunGrants: [] },
  )
})
