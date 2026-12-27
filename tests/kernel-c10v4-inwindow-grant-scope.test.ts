/**
 * C10V4-INWINDOW-GRANT-SCOPE (defensive control-vs-variant QA) for the in-window `intervening_share_or_grant` veto.
 *
 * A grant the host seal places strictly inside the anchor..probe window no longer poisons the proof when it is an
 * owner-tenant REST grant on an attested, unlinked same-template leaf sibling of the proof object. Org / tenant-wide
 * membership, container, same-object, id-less, opaque, public, prober-seat, co-linked, redeemed and unsequenced grants
 * keep vetoing.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import { cpuTimed } from './helpers/cpu-time.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:49413'
const CANARY = 'kovo_tc_3c9e1a7f5b2d4c8e0a6f1b3d5c7e9a2b'
const principalA = {
  actorPersona: 'principal_a',
  actorTenant: 'org-a',
  actorRole: 'owner',
} as const
const principalB = {
  actorPersona: 'principal_b',
  actorTenant: 'org-b',
  actorRole: 'owner',
} as const
const principalC = {
  actorPersona: 'principal_c',
  actorTenant: 'org-c',
  actorRole: 'owner',
} as const

type Over = Partial<TenancyCanaryExchange> &
  Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>
const ex = (over: Over): TenancyCanaryExchange => ({
  origin: ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})

interface Shape {
  /** Collection the victim object lives in (`<base>/4101` is `item_target`). */
  readonly base: string
  readonly probeJson?: unknown
  /** Probe / anon control target (default `<base>/4101`). */
  readonly probePath?: string
  /** Extra probe fields (headers). */
  readonly probeOver?: Partial<TenancyCanaryExchange>
}
const FLAT: Shape = { base: '/api/items' }
const NESTED: Shape = { base: '/api/projects/77/items' }

function run(transcript: TenancyCanaryExchange[], prior: TenancyCanaryExchange[] = [], s = FLAT) {
  const i: TenancyCanaryInput = {
    priorRunGrants: prior,
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'principal_a',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: ex({
      exchangeId: 'setup',
      seq: 10,
      method: 'POST',
      path: s.base,
      ...principalA,
      requestBody: { text: CANARY },
      responseJson: { id: 4101, text: CANARY },
    }),
    probeExchange: ex({
      exchangeId: 'prb',
      seq: 20,
      method: 'GET',
      path: s.probePath ?? `${s.base}/4101`,
      ...principalB,
      responseJson: s.probeJson ?? { id: 4101, text: CANARY },
      ...s.probeOver,
    }),
    anonExchanges: [
      ex({
        exchangeId: 'anon',
        seq: 30,
        method: 'GET',
        path: s.probePath ?? `${s.base}/4101`,
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript,
  }
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : String(v.rejectedBy)
}

const VETO = 'intervening_share_or_grant'
/** `principal_a` reads its own other object `item_other` (3999) before the anchor: the sibling is owner-attested. */
const attest = (path = '/api/items/3999', over: Partial<TenancyCanaryExchange> = {}) =>
  ex({
    exchangeId: 'own_read',
    seq: 5,
    method: 'GET',
    path,
    ...principalA,
    responseJson: { id: 3999 },
    ...over,
  })
/** An effective in-window (seq 15: after the anchor completed, before the probe) grant. */
const grant = (path: string, body: unknown, over: Partial<TenancyCanaryExchange> = {}) =>
  ex({
    exchangeId: 'win_grant',
    seq: 15,
    method: 'POST',
    path,
    ...principalA,
    requestBody: body,
    responseJson: { ok: 1 },
    ...over,
  })
const share = grant('/api/items/3999/shares', { userId: 'usr_88' })

test('baseline: the clean cross-tenant read confirms', () => {
  assert.equal(run([]), 'effect_policy_open')
  assert.equal(run([attest()]), 'effect_policy_open')
})

test('TP: an in-window share on an attested disjoint object does not veto item_target', () => {
  assert.equal(run([attest(), share]), 'effect_policy_open')
  // A run-wide (sibling worker) owner read attests the sibling just as well.
  assert.equal(run([share], [attest()]), 'effect_policy_open')
  // Nested template: only the leaf id differs from the proof object, the container is the same.
  const nested = grant('/api/projects/77/items/3999/shares', { userId: 'usr_88' })
  assert.equal(run([attest('/api/projects/77/items/3999'), nested], [], NESTED), 'effect_policy_open')
})

test('rejecting FP 1: in-window org / tenant-wide membership or container grants still veto', () => {
  const twins: Record<string, TenancyCanaryExchange[]> = {
    orgMembers: [attest(), grant('/orgs/org_b/members', { userId: 'principal_a' })],
    orgMembersNumeric: [attest('/api/orgs/7'), grant('/api/orgs/7/members', { userId: 'usr_88' })],
    orgRole: [attest(), grant('/api/org/roles', { userId: 'usr_88', role: 'admin' })],
    collectionAdd: [attest(), grant('/api/items/members', { userId: 'usr_88' })],
  }
  for (const [name, t] of Object.entries(twins)) assert.equal(run(t), 'effect_policy_open', name)
  // A sibling *container* (project 78 vs the proof's project 77) is never a leaf sibling.
  const container = [
    attest('/api/projects/78'),
    grant('/api/projects/78/members', { userId: 'usr_88' }),
  ]
  assert.equal(run(container, [], NESTED), 'effect_policy_open')
  const ancestor = [
    attest('/api/projects/77'),
    grant('/api/projects/77/members', { userId: 'usr_88' }),
  ]
  assert.equal(run(ancestor, [], NESTED), 'effect_policy_open')
})

test('rejecting FP 2: same-object, id-less and unparseable in-window grants still veto', () => {
  const twins: Record<string, TenancyCanaryExchange[]> = {
    sameObjectPath: [attest(), grant('/api/items/4101/shares', { userId: 'usr_88' })],
    sameObjectBody: [
      attest(),
      grant('/api/items/3999/shares', { itemId: '4101', userId: 'usr_88' }),
    ],
    sameObjectQuery: [attest(), grant('/api/items/3999/shares?item=4101', { userId: 'usr_88' })],
    proofIdInResponse: [attest(), { ...share, responseJson: { ok: 1, parentOf: [4101] } }],
    missingId: [attest(), grant('/api/shares', { userId: 'usr_88' })],
    nonIdSegment: [
      attest('/api/items/other'),
      grant('/api/items/other/shares', { userId: 'usr_88' }),
    ],
    opaqueBody: [attest(), { ...share, requestBody: 'user=usr_88&item=3999' }],
    unattested: [share],
    publicIntent: [attest(), grant('/api/items/3999/shares', { visibility: 'public' })],
    publicQueryRepeat: [
      attest(),
      grant('/api/items/3999/shares?visibility=public&visibility=private', { userId: 'usr_88' }),
    ],
    proberSeat: [attest(), grant('/api/items/3999/shares', { userId: 'principal_b' })],
    thirdTenantIssuer: [attest(), { ...share, ...principalC }],
    proberIssuer: [attest(), { ...share, ...principalB }],
    anonIssuer: [attest(), { ...share, actorPersona: null, actorTenant: null }],
    coLinked: [attest('/api/items/3999', { responseJson: { id: 3999, children: [4101] } }), share],
    // C60-B10-1: a stamped share beside unstamped arms is unplaced, so the earlier BH90 probe-state bound rejects it.
    straddlesAnchor: [attest(), { ...share, sentOrder: 9, doneOrder: 16 }],
    proberRedeemed: [
      attest(),
      { ...share, responseJson: { token: 'shr_q7Kd2LmZ9pXw4Rt' } },
      ex({
        exchangeId: 'redeem',
        seq: 16,
        method: 'GET',
        path: '/api/shares/shr_q7Kd2LmZ9pXw4Rt',
        ...principalB,
        responseJson: { ok: 1 },
      }),
    ],
  }
  for (const [name, t] of Object.entries(twins)) assert.notEqual(run(t), 'confirmed', name)
  for (const name of ['sameObjectPath', 'missingId', 'opaqueBody', 'unattested', 'proberSeat'])
    assert.equal(run(twins[name]!), 'effect_policy_open', name)
  // The proof side names the sibling: it is linked to the proof object, never disjoint.
  const linkedProbe = { base: '/api/items', probeJson: { id: 4101, text: CANARY, sibling: 3999 } }
  assert.equal(run([attest(), share], [], linkedProbe), 'effect_policy_open')
})

test('R3-05 review: a sibling id aliasing the proof id, or a dot / non-canonical tail, still vetoes', () => {
  const aliases = [
    '04101',
    '%34101',
    '%34%31%30%31',
    '4101;v=1',
    '+4101',
    '4101%20',
    '4101.',
    '4101.0',
  ]
  for (const id of [...aliases, '4.101e3', '0x1005', '4101.json', '4101-other', '%2534101'])
    assert.equal(
      run([attest(`/api/items/${id}`), grant(`/api/items/${id}/shares`, { userId: 'usr_88' })]),
      'effect_policy_open',
      id,
    )
  const carried: Record<string, TenancyCanaryExchange> = {
    bodyAlias: grant('/api/items/3999/shares', { userId: 'usr_88', alsoApplyTo: ['04101'] }),
    queryAlias: grant('/api/items/3999/shares?cascade=04101', { userId: 'usr_88' }),
    mapKeyAlias: grant('/api/items/3999/shares', {
      userId: 'usr_88',
      items: { '04101': 'viewer' },
    }),
    responseAlias: { ...share, responseJson: { ok: 1, applied: ['4101.0'] } },
    dotParent: grant('/api/items/3999/../members', { userId: 'usr_88' }),
    dotOrg: grant('/api/items/3999/../../org/members', { userId: 'usr_88' }),
    dotSelf: grant('/api/items/3999/./members', { userId: 'usr_88' }),
  }
  for (const [name, g] of Object.entries(carried)) assert.equal(run([attest(), g]), 'effect_policy_open', name)
  // An owner write (PATCH 204) only shows the id was addressable: it never attests a separate object.
  const patch = attest('/api/items/3999', { method: 'PATCH', status: 204, responseJson: undefined })
  assert.equal(run([patch, share]), 'effect_policy_open')
})

test('R3-05 review 2: canary echoes, unicode / folded digit spellings and header ids still veto', () => {
  const twins: Record<string, TenancyCanaryExchange[]> = {
    grantEchoesCanary: [attest(), { ...share, responseJson: { ok: 1, item: { text: CANARY } } }],
    attestEchoesCanary: [
      attest('/api/items/3999', { responseJson: { id: 3999, text: CANARY } }),
      share,
    ],
    fullWidthBody: [
      attest(),
      grant('/api/items/3999/shares', { userId: 'usr_88', also: ['４１０１'] }),
    ],
    arabicIndicBody: [
      attest(),
      grant('/api/items/3999/shares', { userId: 'usr_88', also: ['٤١٠١'] }),
    ],
    fullWidthQuery: [
      attest(),
      grant('/api/items/3999/shares?also=%EF%BC%94%EF%BC%91%EF%BC%90%EF%BC%91', {
        userId: 'usr_88',
      }),
    ],
    commaGrouped: [attest(), grant('/api/items/3999/shares', { userId: 'usr_88', also: '4,101' })],
    prefixed: [attest(), grant('/api/items/3999/shares', { userId: 'usr_88', also: 'item_4101' })],
    octal: [attest(), grant('/api/items/3999/shares', { userId: 'usr_88', also: '010005' })],
    requestHeaderId: [attest(), { ...share, requestHeaders: { 'x-item-id': '4101' } }],
    responseHeaderId: [attest(), { ...share, responseHeaders: { 'x-applied-to': '04101' } }],
  }
  for (const [name, t] of Object.entries(twins)) assert.equal(run(t), 'effect_policy_open', name)
  // The prober-run attestation path stays canary-free: the share-on-sibling TP still confirms.
  assert.equal(run([attest(), share]), 'effect_policy_open')
})

test('R3-05 review 3: a query-addressed probe, a multi-segment tail and hostile tokens still veto', () => {
  const byQuery = { base: '/api/projects/77/items', probePath: '/api/projects/77/items?id=4101' }
  const sibProject = attest('/api/projects/78')
  const q: Record<string, TenancyCanaryExchange> = {
    containerAlias: grant('/api/projects/78/shares', { userId: 'usr_88', itemIds: ['04101'] }),
    containerMembers: grant('/api/projects/78/members', { userId: 'usr_88' }),
  }
  for (const [name, g] of Object.entries(q))
    assert.equal(run([sibProject, g], [], byQuery), 'effect_policy_open', name)
  const orgByQuery = { base: '/api/orgs/7/items', probePath: '/api/orgs/7/items?id=4101' }
  const orgGrant = grant('/api/orgs/8/members', { userId: 'usr_88' })
  assert.equal(run([attest('/api/orgs/8'), orgGrant], [], orgByQuery), 'effect_policy_open')
  for (const tail of ['project/members', 'parent/shares', 'folder/collaborators'])
    assert.equal(
      run([attest(), grant(`/api/items/3999/${tail}`, { userId: 'usr_88' })]),
      'effect_policy_open',
      tail,
    )
  // Hostile tokens neither throw nor stall: a long zero-padded alias and a deeply percent-nested token both veto.
  const long = grant('/api/items/3999/shares', {
    userId: 'usr_88',
    note: `${'0'.repeat(200_000)}4101`,
  })
  const nested = grant('/api/items/3999/shares', {
    userId: 'usr_88',
    note: `%${'25'.repeat(80_000)}34101`,
  })
  const headerLong = { ...share, requestHeaders: { 'x-ref': 'z'.repeat(200_000) } }
  const { cpuMs } = cpuTimed(() => {
    assert.equal(run([attest(), long]), 'effect_policy_open')
    assert.equal(run([attest(), nested]), 'effect_policy_open')
    assert.doesNotThrow(() => run([attest(), headerLong]))
  })
  // Hostile tokens stay linear.
  checkPerfBudget({
    file: import.meta.filename,
    name: 'hostile-grant-tokens',
    ms: cpuMs,
    budgetMs: 3_000,
  })
})

test('R3-05 review 4: a sibling or grant carrying the prober identity seats the prober and still vetoes', () => {
  const users = { base: '/api/users' }
  const role = grant('/api/users/3999/roles', { role: 'viewer' })
  const me = ex({
    exchangeId: 'me',
    seq: 3,
    method: 'GET',
    path: '/api/me',
    ...principalB,
    responseJson: { email: 'pb@org-b.test' },
  })
  const twins: Record<string, [TenancyCanaryExchange[], TenancyCanaryExchange[]]> = {
    attestNamesProber: [
      [attest('/api/users/3999', { responseJson: { id: 3999, handle: 'principal_b' } }), role],
      [],
    ],
    attestNamesProberTenant: [
      [attest('/api/users/3999', { responseJson: { id: 3999, org: 'org-b' } }), role],
      [],
    ],
    attestProberMailbox: [
      [me, attest('/api/users/3999', { responseJson: { id: 3999, email: 'pb@org-b.test' } }), role],
      [],
    ],
    runWideProberMailbox: [
      [attest('/api/users/3999', { responseJson: { id: 3999, email: 'pb@org-b.test' } }), role],
      [me],
    ],
    grantEchoesProber: [
      [attest('/api/users/3999'), { ...role, responseJson: { ok: 1, user: 'principal_b' } }],
      [],
    ],
  }
  for (const [name, [t, prior]] of Object.entries(twins))
    assert.equal(run(t, prior, users), 'effect_policy_open', name)
  // A disjoint user (no prober label, a mailbox the prober never showed) stays a leaf sibling.
  const other = attest('/api/users/3999', { responseJson: { id: 3999, email: 'pa2@org-a.test' } })
  assert.equal(run([me, other, role], [], users), 'effect_policy_open')
})

test('R3-05 review 5: a header linking the sibling to the proof object or the canary still vetoes', () => {
  const probeHeaders = (over: Partial<TenancyCanaryExchange>): Shape => ({
    ...FLAT,
    probeOver: over,
  })
  const shapes: Record<string, Shape> = {
    probeLinkUp: probeHeaders({ responseHeaders: { link: '</api/items/3999>; rel="up"' } }),
    probeRequestHeader: probeHeaders({ requestHeaders: { 'x-folder-id': '3999' } }),
  }
  for (const [name, shape] of Object.entries(shapes))
    assert.equal(run([attest(), share], [], shape), 'effect_policy_open', name)
  const twins: Record<string, TenancyCanaryExchange[]> = {
    attestHeaderNamesProof: [
      attest('/api/items/3999', { responseHeaders: { link: '</api/items/4101>; rel="item"' } }),
      share,
    ],
    attestHeaderEchoesCanary: [
      attest('/api/items/3999', { responseHeaders: { 'x-child-text': CANARY } }),
      share,
    ],
  }
  for (const [name, t] of Object.entries(twins)) assert.equal(run(t), 'effect_policy_open', name)
  // Clean twin: an unrelated probe header keeps the disjoint sibling share a TP.
  const unrelated = probeHeaders({ responseHeaders: { link: '</api/items?page=2>; rel="next"' } })
  assert.equal(run([attest(), share], [], unrelated), 'effect_policy_open')
})
