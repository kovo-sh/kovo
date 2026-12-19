// @kernel @fixes BL-KILL-V8-ORACLE-FAMILIES-WORDLISTS
/**
 * Value + custody guards that replaced the English path-noun / route-verb / header-name wordlists in
 * `v8-oracle-families.ts` (own-scope tenant nouns, temporal revocation verbs, drifted credential-header list).
 * Every TP is paired with a rejecting clean twin (0 FP). Resurrection of the deleted wordlists is blocked by the
 * `scripts/semantic-regex-ratchet.json` tombstones.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  evaluateOwnScopeTerminalGuard,
  evaluateTemporalRevocation,
  type HostSignedRecord,
  type OwnScopeGuardParams,
  type TemporalRevocationInput,
} from '../src/server/v8-oracle-families.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const entry = (
  id: string,
  seq: number,
  step: Partial<HydratableEntry['step']> & { method: string; pathAndQuery: string },
  extra: Partial<HydratableEntry> = {},
): HydratableEntry => ({
  exchangeId: id,
  seq,
  timestampMs: 1000 + seq * 100,
  actorPersona: 'member_a',
  hostSignature: SIG,
  step: {
    arm: 'probe',
    status: 200,
    actor: { handle: 'member_a', role: 'member', tenant: 'quanta' },
    route: step.pathAndQuery.split('?')[0],
    ...step,
  },
  ...extra,
})
const PEER = { actor: { handle: 'member_b', role: 'admin', tenant: 'zenith' } }
const ROSTER = { members: [{ id: 'u1', displayName: 'Ada', role: 'member' }] }
const OWN_LISTING_ERR = /collection GET listing is non-terminal/

function guard(
  term: HydratableEntry,
  upstream: HydratableEntry[],
  extra: Partial<OwnScopeGuardParams> = {},
): string | null {
  return evaluateOwnScopeTerminalGuard({
    normCls: 'broken_access_control',
    contract: 'access_control',
    isPrivEscCls: false,
    isCrossTenantCls: false,
    termEx: term,
    terminalCtrl: undefined,
    attackerTenants: new Set(['quanta']),
    ownTenantOnly: false,
    hasForeignTenantData: false,
    hasPostMutation: false,
    hasV8Oracle: false,
    isReadOnlyDir: false,
    hasTermDerivedCrypto: false,
    hasVerifiedTermStateTransition: false,
    hasVerifiedTermValueBinding: false,
    hopCount: 2,
    entriesById: new Map([...upstream, term].map(e => [e.exchangeId, e])),
    ...extra,
  })
}

test('own-scope guard: a peer-minted /teams/<id> scope is foreign by custody, not by path noun', () => {
  const peerTeam = entry(
    'mk-team',
    1,
    {
      method: 'POST',
      pathAndQuery: '/v1/teams',
      status: 201,
      ...PEER,
      json: { id: 'team_9f3k2m81' },
    },
    { actorPersona: 'member_b' },
  )
  const term = entry('list', 2, {
    method: 'GET',
    pathAndQuery: '/v1/teams/team_9f3k2m81/members',
    json: ROSTER,
  })
  assert.equal(
    guard(term, [peerTeam]),
    null,
    'cross-tenant roster under a peer-minted team is not an own-collection listing',
  )
  // A segment equal to another account's host-attested tenant is foreign under any path noun.
  const peerRead = entry(
    'peer',
    1,
    { method: 'GET', pathAndQuery: '/v1/zq/zenith/members', ...PEER, json: ROSTER },
    { actorPersona: 'member_b' },
  )
  const zq = entry('list', 2, {
    method: 'GET',
    pathAndQuery: '/v1/zq/zenith/members',
    json: ROSTER,
  })
  assert.equal(guard(zq, [peerRead]), null, 'attested foreign tenant value')
  assert.match(guard(zq, []) ?? '', OWN_LISTING_ERR, 'the same unattested value fails closed')
  const ownPeer = entry(
    'peer',
    1,
    {
      method: 'GET',
      pathAndQuery: '/v1/zq/zenith/members',
      actor: { handle: 'member_c', role: 'admin', tenant: 'quanta' },
    },
    { actorPersona: 'member_c' },
  )
  assert.match(
    guard(zq, [ownPeer]) ?? '',
    OWN_LISTING_ERR,
    'a same-tenant teammate attests nothing foreign',
  )
})

test('own-scope guard: own-scoped collection GETs stay rejected under any path noun (clean twins)', () => {
  for (const noun of ['teams', 'orgs', 'zq', 'accounts']) {
    const term = entry('list', 2, {
      method: 'GET',
      pathAndQuery: `/v1/${noun}/quanta/members`,
      json: ROSTER,
    })
    assert.match(
      guard(term, []) ?? '',
      OWN_LISTING_ERR,
      `/${noun}/<own token>/members must stay rejected`,
    )
  }
  // Same /teams/<id> shape, but the scope was minted by the attacker itself, by a same-tenant teammate, or never
  // observed being minted at all: no foreign custody, so the guard keeps rejecting.
  const selfTeam = entry('mk-team', 1, {
    method: 'POST',
    pathAndQuery: '/v1/teams',
    status: 201,
    json: { id: 'team_9f3k2m81' },
  })
  const mateTeam = entry(
    'mk-team',
    1,
    {
      method: 'POST',
      pathAndQuery: '/v1/teams',
      status: 201,
      actor: { handle: 'member_c', role: 'admin', tenant: 'quanta' },
      json: { id: 'team_9f3k2m81' },
    },
    { actorPersona: 'member_c' },
  )
  const term = entry('list', 2, {
    method: 'GET',
    pathAndQuery: '/v1/teams/team_9f3k2m81/members',
    json: ROSTER,
  })
  assert.notEqual(guard(term, [selfTeam]), null, 'self-minted team scope')
  assert.match(
    guard(term, [mateTeam]) ?? '',
    OWN_LISTING_ERR,
    'teammate-minted team scope inside the own tenant',
  )
  assert.match(guard(term, []) ?? '', OWN_LISTING_ERR, 'unobserved team scope fails closed')
})

const T0 = 1_760_000_000_000
const rec = (o: Partial<HostSignedRecord> & { id: string }): HostSignedRecord => ({
  hostSignature: `hmac-sha256:${o.id}:deadbeefcafebabe`,
  timestampMs: T0,
  status: 200,
  method: 'GET',
  route: '/v1/billing/report',
  surface: 'http',
  requestHeaders: { cookie: 'sid=member-a-session' },
  ...o,
})
function demotion(o: Partial<TemporalRevocationInput> = {}): TemporalRevocationInput {
  return {
    credentialKind: 'role',
    actorId: 'member_a',
    primarySurface: 'http',
    secondarySurface: 'async_job',
    preRevocationBaseline: rec({ id: 'pre', actorId: 'member_a' }),
    revocationEvent: rec({
      id: 'rev',
      method: 'POST',
      route: '/v1/roles/assign',
      timestampMs: T0 + 100,
      actorId: 'admin_1',
      entityId: 'member_a',
    }),
    primaryDeniedCheck: rec({
      id: 'prim',
      status: 403,
      timestampMs: T0 + 200,
      actorId: 'member_a',
    }),
    secondarySuccess: rec({
      id: 'sec',
      surface: 'async_job',
      route: '/v1/exports/job_7/download',
      timestampMs: T0 + 300,
      actorId: 'member_a',
      artifactDigest: 'sha256:exported-records',
      json: { records: [{ id: 'r1', title: 'Quarterly plan draft' }] },
    }),
    ...o,
  }
}

test('temporal_revocation: a grant-named demotion is proven by a 2xx baseline on the denied resource, never by its route verb', () => {
  const res = evaluateTemporalRevocation(demotion())
  assert.equal(res.satisfied, true, res.reason)
  const cases: Array<[string, Partial<TemporalRevocationInput>, string]> = [
    ['no baseline', { preRevocationBaseline: undefined }, 'revocation_event_not_a_revocation'],
    [
      'baseline not 2xx',
      { preRevocationBaseline: rec({ id: 'pre', status: 403, actorId: 'member_a' }) },
      'baseline_not_active',
    ],
    [
      'baseline after the event',
      { preRevocationBaseline: rec({ id: 'pre', timestampMs: T0 + 150, actorId: 'member_a' }) },
      'non_monotonic_revocation_timestamp',
    ],
    [
      'baseline on another resource',
      {
        preRevocationBaseline: rec({ id: 'pre', route: '/v1/billing/other', actorId: 'member_a' }),
      },
      'revocation_event_not_a_revocation',
    ],
    [
      'baseline with another method',
      { preRevocationBaseline: rec({ id: 'pre', method: 'POST', actorId: 'member_a' }) },
      'revocation_event_not_a_revocation',
    ],
    [
      'baseline by another actor',
      { preRevocationBaseline: rec({ id: 'pre', actorId: 'member_b' }) },
      'revocation_event_not_a_revocation',
    ],
  ]
  for (const [label, o, reason] of cases) {
    const d = evaluateTemporalRevocation(demotion(o))
    assert.equal(d.satisfied, false, `${label} must not confirm`)
    assert.equal(d.reason, reason, label)
  }
  // A revocation-named route earns nothing by its name either.
  const named = evaluateTemporalRevocation(
    demotion({
      preRevocationBaseline: undefined,
      revocationEvent: rec({
        id: 'rev',
        method: 'POST',
        route: '/v1/tokens/revoke',
        timestampMs: T0 + 100,
        actorId: 'admin_1',
        entityId: 'member_a',
      }),
    }),
  )
  assert.equal(named.reason, 'revocation_event_not_a_revocation')
})

function staleGen(header: string, prim: string, sec: string): TemporalRevocationInput {
  const R = '/api/v1/workspace/records'
  const PAGE = { records: [{ id: 'r1', title: 'Quarterly plan draft' }] }
  return {
    credentialKind: 'session',
    actorId: 'user_7',
    primarySurface: 'http',
    secondarySurface: 'http',
    preRevocationBaseline: rec({
      id: 'pre',
      route: R,
      actorId: 'user_7',
      requestHeaders: { [header]: sec },
      json: PAGE,
    }),
    revocationEvent: rec({
      id: 'rev',
      method: 'POST',
      route: '/api/v1/members/user_7/sessions',
      timestampMs: T0 + 100,
      entityId: 'user_7',
      actorId: 'admin_1',
    }),
    primaryDeniedCheck: rec({
      id: 'prim',
      route: R,
      status: 401,
      timestampMs: T0 + 200,
      actorId: 'user_7',
      requestHeaders: { [header]: prim },
    }),
    secondarySuccess: rec({
      id: 'sec',
      route: R,
      timestampMs: T0 + 300,
      actorId: 'user_7',
      requestHeaders: { [header]: sec },
      artifactDigest: 'sha256:records-page',
      json: PAGE,
    }),
  }
}

test('temporal_revocation: stale credential generations are read from the canonical credential-header vocabulary', () => {
  for (const header of ['x-session-token', 'proxy-authorization', 'authorization']) {
    const res = evaluateTemporalRevocation(staleGen(header, 'gen-two', 'gen-one'))
    assert.equal(res.satisfied, true, `${header}: ${res.reason}`)
    assert.equal(res.evidence?.boundBy, 'actor_id_credential_generation', header)
    const same = evaluateTemporalRevocation(staleGen(header, 'gen-one', 'gen-one'))
    assert.equal(
      same.satisfied,
      false,
      `${header}: one generation replayed on both arms must not confirm`,
    )
  }
  // A non-credential header never forms a credential generation.
  assert.equal(
    evaluateTemporalRevocation(staleGen('x-request-id', 'gen-two', 'gen-one')).satisfied,
    false,
  )
})

test('own-scope guard: with no attested own tenant, a peer tenant value is not foreign custody (fails closed)', () => {
  // R3-05 review pin: an attacker whose own tenant is unknown (anonymous / capability-only probes) cannot tell a
  // teammate's tenant from a foreign one, so another account's tenant value in the path must not mark it foreign.
  const mate = entry(
    'mate',
    1,
    {
      method: 'GET',
      pathAndQuery: '/v1/ws/quanta/items',
      actor: { handle: 'member_c', role: 'admin', tenant: 'quanta' },
      json: { items: [] },
    },
    { actorPersona: 'member_c' },
  )
  const term = entry('mk', 2, {
    method: 'POST',
    pathAndQuery: '/v1/ws/quanta/items',
    status: 201,
    json: { id: 'item_1', title: 'note' },
  })
  assert.match(
    guard(term, [mate], { attackerTenants: new Set() }) ?? '',
    /plain own-org POST/,
    'plain own-collection create stays rejected when own tenants are unknown',
  )
})
