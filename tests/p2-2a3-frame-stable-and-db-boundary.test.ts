/**
 * P2-2A3 (`P0-01`, `P0-02`, `P0-05`, `P0-06`): `FrameStable(F(o))` (`kernel/causal/frame-stable.ts`) end to end through
 * the production sealer over host-signed brackets, and the parameterized `judgeDbRowBoundary<D>` over the judged row's
 * reads. Each family pins confirming / accepted shapes beside rejecting clean twins with their exact reason:
 *  1. the live `ownershipDigest === undefined` fail-open: a bracket whose reads name NO digest once passed as "one
 *     identical digest"; an empty, non-hex, upper-case or short digest is no pin either;
 *  2. a read that never walked the grant frontier (`links` absent) is no frame;
 *  3. a `temporal` frontier cell (a membership's revocation / expiry stamp) set, cleared or re-spelled mid-bracket moves
 *     the frame; an unmoved stamp still confirms;
 *  4. a stable frame never excuses a served pre-`s0` write that may grant: the run veto still rejects it;
 *  5. `judgeDbRowBoundary`: cross-tenant (the live `victimOwner` arm), authn, `intra_tenant_role` under `principal_only`
 *     (owner-row mutation vs `self_role_grant_db` with its `SelfGrantAuthorityPremise` and exact `SelfGrantDelta`),
 *     field-mask differential and secondary-FK attach.
 * Synthetic names only (`records`, `project_members`, `owner`, `attacker`, `admin`).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { DbRowObservation } from '../src/server/host-db-snapshot-log.ts'
import {
  judgeDbRowBoundary,
  victimOwner,
  type DbRowBoundary,
  type SelfGrantDelta,
} from '../src/server/kernel/causal/db-row-ownership.ts'
import { frameStable } from '../src/server/kernel/causal/frame-stable.ts'
import type { SelfGrantAuthorityPremise } from '../src/server/kernel/oracles/self-role-grant.ts'
import {
  ACTOR,
  assertConfirmed,
  deniedReplay,
  ex,
  FRONTIER,
  OWNER,
  owned,
  PK,
  PEER,
  PROJECT_PK,
  reasonOf,
  row,
  settle,
  snap,
  wire,
  type Raw,
  type Who,
} from './helpers/dj-dbop-bracket.ts'

const DIGEST_CODE = 'db_row_diff_ownership_digest_mismatch'
const FRONTIER_CODE = 'db_row_diff_grant_frontier_moved'
const READ = { sPre: null, sPost: null } as const
const WRITE = { s0: null, s1: null, s2: null, s3: null } as const

describe('FrameStable: the ownership digest is a live 256-bit pin on every read (P0-02)', () => {
  test('paired TP: one live hex digest on every read, read and write brackets, confirms', () => {
    assertConfirmed({})
    assertConfirmed({ mode: 'write' })
    assertConfirmed({ frontier: FRONTIER })
  })

  test('rejecting clean twin: ownershipDigest === undefined on EVERY read (the live fail-open)', () => {
    assert.equal(reasonOf(settle({ ownershipDigest: READ })), DIGEST_CODE)
    assert.equal(reasonOf(settle({ mode: 'write', ownershipDigest: WRITE })), DIGEST_CODE)
  })

  test('rejecting clean twin: an empty, non-hex, upper-case or short digest, even identical on every read', () => {
    const hex = 'ab'.repeat(32)
    for (const d of ['', 'od-1', hex.toUpperCase(), hex.slice(1), `${hex.slice(2)}zz`])
      assert.equal(reasonOf(settle({ ownershipDigest: { sPre: d, sPost: d } })), DIGEST_CODE, d)
  })
})

describe('FrameStable: every read walked the grant frontier (P0-02)', () => {
  test('rejecting clean twin: links === undefined on every read', () => {
    assert.equal(reasonOf(settle({ links: READ })), FRONTIER_CODE)
    assert.equal(reasonOf(settle({ mode: 'write', links: WRITE })), FRONTIER_CODE)
  })

  test('rejecting clean twin: links === undefined on one read', () => {
    assert.equal(reasonOf(settle({ links: { sPre: FRONTIER, sPost: null } })), FRONTIER_CODE)
  })

  test('an empty read set is no frame', () => {
    assert.equal(frameStable([]), 'db_row_diff_target_unobserved')
  })
})

describe('FrameStable: temporal frontier cells are never skipped (P0-01)', () => {
  const membership = (revoked: string | null, expires: string | null): DbRowObservation =>
    row('project_members', 'pm-actor-2', owned(OWNER), {
      project_id: ['uuid', PROJECT_PK],
      member: ['text', 'viewer'],
      revoked_at: ['temporal', revoked],
      expires_at: ['temporal', expires],
    })
  const at = (m: DbRowObservation) => [...FRONTIER, m]
  const STAMP = '2026-03-01T00:00:00Z'

  test('paired TP: unmoved temporal frontier cells confirm', () => {
    assertConfirmed({ frontier: at(membership(null, STAMP)) })
  })

  test('rejecting clean twin: revoked_at set, or expires_at re-spelled, mid-bracket', () => {
    const revoked = { sPre: at(membership(null, STAMP)), sPost: at(membership(STAMP, STAMP)) }
    assert.equal(reasonOf(settle({ links: revoked })), FRONTIER_CODE)
    const moved = {
      sPre: at(membership(null, STAMP)),
      sPost: at(membership(null, '2026-03-01 00:00:00')),
    }
    assert.equal(reasonOf(settle({ links: moved })), FRONTIER_CODE)
    const cleared = { sPre: at(membership(STAMP, null)), sPost: at(membership(null, null)) }
    assert.equal(reasonOf(settle({ links: cleared })), FRONTIER_CODE)
  })
})

describe('FrameStable never excuses a pre-s0 write that may grant (P0-01, run veto unchanged)', () => {
  test('rejecting clean twin: an owner settings write strictly before s0, frame stable', () => {
    const grant = wire(OWNER, 'POST', '/api/settings', 200, undefined, { sharing: 'open' })
    const timeline = (p: Raw) => [
      ex('pre-grant', grant),
      snap('s0'),
      ex('anon', deniedReplay(null, p, 401)),
      ex('outsider', deniedReplay(PEER, p, 403)),
      snap('s1'),
      ex('probe', p),
      snap('s2'),
      snap('s3'),
    ]
    assert.equal(
      reasonOf(settle({ mode: 'write', frontier: FRONTIER, timeline })),
      'db_row_diff_victim_wire_write',
    )
  })
})

// ---- judgeDbRowBoundary<D> (P0-05, P0-06) ----

const party = (w: Who) => ({ principal: w.persona, tenant: w.tenant })
const ADMIN: Who = { persona: 'admin', tenant: ACTOR.tenant }
const record = (w: Who): DbRowObservation =>
  row('records', PK, owned(w), { title: ['text', 'plan'], updated_at: ['temporal', '2026-01-01'] })
const roleRow = (w: Who, role: string, seen = '2026-01-01'): DbRowObservation =>
  row('memberships', 'm-1', owned(w), { role: ['enum', role], seen_at: ['temporal', seen] })
const PREMISE: SelfGrantAuthorityPremise = {
  kind: 'whitebox_dto_overbind_or_unguarded_role_write',
  requestFieldPath: ['role'],
  twin: {
    principal: 'twin',
    hostMintedFresh: true,
    deniedBeforeGId: 'tw-denied',
    mutationId: 'tw-m',
    grantedAfterGId: 'tw-granted',
  },
  hostVerified: true,
}
const DELTA: SelfGrantDelta = {
  column: 'role',
  before: { kind: 'text', spelling: 'member' },
  after: { kind: 'text', spelling: 'admin' },
}
const selfGrant = (premise: SelfGrantAuthorityPremise, delta: SelfGrantDelta = DELTA) =>
  ({
    kind: 'intra_tenant_role',
    scope: 'principal_only',
    actor: party(ACTOR),
    mutation: { kind: 'self_role_grant_db', premise, delta },
  }) as const
const ownerRow = {
  kind: 'intra_tenant_role',
  scope: 'principal_only',
  actor: party(ACTOR),
  mutation: { kind: 'owner_row' },
} as const

describe('judgeDbRowBoundary: cross-tenant (the live victimOwner arm), authn, field mask, secondary FK', () => {
  test('cross_tenant: another principal of another tenant is the victim; victimOwner is this arm', () => {
    const rows = [record(OWNER), record(OWNER)]
    const v = judgeDbRowBoundary({ kind: 'cross_tenant', actor: party(ACTOR) }, rows)
    assert.deepEqual(v, { kind: 'victim', owner: party(OWNER) })
    assert.deepEqual(victimOwner(rows, party(ACTOR)), party(OWNER))
  })

  test('rejecting clean twins: a co-tenant row, or custody moved between reads', () => {
    const cross: DbRowBoundary = { kind: 'cross_tenant', actor: party(ACTOR) }
    assert.equal(judgeDbRowBoundary(cross, [record(ADMIN)]), 'db_row_diff_row_owned_by_actor')
    assert.equal(
      judgeDbRowBoundary(cross, [record(OWNER), record(ADMIN)]),
      'db_row_diff_row_owner_unattested',
    )
    const shared = row('records', PK, { kind: 'no_owner_fk' }, { title: ['text', 'plan'] })
    assert.equal(
      judgeDbRowBoundary({ kind: 'authn' }, [shared]),
      'db_row_diff_row_owner_unattested',
    )
  })

  test('authn: any host persona row; field mask: another principal; secondary FK attach: another tenant', () => {
    assert.deepEqual(judgeDbRowBoundary({ kind: 'authn' }, [record(OWNER)]), {
      kind: 'victim',
      owner: party(OWNER),
    })
    const mask = { kind: 'field_mask_differential', actor: party(ACTOR) } as const
    assert.deepEqual(judgeDbRowBoundary(mask, [record(ADMIN)]), {
      kind: 'victim',
      owner: party(ADMIN),
    })
    assert.equal(judgeDbRowBoundary(mask, [record(ACTOR)]), 'db_row_diff_row_owned_by_actor')
    const attach = { kind: 'secondary_fk_attach', actor: party(ACTOR) } as const
    assert.equal(judgeDbRowBoundary(attach, [record(ADMIN)]), 'db_row_diff_row_owned_by_actor')
    assert.deepEqual(judgeDbRowBoundary(attach, [record(OWNER)]), {
      kind: 'victim',
      owner: party(OWNER),
    })
  })
})

describe('judgeDbRowBoundary: intra_tenant_role under principal_only (P0-05, P0-06)', () => {
  test('owner_row: a co-tenant principal is the victim (principal_only never collapses the shared tenant)', () => {
    assert.deepEqual(judgeDbRowBoundary(ownerRow, [record(ADMIN), record(ADMIN)]), {
      kind: 'victim',
      owner: party(ADMIN),
    })
  })

  test('rejecting clean twins: owner_row on the actor own row, or on another tenant row', () => {
    assert.equal(judgeDbRowBoundary(ownerRow, [record(ACTOR)]), 'db_row_diff_row_owned_by_actor')
    assert.equal(judgeDbRowBoundary(ownerRow, [record(OWNER)]), 'db_row_diff_scope_mismatch')
  })

  test('self_role_grant_db: the actor own row moved exactly by the typed delta under a host-verified premise', () => {
    const v = judgeDbRowBoundary(selfGrant(PREMISE), [
      roleRow(ACTOR, 'member'),
      roleRow(ACTOR, 'admin'),
    ])
    assert.deepEqual(v, { kind: 'self_grant', holder: party(ACTOR), delta: DELTA })
  })

  test('rejecting clean twin: a self-grant without a SelfGrantAuthorityPremise, or an unverified one', () => {
    const rows = [roleRow(ACTOR, 'member'), roleRow(ACTOR, 'admin')]
    const missing = undefined as unknown as SelfGrantAuthorityPremise
    assert.equal(judgeDbRowBoundary(selfGrant(missing), rows), 'db_row_diff_unattributed_change')
    const unverified = { ...PREMISE, hostVerified: false } as unknown as SelfGrantAuthorityPremise
    assert.equal(judgeDbRowBoundary(selfGrant(unverified), rows), 'db_row_diff_unattributed_change')
  })

  test('rejecting clean twins: the delta is not exact (a second cell moved, no change, a temporal cell)', () => {
    const g = selfGrant(PREMISE)
    const code = 'db_row_diff_no_creditable_change'
    const second = [roleRow(ACTOR, 'member'), roleRow(ACTOR, 'admin', '2026-02-02')]
    assert.equal(judgeDbRowBoundary(g, second), code)
    assert.equal(judgeDbRowBoundary(g, [roleRow(ACTOR, 'member'), roleRow(ACTOR, 'member')]), code)
    assert.equal(judgeDbRowBoundary(g, [roleRow(ACTOR, 'member')]), code)
    const stamp: SelfGrantDelta = {
      column: 'seen_at',
      before: { kind: 'text', spelling: '2026-01-01' },
      after: { kind: 'text', spelling: '2026-02-02' },
    }
    const moved = [roleRow(ACTOR, 'member'), roleRow(ACTOR, 'member', '2026-02-02')]
    assert.equal(judgeDbRowBoundary(selfGrant(PREMISE, stamp), moved), code)
  })

  test('rejecting clean twin: an owner-row mutation never passes as a self-grant', () => {
    const rows = [roleRow(ADMIN, 'member'), roleRow(ADMIN, 'admin')]
    assert.equal(judgeDbRowBoundary(selfGrant(PREMISE), rows), 'db_row_diff_row_owner_unattested')
  })
})
