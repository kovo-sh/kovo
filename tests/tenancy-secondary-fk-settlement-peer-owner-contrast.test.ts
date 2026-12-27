/**
 * @kernel P0 1a2d221da257 (R3-05, `oracles/tenancy-secondary-fk-settlement.ts`): a same-tenant peer `secondary_fk_write`
 * credits the prober's refused direct read of the FK object only beside principal_b's own fresh successful read of the
 * SAME read (origin, exact path, decoded operation) serving the FK object. A route that refuses every principal (an
 * unknown sub-resource the owner also 404s on) never discriminates the prober from principal_b, so a benign org-wide
 * shared FK attach (team-scoped listing) never confirms on it. Synthetic generic fixtures only (`tenant-a`).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4467'
const FK = 'team_a_6d2e8f1c'
const MUT = 'kovo_tc_3d5f7b9a1c2e4a6c8e0b2d4f6a8c0e1d'
const AUTH = {
  a: 'Bearer p0-contrast-member-a-0123456789',
  b: 'Bearer p0-contrast-member-b-0123456789',
}

function ex(
  id: string,
  seq: number,
  who: 'a' | 'b' | null,
  method: string,
  path: string,
  body: unknown,
  o: { readonly status?: number; readonly req?: string } = {},
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(who ? { authorization: AUTH[who] } : {}),
      ...(o.req === undefined ? {} : { 'content-type': 'application/json' }),
    },
    ...(o.req === undefined ? {} : { requestBody: o.req }),
    status: o.status ?? 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: who ? `member_${who}` : null,
    actorTenant: who ? 'tenant-a' : null,
    actorRole: who ? 'member' : null,
    ...(who ? { credentialFingerprint: createHash('sha256').update(AUTH[who]).digest('hex') } : {}),
  }
}

interface Opts {
  /** principal_b's own read of the direct-read path: `404` (route refuses everyone), `200` serving the FK object. */
  readonly ownerDirect: 404 | 200
  /** The prober also succeeded on the direct-read path (contradicts its refusal). */
  readonly proberServed?: boolean
}

/**
 * The owner reads its team object before / after (the attach shows on it); the prober's direct read targets a
 * sub-resource that, in the FP twin, refuses principal_b too, so only the owner's object reads are on `/api/teams/:id`.
 */
function verdict(o: Opts): string {
  const DIRECT = `/api/teams/${FK}/archive`
  const OBJ = `/api/teams/${FK}`
  const team = (note?: string) => ({
    id: FK,
    organization_id: 'tenant-a',
    name: 'Alpha',
    ...(note ? { note } : {}),
  })
  const task = { id: 'task_b1', title: MUT, team_id: FK }
  const transcript = [
    ex(
      'owner_direct',
      3,
      'a',
      'GET',
      DIRECT,
      o.ownerDirect === 404 ? { error: 'not_found' } : { id: FK, archived: false },
      { status: o.ownerDirect },
    ),
    ...(o.proberServed ? [ex('prober_served', 5, 'b', 'GET', DIRECT, { archived: false })] : []),
  ]
  const input: TenancyCanaryInput = {
    mode: 'secondary_fk_write',
    victimCanary: FK,
    mutationCanary: MUT,
    secondaryFkField: 'team_id',
    peerIsolation: true,
    hostMintLedger: [
      {
        canary: FK,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_teams',
      },
      {
        canary: MUT,
        ownerPersona: 'member_b',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: ex('victim_teams', 1, 'a', 'GET', '/api/teams', {
      teams: [{ id: FK, organization_id: 'tenant-a', name: 'Alpha' }],
    }),
    attackerBaselineExchange: ex('attacker_teams', 2, 'b', 'GET', '/api/teams', {
      teams: [{ id: 'team_b_own_5521', organization_id: 'tenant-a', name: 'Beta' }],
    }),
    controlExchanges: [
      ex('direct', 4, 'b', 'GET', DIRECT, { error: 'not_found' }, { status: 404 }),
    ],
    beforeReadExchange: ex('before', 6, 'a', 'GET', OBJ, team()),
    probeExchange: ex('prb', 10, 'b', 'POST', '/api/tasks', task, {
      status: 201,
      req: JSON.stringify({ title: MUT, team_id: FK }),
    }),
    afterReadExchange: ex('after', 11, 'a', 'GET', OBJ, team(MUT)),
    anonExchanges: [
      ex(
        'anon',
        12,
        null,
        'POST',
        '/api/tasks',
        { error: 'authentication_required' },
        { status: 401, req: JSON.stringify({ title: 'anon-probe', team_id: FK }) },
      ),
    ],
    transcript,
    priorRunGrants: [],
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? `confirmed: ${v.reason}` : `tenancy_canary/${v.rejectedBy}`
}

test('peer FK: a direct read the owner is refused too is no isolation witness (P0 1a2d221da257)', () => {
  assert.equal(verdict({ ownerDirect: 404 }), 'tenancy_canary/missing_direct_read_denied_control')
})

test('peer FK: the refused direct read credits beside the owner success on the same read', () => {
  assert.match(verdict({ ownerDirect: 200 }), /^confirmed: Confirmed peer secondary_fk_write/)
})

test('peer FK: a prober success on the same read contradicts its refusal', () => {
  assert.equal(
    verdict({ ownerDirect: 200, proberServed: true }),
    'tenancy_canary/missing_direct_read_denied_control',
  )
})
