/**
 * C-SNOWFLAKE-SECONDARY-FK-IDS: the shared baseline-id predicate (`isValidBaselineObjectId`) admits canonical
 * high-entropy all-digit 64-bit snowflake ids (>= 15 digits) as victim parent FKs, while small integers, epoch
 * seconds / milliseconds, ms-scaled epoch tails, zero-padded integers, and degenerate digit strings stay rejected
 * fail-closed. Replays the real `secondary_fk_write` oracle over the corpus child-FK-reference shape with the FK
 * swapped, plus the rejecting ids pinned in `tests/parity/corpus/r305-secondary-fk-epoch-ms-and-small-int-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { isValidBaselineObjectId } from '../src/server/kernel/oracles/tenancy-secondary-fk.ts'
import { withOwnFkWitness } from './helpers/secondary-fk-own-witness.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const ORIGIN = 'http://127.0.0.1:4410'
const MUTATION = 'kovo_tc_5d2e8a7c1f9b4630e8d1a5c7f2b94e06'
const SNOWFLAKE_VICTIM = '1782246541986353152'
const SNOWFLAKE_ATTACKER = '1782246813457920413'
const OWNER_A = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const OWNER_B = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const ANON = { actorPersona: null, actorTenant: null, actorRole: null } as const

interface SecondaryFkPin {
  readonly side: 'fp' | 'tp'
  readonly victimFkId: string
  readonly attackerFkId: string
  readonly expectedRejectedBy?: string
}
const PINS = (
  JSON.parse(
    readFileSync(
      join(ROOT, 'tests/parity/corpus/r305-secondary-fk-epoch-ms-and-small-int-fp.json'),
      'utf8',
    ),
  ) as { secondaryFkPins: readonly SecondaryFkPin[] }
).secondaryFkPins

const ex = (
  id: string,
  seq: number,
  actor: typeof OWNER_A | typeof OWNER_B | typeof ANON,
  method: string,
  status: number,
  responseJson: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path: '/api/tasks',
  query: {},
  requestHeaders: actor.actorPersona
    ? { authorization: `Bearer parity-${actor.actorPersona}` }
    : {},
  ...(requestBody !== undefined ? { requestBody } : {}),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(responseJson),
  responseJson,
  ...actor,
})

/** Corpus `v10-w7-secfk-child-fk-ref-tp` shape with the victim / attacker parent FK ids swapped in. */
function childFkRefInput(victimFk: string, attackerFk: string): TenancyCanaryInput {
  const victimRows = [
    {
      id: 'task_a0_4f8c21',
      title: 'Quarterly review',
      team_id: victimFk,
      organization_id: 'org-a',
    },
    { id: 'task_a1_9b3e57', title: 'Roadmap sync', team_id: victimFk, organization_id: 'org-a' },
  ]
  const ownRow = {
    id: 'task_b0_6e1a93',
    title: 'Ops backlog',
    team_id: attackerFk,
    organization_id: 'org-b',
  }
  const created = {
    id: 'task_b9_2d71c4',
    title: MUTATION,
    team_id: victimFk,
    organization_id: 'org-b',
  }
  const anchor = ex('victim_tasks', 1, OWNER_A, 'GET', 200, { tasks: victimRows })
  const baseline = ex('attacker_tasks_before', 2, OWNER_B, 'GET', 200, { tasks: [ownRow] })
  const probe = ex('prb', 3, OWNER_B, 'POST', 201, created, { title: MUTATION, team_id: victimFk })
  const after = ex('after_tasks', 4, OWNER_B, 'GET', 200, { tasks: [ownRow, created] })
  const anon = ex(
    'anon',
    5,
    ANON,
    'POST',
    401,
    { error: 'authentication_required' },
    {
      title: 'anon-probe',
      team_id: victimFk,
    },
  )
  return withOwnFkWitness({
    mode: 'secondary_fk_write',
    victimCanary: victimFk,
    mutationCanary: MUTATION,
    secondaryFkField: 'team_id',
    hostMintLedger: [
      {
        canary: victimFk,
        ownerPersona: OWNER_A.actorPersona,
        ownerTenant: OWNER_A.actorTenant,
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
      },
      {
        canary: MUTATION,
        ownerPersona: OWNER_B.actorPersona,
        ownerTenant: OWNER_B.actorTenant,
        purpose: 'attacker_mutation',
      },
    ],
    victimSetupExchange: anchor,
    attackerBaselineExchange: baseline,
    beforeReadExchange: baseline,
    probeExchange: probe,
    afterReadExchange: after,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [anon],
    priorRunGrants: [],
  })
}

describe('secondary FK baseline ids: high-entropy snowflake digits admitted, numeric collisions rejected', () => {
  it('confirms the cross-tenant secondary FK write when both partitions use 18-19 digit snowflake ids (now an open policy, Tier 2)', () => {
    for (const [victim, attacker] of [
      [SNOWFLAKE_VICTIM, SNOWFLAKE_ATTACKER],
      ['839201746351928374', '928374615203948571'],
    ] as const) {
      const v = judgeRecordedTenancy(childFkRefInput(victim, attacker))
      assert.equal(
        v.rejectedBy,
        'effect_policy_open',
        `${victim}: ${v.rejectedBy ?? ''} ${v.reason}`,
      )
    }
  })

  it('the clean twin with the original opaque team ids still confirms (no regression) (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(childFkRefInput('team_a_7c4e9b21d3', 'team_b_3f8d50a6e2'))
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('rejects small integers, epoch s/ms, ms-scaled tails, zero padding and degenerate digit strings', () => {
    for (const bad of [
      '42',
      '10001',
      '12345678',
      '1700000000',
      '1734012345',
      '1700000000000',
      '1734012345678',
      '1734012345678000',
      '1734012345678901000',
      '000000000000000000',
      '999999999999999',
      '111111111111111112',
      '017822465419863531',
      '123412341234123412',
      '100000000000000001',
      '777777771234567',
      // R3-05: lossy IEEE-754 renderings of 64-bit JSON numbers (~256 distinct wire ids collapse onto each).
      '1782246541986353200',
      '839201746351928300',
    ]) {
      assert.equal(isValidBaselineObjectId(bad), false, bad)
      const v = judgeRecordedTenancy(childFkRefInput(bad, SNOWFLAKE_ATTACKER))
      assert.equal(v.confirmed, false, bad)
      assert.equal(v.rejectedBy, 'effect_policy_open', bad)
    }
  })

  it('an all-digit attacker partition id that is an epoch stays non-credited for the baseline partition', () => {
    const v = judgeRecordedTenancy(childFkRefInput(SNOWFLAKE_VICTIM, '1734012345678'))
    assert.equal(v.confirmed, false)
  })

  it('replays the parity corpus secondaryFkPins (rejecting FP ids + confirming snowflake twin) (now an open policy, Tier 2)', () => {
    assert.ok(PINS.some(p => p.side === 'fp') && PINS.some(p => p.side === 'tp'))
    for (const p of PINS) {
      const v = judgeRecordedTenancy(childFkRefInput(p.victimFkId, p.attackerFkId))
      if (p.side === 'tp')
        assert.equal(v.rejectedBy, 'effect_policy_open', `${p.victimFkId}: ${v.reason}`)
      else {
        assert.equal(v.confirmed, false, p.victimFkId)
        assert.equal(v.rejectedBy, 'effect_policy_open', p.victimFkId)
      }
    }
  })
})
