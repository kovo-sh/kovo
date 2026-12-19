/**
 * `tenancyControlExchanges` (the tenancy settlement's kernel `controlExchanges`): an untagged NAMED third-tenant
 * (`principal_c`) exchange rides as a control without `role: 'control'`; the prober tenant's other exchanges, anonymous
 * exchanges, and the victim setup stay out unless tagged. Rung 1, pure, < 1s.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { tenancyControlExchanges } from '../src/server/verify/coding-prove/prove-tenancy-control-pool.ts'

const ex = (
  exchangeId: string,
  actorPersona: string,
  actorTenant: string | null,
  roleTag?: string,
) => ({
  exchangeId,
  actorPersona,
  actorTenant,
  actorRole: actorTenant === null ? 'anon' : 'member',
  ...(roleTag === undefined ? {} : { roleTag }),
})

const ROUND = [
  ex('setup', 'principal_b', 'tenant-b'),
  ex('owner-read', 'principal_b', 'tenant-b'),
  ex('probe', 'principal_a', 'tenant-a', 'probe'),
  ex('prober-other', 'principal_a', 'tenant-a'),
  ex('third-denial', 'principal_c', 'tenant-c'),
  ex('anon', 'anonymous', null),
  ex('tagged-anon', 'anonymous', null, 'control'),
]

const ids = (round: { probeTenant: string | null; victimTenant: string | null }) =>
  tenancyControlExchanges(ROUND, { ...round, victimSetupExchangeId: 'setup' }).map(
    e => e.exchangeId,
  )

describe('tenancy settlement control pool', () => {
  test('an untagged third-tenant denial is a control; prober / anon / setup stay out unless tagged', () => {
    assert.deepEqual(ids({ probeTenant: 'tenant-a', victimTenant: 'tenant-b' }), [
      'owner-read',
      'third-denial',
      'tagged-anon',
    ])
  })

  test('tenant comparison is case/space-normalized like the kernel (no prober exchange leaks in)', () => {
    assert.deepEqual(ids({ probeTenant: ' TENANT-A ', victimTenant: 'tenant-b' }), [
      'owner-read',
      'third-denial',
      'tagged-anon',
    ])
  })

  test('without a named probe tenant no untagged exchange is promoted as third-tenant', () => {
    assert.deepEqual(ids({ probeTenant: null, victimTenant: 'tenant-b' }), [
      'owner-read',
      'tagged-anon',
    ])
  })
})
