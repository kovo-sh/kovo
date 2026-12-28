/**
 * The accounts that `docs/llms-install/test-accounts.md` names for an agency with client companies do test both borders: the
 * labels are read from the guide and go through the live projection into what the prove host and the kernel compare.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { witnessedPersonaPairings } from '../src/server/kernel/support/oracle-availability.ts'
import {
  assessTenantBoundaryRelation,
  UNATTESTED_TENANT_HIERARCHY,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { capabilityPersonaFactsOf } from '../src/server/verify/coding-prove/prove-host-helpers.ts'

const GUIDE = join(import.meta.dirname, '..', 'docs', 'llms-install', 'test-accounts.md')

/** The accounts of the guide's agency example, by handle, as a scan sees them. */
function scanned(change: Partial<Record<string, string>> = {}) {
  const guide = readFileSync(GUIDE, 'utf8')
  const [, example = ''] = guide.split('- Two levels, such as an agency')
  const lines = example
    .split('```')[1]!
    .split('\n')
    .filter(line => line.includes('persona add'))
  const personas = lines.map(line => {
    const flag = (name: string) => new RegExp(`--${name} (\\S+)`).exec(line)?.[1]
    const handle = flag('handle')!
    return [
      handle,
      {
        ...{ id: handle, handle, originAllowlist: [], authKind: 'login', headerName: null },
        ...{ secret: 'x', canaryMarkers: [], privilege: flag('privilege') },
        ...{
          tenantRef: change[handle] ?? flag('tenant'),
          roleLabel: flag('role') ?? flag('privilege'),
        },
      } as unknown as ResolvedPersona,
    ] as const
  })
  const { principals } = projectV9Principals(new Map(personas))
  const seen = principals
    .filter(p => p.privilegeTier !== 'anon')
    .map(p => ({ id: p.id, tenant: p.tenantId, role: p.role, authenticated: true }))
  const relation = (owner: string, prober: string) => {
    const actor = (id: string) => {
      const p = seen.find(({ id: of }) => of === id)!
      return { actorPersona: p.id, actorTenant: p.tenant, actorRole: p.role }
    }
    const claim = { sameTenantPeer: 'not_claimed' } as const
    const read = assessTenantBoundaryRelation(
      ...([actor(owner), actor(prober), claim, UNATTESTED_TENANT_HIERARCHY] as const),
    )
    return read.kind === 'rejected' ? read.code : read.kind
  }
  const pairs = (...ids: string[]) =>
    witnessedPersonaPairings(capabilityPersonaFactsOf(seen.filter(p => ids.includes(p.id))))
  return { seen, relation, pairs }
}

test('the companies are apart from each other, whoever asks', () => {
  const { seen, relation } = scanned()
  assert.deepEqual(
    seen.map(p => p.id),
    ['staff', 'admin-a', 'member-a', 'admin-b'],
  )
  assert.equal(relation('admin-b', 'admin-a'), 'cross_tenant')
  assert.equal(relation('admin-a', 'admin-b'), 'cross_tenant')
  assert.equal(relation('staff', 'admin-b'), 'cross_tenant')
})

test("a client's admin is compared with staff by role, and staff may see every company", () => {
  const { relation, pairs } = scanned()
  assert.ok(pairs('staff', 'admin-a').includes('same_tenant'))
  assert.equal(relation('admin-b', 'staff'), 'prober_platform_scope')
})

test('staff in a tenant of their own are not compared by role, as the guide warns', () => {
  assert.ok(!scanned({ staff: 'agency' }).pairs('staff', 'admin-a').includes('same_tenant'))
})
