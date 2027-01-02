/**
 * Host-isolation M1a contracts: the persona custody sidecar v2 (v1 stays readable, a retired pool account as
 * `round_disposable_pool`), the ONE shared
 * `rosterPersonasOf` roster (with its `PERSONA_CUSTODY_TENANT_COLLISION` preflight), and the typed
 * `PersonaTenancyScope` that only a typed `tenantRef` declares (label text is `unscoped`).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import {
  carryPersonaLifecycleFile,
  PERSONA_LIFECYCLE_SUFFIX,
  personaCustodyRecordOf,
  readPersonaLifecycleFile,
  writePersonaLifecycleFile,
} from '../src/server/boundary/custody/persona-lifecycle-sidecar.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { personaTenancyScopeOf } from '../src/server/persona-privilege.ts'
import {
  buildPersonaDirectory,
  PersonaCustodyTenantCollision,
  rosterPersonasOf,
} from '../src/server/verify/coding-prove/support/host-persona-directory.ts'
import { seedHostMintLedgerFromGrant } from '../src/server/verify/coding-prove/support/host-tenancy-helpers.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-m1a-'))
after(() => rmSync(dir, { recursive: true, force: true }))
let n = 0
const credPath = (): string => join(dir, `cred-${++n}`)

const persona = (
  id: string,
  extra: Partial<Pick<ResolvedPersona, 'tenantRef' | 'roleLabel' | 'custody'>> = {},
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel: extra.roleLabel ?? 'member',
  tenantRef: extra.tenantRef ?? null,
  ...(extra.custody ? { custody: extra.custody } : {}),
  originAllowlist: ['http://127.0.0.1:1'],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

describe('persona custody sidecar v2', () => {
  it('no sidecar reads as shared / shared_any and the default record writes none', () => {
    const p = credPath()
    writePersonaLifecycleFile(p, personaCustodyRecordOf('shared'))
    assert.deepEqual(readPersonaLifecycleFile(p), { lifecycle: 'shared', custody: 'shared_any' })
  })

  it('migrates a v1 sidecar of the retired pool lifecycle to shared / round_disposable_pool', () => {
    const p = credPath()
    writeFileSync(
      p + PERSONA_LIFECYCLE_SUFFIX,
      JSON.stringify({ v: 1, lifecycle: 'round_owned_disposable' }),
      {
        mode: 0o600,
      },
    )
    chmodSync(p + PERSONA_LIFECYCLE_SUFFIX, 0o600)
    assert.deepEqual(readPersonaLifecycleFile(p), {
      lifecycle: 'shared',
      custody: 'round_disposable_pool',
    })
    // An unrotated edit re-persists the migrated record as v2.
    carryPersonaLifecycleFile(p, p, { lifecycle: undefined, custody: undefined })
    const raw = JSON.parse(readFileSync(p + PERSONA_LIFECYCLE_SUFFIX, 'utf8')) as Record<
      string,
      unknown
    >
    assert.deepEqual(raw, { v: 2, lifecycle: 'shared', custody: 'round_disposable_pool' })
  })

  it('migrates a v1 shared sidecar to shared_any custody', () => {
    const p = credPath()
    writeFileSync(p + PERSONA_LIFECYCLE_SUFFIX, JSON.stringify({ v: 1, lifecycle: 'shared' }), {
      mode: 0o600,
    })
    assert.deepEqual(readPersonaLifecycleFile(p), { lifecycle: 'shared', custody: 'shared_any' })
  })

  it('round-trips every custody policy as v2 and fails closed on an unknown version or policy', () => {
    for (const custody of [
      'recon_only',
      'prove_lane',
      'round_disposable_pool',
    ] as PersonaCustodyPolicy[]) {
      const p = credPath()
      writePersonaLifecycleFile(p, { lifecycle: 'shared', custody })
      assert.deepEqual(readPersonaLifecycleFile(p), { lifecycle: 'shared', custody })
    }
    for (const body of [
      { v: 3, lifecycle: 'shared', custody: 'shared_any' },
      { v: 2, lifecycle: 'shared', custody: 'everyone' },
    ]) {
      const p = credPath()
      writeFileSync(p + PERSONA_LIFECYCLE_SUFFIX, JSON.stringify(body), { mode: 0o600 })
      chmodSync(p + PERSONA_LIFECYCLE_SUFFIX, 0o600)
      assert.throws(() => readPersonaLifecycleFile(p), /unknown/)
    }
  })
})

describe('rosterPersonasOf', () => {
  it('unions grant personas with principal ids, drops anonymous aliases and sorts', () => {
    const grant = new Map([
      ['bob', persona('bob')],
      ['alice', persona('alice')],
    ])
    assert.deepEqual(rosterPersonasOf(grant, ['carol', 'alice', 'anonymous']), [
      'alice',
      'bob',
      'carol',
    ])
    assert.deepEqual(rosterPersonasOf(undefined, ['zed']), ['zed'])
  })

  it('fails closed with PERSONA_CUSTODY_TENANT_COLLISION on a recon/prove tenantRef overlap', () => {
    const grant = new Map([
      ['scout', persona('scout', { tenantRef: 'Tenant-A', custody: 'recon_only' })],
      ['prover', persona('prover', { tenantRef: 'tenant-a ', custody: 'prove_lane' })],
    ])
    assert.throws(
      () => rosterPersonasOf(grant, []),
      (err: unknown) =>
        err instanceof PersonaCustodyTenantCollision &&
        err.code === 'PERSONA_CUSTODY_TENANT_COLLISION' &&
        err.tenant === 'tenant-a',
    )
    // The production caller (`resolvePersonas`) surfaces the same refusal.
    const seam = {
      swarmRuntime: { personas: grant },
      principals: [],
    } as unknown as V9Option7ExecutionSeam
    assert.throws(() => resolvePersonas(seam), /PERSONA_CUSTODY_TENANT_COLLISION/)
  })

  it('admits disjoint recon/prove tenants and shared_any overlaps', () => {
    const grant = new Map([
      ['scout', persona('scout', { tenantRef: 'tenant-r', custody: 'recon_only' })],
      ['prover', persona('prover', { tenantRef: 'tenant-p', custody: 'prove_lane' })],
      ['peer', persona('peer', { tenantRef: 'tenant-p' })],
    ])
    assert.deepEqual(rosterPersonasOf(grant, []), ['peer', 'prover', 'scout'])
  })
})

describe('PersonaTenancyScope / onLabelFallback', () => {
  it('declared tenantRef wins without a fallback count', () => {
    const seen: string[] = []
    const scope = personaTenancyScopeOf(
      { handle: 'a', roleLabel: 'member (acme)', tenantRef: ' Org-1 ' },
      h => seen.push(h),
    )
    assert.deepEqual(scope, { kind: 'declared', tenant: 'org-1' })
    assert.deepEqual(seen, [])
  })

  it('a tenant named only in the role label is unscoped, never a fallback', () => {
    const seen: string[] = []
    for (const roleLabel of [
      'member (acme)',
      'member [acme]',
      'memberships=admin:acme,viewer:globex',
    ])
      assert.deepEqual(
        personaTenancyScopeOf({ handle: 'a', roleLabel }, h => seen.push(h)),
        { kind: 'unscoped' },
      )
    assert.deepEqual(seen, [])
  })

  it('the directory and the grant seed ledger scope a persona by its typed tenantRef only', () => {
    const grant = new Map([
      ['a', persona('a', { roleLabel: 'member (acme)' })],
      ['b', persona('b', { tenantRef: 'globex' })],
    ])
    const seen: string[] = []
    const dirMap = buildPersonaDirectory(grant, h => seen.push(h))
    assert.equal(dirMap.get('a')?.tenant, null)
    assert.equal(dirMap.get('a')?.tenancyScope.kind, 'unscoped')
    assert.equal(dirMap.get('b')?.tenancyScope.kind, 'declared')
    assert.deepEqual(seen, [])
    assert.deepEqual(seedHostMintLedgerFromGrant(grant).labelFallbacks, [])
  })
})
