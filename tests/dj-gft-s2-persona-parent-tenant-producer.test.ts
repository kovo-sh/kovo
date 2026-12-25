/**
 * DJ-GFT S2: the host-attested parent-tenant persona producer, end to end over real seams (no stubs).
 *
 * An operator declares `parentTenantRef` on a vault persona (host config, never the wire). It persists in SQLite
 * (`personas.parent_tenant_ref`), projects into `PublicPersona` + `ResolvedPersona`, flows into
 * `GridPrincipal.parentTenantId` (`projectV9Principals`) and both `CodingProvePersonaInfo` projections (live
 * `resolvePersonas` and retest `provePersonasOfGrant`) identically.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import {
  createBrowserSessionPersonaSchema,
  updateBrowserSessionPersonaSchema,
} from '../src/actions-auth-capture.ts'
import { createPersona, declaredParentTenantOf } from '../src/domain.ts'
import {
  registerBrowserSessionPersonaFromAction,
  updateBrowserSessionPersonaFromAction,
} from '../src/server/boundary/auth/browser-session-auth-persona.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
  updateProjectPersona,
} from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { openPrimedStore } from './helpers/store-template.ts'

const ORIGIN = 'https://app-a.example'

function withStore(fn: (storage: ReturnType<typeof openPrimedStore>, projectId: string) => void) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-gft-s2-'))
  const storage = openPrimedStore(dir)
  try {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Parent tenant producer',
      seeds: [ORIGIN],
      environment: 'public',
    })
    fn(storage, projectId)
  } finally {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
}

function seed(
  storage: ReturnType<typeof openPrimedStore>,
  projectId: string,
  handle: string,
  tenantRef: string,
  parentTenantRef?: string,
): string {
  return createProjectPersona(
    storage,
    createPersona.parse({
      requestId: randomUUID(),
      projectId,
      handle,
      roleLabel: 'owner',
      tenantRef,
      privilege: 'owner',
      ...(parentTenantRef !== undefined ? { parentTenantRef } : {}),
      originAllowlist: [ORIGIN],
      authKind: 'cookie',
      secret: `session_id=opaque-${handle}-4411`,
    }),
  ).id
}

describe('DJ-GFT S2 parent-tenant producer', () => {
  it('vault -> SQLite -> PublicPersona -> grid -> live + retest prove projections', () => {
    withStore((storage, projectId) => {
      const ids = [
        seed(storage, projectId, 'head_office', 'head-office'),
        seed(storage, projectId, 'branch_b', 'branch-b', '  head-office  '),
        seed(storage, projectId, 'peer_c', 'peer-c'),
      ]
      const row = storage.db.$client
        .prepare('SELECT parent_tenant_ref AS p FROM personas WHERE handle = ?')
        .get('branch_b') as { p: string | null }
      assert.equal(row.p, 'head-office', 'persisted trimmed by the shared tenant-ref codec')

      const pub = new Map(listProjectPersonas(storage, projectId).map(p => [p.handle, p]))
      assert.equal(pub.get('branch_b')?.parentTenantRef, 'head-office')
      assert.equal(pub.get('head_office')?.parentTenantRef, null, 'undeclared stays null')

      const resolved = resolveRunPersonas(storage, projectId, ids)
      assert.equal(resolved.get('branch_b')?.parentTenantRef, 'head-office')

      const { principals } = projectV9Principals(resolved)
      const branch = principals.find(p => p.id === 'branch_b')
      assert.equal(branch?.parentTenantId, 'head-office')
      assert.equal('parentTenantId' in principals.find(p => p.id === 'peer_c')!, false)

      const retest = provePersonasOfGrant({ personas: resolved })
      const live = resolvePersonas({
        principals,
        swarmRuntime: { personas: resolved },
      } as unknown as Parameters<typeof resolvePersonas>[0]).prove
      const parentsOf = (ps: readonly { id: string; parentTenant?: string | null }[]) =>
        Object.fromEntries(ps.map(p => [p.id, p.parentTenant ?? null]))
      assert.deepEqual(parentsOf(retest), {
        branch_b: 'head-office',
        head_office: null,
        peer_c: null,
      })
      assert.deepEqual(parentsOf(live), parentsOf(retest), 'live / retest parity')
    })
  })

  it('reparenting persists and surfaces in the projections; omitting the field keeps it', () => {
    withStore((storage, projectId) => {
      const id = seed(storage, projectId, 'branch_b', 'branch-b', 'hq-a')
      const update = (extra: { parentTenantRef?: string | null }) =>
        updateProjectPersona(storage, {
          requestId: randomUUID(),
          projectId,
          personaId: id,
          roleLabel: 'owner',
          originAllowlist: [ORIGIN],
          authKind: 'cookie',
          ...extra,
        } as never)
      const parent = () =>
        resolveRunPersonas(storage, projectId, [id]).get('branch_b')?.parentTenantRef
      update({ parentTenantRef: 'hq-z' })
      assert.equal(parent(), 'hq-z')
      assert.equal(
        provePersonasOfGrant({ personas: resolveRunPersonas(storage, projectId, [id]) })[0]
          ?.parentTenant,
        'hq-z',
      )
      update({})
      assert.equal(parent(), 'hq-z', 'an omitted field keeps the stored parent')
      update({ parentTenantRef: null })
      assert.equal(parent(), null)
    })
  })

  it('the shared normalizer: blank is none', () => {
    assert.equal(declaredParentTenantOf('  '), null)
    assert.equal(declaredParentTenantOf(undefined), null)
    assert.equal(declaredParentTenantOf(' hq '), 'hq')
  })

  it('Browser Session personas declare, change and clear parentTenantRef through their action schemas', () => {
    withStore((storage, projectId) => {
      const storageState = {
        cookies: [
          {
            name: 'sid',
            value: 'fixture-browser-cookie-value-7311',
            domain: 'app-a.example',
            path: '/',
            expires: -1,
            httpOnly: true,
            secure: true,
            sameSite: 'Lax',
          },
        ],
        origins: [],
      }
      const created = registerBrowserSessionPersonaFromAction(
        storage,
        createBrowserSessionPersonaSchema.parse({
          requestId: randomUUID(),
          projectId,
          handle: 'branch_browser',
          roleLabel: 'owner',
          tenantRef: 'branch-b',
          parentTenantRef: 'head-office',
          privilege: 'owner',
          originAllowlist: [ORIGIN],
          storageState,
        }),
      )
      const parentOf = () =>
        resolveRunPersonas(storage, projectId, [created.id]).get('branch_browser')?.parentTenantRef
      assert.equal(parentOf(), 'head-office', 'create path persists the declared parent')
      const update = (extra: { parentTenantRef?: string | null }) =>
        updateBrowserSessionPersonaFromAction(
          storage,
          updateBrowserSessionPersonaSchema.parse({
            requestId: randomUUID(),
            projectId,
            personaId: created.id,
            roleLabel: 'owner',
            originAllowlist: [ORIGIN],
            ...extra,
          }),
        )
      update({})
      assert.equal(parentOf(), 'head-office', 'omitted keeps the stored parent')
      update({ parentTenantRef: 'hq-z' })
      assert.equal(parentOf(), 'hq-z', 'edit path changes the parent')
      update({ parentTenantRef: null })
      assert.equal(parentOf(), null, 'explicit null clears the parent')
    })
  })
})
