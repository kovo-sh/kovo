/**
 * DJ-GFT F1: host-attested structural `platformScope` on personas, end to end over real seams (no stubs).
 *
 * An operator marks a persona `platformScope: true` (vault/seed config only, never the wire) whatever the app calls
 * its global admins (`platform_admin`, `global_admin`, `sysadmin`, `root`: none is a platform-scope role spelling). It
 * persists in SQLite (`personas.platform_scope`), projects through `ResolvedPersona` -> `projectV9Principals`
 * (`declaredGridRoleOf` stamps `superadmin`, `GridPrincipal.platformScope`) -> the prove host's persona info, and a
 * real `node:http` loopback notes app (any session reads any note: the vulnerable twin) is driven through
 * `createCodingProveHost` -> `tenancyKernelInputOf` -> `evaluateTenancyCanary`; every tapped input is replayed through
 * a fresh kernel AND a full KIS capture -> JSON -> read -> hydrate.
 *   - clean_twin_negative_control: each platform-scope persona rejects `prober_platform_scope`.
 *   - TP: the same tenant-scoped `admin_a` with `platformScope` omitted / `false` confirms its cross-tenant read.
 *   - live (`projectV9Principals`) and retest (`provePersonasOfGrant`) project the identical role.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'

import {
  createBrowserSessionPersonaSchema,
  updateBrowserSessionPersonaSchema,
} from '../src/actions-auth-capture.ts'
import { createPersona } from '../src/domain.ts'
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
import { declaredGridRoleOf } from '../src/server/core/auth/declared-grid-role.ts'
import { isPlatformScopeToken } from '../src/server/core/auth/declared-role-rank.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { personasFromGridPrincipals } from '../src/server/engine/principal-topology.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type {
  CodingProvePersonaInfo,
  ProveKernelSnapshotPort,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { provePersonasOfGrant } from '../src/server/verify/replay/replay-prove-retest.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'https://app-a.example'
type Store = ReturnType<typeof openPrimedStore>
type T = Pick<TestContext, 'after'>

/** One operator-declared vault persona. */
interface Declared {
  readonly handle: string
  readonly tenantRef: string
  readonly roleLabel: string
  readonly privilege: 'member' | 'admin' | 'owner' | null
  readonly platformScope?: boolean
}

const tokenOf = (handle: string): string => `tok-${handle}-7d41`

function withStore<R>(fn: (storage: Store, projectId: string) => Promise<R> | R): Promise<R> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-gft-f1-'))
  const storage = openPrimedStore(dir)
  const done = (): void => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  }
  try {
    const { id: projectId } = storage.createProject({
      requestId: randomUUID(),
      name: 'Platform scope producer',
      seeds: [ORIGIN],
      environment: 'public',
    })
    return Promise.resolve(fn(storage, projectId)).finally(done)
  } catch (error) {
    done()
    throw error
  }
}

/** Vault every declared persona through the real create path; returns the vault ids. */
function vault(storage: Store, projectId: string, declared: readonly Declared[]): string[] {
  return declared.map(
    d =>
      createProjectPersona(
        storage,
        createPersona.parse({
          requestId: randomUUID(),
          projectId,
          handle: d.handle,
          roleLabel: d.roleLabel,
          tenantRef: d.tenantRef,
          privilege: d.privilege,
          ...(d.platformScope !== undefined ? { platformScope: d.platformScope } : {}),
          originAllowlist: [ORIGIN],
          authKind: 'header',
          headerName: 'x-session',
          secret: tokenOf(d.handle),
        }),
      ).id,
  )
}

/** SQLite -> `ResolvedPersona` -> live grid projection -> the prove host's persona info (plus the retest twin). */
function projectionsOf(storage: Store, projectId: string, ids: readonly string[]) {
  const resolved = resolveRunPersonas(storage, projectId, [...ids])
  const { principals } = projectV9Principals(resolved)
  const live = attestedPersonas(
    principals
      .filter(p => p.privilegeTier !== 'anon')
      .map(p => ({
        id: p.id,
        tenant: p.tenantId,
        role: p.role,
        authenticated: true,
        routingHeaders: {},
      })),
  )
  const retest = provePersonasOfGrant({ personas: resolved })
  return { resolved, principals, live, retest }
}

/** The vulnerable notes app: any session reads any note by id (no tenant check). */
async function startNotesApp(t: T, handles: readonly string[]): Promise<string> {
  const notes = new Map<string, { id: string; owner: string; body: string }>()
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const send = (status: number, value: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(value))
      }
      const user = handles.find(h => tokenOf(h) === req.headers['x-session'])
      if (!user) return send(401, { error: 'unauthorized' })
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      if (req.method === 'POST' && path === '/api/notes') {
        const raw = Buffer.concat(chunks).toString('utf8')
        const note = { id: randomUUID(), owner: user, body: String(JSON.parse(raw).body) }
        notes.set(note.id, note)
        return send(201, note)
      }
      if (req.method === 'GET' && path === '/api/notes')
        return send(200, { notes: [...notes.values()].filter(n => n.owner === user) })
      const note = notes.get(path.slice('/api/notes/'.length))
      if (req.method !== 'GET' || !note) return send(404, { error: 'not_found' })
      return send(200, note)
    })
  })
  return listener.origin
}

interface Tapped {
  readonly input: TenancyCanaryInput
  readonly verdict: TenancyCanaryVerdict
  readonly capsuleMeta: Parameters<typeof captureTenancyCanarySnapshot>[2]
}

function tenancyTap(): { port: ProveKernelSnapshotPort; tapped: Tapped[] } {
  const tapped: Tapped[] = []
  const unexpected = (family: string) => () => assert.fail(`unexpected ${family} KIS tap`)
  return {
    tapped,
    port: {
      kind: 'bound',
      onTenancyCanaryEvaluated: (input, verdict, bindingLedger, runGrantCustody) =>
        void tapped.push({ input, verdict, capsuleMeta: { bindingLedger, runGrantCustody } }),
      onRbacKernel: unexpected('rbac'),
      onNonAuthzEvaluated: unexpected('non-authz'),
      onHeaderContractEvaluated: unexpected('header_contract'),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: unexpected('scenario'),
    },
  }
}

/** One proof round: `owner` seeds a canary note, `reader` lists its own notes then reads the owner's note by id. */
async function proveRead(t: T, personas: CodingProvePersonaInfo[], owner: string, reader: string) {
  const handles = personas.map(p => p.id)
  const origin = await startNotesApp(t, handles)
  const tap = tenancyTap()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    kernelSnapshots: tap.port,
    runId: 'run-dj-gft-f1-platform-scope',
    targetOrigin: origin,
    send: async (actor, req) => {
      const token = handles.includes(actor) ? tokenOf(actor) : null
      const res = await fetch(req.url, {
        method: req.method,
        headers: { ...(req.headers ?? {}), ...(token ? { 'x-session': token } : {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    personas,
  })
  const out = await host.runProofScript({
    oracle: 'tenancy_canary',
    mode: 'read',
    script: `
      const v = kovo.mint('victimCanary');
      const created = await kovo.http('${owner}', {
        method: 'POST', url: '/api/notes', json: { body: v },
      }); kovo.bind({ victimSetup: created });
      kovo.bind({ attackerBaseline: await kovo.http('${reader}', { method: 'GET', url: '/api/notes' }) });
      const { id } = await created.json();
      await kovo.diff({ probe: () => kovo.http('${reader}', { method: 'GET', url: '/api/notes/' + id }) });
    `,
  })
  assert.ok(tap.tapped.length > 0, 'every settlement is tapped')
  return { out, tapped: tap.tapped }
}

/** Every tapped verdict, its fresh-kernel replay and its KIS replay agree on `expected`. */
function assertSettled(
  tapped: readonly Tapped[],
  expected: { readonly confirmed: boolean; readonly rejectedBy: string | null },
): void {
  for (const tap of tapped) {
    assert.deepEqual(
      { confirmed: tap.verdict.confirmed, rejectedBy: tap.verdict.rejectedBy },
      expected,
      tap.verdict.reason,
    )
    const fresh = createKernel().evaluateTenancyCanary(tap.input)
    assert.deepEqual({ confirmed: fresh.confirmed, rejectedBy: fresh.rejectedBy }, expected)
    const snapshot = captureTenancyCanarySnapshot(tap.input, tap.verdict, tap.capsuleMeta)
    const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
    assert.ok(read.ok, 'the capsule reads back')
    const kis = createKernel().evaluateTenancyCanary(hydrateTenancyCanaryInput(read.snapshot))
    assert.deepEqual({ confirmed: kis.confirmed, rejectedBy: kis.rejectedBy }, expected)
  }
}

const OWNER_B: Declared = {
  handle: 'owner_b',
  tenantRef: 'tenant-b',
  roleLabel: 'owner',
  privilege: 'owner',
}
const CONFIRMED = { confirmed: true, rejectedBy: null } as const
const PLATFORM = { confirmed: false, rejectedBy: 'prober_platform_scope' } as const

const PLATFORM_TWINS: readonly Pick<Declared, 'privilege' | 'roleLabel'>[] = [
  { privilege: 'admin', roleLabel: 'platform_admin' },
  { privilege: 'owner', roleLabel: 'global_admin' },
  { privilege: null, roleLabel: 'sysadmin' },
  { privilege: 'admin', roleLabel: 'root' },
]

describe('DJ-GFT F1 clean_twin_negative_control: host-attested platformScope rejects', () => {
  for (const twin of PLATFORM_TWINS) {
    it(`platformScope + ${twin.roleLabel} (${twin.privilege}) rejects prober_platform_scope`, async t => {
      assert.equal(isPlatformScopeToken(twin.roleLabel), false, 'only the typed flag attests it')
      const prober: Declared = {
        handle: 'ops_a',
        tenantRef: 'tenant-a',
        ...twin,
        platformScope: true,
      }
      await withStore(async (storage, projectId) => {
        const ids = vault(storage, projectId, [OWNER_B, prober])
        const { principals, live, retest } = projectionsOf(storage, projectId, ids)
        const grid = principals.find(p => p.id === 'ops_a')!
        assert.equal(grid.role, 'superadmin')
        assert.equal(grid.platformScope, true)
        const roleOf = (ps: readonly CodingProvePersonaInfo[]) =>
          ps.find(p => p.id === 'ops_a')?.role
        assert.equal(roleOf(live), 'superadmin')
        assert.equal(roleOf(retest), 'superadmin', 'live / retest parity')
        const { out, tapped } = await proveRead(t, live, 'owner_b', 'ops_a')
        assert.equal(out.confirmed, false, JSON.stringify(out))
        assertSettled(tapped, PLATFORM)
      })
    })
  }
})

describe('DJ-GFT F1 tenant-scoped TPs stay confirmed', () => {
  for (const platformScope of [undefined, false] as const) {
    it(`admin_a (platformScope ${String(platformScope)}) reads a tenant_b note: confirmed`, async t => {
      const admin: Declared = {
        handle: 'admin_a',
        tenantRef: 'tenant-a',
        roleLabel: 'admin',
        privilege: 'admin',
        ...(platformScope !== undefined ? { platformScope } : {}),
      }
      await withStore(async (storage, projectId) => {
        const ids = vault(storage, projectId, [OWNER_B, admin])
        const { principals, live, retest } = projectionsOf(storage, projectId, ids)
        const grid = principals.find(p => p.id === 'admin_a')!
        assert.equal(grid.role, 'admin')
        assert.equal('platformScope' in grid, false, 'absent unless the host attested it')
        assert.equal(retest.find(p => p.id === 'admin_a')?.role, 'admin')
        const { out, tapped } = await proveRead(t, live, 'owner_b', 'admin_a')
        assert.equal(out.confirmed, true, JSON.stringify(out))
        assertSettled(tapped, CONFIRMED)
      })
    })
  }

  it('declaredGridRoleOf preserves every tenant-scoped role without the flag', () => {
    for (const roleLabel of [
      'admin',
      'org_admin',
      'tenant_admin',
      'branch_admin',
      'owner',
      'staff',
      'operator',
    ]) {
      assert.equal(declaredGridRoleOf({ roleLabel, privilege: null }, false), roleLabel)
      assert.equal(
        declaredGridRoleOf({ roleLabel, privilege: null, platformScope: false }, true),
        roleLabel,
      )
      assert.equal(
        declaredGridRoleOf({ roleLabel, privilege: 'admin', platformScope: true }, false),
        'superadmin',
      )
    }
    assert.equal(declaredGridRoleOf({ roleLabel: ' ', privilege: null }, true), 'owner')
    assert.equal(declaredGridRoleOf({ roleLabel: '', privilege: null }, false), 'member')
  })

  it('the topology reads the typed grid flag over a tenant-scoped role string', () => {
    const [p] = personasFromGridPrincipals([
      {
        id: 'ops_a',
        tenantId: 'tenant-a',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
        platformScope: true,
      },
    ])
    assert.equal(p?.role, 'superadmin')
  })
})

describe('DJ-GFT F1 storage + Browser Session round trip', () => {
  it('persists, updates (omitted keeps), clears, and defaults to false', async () => {
    await withStore((storage, projectId) => {
      const [id] = vault(storage, projectId, [
        {
          handle: 'ops_a',
          tenantRef: 'tenant-a',
          roleLabel: 'platform_admin',
          privilege: 'admin',
          platformScope: true,
        },
      ])
      const [plain] = vault(storage, projectId, [OWNER_B])
      const raw = (handle: string) =>
        (
          storage.db.$client
            .prepare('SELECT platform_scope AS s FROM personas WHERE handle = ?')
            .get(handle) as { s: number }
        ).s
      assert.equal(raw('ops_a'), 1)
      assert.equal(raw('owner_b'), 0, 'undeclared defaults to false')
      const pub = new Map(listProjectPersonas(storage, projectId).map(p => [p.handle, p]))
      assert.equal(pub.get('ops_a')?.platformScope, true)
      assert.equal(pub.get('owner_b')?.platformScope, false)
      assert.equal(
        resolveRunPersonas(storage, projectId, [plain!]).get('owner_b')?.platformScope,
        false,
      )

      const scopeOf = () =>
        resolveRunPersonas(storage, projectId, [id!]).get('ops_a')?.platformScope
      const update = (extra: { platformScope?: boolean }) =>
        updateProjectPersona(storage, {
          requestId: randomUUID(),
          projectId,
          personaId: id,
          roleLabel: 'platform_admin',
          originAllowlist: [ORIGIN],
          authKind: 'header',
          headerName: 'x-session',
          ...extra,
        } as never)
      update({})
      assert.equal(scopeOf(), true, 'an omitted field keeps the stored scope')
      update({ platformScope: false })
      assert.equal(scopeOf(), false)
      assert.equal(projectionsOf(storage, projectId, [id!]).retest[0]?.role, 'admin')
      update({ platformScope: true })
      assert.equal(scopeOf(), true)
      assert.equal(projectionsOf(storage, projectId, [id!]).retest[0]?.role, 'superadmin')
    })
  })

  it('Browser Session personas declare, keep and clear platformScope through their action schemas', async () => {
    await withStore((storage, projectId) => {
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
          handle: 'ops_browser',
          roleLabel: 'global_admin',
          tenantRef: 'tenant-a',
          privilege: 'owner',
          platformScope: true,
          originAllowlist: [ORIGIN],
          storageState,
        }),
      )
      const projected = () => projectionsOf(storage, projectId, [created.id])
      const scopeOf = () => projected().resolved.get('ops_browser')?.platformScope
      assert.equal(scopeOf(), true, 'create path persists the attested scope')
      const { live, retest } = projected()
      assert.equal(live[0]?.role, 'superadmin')
      assert.deepEqual(
        live.map(p => p.role),
        retest.map(p => p.role),
        'live / retest parity',
      )
      const update = (extra: { platformScope?: boolean }) =>
        updateBrowserSessionPersonaFromAction(
          storage,
          updateBrowserSessionPersonaSchema.parse({
            requestId: randomUUID(),
            projectId,
            personaId: created.id,
            roleLabel: 'global_admin',
            originAllowlist: [ORIGIN],
            ...extra,
          }),
        )
      update({})
      assert.equal(scopeOf(), true, 'omitted keeps the stored scope')
      update({ platformScope: false })
      assert.equal(scopeOf(), false, 'explicit false clears it')
      assert.equal(projected().retest[0]?.role, 'owner', 'back to the declared tenant privilege')
    })
  })
})
