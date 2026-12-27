/**
 * DJ-GFT S3: the host-attested platform-scope and ancestor-tenant seal, end to end over real seams.
 *
 * Operator persona config (`roleLabel`, `privilege`, `tenantRef`, `parentTenantRef`) projects through
 * `projectV9Principals` (live-bootstrap: a platform-scope role label stamps `superadmin`, never shadowed by a
 * tenant-scoped privilege) into the prove host's `CodingProvePersonaInfo`; a real `node:http` loopback notes app (every
 * note readable by any session: the vulnerable twin) is driven through `createCodingProveHost`, whose ONE tenancy
 * builder (`tenancyKernelInputOf` -> `evaluateTenancyCanaryWithKis`) stamps the host-sealed tenant hierarchy into the
 * kernel input; every tapped input is replayed through a fresh kernel AND a full KIS capture -> JSON -> read -> hydrate.
 *   - TP: a tenant-scoped `admin` of a sibling tenant, and a child branch probing its parent office, confirm.
 *   - clean_twin_negative_control: a platform-scope prober (direct, and a `Super Admin` label shadowed by an `owner`
 *     privilege) rejects `prober_platform_scope`; a parent office probing its branch (single parent, conflicting
 *     multimap, raw `Acme_Corp` / `HQ_Org` normalization, and a cycle) rejects `prober_tenant_ancestor`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { describe, it, type TestContext } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { isPlatformScopeToken } from '../src/server/core/auth/declared-role-rank.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import type { TenancyCanaryInput, TenancyCanaryVerdict } from '../src/server/kernel/index.ts'
import type { HostTenancySettlementInput } from '../src/server/kernel/support/tenancy-types.ts'
import {
  buildTenantHierarchyAttestation,
  isAncestorTenant,
  UNATTESTED_TENANT_HIERARCHY,
} from '../src/server/kernel/support/tenant-boundary-relation.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { ProveKernelSnapshotPort } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  captureTenancyCanarySnapshot,
  hydrateTenancyCanaryInput,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { decodeKisTenantHierarchy } from '../src/server/verify/replay/kis-tenant-hierarchy-codec.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>

/** One operator-declared persona (vault custody fields the live projection reads). */
interface Declared {
  readonly handle: string
  readonly tenantRef: string
  readonly roleLabel: string
  readonly privilege: 'member' | 'admin' | 'owner' | null
  readonly parentTenantRef?: string
}

/** The live-bootstrap projection: vault persona -> `GridPrincipal` -> the prove host's persona info. */
function provePersonasOf(declared: readonly Declared[]): CodingProvePersonaInfo[] {
  const resolved = new Map(
    declared.map(d => [
      d.handle,
      {
        id: `persona-${d.handle}`,
        handle: d.handle,
        roleLabel: d.roleLabel,
        tenantRef: d.tenantRef,
        privilege: d.privilege,
        parentTenantRef: d.parentTenantRef ?? null,
        originAllowlist: [],
        authKind: 'header',
        headerName: 'x-session',
        secret: `tok-${d.handle}-7d41`,
        canaryMarkers: [],
      } as unknown as ResolvedPersona,
    ]),
  )
  const { principals } = projectV9Principals(resolved)
  return attestedPersonas(
    principals
      .filter(p => p.privilegeTier !== 'anon')
      .map(p => ({
        id: p.id,
        tenant: p.tenantId,
        role: p.role,
        authenticated: true,
        ...(p.parentTenantId ? { parentTenant: p.parentTenantId } : {}),
        routingHeaders: {},
      })),
  )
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
      const user = handles.find(h => `tok-${h}-7d41` === req.headers['x-session'])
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
      onTenancyCanaryEvaluated: (input, verdict, runGrantCustody) =>
        void tapped.push({ input, verdict, capsuleMeta: { runGrantCustody } }),
      onProjectorSettled: unexpected('projector'),
      onCausalProofEvaluated: () => undefined,
      onScenarioOracleEvaluated: unexpected('scenario'),
      onDirectKernelEvaluated: () => undefined,
    },
  }
}

/** One proof round: `owner` seeds a canary note, `reader` lists its own notes then reads the owner's note by id. */
async function proveRead(t: T, declared: readonly Declared[], owner: string, reader: string) {
  const handles = declared.map(d => d.handle)
  const origin = await startNotesApp(t, handles)
  const tap = tenancyTap()
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    kernelSnapshots: tap.port,
    runId: 'run-dj-gft-s3-seal',
    targetOrigin: origin,
    send: async (actor, req) => {
      const token = handles.includes(actor) ? `tok-${actor}-7d41` : null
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
    personas: provePersonasOf(declared),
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

/** The KIS round trip: capture -> persisted JSON -> strict read -> hydrate -> fresh kernel. */
function kisReplay(tap: Tapped): { input: TenancyCanaryInput; verdict: TenancyCanaryVerdict } {
  const snapshot = captureTenancyCanarySnapshot(tap.input, tap.verdict, tap.capsuleMeta)
  const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
  assert.ok(read.ok, 'the capsule reads back')
  const input = hydrateTenancyCanaryInput(read.snapshot)
  return { input, verdict: judgeRecordedTenancy(input) }
}

/** Every tapped verdict, its fresh-kernel replay and its KIS replay agree on `expected`. */
function assertSettled(
  tapped: readonly Tapped[],
  expected: { readonly confirmed: boolean; readonly rejectedBy: string | null },
): void {
  for (const tap of tapped) {
    const settled = { confirmed: tap.verdict.confirmed, rejectedBy: tap.verdict.rejectedBy }
    assert.deepEqual(settled, expected, tap.verdict.reason)
    const fresh = judgeRecordedTenancy(tap.input)
    assert.deepEqual({ confirmed: fresh.confirmed, rejectedBy: fresh.rejectedBy }, expected)
    const kis = kisReplay(tap).verdict
    assert.deepEqual({ confirmed: kis.confirmed, rejectedBy: kis.rejectedBy }, expected)
  }
}

const OWNER_B: Declared = {
  handle: 'owner_b',
  tenantRef: 'tenant-b',
  roleLabel: 'owner',
  privilege: 'owner',
}
const ADMIN_A: Declared = {
  handle: 'admin_a',
  tenantRef: 'tenant-a',
  roleLabel: 'admin',
  privilege: 'admin',
}
const ownerIn = (tenantRef: string, parentTenantRef?: string): Declared => ({
  handle: 'owner_x',
  tenantRef,
  roleLabel: 'owner',
  privilege: 'owner',
  ...(parentTenantRef !== undefined ? { parentTenantRef } : {}),
})
const adminIn = (tenantRef: string, parentTenantRef?: string): Declared => ({
  handle: 'admin_y',
  tenantRef,
  roleLabel: 'admin',
  privilege: 'admin',
  ...(parentTenantRef !== undefined ? { parentTenantRef } : {}),
})
const CONFIRMED = { confirmed: true, rejectedBy: null } as const
const PLATFORM = { confirmed: false, rejectedBy: 'prober_platform_scope' } as const
const ANCESTOR = { confirmed: false, rejectedBy: 'prober_tenant_ancestor' } as const

describe('DJ-GFT S3 tenant-scoped TPs stay confirmed', () => {
  it('a tenant-scoped admin of a sibling tenant reads the owner note: confirmed (now an open policy, Tier 2)', async t => {
    const { out, tapped } = await proveRead(t, [OWNER_B, ADMIN_A], 'owner_b', 'admin_a')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assertSettled(tapped, CONFIRMED)
    const input = tapped[0]!.input as HostTenancySettlementInput
    assert.deepEqual(input.tenantHierarchy, UNATTESTED_TENANT_HIERARCHY, 'no parent edge declared')
  })

  it('a child branch probing its parent office: confirmed (the seal is strictly directional) (now an open policy, Tier 2)', async t => {
    const declared = [ownerIn('head-office'), adminIn('branch-b', 'head-office')]
    const { out, tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
    assertSettled(tapped, CONFIRMED)
    const input = tapped[0]!.input as HostTenancySettlementInput
    assert.equal(input.tenantHierarchy.kind, 'sealed', 'the host sealed the declared parent edge')
  })

  it('org_admin / tenant_admin / branch_admin / staff / operator probers of another tenant: confirmed (now an open policy, Tier 2)', async t => {
    for (const roleLabel of ['org_admin', 'tenant_admin', 'branch_admin', 'staff', 'operator']) {
      const prober: Declared = { ...ADMIN_A, roleLabel, privilege: null }
      assert.equal(provePersonasOf([prober])[0]?.role, roleLabel)
      const { out, tapped } = await proveRead(t, [OWNER_B, prober], 'owner_b', 'admin_a')
      assert.equal(out.reasonCode, 'effect_policy_open', `${roleLabel}: ${JSON.stringify(out)}`)
      assertSettled(tapped, CONFIRMED)
    }
  })
})

describe('DJ-GFT S3 clean_twin_negative_control: prober_platform_scope', () => {
  it('a declared superadmin prober is rejected prober_platform_scope', async t => {
    const root: Declared = { ...ADMIN_A, handle: 'root_a', roleLabel: 'superadmin' }
    const { out, tapped } = await proveRead(t, [OWNER_B, root], 'owner_b', 'root_a')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, PLATFORM)
  })

  it('a Super Admin role label shadowed by an owner privilege still stamps superadmin and rejects', async t => {
    const shadowed: Declared = {
      handle: 'ops_a',
      tenantRef: 'tenant-a',
      roleLabel: 'Super Admin',
      privilege: 'owner',
    }
    assert.equal(
      provePersonasOf([shadowed])[0]?.role,
      'superadmin',
      'never shadowed by the owner privilege',
    )
    const { out, tapped } = await proveRead(t, [OWNER_B, shadowed], 'owner_b', 'ops_a')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, PLATFORM)
  })

  it('every platform-scope spelling on the probe (or on any same-principal pool exchange) rejects', async t => {
    const { tapped } = await proveRead(t, [OWNER_B, ADMIN_A], 'owner_b', 'admin_a')
    const base = tapped[0]!.input
    for (const role of [
      'superadmin',
      'Super Admin',
      'super-admin',
      'super_admin',
      'superadmin@acme',
    ]) {
      assert.equal(isPlatformScopeToken(role), true, role)
      const direct = { ...base, probeExchange: { ...base.probeExchange, actorRole: role } }
      const v = judgeRecordedTenancy(direct)
      assert.equal(v.confirmed, false, role)
      assert.equal(v.rejectedBy, 'prober_platform_scope', role)
      // The prober's own baseline read carrying the role (same persona) rejects too: keyed by principal, not hop.
      const baseline = base.attackerBaselineExchange!
      const pooled = { ...base, attackerBaselineExchange: { ...baseline, actorRole: role } }
      assert.equal(judgeRecordedTenancy(pooled).rejectedBy, 'prober_platform_scope')
    }
  })
})

describe('DJ-GFT S3 clean_twin_negative_control: prober_tenant_ancestor', () => {
  it('a parent office probing its branch rejects prober_tenant_ancestor (KIS replay never opens)', async t => {
    const declared = [ownerIn('branch-b', 'head-office'), adminIn('head-office')]
    const { out, tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, ANCESTOR)
    // The capsule carries the sealed edge verbatim and hydrates the identical seal.
    const snapshot = captureTenancyCanarySnapshot(tapped[0]!.input, tapped[0]!.verdict)
    assert.deepEqual(snapshot.claims.tenantHierarchy, [['branch-b', ['head-office']]])
    const replayed = kisReplay(tapped[0]!).input.tenantHierarchy
    assert.deepEqual(replayed, tapped[0]!.input.tenantHierarchy)
  })

  it('conflicting parent declarations keep every edge: either declared parent rejects', async t => {
    const declared: Declared[] = [
      ownerIn('branch-b', 'hq-a'),
      {
        ...ownerIn('branch-b', 'hq-z'),
        handle: 'member_x',
        roleLabel: 'member',
        privilege: 'member',
      },
      adminIn('hq-z'),
    ]
    const { out, tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, ANCESTOR)
    const h = tapped[0]!.input.tenantHierarchy
    assert.deepEqual(h?.kind === 'sealed' && h.parentsOf.get('branch-b'), ['hq-a', 'hq-z'])
  })

  it('raw Acme_Corp / HQ_Org labels normalize: an hq_org prober rejects', async t => {
    const declared = [ownerIn('Acme_Corp', 'HQ_Org'), adminIn('hq_org')]
    const { out, tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, ANCESTOR)
  })

  it('a parent cycle fails closed with its own detail, never loops', async t => {
    const declared = [ownerIn('tenant-a', 'tenant-b'), adminIn('tenant-b', 'tenant-a')]
    const { out, tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assertSettled(tapped, ANCESTOR)
    for (const tap of tapped) assert.match(tap.verdict.reason, /cycle/)
  })
})

describe('DJ-GFT S3 hierarchy seal + KIS codec units', () => {
  it('the seal is a normalized multimap; prototype keys are plain tenants; self / public edges drop', () => {
    const h = buildTenantHierarchyAttestation([
      { tenant: ' Branch-B ', parentTenant: 'HQ-A' },
      { tenant: 'branch-b', parentTenant: 'hq-z' },
      { tenant: 'branch-b', parentTenant: 'hq-a' },
      { tenant: 'constructor', parentTenant: '__proto__' },
      { tenant: 'self', parentTenant: 'SELF' },
      { tenant: 'anon', parentTenant: 'hq-a' },
      { tenant: 'tenant-c', parentTenant: null },
    ])
    assert.equal(h.kind, 'sealed')
    assert.deepEqual(h.kind === 'sealed' && [...h.parentsOf], [
      ['branch-b', ['hq-a', 'hq-z']],
      ['constructor', ['__proto__']],
    ])
    assert.deepEqual(isAncestorTenant('__proto__', 'constructor', h), {
      ancestor: true,
      cycle: false,
    })
    assert.deepEqual(isAncestorTenant('branch-b', 'hq-a', h), { ancestor: false, cycle: false })
    assert.deepEqual(isAncestorTenant('hq-a', 'hq-a', h), { ancestor: false, cycle: false })
    assert.equal(buildTenantHierarchyAttestation([]).kind, 'unattested')
    const chain = buildTenantHierarchyAttestation([
      { tenant: 'store-1', parentTenant: 'region-1' },
      { tenant: 'region-1', parentTenant: 'hq' },
    ])
    assert.deepEqual(isAncestorTenant('HQ', 'store-1', chain), { ancestor: true, cycle: false })
    assert.deepEqual(isAncestorTenant('hq', 'store-1', UNATTESTED_TENANT_HIERARCHY), {
      ancestor: false,
      cycle: false,
    })
  })

  it('the capsule codec refuses every non-canonical hierarchy; an absent key hydrates unattested', () => {
    for (const bad of [
      {},
      [['branch-b']],
      [['Branch-B', ['hq']]],
      [['branch-b', []]],
      [['branch-b', ['hq-z', 'hq-a']]],
      [['branch-b', ['branch-b']]],
      [['branch-b', ['anon']]],
      [
        ['b', ['x']],
        ['a', ['x']],
      ],
      [
        ['a', ['x']],
        ['a', ['y']],
      ],
    ])
      assert.equal(
        decodeKisTenantHierarchy({ tenantHierarchy: bad }).kind,
        'malformed',
        JSON.stringify(bad),
      )
    assert.equal(decodeKisTenantHierarchy({ probe: 'p' }).kind, 'absent')
    const ok = decodeKisTenantHierarchy({ tenantHierarchy: [['branch-b', ['hq-a', 'hq-z']]] })
    assert.equal(ok.kind, 'recorded')
  })

  it('a malformed recorded hierarchy refuses the whole capsule; a legacy one hydrates unattested', async t => {
    const declared = [ownerIn('branch-b', 'head-office'), adminIn('head-office')]
    const { tapped } = await proveRead(t, declared, 'owner_x', 'admin_y')
    const snapshot = captureTenancyCanarySnapshot(tapped[0]!.input, tapped[0]!.verdict)
    const tampered = {
      ...snapshot,
      claims: { ...snapshot.claims, tenantHierarchy: [['branch-b', 'x']] },
    }
    assert.equal(readKernelInputSnapshot(JSON.stringify(tampered), KIS_INLINE_ONLY).ok, false)
    const { tenantHierarchy: _dropped, ...legacyClaims } = snapshot.claims
    const legacy = readKernelInputSnapshot(
      JSON.stringify({ ...snapshot, claims: legacyClaims }),
      KIS_INLINE_ONLY,
    )
    assert.ok(legacy.ok)
    assert.deepEqual(hydrateTenancyCanaryInput(legacy.snapshot).tenantHierarchy, {
      kind: 'unattested',
    })
  })
})
