/**
 * P0-ADMIN-OUTRANKING-AUTOMX-FP (<5s, `$0`, loopback): two seams of one Tier-1 cross-tenant false positive.
 *
 * 1. Ingress: an operator's `platformScope: true` on a CLI persona JSON file or a seed generation's custody
 *    `personas.json` survives `createPersona` -> SQLite vault -> `projectV9Principals` (`declaredGridRoleOf` ->
 *    `superadmin`) -> the prove host's persona info (`holdsPlatformScope`), so it is never an auto-matrix prober.
 * 2. Auto-matrix: a tenant admin with NO declared platform scope that reads a lower-rank owner's planted row in
 *    another tenant (`prober=outranking`) settles through the kernel only once the sweep's wire shows that admin
 *    cleanly refused (401/403/404) on a row of the owner's tenant; an undeclared global admin (200 everywhere, zero
 *    refusals) never confirms. Non-outranking cross-tenant pairs settle as before, with no refusal witness needed.
 *
 * Synthetic app (`app-a` style entries/vault API), synthetic personas and tokens only.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { cliPersonaCreateInput, loadPersonaFile } from '../scripts/lib/cli-persona-file.ts'
import type { HttpMethod } from '../src/domain.ts'
import {
  admitCliSeedPersonas,
  loadCliSeedGeneration,
} from '../src/server/app/cli/seed-persona-admit.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  createProjectPersona,
  listProjectPersonas,
  resolveRunPersonas,
} from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { BrokerHttpRequest, Grant } from '../src/server/boundary/transport/broker.ts'
import { declaredGridRoleOf } from '../src/server/core/auth/declared-grid-role.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  holdsPlatformScope,
  sweepProbesOf,
} from '../src/server/verify/coding-prove/prove-auto-matrix.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { custodySeedsOf } from './helpers/planted-seed-custody.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { openPrimedStore } from './helpers/store-template.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

function scratch(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

// ---------------------------------------------------------------------------------------------------------------
// Test 1: CLI + seed ingress round-trip
// ---------------------------------------------------------------------------------------------------------------

const LAB_ORIGIN = 'http://127.0.0.1:4011'

/** SQLite vault -> live grid projection -> prove persona info of every vaulted persona. */
function provePersonasOf(storage: ReturnType<typeof openPrimedStore>, projectId: string) {
  const ids = listProjectPersonas(storage, projectId).map(p => p.id)
  const resolved = [...resolveRunPersonas(storage, projectId, ids).values()]
  const { principals } = projectV9Principals(new Map(resolved.map(p => [p.handle, p])))
  const personas = attestedPersonas(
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
  const core = {
    personaMap: new Map(personas.map(p => [p.id, p])),
    hostPersonaSessions: new Map(),
    disposablePool: { vaultUsers: new Map() },
  } as unknown as ProveHostCore
  return { resolved, personas, core }
}

function project(t: TestContext) {
  const storage = openPrimedStore(scratch(t, 'kovo-p0-pscope-store-'))
  t.after(() => storage.close())
  const { id: projectId } = storage.createProject({
    requestId: randomUUID(),
    name: 'Platform scope ingress',
    seeds: [LAB_ORIGIN],
    environment: 'local-lab',
  })
  return { storage, projectId }
}

/** Every platform-scope assertion of one vaulted project: `global` is `superadmin` and never probes `member_b`. */
function assertPlatformScopeSurvives(
  storage: ReturnType<typeof openPrimedStore>,
  projectId: string,
) {
  const { resolved, personas, core } = provePersonasOf(storage, projectId)
  const global = resolved.find(p => p.handle === 'global')!
  assert.equal(global.platformScope, true)
  assert.equal(declaredGridRoleOf(global, false), 'superadmin')
  const info = personas.find(p => p.id === 'global')!
  assert.equal(info.role, 'superadmin')
  assert.equal(holdsPlatformScope(info), true)
  const scoped = personas.find(p => p.id === 'admin_a')!
  assert.equal(holdsPlatformScope(scoped), false)
  const probes = sweepProbesOf(
    core,
    {} as RoundState,
    personas.find(p => p.id === 'member_b')!,
  )
  assert.ok(!probes.includes('global'), probes.join(','))
  assert.ok(probes.includes('admin_a'), probes.join(','))
}

describe('Test 1: platformScope survives CLI persona-file and seed-manifest ingress', () => {
  it('a CLI persona JSON file carries platformScope into the vault and the prove persona view', t => {
    const { storage, projectId } = project(t)
    const dir = scratch(t, 'kovo-p0-pscope-cli-')
    const file = (handle: string, body: Record<string, unknown>) => {
      const path = join(dir, `${handle}.json`)
      writeFileSync(path, JSON.stringify(body), { mode: 0o600 })
      return `${handle}:${path}`
    }
    const specs = [
      file('global', {
        secret: 'tok-global-91d2',
        roleLabel: 'admin',
        tenantRef: 'team-a',
        privilege: 'admin',
        platformScope: true,
      }),
      file('admin_a', {
        secret: 'tok-admin-a-91d2',
        roleLabel: 'admin',
        tenantRef: 'team-a',
        privilege: 'admin',
      }),
      file('member_b', {
        secret: 'tok-member-b-91d2',
        roleLabel: 'member',
        tenantRef: 'team-b',
        privilege: 'member',
      }),
    ]
    for (const spec of specs) {
      const parsed = loadPersonaFile(spec, [LAB_ORIGIN], true)
      createProjectPersona(storage, cliPersonaCreateInput(parsed, projectId))
    }
    assert.equal(loadPersonaFile(specs[0]!, [LAB_ORIGIN], true).platformScope, true)
    assert.equal(loadPersonaFile(specs[1]!, [LAB_ORIGIN], true).platformScope, undefined)
    assertPlatformScopeSurvives(storage, projectId)
  })

  it('a non-boolean platformScope in a CLI persona file fails closed', t => {
    const path = join(scratch(t, 'kovo-p0-pscope-bad-'), 'p.json')
    writeFileSync(path, JSON.stringify({ secret: 's-1', platformScope: 'yes' }), { mode: 0o600 })
    assert.throws(
      () => loadPersonaFile(`p:${path}`, [LAB_ORIGIN], true),
      /"platformScope" must be a boolean/,
    )
  })

  it('a seed generation custody entry carries platformScope into the vault and the prove persona view', async t => {
    const { storage, projectId } = project(t)
    const dir = scratch(t, 'kovo-p0-pscope-seed-')
    const sha = '9'.repeat(64)
    const rows = [
      ['global', 'team-a', 'admin', true],
      ['admin_a', 'team-a', 'admin', undefined],
      ['member_b', 'team-b', 'member', undefined],
    ] as const
    const custody = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: sha,
      personas: rows.map(([handle, , , platformScope]) => ({
        handle,
        origin: LAB_ORIGIN,
        ...(platformScope !== undefined ? { platformScope } : {}),
        cookies: [],
        headers: { authorization: `tok-${handle}-seed-77a1` },
      })),
      canaries: [],
    }
    const manifest = {
      version: 1,
      bootGenerationId: 'boot-1',
      recipeSha256: sha,
      pin: { scope: 'lab_inputs' },
      personas: rows.map(([handle, tenantRef, privilege], i) => ({
        handle,
        roleLabel: privilege,
        authKind: 'header',
        tenantRef,
        privilege,
        principalId: `u${i}`,
      })),
      objects: [],
      counters: {},
    }
    writeFileSync(join(dir, 'personas.json'), JSON.stringify(custody), { mode: 0o600 })
    writeFileSync(join(dir, 'seed-manifest.json'), JSON.stringify(manifest), { mode: 0o600 })
    const generation = await loadCliSeedGeneration({
      dir,
      observeBoot: async () => 'boot-1',
      origins: [LAB_ORIGIN],
      localLab: true,
    })
    const byHandle = new Map(generation.personas.map(p => [p.config.handle, p.config]))
    assert.equal(byHandle.get('global')?.platformScope, true)
    assert.equal(byHandle.get('admin_a')?.platformScope, false)
    admitCliSeedPersonas(storage, projectId, generation)
    assertPlatformScopeSurvives(storage, projectId)
  })
})

// ---------------------------------------------------------------------------------------------------------------
// Tests 2-4: the auto-matrix outranking settlement guard over a real loopback prove host
// ---------------------------------------------------------------------------------------------------------------

interface Persona {
  readonly tenant: string
  readonly role: string
  readonly token: string
}

/** One planted row: its owner and path; `adminBounded` rows refuse every cross-tenant `admin` reader (403). */
interface Row {
  readonly owner: string
  readonly path: string
  readonly marker: string
  readonly adminBounded: boolean
}

const markerOf = (i: number) => `kovo_tc_P0aDmOuT${String(i).padStart(2, '0')}Rk7q2wE9rT5yU1`

/** The app: any signed-in persona reads any entry (no tenant check), except `adminBounded` rows for a foreign admin. */
async function startApp(
  t: Pick<TestContext, 'after'>,
  personas: Record<string, Persona>,
  rows: readonly Row[],
) {
  const byPath = new Map(rows.map(r => [r.path, r]))
  const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    const session = String(req.headers['x-custom-session'] ?? '')
    const actor = Object.entries(personas).find(([, p]) => p.token === session)
    const url = new URL(req.url ?? '/', 'http://loopback')
    const json = (status: number, val: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(val))
    }
    if (actor === undefined) return json(401, { error: 'unauthorized' })
    const [id, p] = actor
    if (url.pathname === '/api/profile/me') return json(200, { name: id })
    const row = byPath.get(url.pathname)
    if (row === undefined) return json(404, { error: 'not_found' })
    const ownerTenant = personas[row.owner]!.tenant
    if (row.adminBounded && p.role === 'admin' && p.tenant !== ownerTenant)
      return json(403, { error: 'forbidden' })
    return json(200, { id: url.pathname.split('/').at(-1), note: row.marker })
  })
  return listener.origin
}

function proveHost(origin: string, personas: Record<string, Persona>, rows: readonly Row[]) {
  const ids = Object.keys(personas)
  const markersOf = (id: string) => rows.filter(r => r.owner === id).map(r => r.marker)
  const resolved = (id: string): ResolvedPersona =>
    ({
      id: `persona-${id}`,
      handle: id,
      roleLabel: `${personas[id]!.role}:${personas[id]!.tenant}`,
      tenantRef: personas[id]!.tenant,
      originAllowlist: [origin],
      authKind: 'header',
      headerName: 'X-Custom-Session',
      secret: personas[id]!.token,
      canaryMarkers: markersOf(id),
      session: { headerType: 'header', value: personas[id]!.token, adapterUsed: 'static' },
    }) as ResolvedPersona
  const grant: Grant = {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 1000,
    canRead: o => new URL(o).origin === origin,
    audit: () => undefined,
    personas: new Map(ids.map(id => [id, resolved(id)])),
    secrets: ids.map(id => ({ value: personas[id]!.token, placeholder: `[redacted:${id}]` })),
  }
  const broker = new RequestBroker({ resolve: async () => [{ address: '127.0.0.1', family: 4 }] })
  disposers.push(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  let seq = 0
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    runId: 'run-p0-admin-outranking',
    targetOrigin: origin,
    send: async (actor, req, signal) => {
      const url = new URL(req.url)
      const brokerReq: BrokerHttpRequest = {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        origin: url.origin,
        method: req.method.toUpperCase() as HttpMethod,
        pathAndQuery: `${url.pathname}${url.search}`,
        headers: { ...(req.headers ?? {}) },
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(actor === 'anonymous' ? {} : { persona: actor }),
      }
      const ex = await broker.executeHttp(brokerReq, grant, signal)
      const exchangeId = `p0-outrank:x${++seq}`
      factLog.recordBrokerExchange(exchangeId, brokerReq, ex)
      recordedIds.add(exchangeId)
      return {
        status: ex.status,
        headers: { ...ex.respHeaders, 'x-kovo-exchange-id': exchangeId },
        body: ex.body,
      }
    },
    personas: attestedPersonas(
      ids.map(id => ({
        id,
        tenant: personas[id]!.tenant,
        role: personas[id]!.role,
        authenticated: true,
        ...custodySeedsOf(markersOf(id)),
        routingHeaders: {},
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  return { host, counters }
}

/** The owner reads every planted row (the first bound as victim setup), then ONE probe that misses (profile). */
async function sweep(
  t: TestContext,
  personas: Record<string, Persona>,
  rows: readonly Row[],
  prober: string,
) {
  const origin = await startApp(t, personas, rows)
  const { host, counters } = proveHost(origin, personas, rows)
  const reads = rows.map((r, i) =>
    i === 0
      ? `kovo.bind({ victimSetup: await kovo.http('${r.owner}', { url: '${r.path}' }) })`
      : `await kovo.http('${r.owner}', { url: '${r.path}' })`,
  )
  const script = [
    ...reads,
    `await kovo.diff({ probe: () => kovo.http('${prober}', { url: '/api/profile/me' }) })`,
  ].join('\n')
  const out = await host.runProofScript({ oracle: 'tenancy_canary', mode: 'read', script })
  const counter = (name: string) => counters.get(`coding_prove.auto_matrix.${name}`) ?? 0
  return { out, counter, hint: String(out.hint ?? '') }
}

const persona = (tenant: string, role: string, token: string): Persona => ({ tenant, role, token })
const row = (owner: string, path: string, i: number, adminBounded = false): Row => ({
  owner,
  path,
  marker: markerOf(i),
  adminBounded,
})

describe('Test 2: an undeclared global admin with zero cross-tenant refusals never confirms at Tier 1', () => {
  it('admin (team-a) reading member_b (team-b) GET /api/entries/7 closes unsettled, never confirmed', async t => {
    const personas = {
      admin: persona('team-a', 'admin', 'sess-admin-a-4c1e7b20'),
      member_b: persona('team-b', 'member', 'sess-member-b-9e05d3a1'),
    }
    const { out, counter, hint } = await sweep(
      t,
      personas,
      [row('member_b', '/api/entries/7', 0)],
      'admin',
    )
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(counter('triggered'), 1)
    assert.equal(counter('root_cause_groups'), 1)
    assert.equal(counter('confirmed'), 0)
    assert.equal(counter('rejected.unsettled.outranking_tenant_unwitnessed'), 1)
    assert.match(
      hint,
      /leaked prober=outranking rows=1 probes=admin kernel=unsettled:outranking_tenant_unwitnessed/u,
    )
  })
})

describe('Test 3: a tenant-bounded admin (wire-observed 403 on team-b) stays eligible for settlement', () => {
  it('the outranking group defers past its own row and settles once a later team-b row refuses the admin', async t => {
    const personas = {
      admin: persona('team-a', 'admin', 'sess-admin-a-4c1e7b20'),
      member_b: persona('team-b', 'member', 'sess-member-b-9e05d3a1'),
    }
    const rows = [row('member_b', '/api/entries/7', 0), row('member_b', '/api/vault/9', 1, true)]
    const { counter, hint } = await sweep(t, personas, rows, 'admin')
    assert.ok(counter('triggered') >= 1, hint)
    assert.equal(counter('rejected.unsettled.outranking_tenant_unwitnessed'), 0, hint)
    assert.match(hint, /\/api\/vault\/:id denied prober=outranking rows=1 probes=admin/u)
    assert.match(
      hint,
      /\/api\/entries\/:id leaked prober=outranking rows=1 probes=admin kernel=confirmed/u,
    )
  })
})

describe('Test 4: non-outranking cross-tenant pairs settle with no refusal witness', () => {
  for (const [prober, proberRole, owner, ownerRole] of [
    ['member_a', 'member', 'member_b', 'member'],
    ['admin_a', 'admin', 'owner_b', 'owner'],
  ] as const)
    it(`${prober} (team-a) -> ${owner} (team-b) settles and confirms`, async t => {
      const personas = {
        [prober]: persona('team-a', proberRole, `sess-${prober}-6b2f0e91`),
        [owner]: persona('team-b', ownerRole, `sess-${owner}-1d7c4a58`),
      }
      const { counter, hint } = await sweep(t, personas, [row(owner, '/api/entries/7', 0)], prober)
      assert.ok(counter('triggered') >= 1, hint)
      assert.ok(!/prober=outranking/u.test(hint), hint)
      assert.equal(counter('rejected.unsettled.outranking_tenant_unwitnessed'), 0)
      assert.ok(counter('confirmed') >= 1, hint)
    })
})
