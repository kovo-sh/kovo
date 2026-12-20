/**
 * PULSE3-P0 recon-lane isolation (`<5s`, `$0`, zero LLM): admin recon reads ride the recon lane, never a prove actor.
 *
 * A run whose roster declares `prove_lane` accounts beside `shared_any` admins boots (floor crawl, depth-0 seed,
 * auto-matrix) as the `shared_any` recon lane only (`bootPersonasOf`), so the admins' Phase-1 `GET /api/v1/roles/1`
 * reads are recorded run-wide as THIRD-tenant hops, never as the prove actor's own. One real loopback HTTP server
 * answers every hop; the untouched kernel (`evaluateTenancyCanary`) settles the isolated prove lane's cross-tenant read
 * over those recorded run-wide reads as `priorRunGrants`.
 *
 *   TP          the recon lane's admin role reads leave the isolated prove lane's tenancy read confirmed.
 *   Clean twin  the prober's own role read (a prove account that booted) and a real in-lane grant
 *               (`POST /api/v1/roles/1/assign` naming the prober) still veto `intervening_share_or_grant` (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { swarmFloorPersonasOf } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const CANARY = 'kovo_tc_5c1e8a3f7b2d9e4a6c0f1b8d3e7a2c94'
const DOC_ID = 'ln_4Rw8pK2z'
const DOC_PATH = `/api/v1/loans/${DOC_ID}`
const ROLE_PATH = '/api/v1/roles/1'

const grantPersona = (
  id: string,
  tenant: string,
  custody: PersonaCustodyPolicy,
  roleLabel: string,
): ResolvedPersona => ({
  id,
  handle: id,
  roleLabel,
  tenantRef: tenant,
  custody,
  lifecycle: 'shared',
  originAllowlist: ['http://127.0.0.1:1'],
  authKind: 'header',
  headerName: 'x-api-key',
  secret: `secret-${id}`,
  canaryMarkers: [],
})

/** Two `shared_any` admins (tenant-c, tenant-d) + an isolated prove lane: prober tenant-a, owner tenant-b. */
const GRANT = [
  grantPersona('admin_c', 'tenant-c', 'shared_any', 'admin'),
  grantPersona('admin_d', 'tenant-d', 'shared_any', 'admin'),
  grantPersona('prove_p1', 'tenant-a', 'prove_lane', 'member'),
  grantPersona('prove_p2', 'tenant-b', 'prove_lane', 'owner'),
]
const BY_ID = new Map(GRANT.map(p => [p.id, p]))

function seamOf(grant: readonly ResolvedPersona[]): V9Option7ExecutionSeam {
  return {
    swarmRuntime: { personas: new Map(grant.map(p => [p.id, p])) },
    principals: [],
  } as unknown as V9Option7ExecutionSeam
}

/** The authenticated ids the production boot roster sends as. */
function bootedAccounts(grant: readonly ResolvedPersona[]): string[] {
  const floor = swarmFloorPersonasOf(resolvePersonas(seamOf(grant)).summaries)
  assert.equal(floor.kind, 'roster')
  return floor.kind === 'roster' ? floor.personas.filter(p => p.authenticated).map(p => p.id) : []
}

let server: Server
let origin = ''
let factLogSeq = 0

before(async () => {
  // A cross-tenant-readable loan store: any authenticated principal reads any loan (the defect the prove lane proves).
  const loans = new Map<string, unknown>()
  server = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      const send = (status: number, json: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(json))
      }
      if (!req.headers['x-api-key']) return send(401, { error: 'authentication_required' })
      if (req.method === 'GET' && req.url === ROLE_PATH)
        return send(200, { id: 1, name: 'Super user', disabled: false })
      if (req.method === 'POST' && req.url === `${ROLE_PATH}/assign`) return send(200, { ok: true })
      if (req.method === 'POST' && req.url === '/api/v1/loans') {
        const doc = { id: DOC_ID, ...(JSON.parse(body) as object) }
        loans.set(DOC_ID, doc)
        return send(201, doc)
      }
      if (req.method === 'GET' && req.url === DOC_PATH)
        return loans.has(DOC_ID) ? send(200, loans.get(DOC_ID)) : send(404, {})
      return send(404, {})
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(resolve => server.close(() => resolve()))
})

/** One real loopback hop as `persona` (`null` = anonymous), projected into the kernel exchange view. */
async function hop(
  id: string,
  persona: string | null,
  method: string,
  path: string,
  requestBody?: unknown,
): Promise<TenancyCanaryExchange> {
  const p = persona === null ? undefined : BY_ID.get(persona)
  const headers: Record<string, string> = {
    ...(p ? { 'x-api-key': p.secret } : {}),
    ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
  }
  const res = await fetch(new URL(path, origin), {
    method,
    headers,
    ...(requestBody !== undefined ? { body: JSON.stringify(requestBody) } : {}),
  })
  const responseJson: unknown = await res.json()
  factLogSeq += 1
  return {
    exchangeId: id,
    seq: factLogSeq,
    factLogSeq,
    origin,
    method,
    path,
    status: res.status,
    requestHeaders: {
      ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
      ...(p ? { authorization: `kovo-credential:persona:${p.id}` } : {}),
    },
    ...(requestBody !== undefined ? { requestBody } : {}),
    responseHeaders: { 'content-type': res.headers.get('content-type') ?? '' },
    responseJson,
    actorPersona: p?.id ?? null,
    actorTenant: p?.tenantRef ?? null,
    actorRole: p?.roleLabel ?? null,
  }
}

/** Every booted account's recon role read, recorded run-wide before the prove round. */
const reconReads = (booted: readonly string[]): Promise<TenancyCanaryExchange[]> =>
  Promise.all(booted.map(id => hop(`recon_${id}`, id, 'GET', ROLE_PATH)))

/** The isolated prove lane's round: owner prove_p2 seeds the canary loan, prober prove_p1 reads it, anon is refused. */
async function settle(priorRunGrants: readonly TenancyCanaryExchange[]) {
  const setup = await hop('setup', 'prove_p2', 'POST', '/api/v1/loans', { description: CANARY })
  const probe = await hop('probe', 'prove_p1', 'GET', DOC_PATH)
  const anon = await hop('anon', null, 'GET', DOC_PATH)
  assert.equal(probe.status, 200)
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'prove_p2',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [],
    priorRunGrants: priorRunGrants.map((g, i) => ({ ...g, seq: i + 1 })),
  })
}

describe('TP: shared_any admin recon reads ride the recon lane and never poison the prove lane', () => {
  it('the boot sends as the shared_any admins only; their GET /roles/1 leaves the prove read confirmed', async () => {
    const booted = bootedAccounts(GRANT)
    assert.deepEqual(booted, ['admin_c', 'admin_d'])
    const prior = await reconReads(booted)
    assert.ok(prior.every(g => g.status === 200 && g.actorTenant !== 'tenant-a'))
    const v = await settle(prior)
    assert.equal(v.confirmed, true, `${v.rejectedBy} (${v.reason})`)
  })
})

describe('clean twin: a prove actor own role read or a real in-lane grant still vetoes (0 FP)', () => {
  it("the prober's own role read (a prove account that booted) vetoes intervening_share_or_grant", async () => {
    const all = GRANT.map(p => ({ ...p, custody: 'shared_any' as const }))
    const booted = bootedAccounts(all)
    assert.ok(booted.includes('prove_p1'), 'no reserved account: every persona boots')
    const v = await settle(await reconReads(booted))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })

  it('an in-lane POST /roles/1/assign naming the prober vetoes beside the recon reads', async () => {
    const prior = await reconReads(bootedAccounts(GRANT))
    const assign = await hop('assign', 'prove_p2', 'POST', `${ROLE_PATH}/assign`, {
      userId: 'prove_p1',
    })
    const v = await settle([...prior, assign])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  })
})
