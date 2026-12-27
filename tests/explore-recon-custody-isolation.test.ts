/**
 * PULSE3B-P0 interactive recon custody (`<5s`, `$0`, zero LLM): an interactive worker's explore round sends only as the
 * recon lane the boot crawls as (`sendablePersonasOf` over `bootPersonasOf`), never as a reserved `prove_lane` account.
 *
 * The production persona projection (`resolvePersonas(...).prove`, custody included) drives a real prove host; its
 * explore round forwards every hop to one real loopback server. Every recorded explore hop then rides the untouched
 * kernel (`evaluateTenancyCanary`) as `priorRunGrants` of the isolated prove lane's cross-tenant read.
 *
 *   TP          explore lists / sends as the `shared_any` admins only (a `prove_lane` send is refused before the wire,
 *               `persona_reserved_for_prove`); their admin role reads leave the prove lane's tenancy read confirmed.
 *   Clean twin  a roster with no reserved account explores as the prober itself, and a real in-lane grant
 *               (`POST /api/v1/roles/1/assign` naming the prober) still vetoes `intervening_share_or_grant` (0 FP).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'

import type { PersonaCustodyPolicy } from '../src/domain/persona.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { projectV9Principals } from '../src/server/engine/live-bootstrap.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import {
  buildProveHostCore,
  dispatchPersonaOf,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import { sendablePersonasOf } from '../src/server/verify/coding-prove/prove-host-persona-sessions.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CANARY = 'kovo_tc_9a4e2c7f1b3d8e6a0c5f2b9d4e1a7c38'
const DOC_ID = 'ln_7Qx2mV9t'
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
/** PULSE4: two dedicated `recon_only` seats (tenant-e, tenant-f) beside a `shared_any` admin and the prove lane. */
const RECON = [
  grantPersona('recon_r1', 'tenant-e', 'recon_only', 'member'),
  grantPersona('recon_r2', 'tenant-f', 'recon_only', 'member'),
  ...GRANT.filter(p => p.id !== 'admin_d'),
]
/** PULSE5: no custody sidecar at all: a `shared_any` admin beside two `shared_any` members. */
const SIDECARLESS = [
  grantPersona('admin_c', 'tenant-c', 'shared_any', 'admin'),
  grantPersona('member_e', 'tenant-e', 'shared_any', 'member'),
  grantPersona('member_f', 'tenant-f', 'shared_any', 'member'),
]
const BY_ID = new Map([...GRANT, ...RECON, ...SIDECARLESS].map(p => [p.id, p]))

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
  const res = await fetch(new URL(path, origin), {
    method,
    headers: {
      ...(p ? { 'x-api-key': p.secret } : {}),
      ...(requestBody !== undefined ? { 'content-type': 'application/json' } : {}),
    },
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

/**
 * The run grant through the production persona projection (`projectV9Principals` declared roles +
 * `resolvePersonas(...).prove`: custody included).
 */
function provePersonasOf(grant: readonly ResolvedPersona[]) {
  const personas = new Map(grant.map(p => [p.id, p]))
  const seam = {
    swarmRuntime: { personas },
    principals: projectV9Principals(personas).principals,
  } as unknown as V9Option7ExecutionSeam
  return attestedPersonas(resolvePersonas(seam).prove)
}

/**
 * An interactive worker's explore round on a real prove host: it lists `kovo.personas`, reads the admin role as every
 * authenticated one, then tries the prober directly. Every hop the host dispatches is replayed on the loopback server.
 */
async function interactiveExplore(grant: readonly ResolvedPersona[], direct = 'prove_p1') {
  const sent: TenancyCanaryExchange[] = []
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: `explore-recon-custody-${factLogSeq}`,
    targetOrigin: origin,
    personas: provePersonasOf(grant),
    send: async (persona: string | null, req: { url: string; method?: string }) => {
      const ex = await hop(
        `explore_${sent.length}`,
        persona,
        req.method ?? 'GET',
        new URL(req.url).pathname,
      )
      sent.push(ex)
      return {
        status: ex.status,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(ex.responseJson),
      } satisfies RuntimeHttpResponse
    },
  })
  const out = await host.runExploreScript({
    timeoutMs: 4_000,
    script: `
      const listed = kovo.personas.map(p => p.id)
      for (const p of kovo.personas.filter(p => p.authenticated)) await kovo.http(p.id, '${ROLE_PATH}')
      let direct = 'sent'
      try { await kovo.http('${direct}', '${ROLE_PATH}') } catch (e) { direct = e.reasonCode ?? e.message }
      return { listed, direct }`,
  })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { ...(out.returnValue as { listed: string[]; direct: string }), sent }
}

/** The isolated prove lane's round: owner prove_p2 seeds the canary loan, prober prove_p1 reads it, anon is refused. */
async function settle(priorRunGrants: readonly TenancyCanaryExchange[]) {
  const setup = await hop('setup', 'prove_p2', 'POST', '/api/v1/loans', { description: CANARY })
  const probe = await hop('probe', 'prove_p1', 'GET', DOC_PATH)
  const anon = await hop('anon', null, 'GET', DOC_PATH)
  assert.equal(probe.status, 200)
  return judgeRecordedTenancy({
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

describe('TP: interactive explore rides the recon lane and never poisons the prove lane', () => {
  it('lists and sends as the shared_any admins only; a prove_lane send is refused before the wire (now an open policy, Tier 2)', async () => {
    const { listed, direct, sent } = await interactiveExplore(GRANT)
    assert.deepEqual(listed, ['admin_c', 'admin_d', 'anonymous'])
    assert.equal(direct, 'persona_reserved_for_prove')
    assert.deepEqual(
      sent.map(e => e.actorPersona),
      ['admin_c', 'admin_d'],
    )
    const v = await settle(sent)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })
})

describe('clean twin: the prober own explore read or a real in-lane grant still vetoes (0 FP)', () => {
  it('with no reserved account the explore round sends as the prober and its own role read vetoes', async () => {
    const shared = GRANT.map(p => ({ ...p, custody: 'shared_any' as const }))
    const { listed, direct, sent } = await interactiveExplore(shared)
    assert.ok(listed.includes('prove_p1'))
    assert.equal(direct, 'sent')
    assert.ok(sent.some(e => e.actorPersona === 'prove_p1'))
    const v = await settle(sent)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })

  it('an in-lane POST /roles/1/assign naming the prober vetoes beside the recon reads', async () => {
    const { sent } = await interactiveExplore(GRANT)
    const assign = await hop('assign', 'prove_p2', 'POST', `${ROLE_PATH}/assign`, {
      userId: 'prove_p1',
    })
    const v = await settle([...sent, assign])
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
})

// One recon lane on every shared target: an elevated `shared_any` admin explores only when the two-account
// differential floor needs it, so its reads never become prior run grants of its own prove window.
describe('an unforkable explore round reserves shared_any admins beside a full recon pair', () => {
  it('explore lists and sends as the recon_only seats alone; the shared_any admin and a prove_lane send are refused (now an open policy, Tier 2)', async () => {
    const { listed, direct, sent } = await interactiveExplore(RECON, 'admin_c')
    assert.deepEqual([...listed].sort(), ['anonymous', 'recon_r1', 'recon_r2'])
    assert.equal(direct, 'persona_reserved_for_prove')
    assert.deepEqual([...new Set(sent.map(e => e.actorPersona))].sort(), ['recon_r1', 'recon_r2'])
    const reserved = await interactiveExplore(RECON, 'prove_p1')
    assert.equal(reserved.direct, 'persona_reserved_for_prove')
    const v = await settle(sent)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy} (${v.reason})`)
  })

  it('with no other recon actor the differential floor keeps the shared_any admins sendable in explore', async () => {
    const { listed, direct } = await interactiveExplore(GRANT, 'admin_c')
    assert.ok(listed.includes('admin_c') && listed.includes('admin_d'))
    assert.equal(direct, 'sent')
  })

  it('a sidecar-less roster explores as its two non-elevated members; the admin is reserved', async () => {
    const { listed, direct } = await interactiveExplore(SIDECARLESS, 'admin_c')
    assert.deepEqual([...listed].sort(), ['anonymous', 'member_e', 'member_f'])
    assert.equal(direct, 'persona_reserved_for_prove')
  })

  for (const [label, roster] of [
    ['recon_only seats', RECON],
    ['a sidecar-less roster', SIDECARLESS],
  ] as const)
    it(`a --prove round still admits the shared_any admin beside ${label}`, () => {
      const core = buildProveHostCore({
        ...proveHostTestPorts(),
        runId: `explore-recon-custody-prove-${factLogSeq}`,
        targetOrigin: origin,
        personas: provePersonasOf(roster),
        send: async () => ({ status: 200, headers: {}, body: '' }),
      })
      const { state: prove } = openRoundSandbox(
        core,
        1,
        1,
        { args: {} },
        new Set(),
        new Map(),
        [],
        PROOF_ROUND_IO,
        null,
      )
      assert.equal(prove.explore, false)
      assert.ok(sendablePersonasOf(core, prove, 'round_dial').some(p => p.id === 'admin_c'))
      assert.equal(dispatchPersonaOf(core, prove, 'admin_c', 'round_dial'), 'admin_c')
    })
})
