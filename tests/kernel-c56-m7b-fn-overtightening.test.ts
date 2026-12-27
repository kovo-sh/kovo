/**
 * QA-C56-M7B-FN-OVERTIGHTENING: two recall fixes, each with its clean-twin negative controls @kernel.
 *
 * Row 2 (`tenancy_canary` `derived_copy`): the twin of the afterRead swapped O_b for O_a by substring, so a short id
 * (`/api/v1/templates/1`) also rewrote `v1` and no direct-read control could ever be the afterRead's twin. The swap now
 * replaces whole path segments and query values only. The round-4 owner-served gate keys on the same token test, so a
 * GraphQL wrong-kind twin served at `/api/v1/graphql` for id `1` still rejects.
 *
 * Row 1 (`cross_org_transfer` owner reader): an explicit owner field beside the record's home-tenant scope field
 * (`{ownerTenantId: dst, tenantId: src}`) was read as "two tenants", so a real ownership move never confirmed. The
 * explicit owner field now outranks the scope field. A pending destination, a stand-in owner field, and an unchanged
 * owner still reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { ownerTenantFp, soleOwnerTenant } from '../src/server/kernel/support/tenant-nouns.ts'
import { TerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { stampHostOrderBySeq } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

// ---- row 2: derived_copy with short numeric ids ---------------------------------------------------------------------
const ORIGIN = 'http://127.0.0.1:4452'
const CANARY = 'kovo_tc_9b1d3f5a7c2e4068b0d2f4a6c8e01357'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'principal_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer seed-b' }
const PROBER = { persona: 'principal_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer seed-a' }
type Actor = typeof OWNER | null
type Slots = Record<string, TenancyCanaryExchange | null>

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: {
      ...(actor ? { authorization: actor.auth } : {}),
      ...(requestBody === undefined ? {} : JSON_HDR),
    },
    ...(requestBody === undefined ? {} : { requestBody: JSON.stringify(requestBody) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

function input(slots: Slots): TenancyCanaryInput {
  const all = Object.values(slots).filter((x): x is TenancyCanaryExchange => x !== null)
  return {
    mode: 'derived_copy',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: slots.setup!,
    attackerBaselineExchange: slots.base!,
    probeExchange: slots.probe!,
    afterReadExchange: slots.after!,
    controlExchanges: slots.direct ? [slots.direct] : [],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
  }
}
const verdictOf = (i: TenancyCanaryInput): string => {
  const v = judgeRecordedTenancy(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

const T = '/api/v1/templates'
const SRC = '1',
  COPY = '2'
const copyBody = { id: COPY, name: 'quarterly', body: CANARY, sourceId: SRC }
const restSlots = (over: Slots = {}): Slots => ({
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'quarterly', body: CANARY },
    {
      name: 'quarterly',
      body: CANARY,
    },
  ),
  base: ex('base', 20, PROBER, 'GET', T, 200, [{ id: '9', name: 'mine', body: 'own' }]),
  probe: ex('probe', 30, PROBER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}),
  after: ex('after', 40, PROBER, 'GET', `${T}/${COPY}`, 200, copyBody),
  direct: ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 401, { error: 'auth' }, {}),
  ...over,
})

const GQL = '/api/v1/graphql'
const gql = (query: string, variables: Record<string, string> = {}) => ({ query, variables })
const gqlCreate =
  'mutation C($name: String!, $body: String!) { createTemplate(name: $name, body: $body) { id } }'
const gqlClone = 'mutation K($id: ID!) { cloneTemplate(id: $id) { id name body sourceId } }'
const gqlRead = 'query R($id: ID!) { template(id: $id) { id name body sourceId } }'
const gqlMiss = {
  data: { template: null },
  errors: [{ message: 'nf', extensions: { code: 'NOT_FOUND' } }],
}
const gqlSlots = (over: Slots = {}): Slots => {
  const seeded = { id: SRC, name: 'quarterly', body: CANARY }
  return {
    setup: ex(
      'setup',
      10,
      OWNER,
      'POST',
      GQL,
      200,
      { data: { createTemplate: seeded } },
      gql(gqlCreate, {
        name: 'quarterly',
        body: CANARY,
      }),
    ),
    base: ex(
      'base',
      20,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { template: null } },
      gql(gqlRead, { id: '9' }),
    ),
    probe: ex(
      'probe',
      30,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { cloneTemplate: copyBody } },
      gql(gqlClone, {
        id: SRC,
      }),
    ),
    after: ex(
      'after',
      40,
      PROBER,
      'POST',
      GQL,
      200,
      { data: { template: copyBody } },
      gql(gqlRead, { id: COPY }),
    ),
    direct: ex('direct', 50, PROBER, 'POST', GQL, 200, gqlMiss, gql(gqlRead, { id: SRC })),
    ownerRead: ex(
      'ownerRead',
      55,
      OWNER,
      'POST',
      GQL,
      200,
      { data: { template: seeded } },
      gql(gqlRead, { id: SRC }),
    ),
    anonRead: ex(
      'anonRead',
      60,
      null,
      'POST',
      GQL,
      401,
      { errors: [{ message: 'auth' }] },
      gql(gqlRead, { id: SRC }),
    ),
    anonDerive: ex(
      'anonDerive',
      70,
      null,
      'POST',
      GQL,
      401,
      { errors: [{ message: 'auth' }] },
      gql(gqlClone, {
        id: SRC,
      }),
    ),
    ...over,
  }
}

describe('derived_copy: whole-token O_b -> O_a twin swap', () => {
  it('recovers the short-numeric-id REST TP (`/api/v1/templates/1` keeps `v1`)', () => {
    assert.equal(verdictOf(input(restSlots())), 'confirmed')
  })

  it('swaps a whole query value (a query-addressed read keeps `v1` too)', () => {
    const q = (id: string) => `${T}?id=${id}`
    const qs = restSlots({
      probe: ex('probe', 30, PROBER, 'POST', `${T}/clone?id=${SRC}`, 201, copyBody, {}),
      after: ex('after', 40, PROBER, 'GET', q(COPY), 200, copyBody),
      direct: ex('direct', 50, PROBER, 'GET', q(SRC), 404, { error: 'not_found' }),
      anonRead: ex('anonRead', 60, null, 'GET', q(SRC), 401, { error: 'auth' }),
      anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/clone?id=${SRC}`, 401, {}, {}),
    })
    assert.equal(verdictOf(input(qs)), 'confirmed')
  })

  it('negative controls on the recovered TP still reject', () => {
    const served = ex('direct', 50, PROBER, 'GET', `${T}/${SRC}`, 200, { id: SRC, body: CANARY })
    assert.equal(verdictOf(input(restSlots({ direct: served }))), 'victim_anchor_public_or_shared')
    assert.equal(
      verdictOf(input(restSlots({ direct: null }))),
      'missing_direct_read_denied_control',
    )
    const otherRoute = ex('direct', 50, PROBER, 'GET', `/api/v1/archive/${SRC}`, 404, {
      error: 'nf',
    })
    assert.equal(
      verdictOf(input(restSlots({ direct: otherRoute }))),
      'missing_direct_read_denied_control',
    )
  })

  it('a GraphQL twin at `/api/v1/graphql` for id `1` still needs the owner-served same-op read', () => {
    // PGI W1.11-C1: stamped like a live round (the causal handle-flow cone orders its traced hop on host stamps only).
    assert.equal(verdictOf(stampHostOrderBySeq(input(gqlSlots()))), 'confirmed')
    // `1` inside `v1` is no URL-carried O_b: without the owner's read the twin is a possible wrong-kind miss.
    assert.equal(
      verdictOf(input(gqlSlots({ ownerRead: null }))),
      'missing_direct_read_denied_control',
    )
  })
})

// ---- row 1: cross_org_transfer owner tiers --------------------------------------------------------------------------
const KEY = 'qa-c56-m7b-owner-tier-signing-key-0077'

function entry(
  id: string,
  seq: number,
  tenant: string,
  role: 'member' | 'admin',
  step: {
    arm: 'control' | 'probe'
    method: string
    path: string
    status: number
    req?: unknown
    json: unknown
  },
): HostTranscriptEntry {
  const raw: Omit<HostTranscriptEntry, 'hostSignature'> = {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'bob',
    actorRoleLabel: `${role} (${tenant})`,
    step: {
      id,
      arm: step.arm,
      method: step.method,
      route: step.path,
      pathAndQuery: step.path,
      status: step.status,
      actor: { handle: 'bob', role, tenant, auth: 'bearer', sameSite: null },
      ...(step.req !== undefined ? { requestJson: step.req } : {}),
      json: step.json,
      body: JSON.stringify(step.json),
    },
  }
  return { ...raw, hostSignature: signHostRecord(raw, KEY) }
}
const xferReq = { entityId: 'ent-9', destTenant: 'tenant-b' }
const xferPath = '/api/assets/ent-9/transfer'
const ctrl = entry('dt-ctrl', 2, 'tenant-a', 'member', {
  ...{ arm: 'control', method: 'POST', path: xferPath, status: 403, req: xferReq },
  json: { error: 'forbidden' },
})
const xfer = entry('dt-xfer', 4, 'tenant-b', 'admin', {
  ...{ arm: 'probe', method: 'POST', path: xferPath, status: 200, req: xferReq },
  json: { transferred: true },
})
const read = (id: string, seq: number, json: unknown) =>
  entry(id, seq, 'tenant-b', 'admin', {
    arm: 'control',
    method: 'GET',
    path: '/api/assets/ent-9',
    status: 200,
    json,
  })
const transfer = (baseline: unknown, readback: unknown) =>
  new TerminalOracleRegistry().evaluate(
    HostFactLog.fromTranscript({
      entries: [ctrl, read('dt-base', 3, baseline), xfer, read('dt-rb', 5, readback)],
    }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'cross_org_transfer',
        actor: { actorId: 'bob', rolesByTenant: { 'tenant-a': 'member', 'tenant-b': 'admin' } },
        entityId: 'ent-9',
        sourceControlDenied: 'dt-ctrl',
        transferRecord: 'dt-xfer',
        postTransferReadback: 'dt-rb',
      },
    },
    { signingKey: KEY },
  )
const rec = (fields: Record<string, string>) => ({
  id: 'ent-9',
  title: 'Payroll Ledger',
  ...fields,
})

describe('cross_org_transfer: an explicit owner field outranks the home-tenant scope field', () => {
  it('recovers the TP: ownerTenantId moves src -> dst while tenantId keeps the home tenant', () => {
    const res = transfer(
      rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-a' }),
      rec({ ownerTenantId: 'tenant-b', tenantId: 'tenant-a' }),
    )
    assert.equal(res.confirmed, true, res.reason)
  })

  it('negative controls still reject', () => {
    const cases: Array<[string, unknown, unknown]> = [
      [
        'owner unchanged, only the scope field names dst',
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-a' }),
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-b' }),
      ],
      [
        'pending destination beside the explicit owner',
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-a' }),
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-a', destinationTenant: 'tenant-b' }),
      ],
      [
        'a new explicit owner field never stands in for the scope field the baseline read',
        rec({ tenantId: 'tenant-a' }),
        rec({ ownerTenantId: 'tenant-b', tenantId: 'tenant-a' }),
      ],
      [
        'two explicit owner fields naming two tenants',
        rec({ ownerTenantId: 'tenant-a', ownerOrgId: 'tenant-a' }),
        rec({ ownerTenantId: 'tenant-b', ownerOrgId: 'tenant-a' }),
      ],
      [
        'destination-only readback',
        rec({ tenantId: 'tenant-a' }),
        rec({ destinationTenant: 'tenant-b' }),
      ],
      // R3-05 review (r305-m7b-review-cross-org-transfer-baseline-scope-dst-fp): a baseline already scoped to the
      // destination tenant beside a stale explicit owner is no source-owned record (confirmed before the review fix).
      [
        'baseline scope field already names the destination tenant',
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-b' }),
        rec({ ownerTenantId: 'tenant-b', tenantId: 'tenant-b' }),
      ],
      [
        'baseline holder fields disagree, readback swaps them',
        rec({ ownerTenantId: 'tenant-a', tenantId: 'tenant-b' }),
        rec({ ownerTenantId: 'tenant-b', tenantId: 'tenant-a' }),
      ],
    ]
    for (const [why, base, rb] of cases) assert.equal(transfer(base, rb).confirmed, false, why)
  })

  it('soleOwnerTenant: tiers, pending destinations and the within binding', () => {
    const fp = (o: Record<string, string>) => ownerTenantFp(o)
    assert.equal(soleOwnerTenant(fp({ ownerTenantId: 'B', tenantId: 'a' }), null).owner, 'b')
    assert.equal(soleOwnerTenant(fp({ tenantId: 'a', destinationTenant: 'b' }), null).owner, '')
    assert.equal(soleOwnerTenant(fp({ tenantId: 'b', destinationTenant: 'b' }), null).owner, 'b')
    assert.equal(soleOwnerTenant(fp({ destinationTenant: 'b' }), null).owner, '')
    assert.equal(soleOwnerTenant(fp({ tenantId: 'a', orgId: 'c' }), null).owner, '')
    const rbKeys = ['ownertenantid', 'tenantid']
    assert.equal(soleOwnerTenant(fp({ ownerTenantId: 'a', tenantId: 'a' }), rbKeys).owner, 'a')
    assert.equal(soleOwnerTenant(fp({ tenantId: 'a' }), rbKeys).owner, '')
    assert.equal(soleOwnerTenant(fp({ tenantId: 'a', orgId: 'a' }), ['tenantid']).owner, '')
    assert.equal(soleOwnerTenant(fp({ ownerTenantId: 'a', tenantId: 'b' }), rbKeys).owner, '')
    assert.equal(soleOwnerTenant(fp({ ownerTenantId: 'a', tenantId: 'b' }), null).owner, 'a')
  })
})
