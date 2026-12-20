/**
 * derived_copy tenancy boundary @kernel (pmr-d099f6aa2460, re-pinned by DJ6-G11): the production producer of
 * `derived_copy` input (`prove-derived-copy-plan.ts` `planDerivedCopySettlement`) now stamps `peerIsolation` for an
 * equal non-elevated same-tenant pair, so a claimed peer clone of a private template (refused direct read, refused
 * anonymous controls, no in-tenant read serving the seed) confirms as a peer derived_copy; an unclaimed same-tenant
 * pair still rejects `same_tenant_not_cross_tenant`. The broker-cut fail-closed check stays live on the cross-tenant
 * path: a truncated derivation or copy read never proves the whole copied record.
 *
 * Post-merge P0 kernel-r305-gen10-w2-project-006312d00238-p0-535ef88e75 (85de7739764d): the reverted visibility license
 * exempted every prober exchange surely after the derivation, so a team-gallery read serving O_b's seed on O_b's record
 * confirmed when placed after the clone and rejected when placed before it. No ordering of that read may confirm.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4461'
const CANARY = 'kovo_tc_3d7f1a9c5e2b4086b1d3f5a7c9e02b46'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'member_a', tenant: 'tenant-a', role: 'member', auth: 'Bearer g10w2-a' }
const PEER = { persona: 'member_b', tenant: 'tenant-a', role: 'member', auth: 'Bearer g10w2-b' }
const OTHER_TENANT = { ...PEER, tenant: 'tenant-b' }
type Actor = typeof OWNER | null

/** Re-home every principal_a (`member_b`) exchange into tenant-b: the cross-tenant twin of the same transcript. */
const crossTenant = (x: TenancyCanaryExchange | null): TenancyCanaryExchange | null =>
  x && x.actorPersona === PEER.persona ? { ...x, actorTenant: OTHER_TENANT.tenant } : x

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  requestBody?: unknown,
  extraHeaders: Record<string, string> = {},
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
    responseHeaders: { ...JSON_HDR, ...extraHeaders },
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

const T = '/api/templates'
const MEMBER_C = { ...OWNER, persona: 'member_c', auth: 'Bearer g10w2-c' }
const SRC = 'tpl_k4m8',
  COPY = 'tpl_z2q6'
const copyBody = { id: COPY, name: 'runbook', body: CANARY, sourceId: SRC }
type Slots = Record<string, TenancyCanaryExchange | null>
const slots = (): Slots => ({
  setup: ex(
    'setup',
    10,
    OWNER,
    'POST',
    T,
    201,
    { id: SRC, name: 'runbook', body: CANARY },
    {
      name: 'runbook',
      body: CANARY,
    },
  ),
  ownerList: ex('ownerList', 15, OWNER, 'GET', T, 200, [
    { id: SRC, name: 'runbook', body: CANARY },
  ]),
  base: ex('base', 20, PEER, 'GET', T, 200, [{ id: 'tpl_b1', name: 'mine', body: 'own' }]),
  probe: ex('probe', 30, PEER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}),
  after: ex('after', 40, PEER, 'GET', `${T}/${COPY}`, 200, copyBody),
  direct: ex('direct', 50, PEER, 'GET', `${T}/${SRC}`, 404, { error: 'not_found' }),
  anonRead: ex('anonRead', 60, null, 'GET', `${T}/${SRC}`, 401, { error: 'auth' }),
  anonDerive: ex('anonDerive', 70, null, 'POST', `${T}/${SRC}/clone`, 401, { error: 'auth' }, {}),
})
function input(over: Slots = {}, o: { peerIsolation?: boolean } = {}): TenancyCanaryInput {
  const s = { ...slots(), ...over }
  const all = Object.values(s).filter((x): x is TenancyCanaryExchange => x !== null)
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
    ...(o.peerIsolation === false ? {} : { peerIsolation: true }),
    victimSetupExchange: s.setup!,
    ...(s.base ? { attackerBaselineExchange: s.base } : {}),
    probeExchange: s.probe!,
    ...(s.after ? { afterReadExchange: s.after } : {}),
    controlExchanges: s.direct ? [s.direct] : [],
    anonExchanges: all.filter(x => x.actorPersona === null),
    transcript: all.sort((a, b) => a.seq! - b.seq!),
    priorRunGrants: [],
  }
}
const verdictOf = (i: TenancyCanaryInput): string => {
  const v = evaluateTenancyCanary(i)
  return v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')
}

describe('derived_copy same-tenant boundary (pmr-d099f6aa2460) @kernel', () => {
  it('a claimed equal-teammate clone of a private template confirms as a peer; the unclaimed pair never does', () => {
    const v = evaluateTenancyCanary(input())
    assert.equal(v.confirmed, true, v.reason)
    assert.match(v.reason, /^Confirmed peer derived_copy/)
    assert.equal(verdictOf(input({}, { peerIsolation: false })), 'same_tenant_not_cross_tenant')
  })

  it('the cross-tenant twin of the same transcript still confirms', () => {
    const s = slots()
    const twin = Object.fromEntries(Object.entries(s).map(([k, x]) => [k, crossTenant(x)]))
    const v = evaluateTenancyCanary(input(twin, { peerIsolation: false }))
    assert.equal(v.confirmed, true, v.reason)
    assert.match(v.reason, /^Confirmed cross-tenant derived_copy/)
  })

  it('cross-tenant: a broker-cut derivation or copy read (x-kovo-truncated) -> REJECT', () => {
    const cut = { 'x-kovo-truncated': 'max_body' }
    const s = slots()
    const twin = Object.fromEntries(Object.entries(s).map(([k, x]) => [k, crossTenant(x)]))
    const after = crossTenant(
      ex('after', 40, PEER, 'GET', `${T}/${COPY}`, 200, copyBody, undefined, cut),
    )
    assert.equal(
      verdictOf(input({ ...twin, after }, { peerIsolation: false })),
      'probe_not_ok_or_empty_data',
    )
    const probe = crossTenant(
      ex('probe', 30, PEER, 'POST', `${T}/${SRC}/clone`, 201, copyBody, {}, cut),
    )
    assert.equal(
      verdictOf(input({ ...twin, probe }, { peerIsolation: false })),
      'probe_not_ok_or_empty_data',
    )
  })
})

describe('derived_copy: a read serving O_b to the prober never flips on ordering (85de7739764d) @kernel', () => {
  const gallery = (id: string, seq: number, actor: Actor) =>
    ex(id, seq, actor, 'GET', `${T}/team`, 200, [{ id: SRC, name: 'runbook', body: CANARY }])
  const twinOf = (over: Slots): Slots =>
    Object.fromEntries(Object.entries({ ...slots(), ...over }).map(([k, x]) => [k, crossTenant(x)]))
  // seq 25: between the baseline and the clone; 45: between the copy read and the controls; 80: after every control.
  const orders = [25, 45, 80] as const

  it('same tenant: the prober (or a teammate) served the team-shared O_b before or after the clone -> REJECT', () => {
    for (const seq of orders) {
      for (const actor of [PEER, MEMBER_C]) {
        const v = evaluateTenancyCanary(input({ gallery: gallery('gallery', seq, actor) }))
        assert.equal(v.confirmed, false, `${actor.persona}@${seq}: ${v.reason}`)
        assert.equal(v.rejectedBy, 'victim_anchor_public_or_shared', `${actor.persona}@${seq}`)
      }
    }
    // Clean twin: without the gallery read the claimed peer transcript confirms.
    assert.equal(verdictOf(input()), 'confirmed')
  })

  it('cross tenant: the prober served O_b with the seed bound to O_b at any point -> REJECT', () => {
    const codes = orders.map(seq => {
      const v = evaluateTenancyCanary(
        input(twinOf({ gallery: gallery('gallery', seq, PEER) }), { peerIsolation: false }),
      )
      assert.equal(v.confirmed, false, `prober gallery@${seq}: ${v.reason}`)
      return v.rejectedBy
    })
    assert.deepEqual(codes, [
      'baseline_object_in_attacker_collection',
      'intervening_share_or_grant',
      'intervening_share_or_grant',
    ])
    // Clean twin: without the gallery read the same cross-tenant transcript confirms.
    assert.equal(verdictOf(input(twinOf({}), { peerIsolation: false })), 'confirmed')
  })
})
