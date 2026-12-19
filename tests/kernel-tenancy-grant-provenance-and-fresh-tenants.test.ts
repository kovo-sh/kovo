/**
 * Causal grant provenance (M5) and the fresh-tenant provisioning premise (H2): wire-first grant vetoes with no English
 * share / visibility / grant vocabulary (`src/server/kernel/support/tenancy-grant-provenance.ts`), plus the tenancy
 * canary end-to-end twin pair through `priorRunGrantVeto`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  causalGrantProvenanceVeto,
  FRESH_TENANTS_UNATTESTED,
  type FreshTenantAttestation,
  type ProvenanceExchange,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'

const PROBER_ID = 'usr_Bq7Xk2Lm9Pz4'
const DOC = 'doc_Wn4Tz8Kq2Rv6'
const TOKEN = 'lnk_Zr8Qw3Nx6Lp2Vt5'
const WS = 'ws_Pq8Lm3Xz7Kc2'
const ATTESTED: FreshTenantAttestation = {
  kind: 'attested',
  freshTenantsAttested: true,
  noPreRunCrossTenantLinks: true,
}

type Port = ProvenanceExchange
const port = (p: Partial<Port> & Pick<Port, 'id'>): Port => ({
  role: 'timeline',
  scope: 'proof',
  sameOperationAsProbe: false,
  sameTargetAsRunOwner: false,
  principal: 'owner',
  refused: false,
  committedWrite: false,
  requestText: '',
  responseJson: undefined,
  responseText: '',
  ...p,
})
const json = (j: unknown): Pick<Port, 'responseJson' | 'responseText'> => ({
  responseJson: j,
  responseText: JSON.stringify(j),
})
/** Sealed host order = array order; `unordered` ids order nothing. */
function veto(
  xs: readonly Port[],
  o: {
    attestation?: FreshTenantAttestation
    unordered?: readonly string[]
    minted?: string[]
    probedObjectIds?: readonly string[]
  } = {},
) {
  const un = new Set(o.unordered ?? [])
  return causalGrantProvenanceVeto({
    exchanges: xs,
    before: (a, b) => !un.has(a.id) && !un.has(b.id) && xs.indexOf(a) < xs.indexOf(b),
    attestation: o.attestation ?? FRESH_TENANTS_UNATTESTED,
    hostMinted: new Set(o.minted ?? []),
    probedObjectIds: new Set(o.probedObjectIds ?? []),
  })
}

const me = port({
  id: 'me',
  principal: 'prober',
  requestText: '/api/me',
  ...json({ id: PROBER_ID }),
})
const setup = (body: object = {}): Port =>
  port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/docs\n${JSON.stringify(body)}`,
    ...json({ id: DOC, ...body }),
  })
const probe = port({
  id: 'prb',
  role: 'probe',
  sameOperationAsProbe: true,
  principal: 'prober',
  requestText: `/api/docs/${DOC}`,
  ...json({ id: DOC }),
})

test('clean twin: an anchor and window naming nothing the prober was issued grant nothing', () => {
  assert.equal(veto([me, setup({ title: 'quarterly' }), probe]), null)
})

test('I3: the anchor naming a prober-issued value vetoes under a neutral key', () => {
  assert.deepEqual(veto([me, setup({ reviewer: PROBER_ID }), probe]), {
    kind: 'prober_identity_in_anchor',
    exchangeId: 'setup',
  })
  // A value some owner exchange held before the prober was issued it is not the prober's identity: only the unattested
  // fresh-tenant premise (a pre-run link both tenants reach) still fails closed on it.
  const ownerFirst = port({ id: 'own', requestText: '/api/x', ...json({ ref: PROBER_ID }) })
  const xs = [ownerFirst, me, setup({ reviewer: PROBER_ID }), probe]
  assert.equal(veto(xs, { attestation: ATTESTED }), null)
  assert.equal(veto(xs)?.kind, 'unattested_cross_tenant_link')
})

test('I3 fail closed: an unreadable anchor request may name the prober identity', () => {
  const opaque = { ...setup(), requestText: null }
  assert.equal(veto([me, opaque, probe])?.kind, 'prober_identity_in_anchor')
  assert.equal(veto([opaque, probe]), null) // no prober identity issued: nothing to name
})

test('I8: any committed owner write before the probe explicitly sending prober identity vetoes; post-probe or refused does not', () => {
  const add = (id: string, committed: boolean): Port =>
    port({
      id,
      committedWrite: committed,
      requestText: `/api/docs/${DOC}/watchers\n{"user":"${PROBER_ID}"}`,
      ...json({ ok: true }),
    })
  assert.deepEqual(veto([me, setup(), add('w', true), probe]), {
    kind: 'prober_identity_in_window_write',
    exchangeId: 'w',
  })
  const attested = { attestation: ATTESTED }
  // R3-05 review: a pre-anchor committed owner write explicitly sending PROBER_ID seats the prober (vetoes even attested).
  assert.deepEqual(veto([me, add('w', true), setup(), probe], attested), {
    kind: 'prober_identity_in_window_write',
    exchangeId: 'w',
  })
  assert.equal(veto([me, setup(), probe, add('w', true)], attested), null) // post-probe cannot have authorized probe
  assert.equal(veto([me, setup(), add('w', false), probe], attested), null) // refused: never committed
  // Unreadable pre-anchor write (not in anchor..probe window) does not false-veto; unreadable in-window write does.
  assert.equal(veto([me, { ...add('w', true), requestText: null }, setup(), probe], attested), null)
  assert.equal(
    veto([me, setup(), { ...add('w', true), requestText: null }, probe], attested)?.kind,
    'prober_identity_in_window_write',
  )
  // An unordered write may lie in the window: fail closed.
  assert.equal(
    veto([me, add('w', true), setup(), probe], { unordered: ['w'] })?.kind,
    'prober_identity_in_window_write',
  )
})

test('I2: a value minted by an owner write on the proof object and later sent by the prober vetoes', () => {
  const mint = port({
    id: 'mint',
    committedWrite: true,
    requestText: `/api/docs/${DOC}/links`,
    ...json({ token: TOKEN }),
  })
  const redeem = (refused: boolean): Port =>
    port({ id: 'redeem', principal: 'prober', refused, requestText: `/api/redeem/${TOKEN}` })
  assert.deepEqual(veto([setup(), mint, redeem(false), probe]), {
    kind: 'minted_value_redeemed_by_prober',
    exchangeId: 'mint',
  })
  assert.equal(veto([setup(), mint, redeem(true), probe]), null) // refused redemption redeemed nothing
  // A write that never acts on the proof object (an unrelated create) mints no grant for it.
  const unrelated = { ...mint, requestText: '/api/notes' }
  assert.equal(veto([setup(), unrelated, redeem(false), probe]), null)
  // An unreadable prober request may carry the minted value.
  assert.equal(
    veto([setup(), mint, { ...redeem(false), requestText: null }, probe])?.kind,
    'minted_value_redeemed_by_prober',
  )
})

test('H2: unattested fresh tenants fail closed on a pre-run value both tenants reach', () => {
  const list = port({
    id: 'list',
    principal: 'prober',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  const inWs = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/workspaces/${WS}/docs`,
    ...json({ id: DOC, workspace: WS }),
  })
  // The owner already held the workspace before the prober's listing: not the prober's identity, a pre-run link.
  const ownerWs = port({ id: 'own_ws', requestText: `/api/workspaces/${WS}`, ...json({ id: WS }) })
  assert.deepEqual(veto([ownerWs, list, inWs, probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'list',
  })
  assert.equal(veto([ownerWs, list, inWs, probe], { attestation: ATTESTED }), null)
  // Listed to the prober first, the workspace is prober-issued: the anchor naming it vetoes even when attested.
  assert.equal(
    veto([list, inWs, probe], { attestation: ATTESTED })?.kind,
    'prober_identity_in_anchor',
  )
  // R3-05 review: only host-minted run canaries are issued in-run without a pre-run shared container; an owner write
  // returning WS before the prober lists it may be creating WS inside a pre-run shared org or echoing a session workspace.
  const minted = port({
    id: 'ws_create',
    committedWrite: true,
    requestText: '/api/workspaces',
    ...json({ id: WS }),
  })
  assert.deepEqual(veto([minted, list, inWs, probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'list',
  })
  assert.equal(veto([ownerWs, list, inWs, probe], { minted: [WS] }), null)
  // The probe's own response is the claimed leak, never a prior reach.
  assert.equal(veto([inWs, { ...probe, ...json({ id: DOC, workspace: WS }) }]), null)
})

test('H2: a link binds the proof; a prior round probing an earlier owner object is no link', () => {
  const SLUG = '6b1f0c9e2d4a8b7c5e3f1a0d9c8b7e6f'
  const OLD = 'doc_Rv4Tn8Wq2Lp6'
  // Round 1 (run-wide only): the owner creates an earlier object with a host-formatted slug, the prober attacks it.
  const oldSetup = port({
    id: 'r1_setup',
    scope: 'run',
    committedWrite: true,
    requestText: `/api/docs\n{"slug":"${SLUG}"}`,
    ...json({ id: OLD, slug: SLUG }),
  })
  const oldProbe = port({
    id: 'r1_prb',
    scope: 'run',
    sameOperationAsProbe: true,
    principal: 'prober',
    committedWrite: true,
    requestText: `/api/docs/${OLD}`,
    ...json({ id: OLD, slug: SLUG }),
  })
  const oldRead = port({
    id: 'r1_read',
    scope: 'run',
    requestText: `/api/docs/${OLD}`,
    ...json({ slug: SLUG }),
  })
  assert.equal(veto([oldSetup, oldProbe, oldRead, setup(), probe]), null)
  // The same value on the settling proof's own anchor binds the proof: it vetoes.
  assert.deepEqual(veto([oldSetup, oldProbe, oldRead, setup({ slug: SLUG }), probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'r1_prb',
  })
  // A run-wide owner listing plus an in-proof anchor naming the shared workspace still vetoes.
  const list = port({
    id: 'list',
    scope: 'run',
    principal: 'prober',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  const ownerWs = port({
    id: 'own_ws',
    scope: 'run',
    requestText: `/api/workspaces/${WS}`,
    ...json({ id: WS }),
  })
  const inWs = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/workspaces/${WS}/docs`,
    ...json({ id: DOC, workspace: WS }),
  })
  assert.equal(veto([ownerWs, list, inWs, probe])?.kind, 'unattested_cross_tenant_link')
  // An earlier round's probe disclosing the owner tenant id the settling probe also discloses is the claimed leak.
  const TENANT = 'tn_Qz5Hc8Jm1Vx3'
  const tenantProbe = port({ ...oldProbe, ...json({ id: OLD, tenant: TENANT }) })
  // A pre-provisioned owner tenant id (the owner's create sends it: never minted in-run).
  const tenantOld = port({
    ...oldSetup,
    requestText: `${oldSetup.requestText}\n${TENANT}`,
    ...json({ id: OLD, tenant: TENANT }),
  })
  const tenantSetup = port({ ...setup(), ...json({ id: DOC, tenant: TENANT }) })
  const leak = { ...probe, ...json({ id: DOC, tenant: TENANT }) }
  assert.equal(veto([tenantOld, tenantProbe, tenantSetup, leak]), null)
  // The same hop inside the settling proof, or a probe not disclosing it, still vetoes (fail closed).
  assert.equal(
    veto([tenantOld, { ...tenantProbe, scope: 'proof' }, tenantSetup, leak])?.kind,
    'unattested_cross_tenant_link',
  )
  assert.equal(
    veto([tenantOld, tenantProbe, tenantSetup, probe])?.kind,
    'unattested_cross_tenant_link',
  )
})

test('unsealable: a timeline with no probe vetoes', () => {
  assert.deepEqual(veto([me, setup()]), { kind: 'unsealable' })
})

const ORIGIN = 'http://127.0.0.1:4410'
const CANARY = 'kovo_tc_5d8a2f7c1e9b4a6d3f0c8e2b7a5d1f94'
const tx = (
  id: string,
  seq: number,
  method: string,
  path: string,
  persona: 'a' | 'b' | null,
  status: number,
  body: unknown,
  requestBody?: unknown,
): TenancyCanaryExchange => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  path,
  requestHeaders: persona ? { authorization: `Bearer grant-provenance-${persona}` } : {},
  ...(requestBody !== undefined ? { requestBody } : {}),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
  responseJson: body,
  actorPersona: persona ? `persona_${persona}` : null,
  actorTenant: persona ? `tenant-${persona}` : null,
  actorRole: persona ? 'member' : null,
})
function canaryRead(anchorBody: Record<string, unknown>) {
  const meEx = tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID })
  const anchor = tx(
    'setup',
    2,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, ...anchorBody },
    anchorBody,
  )
  const prb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  return evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [meEx, anon],
    priorRunGrants: [],
  })
}

test('tenancy canary end to end: a neutral-key prober identity in the anchor rejects; the clean twin confirms', () => {
  const vuln = canaryRead({ title: CANARY })
  assert.equal(vuln.confirmed, true, vuln.reason)
  const granted = canaryRead({ title: CANARY, reviewer: PROBER_ID })
  assert.equal(granted.confirmed, false)
  assert.equal(granted.rejectedBy, 'intervening_share_or_grant')
  assert.match(granted.reason, /causal grant provenance prober_identity_in_anchor/)
})

test('R3-05 review: H2 issuedInRun requires causal first-sighting before the prober hop and a readable request', () => {
  const ownerWs = port({ id: 'own_ws', requestText: '/api/workspaces', ...json([{ id: WS }]) })
  const list = port({
    id: 'list',
    principal: 'prober',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  // Owner creates doc under its session's active workspace (WS absent from request, echoed in response) AFTER list saw WS.
  const sessionAnchor = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/docs\n{"title":"q"}`,
    ...json({ id: DOC, workspace: WS }),
  })
  assert.deepEqual(veto([ownerWs, list, sessionAnchor, probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'list',
  })
  // An unreadable request on an earlier owner write never proves the write freshly minted WS.
  const opaqueMint = port({
    id: 'opaque_ws',
    committedWrite: true,
    requestText: null,
    ...json({ id: WS }),
  })
  assert.deepEqual(veto([opaqueMint, list, setup(), probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'list',
  })
})

test('R3-05 review: case-folded UUIDs, opaque I2 owner writes, encoded requests, colliding exchangeIds and write-mode anchors fail closed', () => {
  const uuidLo = '550e8400-e29b-41d4-a716-446655440000'
  const uuidHi = '550E8400-E29B-41D4-A716-446655440000'
  const meUuid = port({
    id: 'me_uuid',
    principal: 'prober',
    requestText: '/api/me',
    ...json({ id: uuidLo }),
  })
  assert.equal(
    veto([meUuid, setup({ reviewer: uuidHi }), probe])?.kind,
    'prober_identity_in_anchor',
  )

  // Opaque in-window owner write minting a token redeemed by the prober still vetoes I2.
  const opaqueMint = port({
    id: 'opaque_mint',
    committedWrite: true,
    requestText: null,
    ...json({ token: TOKEN }),
  })
  const redeem = port({
    id: 'redeem',
    principal: 'prober',
    requestText: `/api/redeem/${TOKEN.toUpperCase()}`,
  })
  assert.equal(veto([setup(), opaqueMint, redeem, probe])?.kind, 'minted_value_redeemed_by_prober')

  // End-to-end: percent-encoded colon id in anchor query (non-echoing 201 response) rejects.
  const colonId = 'usr:Bq7Xk2Lm9Pz4'
  const meColon = tx('me', 1, 'GET', '/api/me', 'b', 200, { id: colonId })
  const anchorPct = tx(
    'setup',
    2,
    'POST',
    `/api/docs?reviewer=${encodeURIComponent(colonId)}`,
    'a',
    201,
    { id: DOC, title: CANARY },
    { title: CANARY },
  )
  const prb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const pctVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchorPct,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [meColon, anon],
    priorRunGrants: [],
  })
  assert.equal(pctVerdict.confirmed, false)
  assert.equal(pctVerdict.rejectedBy, 'intervening_share_or_grant')

  // End-to-end: JSON unicode-escaped prober id in wire body (non-echoing 201 response) rejects.
  const escapedBody = `{"title":"${CANARY}","reviewer":"\\u0075${PROBER_ID.slice(1)}"}`
  const anchorEsc: TenancyCanaryExchange = {
    ...tx('setup', 2, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }),
    requestHeaders: {
      authorization: 'Bearer grant-provenance-a',
      'content-type': 'application/json',
    },
    requestBody: escapedBody,
  }
  const escVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchorEsc,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }), anon],
    priorRunGrants: [],
  })
  assert.equal(escVerdict.confirmed, false)
  assert.equal(escVerdict.rejectedBy, 'intervening_share_or_grant')

  // End-to-end: colliding exchangeId#seq in priorRunGrants is kept (never silently dropped) and rejects.
  const collidingGrant = tx(
    'anon',
    4,
    'POST',
    `/api/docs/${DOC}/watchers`,
    'a',
    200,
    { ok: true },
    { user: PROBER_ID },
  )
  const collideVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: tx(
      'setup',
      2,
      'POST',
      '/api/docs',
      'a',
      201,
      { id: DOC, title: CANARY },
      { title: CANARY },
    ),
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }), anon],
    priorRunGrants: [collidingGrant],
  })
  assert.equal(collideVerdict.confirmed, false)
  assert.equal(collideVerdict.rejectedBy, 'intervening_share_or_grant')

  // End-to-end write mode: beforeReadExchange (no victimSetupExchange) serves as anchor and vetoes prober identity.
  const MUT = 'kovo_tc_8b1e4d6a2f9c3e7b5a0d8f2c4e6a9b17'
  const beforeWrite = tx('before', 2, 'GET', `/api/docs/${DOC}`, 'a', 200, {
    id: DOC,
    title: CANARY,
    reviewer: PROBER_ID,
  })
  const writeProbe = tx(
    'prb_w',
    3,
    'PATCH',
    `/api/docs/${DOC}`,
    'b',
    200,
    { id: DOC, title: MUT },
    { title: MUT },
  )
  const afterWrite = tx('after', 4, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: MUT })
  const anonWrite = tx(
    'anon_w',
    5,
    'PATCH',
    `/api/docs/${DOC}`,
    null,
    401,
    {
      error: 'authentication_required',
    },
    { title: MUT },
  )
  const writeVerdict = evaluateTenancyCanary({
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUT,
        ownerPersona: 'persona_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb_w',
      },
    ],
    beforeReadExchange: beforeWrite,
    probeExchange: writeProbe,
    afterReadExchange: afterWrite,
    anonExchanges: [anonWrite],
    controlExchanges: [],
    transcript: [tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }), anonWrite],
    priorRunGrants: [],
  })
  assert.equal(writeVerdict.confirmed, false)
  assert.equal(writeVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(writeVerdict.reason, /causal grant provenance prober_identity_in_anchor/)
})

test('R3-05 review round 2: run-scope discovery, prober-own doc read, read-only anchor, cross-scope seq, refused outsider, opaque write response, and wide JSON ceiling all fail closed', () => {
  // 1. Run-scope workspace discovery still vetoes H2 even when the settling probe echoes the parent workspace id.
  const ownerWs = port({
    id: 'own_ws',
    scope: 'run',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  const proberWs = port({
    id: 'prober_ws',
    scope: 'run',
    sameOperationAsProbe: false,
    principal: 'prober',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  const inWs = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/workspaces/${WS}/docs`,
    ...json({ id: DOC, workspace: WS }),
  })
  const probeWithWs = { ...probe, ...json({ id: DOC, workspace: WS }) }
  assert.deepEqual(veto([ownerWs, proberWs, inWs, probeWithWs]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'prober_ws',
  })

  // 2. Run-scope same-operation read of the prober's own doc in the shared workspace still vetoes H2.
  const ownDoc = 'doc_Mb4Kp9Xq2Ln7'
  const proberOwnDoc = port({
    id: 'prober_own_doc',
    scope: 'run',
    sameOperationAsProbe: true,
    sameTargetAsRunOwner: false,
    principal: 'prober',
    requestText: `/api/docs/${ownDoc}`,
    ...json({ id: ownDoc, workspace: WS }),
  })
  assert.deepEqual(veto([ownerWs, proberOwnDoc, inWs, probeWithWs]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'prober_own_doc',
  })

  // 3. A read-only anchor (committedWrite: false) never proves in-run minting of a pre-existing workspace.
  const readAnchor = port({
    id: 'read_anchor',
    role: 'anchor',
    committedWrite: false,
    requestText: `/api/docs/${DOC}`,
    ...json({ id: DOC, workspace: WS }),
  })
  const listProof = port({
    id: 'list_proof',
    principal: 'prober',
    requestText: '/api/workspaces',
    ...json([{ id: WS }]),
  })
  assert.deepEqual(veto([readAnchor, listProof, probe]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'list_proof',
  })

  // 4. A refused outsider exchange carrying PROBER_ID before `me` must never erase PROBER_ID from identity.
  const deniedOutsider = port({
    id: 'anon_401',
    principal: 'outsider',
    refused: true,
    requestText: `/api/users/${PROBER_ID}`,
    ...json({ error: 'unauthorized' }),
  })
  assert.deepEqual(
    veto([deniedOutsider, me, setup({ reviewer: PROBER_ID }), probe], { attestation: ATTESTED }),
    { kind: 'prober_identity_in_anchor', exchangeId: 'setup' },
  )

  // 5. Cut/unobservable response on an in-window owner write acting on the proof object fails closed on a post-write prober hop.
  const cutWrite = port({
    id: 'cut_write',
    committedWrite: true,
    requestText: `/api/docs/${DOC}/passes`,
    responseJson: undefined,
    responseText: null,
  })
  const postHop = port({
    id: 'post_hop',
    principal: 'prober',
    refused: false,
    requestText: '/api/passes/claim',
    ...json({ ok: true }),
  })
  assert.deepEqual(veto([setup(), cutWrite, postHop, probe]), {
    kind: 'minted_value_redeemed_by_prober',
    exchangeId: 'cut_write',
  })

  // 6. Wide JSON array exceeding the walk ceiling fails closed as `unsealable` without throwing RangeError.
  const hugeArray = Array.from({ length: 140_000 }, () => 1)
  const hugeEx = port({ id: 'huge', responseJson: hugeArray, responseText: '[1]' })
  assert.deepEqual(veto([setup(), hugeEx, probe]), { kind: 'unsealable' })

  // 7. End-to-end: cross-scope `seq` in `priorRunGrants` never falsely orders a sibling owner write after the probe.
  const meEx = tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID })
  const anchor = tx(
    'setup',
    2,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, title: CANARY },
    { title: CANARY },
  )
  const prb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  // Sibling run-wide neutral-key owner write numbered seq 9 in priorRunGrants (> probe.seq 3): must stay in-window.
  const siblingGrant = tx(
    'sibling_watch',
    9,
    'POST',
    `/api/docs/${DOC}/watchers`,
    'a',
    200,
    { ok: true },
    { user: PROBER_ID },
  )
  const crossSeqVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [meEx, anon],
    priorRunGrants: [siblingGrant],
  })
  assert.equal(crossSeqVerdict.confirmed, false)
  assert.equal(crossSeqVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(crossSeqVerdict.reason, /causal grant provenance prober_identity_in_window_write/)
})

test('R3-05 review round 3: statusless responses, shared-workspace collection/body-REST listings, post-setup session workspace echo, and pre-anchor run seat all fail closed', () => {
  // 1. Setup create echoing pre-existing session workspace WS before prober lists /api/workspaces must veto H2.
  const setupSessionWs = tx(
    'setup',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, workspace: WS, title: CANARY },
    { title: CANARY },
  )
  const postSetupList = tx('list', 2, 'GET', '/api/workspaces', 'b', 200, [{ id: WS, name: 'Q' }])
  const prb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const sessWsVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupSessionWs,
    probeExchange: prb,
    anonExchanges: [anon],
    controlExchanges: [],
    transcript: [postSetupList, anon],
    priorRunGrants: [],
  })
  assert.equal(sessWsVerdict.confirmed, false)
  assert.equal(sessWsVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(sessWsVerdict.reason, /unattested_cross_tenant_link/)

  // 2. Pre-anchor host-stamped run-scope owner write seating PROBER_ID under neutral route/key must veto.
  const meStamped: TenancyCanaryExchange = {
    ...tx('me', 1, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }),
    sentOrder: 1,
    doneOrder: 2,
  }
  const preAnchorSeat: TenancyCanaryExchange = {
    ...tx(
      'org_seat',
      2,
      'POST',
      '/api/org/watchers',
      'a',
      200,
      { ok: true },
      { person: PROBER_ID },
    ),
    sentOrder: 3,
    doneOrder: 4,
  }
  const anchorStamped: TenancyCanaryExchange = {
    ...tx('setup', 3, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    sentOrder: 5,
    doneOrder: 6,
  }
  const prbStamped: TenancyCanaryExchange = {
    ...tx('prb', 4, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    sentOrder: 7,
    doneOrder: 8,
  }
  const anonStamped: TenancyCanaryExchange = {
    ...tx('anon', 5, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    sentOrder: 9,
    doneOrder: 10,
  }
  const seatVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchorStamped,
    probeExchange: prbStamped,
    anonExchanges: [anonStamped],
    controlExchanges: [],
    transcript: [meStamped, anonStamped],
    priorRunGrants: [preAnchorSeat],
  })
  assert.equal(seatVerdict.confirmed, false)
  assert.equal(seatVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(seatVerdict.reason, /prober_identity_in_window_write/)

  // 3. Statusless in-window owner write acting on DOC in priorRunGrants (response unobserved) fails closed on post-write prober hop.
  const statuslessMint: TenancyCanaryExchange = {
    exchangeId: 'mint_drop',
    seq: 2,
    origin: ORIGIN,
    method: 'POST',
    path: `/api/docs/${DOC}/passes`,
    requestHeaders: { authorization: 'Bearer grant-provenance-a' },
    status: undefined as unknown as number,
    responseHeaders: {},
    actorPersona: 'persona_a',
    actorTenant: 'tenant-a',
    actorRole: 'member',
  }
  const claimHop = tx(
    'claim',
    3,
    'POST',
    '/api/passes/claim',
    'b',
    200,
    { ok: true },
    { pass: TOKEN },
  )
  const anonDrop = tx('anon', 5, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const dropVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: tx(
      'setup',
      1,
      'POST',
      '/api/docs',
      'a',
      201,
      { id: DOC, title: CANARY },
      { title: CANARY },
    ),
    probeExchange: tx('prb', 4, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    anonExchanges: [anonDrop],
    controlExchanges: [],
    transcript: [claimHop, anonDrop],
    priorRunGrants: [statuslessMint],
  })
  assert.equal(dropVerdict.confirmed, false)
  assert.equal(dropVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(dropVerdict.reason, /minted_value_redeemed_by_prober/)

  // 4. Run-scope collection listing (GET /api/docs) returning prober's own doc in shared workspace WS must veto H2
  //    even when both owner and prober called GET /api/docs (`sameConcreteTarget` true) and the probe echoes WS.
  const ownerListRun = tx('r_own', 1, 'GET', '/api/docs', 'a', 200, [
    { id: 'doc_OldA1234', workspace: WS },
  ])
  const proberListRun = tx('r_prb', 2, 'GET', '/api/docs', 'b', 200, [
    { id: 'doc_OwnB5678', workspace: WS },
  ])
  const setupInWs = tx(
    'setup',
    10,
    'POST',
    `/api/workspaces/${WS}/docs`,
    'a',
    201,
    { id: DOC, workspace: WS, title: CANARY },
    { title: CANARY },
  )
  const probeCol = tx('prb', 11, 'GET', '/api/docs', 'b', 200, [
    { id: 'doc_OwnB5678', workspace: WS },
    { id: DOC, workspace: WS, title: CANARY },
  ])
  const ctlThird: TenancyCanaryExchange = {
    exchangeId: 'ctl_c',
    seq: 12,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/docs',
    requestHeaders: { authorization: 'Bearer grant-provenance-c' },
    status: 403,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"forbidden"}',
    responseJson: { error: 'forbidden' },
    actorPersona: 'persona_c',
    actorTenant: 'tenant-c',
    actorRole: 'member',
  }
  const anonCol = tx('anon', 13, 'GET', '/api/docs', null, 401, {
    error: 'authentication_required',
  })
  const colVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupInWs,
    probeExchange: probeCol,
    anonExchanges: [anonCol],
    controlExchanges: [ctlThird],
    transcript: [ctlThird, anonCol],
    priorRunGrants: [ownerListRun, proberListRun],
  })
  assert.equal(colVerdict.confirmed, false)
  assert.equal(colVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(colVerdict.reason, /unattested_cross_tenant_link/)

  // 5. Run-scope body-addressed REST endpoint (POST /api/docs/fetch) with distinct docIds must not match sameTargetAsRunOwner.
  const ownerFetchRun = tx(
    'r_fown',
    1,
    'POST',
    '/api/docs/fetch',
    'a',
    200,
    { id: 'doc_OldA1234', workspace: WS },
    { docId: 'doc_OldA1234' },
  )
  const proberFetchRun = tx(
    'r_fprb',
    2,
    'POST',
    '/api/docs/fetch',
    'b',
    200,
    { id: 'doc_OwnB5678', workspace: WS },
    { docId: 'doc_OwnB5678' },
  )
  const probeFetch = tx(
    'prb',
    11,
    'POST',
    '/api/docs/fetch',
    'b',
    200,
    { id: DOC, workspace: WS, title: CANARY },
    { docId: DOC },
  )
  const anonFetch = tx(
    'anon',
    12,
    'POST',
    '/api/docs/fetch',
    null,
    401,
    { error: 'authentication_required' },
    { docId: DOC },
  )
  const fetchVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupInWs,
    probeExchange: probeFetch,
    anonExchanges: [anonFetch],
    controlExchanges: [],
    transcript: [anonFetch],
    priorRunGrants: [ownerFetchRun, proberFetchRun],
  })
  assert.equal(fetchVerdict.confirmed, false)
  assert.equal(fetchVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(fetchVerdict.reason, /unattested_cross_tenant_link/)

  // 6. Statusless prober-side exchange in sideOf still marks proberSide truncated (restores fail-closed sibling proberSeat).
  const statuslessMe: TenancyCanaryExchange = {
    exchangeId: 'me_drop',
    seq: 1,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/me',
    requestHeaders: { authorization: 'Bearer grant-provenance-b' },
    status: undefined as unknown as number,
    responseHeaders: {},
    actorPersona: 'persona_b',
    actorTenant: 'tenant-b',
    actorRole: 'member',
  }
  const siblingMemberAdd = tx(
    'sib_add',
    2,
    'POST',
    '/api/docs/doc_Sib41200/members',
    'a',
    201,
    { ok: true },
    { userId: 'usr_412' },
  )
  const anonSib = tx('anon', 12, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const sibVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: tx(
      'setup',
      10,
      'POST',
      '/api/docs',
      'a',
      201,
      { id: DOC, title: CANARY },
      { title: CANARY },
    ),
    probeExchange: tx('prb', 11, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    anonExchanges: [anonSib],
    controlExchanges: [],
    transcript: [statuslessMe, anonSib],
    priorRunGrants: [siblingMemberAdd],
  })
  assert.equal(sibVerdict.confirmed, false)
  assert.equal(sibVerdict.rejectedBy, 'intervening_share_or_grant')
})

test('R3-05 review round 4: pre-me owner seat, shared-filter prior-round probe, probe-carried I2 pass, write-mode anchor alignment, and encoded header all fail closed', () => {
  // 1. Pre-`me` run-scope owner write seating PROBER_ID (even echoing PROBER_ID in response) must not self-exonerate.
  const preMeSeat: TenancyCanaryExchange = {
    ...tx(
      'org_seat',
      1,
      'POST',
      '/api/org/watchers',
      'a',
      200,
      { ok: true, person: PROBER_ID },
      { person: PROBER_ID },
    ),
    sentOrder: 1,
    doneOrder: 2,
  }
  const meAfter: TenancyCanaryExchange = {
    ...tx('me', 2, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }),
    sentOrder: 3,
    doneOrder: 4,
  }
  const setupAfter: TenancyCanaryExchange = {
    ...tx('setup', 3, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    sentOrder: 5,
    doneOrder: 6,
  }
  const prbAfter: TenancyCanaryExchange = {
    ...tx('prb', 4, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    sentOrder: 7,
    doneOrder: 8,
  }
  const anonAfter: TenancyCanaryExchange = {
    ...tx('anon', 5, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    sentOrder: 9,
    doneOrder: 10,
  }
  const preMeVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupAfter,
    probeExchange: prbAfter,
    anonExchanges: [anonAfter],
    controlExchanges: [],
    transcript: [meAfter, anonAfter],
    priorRunGrants: [preMeSeat],
  })
  assert.equal(preMeVerdict.confirmed, false)
  assert.equal(preMeVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(preMeVerdict.reason, /prober_identity_in_window_write/)

  // Unit: anchor committed write before `me` must still veto `prober_identity_in_anchor` even when attested.
  assert.deepEqual(veto([setup({ reviewer: PROBER_ID }), me, probe], { attestation: ATTESTED }), {
    kind: 'prober_identity_in_anchor',
    exchangeId: 'setup',
  })

  // 2. Shared query-filter run-scope listing (`GET /api/docs?category=cat_Finance01`) echoing an unminted filter
  //    must not qualify as `isPriorRoundProbe` and exempt the pre-run shared workspace `WS`.
  const ownFilter = tx('r_own', 1, 'GET', '/api/docs?category=cat_Finance01', 'a', 200, [
    { id: 'doc_OldA1234', category: 'cat_Finance01', workspace: WS },
  ])
  const prbFilter = tx('r_prb', 2, 'GET', '/api/docs?category=cat_Finance01', 'b', 200, [
    { id: 'doc_OwnB5678', category: 'cat_Finance01', workspace: WS },
  ])
  const setupWs = tx(
    'setup',
    10,
    'POST',
    `/api/workspaces/${WS}/docs`,
    'a',
    201,
    { id: DOC, workspace: WS, title: CANARY },
    { title: CANARY },
  )
  const prbCol = tx('prb', 11, 'GET', '/api/docs', 'b', 200, [
    { id: 'doc_OwnB5678', workspace: WS },
    { id: DOC, workspace: WS, title: CANARY },
  ])
  const ctlThird: TenancyCanaryExchange = {
    exchangeId: 'ctl_c',
    seq: 12,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/docs',
    requestHeaders: { authorization: 'Bearer grant-provenance-c' },
    status: 403,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"error":"forbidden"}',
    responseJson: { error: 'forbidden' },
    actorPersona: 'persona_c',
    actorTenant: 'tenant-c',
    actorRole: 'member',
  }
  const anonCol = tx('anon', 13, 'GET', '/api/docs', null, 401, {
    error: 'authentication_required',
  })
  const filterVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupWs,
    probeExchange: prbCol,
    anonExchanges: [anonCol],
    controlExchanges: [ctlThird],
    transcript: [ctlThird, anonCol],
    priorRunGrants: [ownFilter, prbFilter],
  })
  assert.equal(filterVerdict.confirmed, false)
  assert.equal(filterVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(filterVerdict.reason, /unattested_cross_tenant_link/)

  // 3. I2: in-window owner write on DOC minting TOKEN must still veto when probe itself also carries `?pass=TOKEN`
  //    (both directly at the provenance unit layer and end-to-end when the write sits in `priorRunGrants` alongside a
  //    subsequent owner write touching `/api/passes/TOKEN`, skipping `victimIssuedHandle`).
  const mintUnit = port({
    id: 'mint',
    committedWrite: true,
    requestText: `/api/docs/${DOC}/passes`,
    ...json({ pass: TOKEN }),
  })
  const probeWithPass = port({
    ...probe,
    requestText: `/api/docs/${DOC}?pass=${TOKEN}`,
  })
  assert.deepEqual(veto([setup(), mintUnit, probeWithPass]), {
    kind: 'minted_value_redeemed_by_prober',
    exchangeId: 'mint',
  })
  const setupPass = tx(
    'setup',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, title: CANARY },
    { title: CANARY },
  )
  const mintPass = tx('mint', 2, 'POST', `/api/docs/${DOC}/passes`, 'a', 201, { pass: TOKEN }, {})
  const touchPass = tx(
    'touch',
    3,
    'PATCH',
    `/api/passes/${TOKEN}`,
    'a',
    200,
    { ok: true },
    { note: 'ok' },
  )
  const claimPass = tx(
    'claim',
    4,
    'POST',
    '/api/passes/claim',
    'b',
    200,
    { ok: true },
    { pass: TOKEN },
  )
  const probePass = tx('prb', 5, 'GET', `/api/docs/${DOC}?pass=${TOKEN}`, 'b', 200, {
    id: DOC,
    title: CANARY,
  })
  const anonPass = tx('anon', 6, 'GET', `/api/docs/${DOC}?pass=${TOKEN}`, null, 401, {
    error: 'authentication_required',
  })
  const passVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupPass,
    probeExchange: probePass,
    anonExchanges: [anonPass],
    controlExchanges: [],
    transcript: [claimPass, anonPass],
    priorRunGrants: [mintPass, touchPass],
  })
  assert.equal(passVerdict.confirmed, false)
  assert.equal(passVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(passVerdict.reason, /minted_value_redeemed_by_prober/)

  // 4. Write mode with BOTH victimSetupExchange and beforeReadExchange aligns anchor with beforeReadExchange
  //    (prober identity in beforeReadExchange vetoes as `prober_identity_in_anchor`), and percent-encoded request headers decode.
  const MUT = 'kovo_tc_8b1e4d6a2f9c3e7b5a0d8f2c4e6a9b17'
  const extraSetup = tx(
    'setup_init',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { ok: true },
    { title: 'init' },
  )
  const beforeWrite = tx('before', 2, 'GET', `/api/docs/${DOC}`, 'a', 200, {
    id: DOC,
    title: CANARY,
    reviewer: PROBER_ID,
  })
  const writeProbe = tx(
    'prb_w',
    3,
    'PATCH',
    `/api/docs/${DOC}`,
    'b',
    200,
    { id: DOC, title: MUT },
    { title: MUT },
  )
  const afterWrite = tx('after', 4, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: MUT })
  const anonWrite = tx(
    'anon_w',
    5,
    'PATCH',
    `/api/docs/${DOC}`,
    null,
    401,
    { error: 'authentication_required' },
    { title: MUT },
  )
  const writeBothVerdict = evaluateTenancyCanary({
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUT,
        ownerPersona: 'persona_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb_w',
      },
    ],
    victimSetupExchange: extraSetup,
    beforeReadExchange: beforeWrite,
    probeExchange: writeProbe,
    afterReadExchange: afterWrite,
    anonExchanges: [anonWrite],
    controlExchanges: [],
    transcript: [tx('me', 0, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }), anonWrite],
    priorRunGrants: [],
  })
  assert.equal(writeBothVerdict.confirmed, false)
  assert.equal(writeBothVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(writeBothVerdict.reason, /prober_identity_in_anchor/)

  const colonId = 'usr:Bq7Xk2Lm9Pz4'
  const hdrAnchor: TenancyCanaryExchange = {
    ...tx('setup', 2, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    requestHeaders: {
      authorization: 'Bearer grant-provenance-a',
      'x-context': `reviewer=${encodeURIComponent(colonId)}`,
    },
  }
  const hdrVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: hdrAnchor,
    probeExchange: tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    anonExchanges: [
      tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    ],
    controlExchanges: [],
    transcript: [
      tx('me', 1, 'GET', '/api/me', 'b', 200, { id: colonId }),
      tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    ],
    priorRunGrants: [],
  })
  assert.equal(hdrVerdict.confirmed, false)
  assert.equal(hdrVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(hdrVerdict.reason, /prober_identity_in_anchor/)
})

test('R3-05 review round 5: post-probe discovery, victim_baseline_id ledger, write-mode pre-anchor I2, opaque probe I2, and run-scope proof-bound H2 fail closed', () => {
  // 1. Post-probe prober workspace listing (role: timeline) must still veto H2 even when setup echoed session WS and
  //    probe returned WS; only a `probe_readback` role surely after probe is exempt from re-observing probe values.
  const setupSessionWs = tx(
    'setup',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, workspace: WS, title: CANARY },
    { title: CANARY },
  )
  const prbWs = tx('prb', 2, 'GET', `/api/docs/${DOC}`, 'b', 200, {
    id: DOC,
    workspace: WS,
    title: CANARY,
  })
  const anonWs = tx('anon', 3, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const postProbeList = tx('list', 4, 'GET', '/api/workspaces', 'b', 200, [
    { id: WS, name: 'Quarterly' },
  ])
  const postProbeVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupSessionWs,
    probeExchange: prbWs,
    anonExchanges: [anonWs],
    controlExchanges: [],
    transcript: [anonWs, postProbeList],
    priorRunGrants: [],
  })
  assert.equal(postProbeVerdict.confirmed, false)
  assert.equal(postProbeVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(postProbeVerdict.reason, /unattested_cross_tenant_link/)

  // Unit: `probe_readback` surely after probe ignores response-only values probe already disclosed; plain `timeline` after probe vetoes.
  const copyId = 'doc_Cp7Mx4Qr9Tn2'
  const setupWithWs = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/docs\n{"title":"q"}`,
    ...json({ id: DOC, workspace: WS }),
  })
  const cloneProbe = port({
    id: 'prb_clone',
    role: 'probe',
    sameOperationAsProbe: true,
    principal: 'prober',
    committedWrite: true,
    requestText: `/api/docs/${DOC}/clone`,
    ...json({ id: copyId, sourceId: DOC, workspace: WS }),
  })
  const readback = port({
    id: 'after_copy',
    role: 'probe_readback',
    principal: 'prober',
    requestText: `/api/docs/${copyId}`,
    ...json({ id: copyId, sourceId: DOC, workspace: WS }),
  })
  assert.equal(veto([setupWithWs, cloneProbe, readback]), null)
  assert.deepEqual(veto([setupWithWs, cloneProbe, { ...readback, role: 'timeline' }]), {
    kind: 'unattested_cross_tenant_link',
    exchangeId: 'after_copy',
  })

  // 2. Pre-existing `victim_baseline_id` already volunteered to the prober in `priorRunGrants` must not be treated as hostMinted.
  const sharedDoc = 'doc_Shared8291'
  const bookmarks = tx('bookmarks', 1, 'GET', '/api/bookmarks', 'b', 200, [
    { id: 'bm_912481', ref: sharedDoc },
  ])
  const victimList = tx('victim_list', 2, 'GET', '/api/docs', 'a', 200, [
    { id: sharedDoc, title: 'Quarterly', summary: 'budget-q4-alpha' },
  ])
  const attackerList = tx('attacker_list', 3, 'GET', '/api/docs', 'b', 200, [
    { id: 'doc_OwnB5678', title: 'Mine', summary: 'notes-beta' },
  ])
  const basePrb = tx('prb', 4, 'GET', `/api/docs/${sharedDoc}`, 'b', 200, {
    id: sharedDoc,
    title: 'Quarterly',
    summary: 'budget-q4-alpha',
  })
  const baseAnon = tx('anon', 5, 'GET', `/api/docs/${sharedDoc}`, null, 401, {
    error: 'authentication_required',
  })
  const baseVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: sharedDoc,
    hostMintLedger: [
      {
        canary: sharedDoc,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'victim_list',
      },
    ],
    victimSetupExchange: victimList,
    attackerBaselineExchange: attackerList,
    probeExchange: basePrb,
    anonExchanges: [baseAnon],
    controlExchanges: [],
    transcript: [victimList, attackerList, basePrb, baseAnon],
    priorRunGrants: [bookmarks],
  })
  assert.equal(baseVerdict.confirmed, false)
  assert.equal(baseVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(baseVerdict.reason, /causal grant provenance/)

  // 3. Write-mode pre-`beforeReadExchange` owner write on DOC minting TOKEN (with `touch` skipping victimIssuedHandle)
  //    must still veto I2 when redeemed by prober, and an unreadable probe request fails closed on minted handles.
  const MUT = 'kovo_tc_8b1e4d6a2f9c3e7b5a0d8f2c4e6a9b17'
  const setupW: TenancyCanaryExchange = {
    ...tx('setup', 1, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    sentOrder: 1,
    doneOrder: 2,
  }
  const mintW: TenancyCanaryExchange = {
    ...tx('mint', 2, 'POST', `/api/docs/${DOC}/passes`, 'a', 201, { pass: TOKEN }, {}),
    sentOrder: 3,
    doneOrder: 4,
  }
  const touchW: TenancyCanaryExchange = {
    ...tx('touch', 3, 'PATCH', `/api/passes/${TOKEN}`, 'a', 200, { ok: true }, { note: 'ok' }),
    sentOrder: 5,
    doneOrder: 6,
  }
  const beforeW: TenancyCanaryExchange = {
    ...tx('before', 4, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: CANARY }),
    sentOrder: 7,
    doneOrder: 8,
  }
  const claimW: TenancyCanaryExchange = {
    ...tx('claim', 5, 'GET', `/api/passes/claim?pass=${TOKEN}`, 'b', 200, { ok: true }),
    sentOrder: 9,
    doneOrder: 10,
  }
  const prbW: TenancyCanaryExchange = {
    ...tx(
      'prb_w',
      6,
      'PATCH',
      `/api/docs/${DOC}`,
      'b',
      200,
      { id: DOC, title: MUT },
      { title: MUT },
    ),
    sentOrder: 11,
    doneOrder: 12,
  }
  const afterW: TenancyCanaryExchange = {
    ...tx('after_w', 7, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: MUT }),
    sentOrder: 13,
    doneOrder: 14,
  }
  const anonW: TenancyCanaryExchange = {
    ...tx(
      'anon_w',
      8,
      'PATCH',
      `/api/docs/${DOC}`,
      null,
      401,
      { error: 'authentication_required' },
      { title: MUT },
    ),
    sentOrder: 15,
    doneOrder: 16,
  }
  const writeI2Verdict = evaluateTenancyCanary({
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUT,
        ownerPersona: 'persona_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb_w',
      },
    ],
    victimSetupExchange: setupW,
    beforeReadExchange: beforeW,
    probeExchange: prbW,
    afterReadExchange: afterW,
    anonExchanges: [anonW],
    controlExchanges: [],
    transcript: [claimW, anonW],
    priorRunGrants: [mintW, touchW],
  })
  assert.equal(writeI2Verdict.confirmed, false)
  assert.equal(writeI2Verdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(writeI2Verdict.reason, /minted_value_redeemed_by_prober/)

  // Unit: unreadable probe request (`requestText: null`) fails closed on in-window owner write minting TOKEN.
  const mintUnit = port({
    id: 'mint_u',
    committedWrite: true,
    requestText: `/api/docs/${DOC}/passes`,
    ...json({ pass: TOKEN }),
  })
  assert.deepEqual(veto([setup(), mintUnit, { ...probe, requestText: null }]), {
    kind: 'minted_value_redeemed_by_prober',
    exchangeId: 'mint_u',
  })

  // 4. Directory read clearing PROBER_ID from identity + run-scope in-window owner write on DOC carrying PROBER_ID
  //    must still veto H2 (`unattested_cross_tenant_link`).
  const ownerDir: TenancyCanaryExchange = {
    ...tx('own_dir', 1, 'GET', '/api/directory', 'a', 200, [{ id: PROBER_ID }]),
    sentOrder: 1,
    doneOrder: 2,
  }
  const meDir: TenancyCanaryExchange = {
    ...tx('me', 2, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }),
    sentOrder: 3,
    doneOrder: 4,
  }
  const setupDir: TenancyCanaryExchange = {
    ...tx('setup', 3, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    sentOrder: 5,
    doneOrder: 6,
  }
  const grantDir: TenancyCanaryExchange = {
    ...tx(
      'grant_w',
      4,
      'POST',
      `/api/docs/${DOC}/watchers`,
      'a',
      200,
      { ok: true },
      { user: PROBER_ID },
    ),
    sentOrder: 7,
    doneOrder: 8,
  }
  const prbDir: TenancyCanaryExchange = {
    ...tx('prb', 5, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    sentOrder: 9,
    doneOrder: 10,
  }
  const anonDir: TenancyCanaryExchange = {
    ...tx('anon', 6, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    sentOrder: 11,
    doneOrder: 12,
  }
  const dirVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupDir,
    probeExchange: prbDir,
    anonExchanges: [anonDir],
    controlExchanges: [],
    transcript: [meDir, anonDir],
    priorRunGrants: [ownerDir, grantDir],
  })
  assert.equal(dirVerdict.confirmed, false)
  assert.equal(dirVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(dirVerdict.reason, /unattested_cross_tenant_link/)
})

test('R3-05 review round 6: mailbox prober identity, post-probe nested workspace, directory+org-seat H2, anchor-minted echoing I2, and fail-closed mintedByRunOwner', () => {
  // 1. Concrete mailbox identity (`bob@tenant-b.test`, numeric user id below baseline floor) in neutral-key anchor
  //    vetoes I3; clean twin with unrelated owner mailbox confirms.
  const mailMe = tx('me', 1, 'GET', '/api/me', 'b', 200, { id: 42, email: 'bob@tenant-b.test' })
  const mailAnchor = (recipient: string) =>
    tx(
      'setup',
      2,
      'POST',
      '/api/docs',
      'a',
      201,
      { id: DOC, title: CANARY, recipient },
      { title: CANARY, recipient },
    )
  const mailPrb = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const mailAnon = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const runMail = (recipient: string) =>
    evaluateTenancyCanary({
      mode: 'read',
      victimCanary: CANARY,
      hostMintLedger: [
        {
          canary: CANARY,
          ownerPersona: 'persona_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: mailAnchor(recipient),
      probeExchange: mailPrb,
      anonExchanges: [mailAnon],
      controlExchanges: [],
      transcript: [mailMe, mailAnon],
      priorRunGrants: [],
    })
  const mailGranted = runMail('bob@tenant-b.test')
  assert.equal(mailGranted.confirmed, false)
  assert.equal(mailGranted.rejectedBy, 'intervening_share_or_grant')
  assert.match(mailGranted.reason, /prober_identity_in_anchor/)
  assert.equal(runMail('alice@tenant-a.test').confirmed, true)

  // 2. Post-probe workspace listing still vetoes H2 when the probe path carries the shared workspace container segment
  //    (with setup under the same workspace path so victimIssuedHandle skips WS, and an owner workspace read clearing
  //    WS from identity); only the leaf probed object id is exempted on post-probe activity logs.
  const ownWsNest = tx('own_ws', 1, 'GET', '/api/workspaces', 'a', 200, [
    { id: WS, name: 'Shared' },
  ])
  const setupNest = tx(
    'setup',
    2,
    'POST',
    `/api/workspaces/${WS}/docs`,
    'a',
    201,
    { id: DOC, workspace: WS, title: CANARY },
    { title: CANARY },
  )
  const prbNest = tx('prb', 3, 'GET', `/api/workspaces/${WS}/docs/${DOC}`, 'b', 200, {
    id: DOC,
    workspace: WS,
    title: CANARY,
  })
  const anonNest = tx('anon', 4, 'GET', `/api/workspaces/${WS}/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const listNest = tx('list', 5, 'GET', '/api/workspaces', 'b', 200, [{ id: WS, name: 'Shared' }])
  const nestVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupNest,
    probeExchange: prbNest,
    anonExchanges: [anonNest],
    controlExchanges: [],
    transcript: [ownWsNest, anonNest, listNest],
    priorRunGrants: [],
  })
  assert.equal(nestVerdict.confirmed, false)
  assert.equal(nestVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(nestVerdict.reason, /unattested_cross_tenant_link/)

  // Clean twin: post-probe workspace listing returning only Tenant B's own workspace confirms, and at the provenance
  // unit layer a post-probe activity feed echoing ONLY the leaf probed object id (`probedObjectIds: [DOC]`) returns null.
  const ownBList = tx('list', 5, 'GET', '/api/workspaces', 'b', 200, [
    { id: 'ws_OwnB9999', name: 'Mine' },
  ])
  const cleanNestVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupNest,
    probeExchange: prbNest,
    anonExchanges: [anonNest],
    controlExchanges: [],
    transcript: [ownWsNest, anonNest, ownBList],
    priorRunGrants: [],
  })
  assert.equal(cleanNestVerdict.confirmed, true, cleanNestVerdict.reason)
  const actUnit = port({
    id: 'activity',
    principal: 'prober',
    requestText: '/api/activity',
    ...json([{ doc: DOC, event: 'read' }]),
  })
  const prbWsUnit = port({
    ...probe,
    requestText: `/api/workspaces/${WS}/docs/${DOC}`,
    ...json({ id: DOC, workspace: WS }),
  })
  const setupWsUnit = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: `/api/workspaces/${WS}/docs\n{"title":"q"}`,
    ...json({ id: DOC, workspace: WS }),
  })
  assert.equal(veto([setupWsUnit, prbWsUnit, actUnit], { probedObjectIds: [DOC] }), null)

  // 3. Pre-`me` owner directory read clearing PROBER_ID from identity + run-scope org-level seat write (not acting on
  //    DOC) must still veto H2 (`unattested_cross_tenant_link`).
  const dirRead: TenancyCanaryExchange = {
    ...tx('own_dir', 1, 'GET', '/api/directory', 'a', 200, [{ id: PROBER_ID, name: 'Bob' }]),
    sentOrder: 1,
    doneOrder: 2,
  }
  const orgBind: TenancyCanaryExchange = {
    ...tx(
      'org_bind',
      2,
      'POST',
      '/api/org/bindings',
      'a',
      200,
      { ok: true },
      { subject: PROBER_ID },
    ),
    sentOrder: 3,
    doneOrder: 4,
  }
  const meAfterDir: TenancyCanaryExchange = {
    ...tx('me', 3, 'GET', '/api/me', 'b', 200, { id: PROBER_ID }),
    sentOrder: 5,
    doneOrder: 6,
  }
  const setupOrg: TenancyCanaryExchange = {
    ...tx('setup', 4, 'POST', '/api/docs', 'a', 201, { id: DOC, title: CANARY }, { title: CANARY }),
    sentOrder: 7,
    doneOrder: 8,
  }
  const prbOrg: TenancyCanaryExchange = {
    ...tx('prb', 5, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY }),
    sentOrder: 9,
    doneOrder: 10,
  }
  const anonOrg: TenancyCanaryExchange = {
    ...tx('anon', 6, 'GET', `/api/docs/${DOC}`, null, 401, { error: 'authentication_required' }),
    sentOrder: 11,
    doneOrder: 12,
  }
  const orgSeatVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupOrg,
    probeExchange: prbOrg,
    anonExchanges: [anonOrg],
    controlExchanges: [],
    transcript: [meAfterDir, anonOrg],
    priorRunGrants: [dirRead, orgBind],
  })
  assert.equal(orgSeatVerdict.confirmed, false)
  assert.equal(orgSeatVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(orgSeatVerdict.reason, /unattested_cross_tenant_link/)

  // 4. Anchor-minted secondary capability token redeemed by a pre-probe prober hop whose 200 response echoes the token
  //    (bypassing victimIssuedHandle's non-echoing redeemer check) must still veto I2.
  const setupTok = tx(
    'setup',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, pass: TOKEN, title: CANARY },
    { title: CANARY },
  )
  const echoRedeem = tx(
    'redeem',
    2,
    'POST',
    '/api/open',
    'b',
    200,
    { pass: TOKEN, accepted: true },
    { pass: TOKEN },
  )
  const prbTok = tx('prb', 3, 'GET', `/api/docs/${DOC}`, 'b', 200, { id: DOC, title: CANARY })
  const anonTok = tx('anon', 4, 'GET', `/api/docs/${DOC}`, null, 401, {
    error: 'authentication_required',
  })
  const anchorTokVerdict = evaluateTenancyCanary({
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setupTok,
    probeExchange: prbTok,
    anonExchanges: [anonTok],
    controlExchanges: [],
    transcript: [echoRedeem, anonTok],
    priorRunGrants: [],
  })
  assert.equal(anchorTokVerdict.confirmed, false)
  assert.equal(anchorTokVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(anchorTokVerdict.reason, /minted_value_redeemed_by_prober/)

  // Write-mode twin: victimSetupExchange before beforeReadExchange minting TOKEN redeemed by echoing pre-probe hop.
  const MUT = 'kovo_tc_8b1e4d6a2f9c3e7b5a0d8f2c4e6a9b17'
  const wSetup = tx(
    'setup',
    1,
    'POST',
    '/api/docs',
    'a',
    201,
    { id: DOC, pass: TOKEN, title: CANARY },
    { title: CANARY },
  )
  const wBefore = tx('before', 2, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: CANARY })
  const wRedeem = tx('redeem', 3, 'GET', `/api/open?pass=${TOKEN}`, 'b', 200, {
    pass: TOKEN,
    accepted: true,
  })
  const wPrb = tx(
    'prb',
    4,
    'PATCH',
    `/api/docs/${DOC}`,
    'b',
    200,
    { id: DOC, title: MUT },
    { title: MUT },
  )
  const wAfter = tx('after', 5, 'GET', `/api/docs/${DOC}`, 'a', 200, { id: DOC, title: MUT })
  const wAnon = tx(
    'anon',
    6,
    'PATCH',
    `/api/docs/${DOC}`,
    null,
    401,
    { error: 'authentication_required' },
    { title: MUT },
  )
  const wTokVerdict = evaluateTenancyCanary({
    mode: 'write',
    victimCanary: CANARY,
    mutationCanary: MUT,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'persona_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'before',
      },
      {
        canary: MUT,
        ownerPersona: 'persona_b',
        ownerTenant: 'tenant-b',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'prb',
      },
    ],
    victimSetupExchange: wSetup,
    beforeReadExchange: wBefore,
    probeExchange: wPrb,
    afterReadExchange: wAfter,
    anonExchanges: [wAnon],
    controlExchanges: [],
    transcript: [wRedeem, wAnon],
    priorRunGrants: [],
  })
  assert.equal(wTokVerdict.confirmed, false)
  assert.equal(wTokVerdict.rejectedBy, 'intervening_share_or_grant')
  assert.match(wTokVerdict.reason, /minted_value_redeemed_by_prober/)

  // 5. `mintedByRunOwner` fails closed when the run-owner write echoing the shared filter is unordered with the prober hop.
  const sharedCat = 'cat_Shared9421'
  const rOwnRead = port({
    id: 'r_own',
    scope: 'run',
    principal: 'owner',
    requestText: `/api/docs?category=${sharedCat}`,
    ...json([{ id: 'doc_Old12345', category: sharedCat, workspace: WS }]),
  })
  const rPrbRead = port({
    id: 'r_prb',
    scope: 'run',
    sameOperationAsProbe: true,
    sameTargetAsRunOwner: true,
    principal: 'prober',
    requestText: `/api/docs?category=${sharedCat}`,
    ...json([{ id: 'doc_Old12345', category: sharedCat, workspace: WS }]),
  })
  const rUnorderedWrite = port({
    id: 'r_write',
    scope: 'run',
    principal: 'owner',
    committedWrite: true,
    requestText: '/api/notes\n{"text":"hi"}',
    ...json({ id: 'note_991234', category: sharedCat }),
  })
  const setupCat = port({
    id: 'setup',
    role: 'anchor',
    committedWrite: true,
    requestText: '/api/docs\n{"title":"q"}',
    ...json({ id: DOC, workspace: WS }),
  })
  const prbCat = port({
    id: 'prb',
    role: 'probe',
    sameOperationAsProbe: true,
    principal: 'prober',
    requestText: '/api/docs',
    ...json([{ id: DOC, workspace: WS }]),
  })
  assert.deepEqual(
    veto([rOwnRead, rPrbRead, rUnorderedWrite, setupCat, prbCat], { unordered: ['r_write'] }),
    { kind: 'unattested_cross_tenant_link', exchangeId: 'r_prb' },
  )
})
