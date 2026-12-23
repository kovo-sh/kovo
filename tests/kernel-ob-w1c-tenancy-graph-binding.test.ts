/**
 * @kernel
 * OB-W1C (`DECISION: OBJ-BIND-SCOPE: a`): the tenancy canary's victim-node binding (`support/tenancy-graph-binding.ts`) replays
 * the legacy-bound node through the k2 object-binding graph (`resolveObjectBindingGraph`) in refutation polarity only.
 *   - refutation: a node whose id first sighted as the prober's own mint (`observer_owns_mint`) is refuted with the
 *     graph's `owner_is_probe_principal`, even when the legacy anchor port bound it;
 *     the same holds for a prober whose custody principal is the owner's own persona;
 *   - collision: a prober-side sighting the owner create repeats is a value collision, never a refutation (recall);
 *   - clean twin: the same round with no prober-side sighting stays bound to the legacy id (the graph never credits);
 *   - scope: a baseline id or a credential-free probe carries no wire node, so the graph never refutes it;
 *   - end to end: the legacy cross-tenant read still confirms through `evaluateTenancyCanary` (0 recall bought or lost).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import { VICTIM_NODE_PORT } from '../src/server/kernel/oracles/tenancy-canary-primitives.ts'
import * as locationId from '../src/server/kernel/oracles/tenancy-location-id.ts'
import {
  victimNodeBinding,
  type VictimClaimShape,
} from '../src/server/kernel/support/tenancy-graph-binding.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'

const ORIGIN = 'http://127.0.0.1:4417'
const CANARY = 'kovo_tc_5b8e2d7a9c1f40e6b3a7d2c9f1e8a604'
const REC = 'rec_Q4m8Tz1'
const JSON_HDR = { 'content-type': 'application/json' }
const OWNER = { persona: 'owner_a', tenant: 'tenant-a', role: 'owner', auth: 'Bearer obw1c-a' }
const MEMBER = { persona: 'member_b', tenant: 'tenant-b', role: 'member', auth: 'Bearer obw1c-b' }
type Actor = typeof OWNER | null
const CROSS_TENANT: VictimClaimShape = { isBaseline: false, unauth: false, peer: false }

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...JSON_HDR, ...(actor ? { authorization: actor.auth } : {}) },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(body),
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Round {
  /** An exchange host-ordered before the victim create (`null` = none). */
  readonly earlier: TenancyCanaryExchange | null
  /** Whether the victim create's response repeats the record id (an id-less create does not). */
  readonly createEchoesId: boolean
  readonly prober: Exclude<Actor, null>
}
const CLEAN: Round = { earlier: null, createEchoesId: true, prober: MEMBER }

/** Victim create of `{record_code, title: canary}` -> cross-tenant GET of it -> anon denied control. */
function round(r: Round) {
  const { earlier } = r
  const s0 = earlier ? 1 : 0
  const record = { record_code: REC, title: CANARY }
  const created = r.createEchoesId ? record : { title: CANARY }
  const setup = ex('setup', s0 + 1, OWNER, 'POST', '/api/records', 201, created, { title: CANARY })
  const path = `/api/records/${REC}`
  const probe = ex('prb', s0 + 2, r.prober, 'GET', path, 200, record)
  const anon = ex('anon', s0 + 3, null, 'GET', path, 401, { detail: 'unauthorized' })
  const mint = {
    canary: CANARY,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed' as const,
    mintedInExchangeId: 'setup',
  }
  const input: TenancyCanaryInput = {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [mint],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: earlier ? [earlier, anon] : [anon],
  }
  const pool = [...(earlier ? [earlier] : []), setup, probe, anon]
  const graph = buildOracleFactGraph(pool, [
    {
      value: CANARY,
      tenant: OWNER.tenant,
      persona: OWNER.persona,
      mintExchangeId: oracleFactId(setup),
      mintSeq: null,
    },
  ])
  const node = { anchor: setup, mintedFactKey: oracleFactId(setup), fallbackId: null }
  return {
    input,
    graph,
    node: {
      ...node,
      pending: pool,
      priorRun: buildOracleFactGraph([]),
      dbCreate: { kind: 'unattested' as const },
    },
  }
}

/** The legacy anchor port binding `REC` exactly (the graph replays whatever the legacy chain bound). */
/**
 * The canary's own port (`tenancy-canary.ts` `VICTIM_NODE_PORT`) with the anchor's innermost canary record pinned to
 * `REC` (the selector starts from it), no listed-canary retarget, and no B10a listing witness.
 */
const PORT = {
  anchor: {
    innermostRecord: () => REC,
    listedTarget: (_g: unknown, _i: unknown, id: string | null) => id,
    listingAudience: () => false,
  },
  alias: VICTIM_NODE_PORT.alias,
  seal: locationId,
}

/** The prober's own earlier create whose response first shows the victim id (the prober's own mint). */
const proberMint = ex('mine', 1, MEMBER, 'POST', '/api/drafts', 201, { record_code: REC }, {})
const REFUTING: Readonly<Record<string, Round>> = {
  // The only sighting before the probe is the prober's own create response (`observer_owns_mint`).
  prober_minted_id: { earlier: proberMint, createEchoesId: false, prober: MEMBER },
  // The prober's custody principal is the owner's own persona, under another tenant header.
  prober_is_owner: { ...CLEAN, prober: { ...OWNER, tenant: MEMBER.tenant } },
}

for (const [name, shape] of Object.entries(REFUTING))
  test(`refutation: ${name} is refuted by the graph even when the selector bound the node`, () => {
    const r = round(shape)
    const v = victimNodeBinding(r.graph, r.input, r.node, CROSS_TENANT, PORT)
    assert.equal(v.kind, 'refuted', JSON.stringify(v))
    assert.equal(v.kind === 'refuted' && v.code, 'owner_is_probe_principal')
  })

test('collision: a prober-side sighting the owner create repeats is never a refutation', () => {
  const r = round({ ...CLEAN, earlier: proberMint })
  const v = victimNodeBinding(r.graph, r.input, r.node, CROSS_TENANT, PORT)
  assert.equal(v.kind, 'bound', JSON.stringify(v))
})

test('clean twin: with no prober-side sighting the selected node stays bound', () => {
  const r = round(CLEAN)
  const v = victimNodeBinding(r.graph, r.input, r.node, CROSS_TENANT, PORT)
  assert.equal(v.kind, 'bound', JSON.stringify(v))
  assert.equal(v.kind === 'bound' && v.id, REC)
})

test('scope: a baseline id or a credential-free probe carries no node the graph refutes', () => {
  const r = round(REFUTING.prober_minted_id!)
  for (const shape of [
    { ...CROSS_TENANT, isBaseline: true },
    { ...CROSS_TENANT, unauth: true },
  ]) {
    const v = victimNodeBinding(r.graph, r.input, r.node, shape, PORT)
    assert.equal(v.kind, 'bound', JSON.stringify(shape))
  }
})

test('end to end: the legacy cross-tenant read still confirms through the cut-over binding', () => {
  const v = evaluateTenancyCanary(round(CLEAN).input)
  assert.equal(v.confirmed, true, v.reason)
})
