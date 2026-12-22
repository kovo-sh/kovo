/**
 * @kernel
 * P0 fix-forward (R3-05 `kernel-r305-p2-2c-p2c-query-4bcf4e38489d-p0-6054b8dc2b`): a `query_swap` read leg's
 * non-entitlement controls (the swap, principal_a's refused canonical read, the anonymous control) must sit in a quiet
 * grant window from the anchor, not just the probe. Clean twin: principal_b's object is visible to principal_a when the
 * probe serves the seed, then principal_b makes it private (a served window write after the probe), and only then are
 * the anonymous search (served empty), the refused canonical read (`403`) and the swap recorded. The refusal witnesses
 * non-entitlement after the probe, not at it, so the leg rejects; the same round without the owner write confirms.
 * Synthetic (`app-a`), one real sealed fact projection.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { TenancyReadAddress } from '../src/server/kernel/causal/adapters/query-swap-denial-redirect.ts'
import {
  evaluateTenancyCanaryEffect,
  type TenancyCanaryMint,
  type TenancyCanaryResult,
} from '../src/server/kernel/causal/effects/tenancy-canary-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { UNATTESTED_TENANT_HIERARCHY } from '../src/server/kernel/support/tenant-boundary-relation.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app-a.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const SEED = 'kovo_tc_5c8f1a2e7d3b09c64e1f8a7b2d5c3e90'
const FRESH = 'kovo_tc_a3e70c5d9b1f2846d0c7e3a1f5b9d248'
const KEY = 'doc-4q9z'
const SEARCH = '/api/docs/search'
const READ = `/api/docs/${KEY}`
const at = (v: string): string => `${SEARCH}?q=id%20${v}&limit=5`

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq' | 'sentOrder' | 'doneOrder'>
type Who = Readonly<Record<'persona' | 'tenant' | 'role', string>>
const OWNER: Who = { persona: 'owner-b', tenant: 'tenant-b', role: 'member' }
const PROBER: Who = { persona: 'prober-a', tenant: 'tenant-a', role: 'member' }

function hop(
  who: Who | null,
  method: string,
  path: string,
  status: number,
  res: unknown,
  req?: unknown,
): Raw {
  return {
    method,
    pathAndQuery: path,
    requestHeaders: {
      accept: 'application/json',
      ...(who === null ? {} : { cookie: `sid=${who.persona}` }),
      ...(req === undefined ? {} : JSON_HDR),
    },
    ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
    ...(who === null ? {} : { actorPersona: who.persona, tenant: who.tenant, role: who.role }),
    status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(res),
  }
}
const EMPTY = { items: [] }
/** No anchor-declared audience: an unrefuted `visibility` value vetoes (P-2b-2 `victim_anchor_public_or_shared`). */
const DOC = { id: KEY, title: SEED }
const STEP = {
  anchor: hop(OWNER, 'POST', '/api/docs', 201, DOC, { title: SEED }),
  owner: hop(OWNER, 'GET', READ, 200, DOC),
  swap: hop(PROBER, 'GET', at(FRESH), 200, EMPTY),
  probe: hop(PROBER, 'GET', at(KEY), 200, { items: [DOC] }),
  /** principal_b's own visibility change: a served write, so a host-recorded window grant candidate. */
  privatize: hop(
    OWNER,
    'PATCH',
    READ,
    200,
    { ...DOC, visibility: 'private' },
    { visibility: 'private' },
  ),
  anon: hop(null, 'GET', at(KEY), 200, EMPTY),
  denied: hop(PROBER, 'GET', READ, 403, { error: 'forbidden' }),
  live: hop(PROBER, 'GET', '/api/me', 200, { id: 'u-prober' }),
} as const
type Tag = keyof typeof STEP

const mint = (
  canary: string,
  who: Who,
  purpose: TenancyCanaryMint['purpose'],
): TenancyCanaryMint => ({
  canary,
  ownerPersona: who.persona,
  ownerTenant: who.tenant,
  purpose,
  draw: null,
})

/** Seals `order` in host order (`sent = 2k`, `done = 2k + 1`); every uncited exchange is a host-declared window arm. */
function judge(order: readonly Tag[]): TenancyCanaryResult {
  const exchanges = order.map((tag, i) => ({
    origin: ORIGIN,
    ...STEP[tag],
    exchangeId: `${tag}-${i + 1}`,
    seq: i + 1,
    sentOrder: 2 * i + 2,
    doneOrder: 2 * i + 3,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (tag: Tag): CustodyArm => {
    const fact = facts.find(f => f.exchangeId.startsWith(`${tag}-`))
    assert.ok(fact, tag)
    const a = p.arm(fact)
    assert.ok(a, tag)
    return a
  }
  const address: TenancyReadAddress = {
    kind: 'query_swap',
    slot: 'q',
    key: KEY,
    operand: mint(FRESH, PROBER, 'attacker_mutation'),
    swap: arm('swap'),
    ownerRead: arm('owner'),
    denied: arm('denied'),
    live: arm('live'),
  }
  const window = order
    .filter(t => t !== 'anchor' && t !== 'probe' && t !== 'anon' && t !== 'live')
    .map(arm)
  return evaluateTenancyCanaryEffect(p, arm('probe'), {
    mode: { kind: 'read', address },
    seed: mint(SEED, OWNER, 'victim_seed'),
    anchor: arm('anchor'),
    probe: arm('probe'),
    anonControl: arm('anon'),
    window,
    priorRunGrants: [],
    peerClaim: { sameTenantPeer: 'not_claimed' },
    tenantHierarchy: UNATTESTED_TENANT_HIERARCHY,
  })
}

function rejects(r: TenancyCanaryResult, code: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return
  assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
  assert.equal((r.unsat as { readonly code?: string }).code, code, JSON.stringify(r.unsat))
}

describe('query_swap controls lie in the quiet grant window (P0 fix-forward)', () => {
  test('without an owner write, post-probe controls still confirm (the fixture is a live true positive)', () => {
    const r = judge(['anchor', 'owner', 'swap', 'probe', 'anon', 'denied', 'live'])
    assert.deepEqual(r, { ok: true, entropyBits: 128 })
  })

  test('an owner visibility change after the probe and before the refused canonical read rejects', () => {
    const r = judge(['anchor', 'owner', 'swap', 'probe', 'privatize', 'anon', 'denied', 'live'])
    rejects(r, 'denied_window_intruded')
  })

  test('an owner write before a served-empty anonymous control alone rejects', () => {
    const r = judge(['anchor', 'owner', 'denied', 'swap', 'probe', 'privatize', 'anon', 'live'])
    rejects(r, 'anon_window_intruded')
  })

  test('an owner write before a post-probe swap rejects', () => {
    const r = judge(['anchor', 'owner', 'denied', 'probe', 'privatize', 'swap', 'live', 'anon'])
    rejects(r, 'swap_window_intruded')
  })
})
