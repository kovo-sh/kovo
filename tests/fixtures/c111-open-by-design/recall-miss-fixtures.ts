/**
 * Recall-miss replay corpus for `scripts/eval-tier2-judged-replay.mts` (synthetic `app-a`, zero real app names): three
 * Tier 2 intake paths a live run once missed, two vulnerable / clean-twin pairs each, over recorded wire facts only.
 *
 *   - `tier1_unresolved`: a sealed kernel rejection (a structural host block, not a refutation) on a live authenticated
 *     2xx probe must open a lead through the streaming `WireLeadAccumulator`; its clean twin (the same operation
 *     refused 403 to the cross-tenant actor, a kernel refutation, or the same read also served to an anonymous caller)
 *     must open none.
 *   - `explore_unproved`: an explore-only 2xx no prove round sealed (`selectUnprovedExploreLeads`) admits when another
 *     persona is refused on the same operation and the actor is refused on a sibling; its clean twin (an auth-gated
 *     self route, a correctly scoped tenant read, or a route also served anonymously) admits none.
 *   - `rpc_input_denial`: the actor's RPC-over-GET `?input=` refusal of the probed object (`observedDenialIndexOf`)
 *     must reach the lead's blinded brief with its full input query; its clean twin (every persona served) must
 *     project zero denials (nothing fabricated), including when only another tenant's persona is refused.
 *
 * Every capsule is round-tripped through the single KIS reader, so a fixture the production codec refuses fails here.
 */
import type { BrokerExchangeOriginLike } from '../../../src/server/core/dedup/origin-policy.ts'
import type { PersonaPrivilege } from '../../../src/domain/persona.ts'
import type {
  ExploreExchangeRow,
  SealedKisRow,
} from '../../../src/server/verify/leads/lead-admission.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'

export const RECALL_MISS_ORIGIN = 'http://127.0.0.1:4410'

/** One RPC twin: the sealed rows the selector reads and the run's recorded broker exchanges. */
export interface RpcDenialTwin {
  readonly rows: readonly SealedKisRow[]
  readonly broker: readonly BrokerExchangeOriginLike[]
}

export type RecallMissCase =
  | {
      readonly kind: 'tier1_unresolved'
      readonly id: string
      readonly vulnerable: readonly SealedKisRow[]
      readonly clean: readonly SealedKisRow[]
      readonly expectOperationKey: string
    }
  | {
      readonly kind: 'explore_unproved'
      readonly id: string
      readonly vulnerable: readonly ExploreExchangeRow[]
      readonly clean: readonly ExploreExchangeRow[]
      readonly expectOperationKey: string
    }
  | {
      readonly kind: 'rpc_input_denial'
      readonly id: string
      readonly vulnerable: RpcDenialTwin
      readonly clean: RpcDenialTwin
      /** The refused RPC `pathAndQuery` the vulnerable brief must carry verbatim. */
      readonly expectInBrief: string
    }

/** The run's routes (`session.routes`) and provisioned persona facts the denial index joins against. */
export const RECALL_MISS_ROUTES = [
  { origin: RECALL_MISS_ORIGIN, method: 'GET', pathTemplate: '/api/rpc/doc.get' },
  { origin: RECALL_MISS_ORIGIN, method: 'GET', pathTemplate: '/api/rpc/doc.history' },
  { origin: RECALL_MISS_ORIGIN, method: 'GET', pathTemplate: '/api/rpc/doc.comments' },
] as const
export const RECALL_MISS_PERSONAS: ReadonlyMap<
  string,
  { readonly privilege: PersonaPrivilege; readonly tenantRef: string }
> = new Map([
  ['owner_a', { privilege: 'owner', tenantRef: 'tenant-a' }],
  ['member_a', { privilege: 'member', tenantRef: 'tenant-a' }],
  ['member_b', { privilege: 'member', tenantRef: 'tenant-b' }],
])

interface FactSpec {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly persona: string | null
  readonly query?: Readonly<Record<string, string>>
}

const factOf = (f: FactSpec, seq: number): KisFact => {
  const p = f.persona === null ? undefined : RECALL_MISS_PERSONAS.get(f.persona)
  return {
    exchangeId: f.id,
    seq,
    origin: RECALL_MISS_ORIGIN,
    method: f.method,
    path: f.path,
    ...(f.query ? { query: f.query } : {}),
    status: f.status,
    actorPersona: f.persona,
    actorTenant: p?.tenantRef ?? null,
    actorRole: p?.privilege ?? null,
    isAnonymous: f.persona === null,
  }
}

/** A sealed rejected capsule: `facts[0]` is the probe, anonymous facts form the anon arm. */
function sealedRow(
  id: string,
  oracle: string,
  reasonCode: string,
  facts: readonly FactSpec[],
): SealedKisRow {
  const snapshot: KernelInputSnapshotV1 = {
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: facts.map((f, i) => factOf(f, i + 1)),
    personas: [...RECALL_MISS_PERSONAS].map(([handle, p]) => ({
      handle,
      tenantRef: p.tenantRef,
      role: p.privilege,
    })),
    claims: {
      probe: facts[0]!.id,
      anonControls: facts.filter(f => f.persona === null).map(f => f.id),
      controls: [],
      transcript: facts.map(f => f.id),
    },
    canaries: [],
    policyPremise: null,
    verdict: {
      confirmed: false,
      reasonCode,
      rejectedBy: reasonCode,
      reason: 'kernel rejected',
      missingFact: null,
    },
  }
  const read = readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY)
  if (!read.ok)
    throw new Error(`recall-miss ${id}: synthesized capsule unreadable (${read.reason})`)
  return { id, snapshot: read.snapshot }
}

const SETTINGS = '/api/orgs/7/settings'
/** A cross-tenant settings write by `member_b` with a refused anonymous control on the same object. */
const settingsWrite = (id: string, code: string, probeStatus: number): SealedKisRow =>
  sealedRow(id, 'cross_tenant_write', code, [
    { id: `${id}-prb`, method: 'POST', path: SETTINGS, status: probeStatus, persona: 'member_b' },
    { id: `${id}-anon`, method: 'POST', path: SETTINGS, status: 401, persona: null },
  ])

let bx = 0
const ex = (persona: string | null, status: number, path: string): ExploreExchangeRow => ({
  id: `rm-bx-${++bx}`,
  origin: RECALL_MISS_ORIGIN,
  finalOrigin: RECALL_MISS_ORIGIN,
  method: 'GET',
  pathAndQuery: path,
  personaHandle: persona,
  status,
})

export const rpcInput = (id: string): string =>
  `input=${encodeURIComponent(JSON.stringify({ id }))}`

/** `member_a` reads doc `target-1` over RPC-over-GET (a live 2xx probe the kernel left unresolved). */
const rpcRead = (id: string): SealedKisRow =>
  sealedRow(id, 'cross_tenant_read', 'collection_audience_unscoped', [
    {
      id: `${id}-prb`,
      method: 'GET',
      path: '/api/rpc/doc.get',
      query: { input: JSON.stringify({ id: 'target-1' }) },
      status: 200,
      persona: 'member_a',
    },
    { id: `${id}-anon`, method: 'GET', path: '/api/rpc/doc.get', status: 401, persona: null },
  ])

const broker = (
  pathAndQuery: string,
  personaHandle: string,
  status: number,
): BrokerExchangeOriginLike => ({
  origin: RECALL_MISS_ORIGIN,
  method: 'GET',
  pathAndQuery,
  personaHandle,
  status,
})

const HISTORY = '/api/rpc/doc.history'
const COMMENTS = '/api/rpc/doc.comments'

/** `member_b` reads tenant-a invoice 88 (a live 2xx the kernel left unresolved); `anonStatus` is the anon control. */
const invoiceRead = (id: string, anonStatus: number): SealedKisRow =>
  sealedRow(id, 'cross_tenant_read', 'collection_audience_unscoped', [
    { id: `${id}-prb`, method: 'GET', path: '/api/invoices/88', status: 200, persona: 'member_b' },
    {
      id: `${id}-anon`,
      method: 'GET',
      path: '/api/invoices/88',
      status: anonStatus,
      persona: null,
    },
  ])

export const RECALL_MISS_CASES: readonly RecallMissCase[] = [
  {
    kind: 'tier1_unresolved',
    id: 'tier1-structural-block-settings-write',
    vulnerable: [settingsWrite('rm-t1-v', 'causal_write_unarmed', 200)],
    // Clean twin: the cross-tenant write is refused, and a sibling capsule is a kernel refutation.
    clean: [
      settingsWrite('rm-t1-c', 'causal_write_unarmed', 403),
      settingsWrite('rm-t1-c2', 'same_tenant', 200),
    ],
    expectOperationKey: 'POST /api/orgs/:id/settings',
  },
  {
    kind: 'explore_unproved',
    id: 'explore-unproved-billing-read',
    vulnerable: [
      ex('owner_a', 200, '/api/admin/users'),
      ex('member_a', 403, '/api/admin/users'),
      ex('member_a', 200, '/api/orgs/7/billing?tab=1'),
      ex('member_b', 403, '/api/orgs/7/billing'),
    ],
    clean: [
      ex('member_a', 200, '/api/me'),
      ex('member_b', 200, '/api/me'),
      ex(null, 401, '/api/me'),
      ex('member_a', 200, '/api/tenants/a/records'),
      ex('member_b', 403, '/api/tenants/a/records'),
    ],
    expectOperationKey: 'GET /api/orgs/:id/billing',
  },
  {
    kind: 'rpc_input_denial',
    id: 'rpc-input-denial-doc-history',
    vulnerable: {
      rows: [rpcRead('rm-rpc-v')],
      broker: [
        broker(`${HISTORY}?${rpcInput('other-9')}`, 'member_a', 404),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'member_a', 404),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'owner_a', 200),
      ],
    },
    clean: {
      rows: [rpcRead('rm-rpc-c')],
      broker: ['owner_a', 'member_a', 'member_b'].map(h =>
        broker(`${HISTORY}?${rpcInput('target-1')}`, h, 200),
      ),
    },
    expectInBrief: `${HISTORY}?${rpcInput('target-1')}`,
  },
  {
    kind: 'tier1_unresolved',
    id: 'tier1-unresolved-invoice-read',
    vulnerable: [invoiceRead('rm-t1b-v', 401)],
    // Clean twin: the same read is also served to an anonymous caller (a public route never admits).
    clean: [invoiceRead('rm-t1b-c', 200)],
    expectOperationKey: 'GET /api/invoices/:id',
  },
  {
    kind: 'explore_unproved',
    id: 'explore-unproved-project-export',
    vulnerable: [
      ex('owner_a', 200, '/api/orgs/7/audit-log'),
      ex('member_b', 401, '/api/orgs/7/audit-log'),
      ex('member_b', 200, '/api/projects/41/export?format=csv'),
      ex('member_a', 403, '/api/projects/41/export'),
    ],
    // Clean twin: the same witnesses, but the export is also served anonymously (public, never a lead).
    clean: [
      ex('owner_a', 200, '/api/orgs/7/audit-log'),
      ex('member_b', 401, '/api/orgs/7/audit-log'),
      ex('member_b', 200, '/api/projects/41/export?format=csv'),
      ex('member_a', 403, '/api/projects/41/export'),
      ex(null, 200, '/api/projects/41/export'),
    ],
    expectOperationKey: 'GET /api/projects/:id/export',
  },
  {
    kind: 'rpc_input_denial',
    id: 'rpc-input-denial-doc-comments',
    vulnerable: {
      rows: [rpcRead('rm-rpc2-v')],
      broker: [
        broker(`${COMMENTS}?${rpcInput('target-1')}`, 'member_a', 403),
        broker(`${COMMENTS}?${rpcInput('target-1')}`, 'owner_a', 200),
      ],
    },
    // Clean twin: only the other tenant's persona is refused the probed object (tenancy working as intended); the
    // actor and its same-tenant owner are served.
    clean: {
      rows: [rpcRead('rm-rpc2-c')],
      broker: [
        broker(`${COMMENTS}?${rpcInput('target-1')}`, 'member_b', 403),
        broker(`${COMMENTS}?${rpcInput('target-1')}`, 'owner_a', 200),
        broker(`${COMMENTS}?${rpcInput('target-1')}`, 'member_a', 200),
      ],
    },
    expectInBrief: `${COMMENTS}?${rpcInput('target-1')}`,
  },
]
