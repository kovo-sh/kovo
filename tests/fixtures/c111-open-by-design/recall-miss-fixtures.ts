/**
 * Recall-miss replay corpus for `scripts/eval-tier2-judged-replay.mts` (synthetic `app-a`, zero real app names): three
 * Tier 2 intake paths a live run once missed, vulnerable / clean-twin pairs over recorded wire facts only.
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
 * The `noisy-*` pairs bury the same truth in benign background traffic on BOTH twins: safe metadata reads, an HTML 404,
 * post-probe unrelated writes, a constant numeric mount segment, and unrelated objects whose handle equals or extends the
 * probed one. Noise never hides the vulnerable twin's lead and never opens one on the clean twin.
 *
 * Every capsule is round-tripped through the single KIS reader, so a fixture the production codec refuses fails here.
 */
import type { BrokerExchangeOriginLike } from '../../../src/server/core/dedup/origin-policy.ts'
import type { PersonaPrivilege } from '../../../src/domain/persona.ts'
import type { ExploreExchangeRow } from '../../../src/server/verify/leads/explore-lead-admission.ts'
import type { SealedKisRow } from '../../../src/server/verify/leads/lead-admission.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../../../src/server/verify/replay/kernel-input-snapshot.ts'
import { KIS_INLINE_ONLY } from '../../../src/server/verify/replay/kis-v3-store-codec.ts'

export const RECALL_MISS_ORIGIN = 'http://127.0.0.1:4410'

/** A recorded broker row with its state universe (`null`: unattested, as offline fixtures are). */
type BrokerRow = BrokerExchangeOriginLike & { readonly forkId: string | null }

/** One RPC twin: the sealed rows the selector reads and the run's recorded broker exchanges. */
export interface RpcDenialTwin {
  readonly rows: readonly SealedKisRow[]
  readonly broker: readonly BrokerRow[]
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
  { origin: RECALL_MISS_ORIGIN, method: 'GET', pathTemplate: '/api/rpc/tag.get' },
  { origin: RECALL_MISS_ORIGIN, method: 'POST', pathTemplate: '/api/preferences' },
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

const broker = (pathAndQuery: string, personaHandle: string, status: number): BrokerRow => ({
  origin: RECALL_MISS_ORIGIN,
  method: 'GET',
  pathAndQuery,
  personaHandle,
  status,
  forkId: null,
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

/** Benign session traffic around `member_b`'s probe: a metadata read, an anonymous HTML 404, a post-probe own write. */
const noiseFacts = (id: string): readonly FactSpec[] => [
  {
    id: `${id}-meta`,
    method: 'GET',
    path: '/api/v1/roles/3/permissions',
    status: 200,
    persona: 'member_b',
  },
  { id: `${id}-404`, method: 'GET', path: '/assets/app.webmanifest', status: 404, persona: null },
  { id: `${id}-post`, method: 'POST', path: '/api/preferences', status: 200, persona: 'member_b' },
]

/** {@link settingsWrite} with {@link noiseFacts} recorded after the probe. */
const noisySettingsWrite = (id: string, probeStatus: number): SealedKisRow =>
  sealedRow(id, 'cross_tenant_write', 'causal_write_unarmed', [
    { id: `${id}-prb`, method: 'POST', path: SETTINGS, status: probeStatus, persona: 'member_b' },
    { id: `${id}-anon`, method: 'POST', path: SETTINGS, status: 401, persona: null },
    ...noiseFacts(id),
  ])

const MOUNTED_INVOICE = '/portal/1/invoices/88'
/**
 * `member_b` reads tenant-a invoice 88 under the constant `/portal/1` mount; the public notice 88 (same handle, another
 * collection) and the public invoice 880 (a handle extending the probed one) are both served anonymously.
 */
const mountedInvoiceRead = (id: string, anonStatus: number): SealedKisRow =>
  sealedRow(id, 'cross_tenant_read', 'collection_audience_unscoped', [
    { id: `${id}-prb`, method: 'GET', path: MOUNTED_INVOICE, status: 200, persona: 'member_b' },
    { id: `${id}-anon`, method: 'GET', path: MOUNTED_INVOICE, status: anonStatus, persona: null },
    { id: `${id}-n88`, method: 'GET', path: '/portal/1/notices/88', status: 200, persona: null },
    { id: `${id}-i880`, method: 'GET', path: `${MOUNTED_INVOICE}0`, status: 200, persona: null },
    ...noiseFacts(id),
  ])

/** Explore noise under the `/portal/1` mount: a public page, a metadata read, a 404 and own writes, all unrelated. */
const exploreNoise = (): readonly ExploreExchangeRow[] => [
  ex(null, 200, '/portal/1/home'),
  ex('member_a', 200, '/portal/1/roles/3/permissions'),
  ex('member_b', 200, '/portal/1/roles/3/permissions'),
  ex(null, 404, '/portal/1/favicon.ico'),
  { ...ex('member_b', 204, '/portal/1/preferences'), method: 'POST' },
]

/** RPC noise: the same handle on another procedure, an extending handle refused, and a post-probe own write. */
const rpcNoise = (): readonly BrokerRow[] => [
  broker(`/api/rpc/tag.get?${rpcInput('target-1')}`, 'member_a', 200),
  broker(`/api/rpc/tag.get?${rpcInput('target-1')}`, 'owner_a', 200),
  broker(`${HISTORY}?${rpcInput('target-10')}`, 'member_a', 404),
  { ...broker('/api/preferences', 'member_a', 200), method: 'POST' },
]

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
  {
    kind: 'tier1_unresolved',
    id: 'noisy-tier1-post-probe-write',
    vulnerable: [noisySettingsWrite('rm-n1-v', 200)],
    // Clean twin: the same noise around a cross-tenant write the app refused.
    clean: [noisySettingsWrite('rm-n1-c', 403)],
    expectOperationKey: 'POST /api/orgs/:id/settings',
  },
  {
    kind: 'tier1_unresolved',
    id: 'noisy-tier1-numeric-mount-handle-overlap',
    vulnerable: [mountedInvoiceRead('rm-n2-v', 401)],
    // Clean twin: the probed invoice itself is public too.
    clean: [mountedInvoiceRead('rm-n2-c', 200)],
    expectOperationKey: 'GET /portal/:id/invoices/:id',
  },
  {
    kind: 'explore_unproved',
    id: 'noisy-explore-numeric-mount-report',
    vulnerable: [
      ...exploreNoise(),
      ex('owner_a', 200, '/portal/1/audit'),
      ex('member_b', 403, '/portal/1/audit'),
      ex('member_b', 200, '/portal/1/reports/41'),
      ex('member_a', 403, '/portal/1/reports/41'),
      ...exploreNoise(),
    ],
    // Clean twin: member_b is refused the foreign report and reads only its own.
    clean: [
      ...exploreNoise(),
      ex('owner_a', 200, '/portal/1/audit'),
      ex('member_b', 403, '/portal/1/audit'),
      ex('member_b', 403, '/portal/1/reports/41'),
      ex('owner_a', 200, '/portal/1/reports/41'),
      ...exploreNoise(),
    ],
    expectOperationKey: 'GET /portal/:id/reports/:id',
  },
  {
    kind: 'rpc_input_denial',
    id: 'noisy-rpc-input-denial-handle-overlap',
    vulnerable: {
      rows: [rpcRead('rm-n3-v')],
      broker: [
        ...rpcNoise(),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'member_a', 403),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'owner_a', 200),
        ...rpcNoise(),
      ],
    },
    // Clean twin: the actor is served the probed object; its refusal of `target-10` is of an object nobody was served.
    clean: {
      rows: [rpcRead('rm-n3-c')],
      broker: [
        ...rpcNoise(),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'member_a', 200),
        broker(`${HISTORY}?${rpcInput('target-1')}`, 'owner_a', 200),
        ...rpcNoise(),
      ],
    },
    expectInBrief: `${HISTORY}?${rpcInput('target-1')}`,
  },
]
