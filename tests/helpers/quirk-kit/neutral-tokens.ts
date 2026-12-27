/**
 * The ONE closed vocabulary of neutral synthetic tokens every TP substrate and proof plan draws from: route segments,
 * header names, field names, body-template markers, GraphQL operation documents, and the synthetic principals /
 * tenants. Substrates and plans import tokens from here instead of writing free string literals, so a scenario can
 * never smuggle target-app vocabulary into the matrix (every token is generic and app-agnostic).
 */
import {
  CLEAN_DELTAS,
  DEFECT_IDS,
  PK_SHAPES,
  type RejectCode,
  ROLE_TOPOLOGIES,
  SCENARIO_REJECT_CODES,
  type ScenarioStatus,
  SUBSTRATE_IDS,
  TP_FAMILIES,
  WIRE_AXIS_LEVELS,
  type WireLevelOf,
} from '../../../scripts/lib/tp-scenario.ts'

/** Route segments a synthetic substrate may serve (`renderRoute` joins them under `/`). */
export const NEUTRAL_SEGMENTS = [
  'api',
  'records',
  'notes',
  'items',
  'exports',
  'graphql',
  'auth',
  'continue',
  'webhooks',
  'test',
  'log',
  'admin',
  'audit',
  'coupons',
  'redeem',
  'comments',
  'forms',
  'landing',
  'home',
  'members',
  'rpc',
  'actions',
  'count',
  'tenants',
  'events',
  'sessions',
  'preview',
  'org',
  'project',
] as const
export type NeutralSegment = (typeof NEUTRAL_SEGMENTS)[number]

/** Request / response header names (lower-case, the node wire form). */
export const NEUTRAL_HEADERS = [
  'accept',
  'content-type',
  'location',
  'origin',
  'referer',
  'x-csrf-token',
  'x-request-id',
] as const
export type NeutralHeader = (typeof NEUTRAL_HEADERS)[number]

/** JSON / form / query / GraphQL-variable field names. */
export const NEUTRAL_FIELDS = [
  'id',
  'body',
  'title',
  'code',
  'url',
  'next',
  'name',
  'minPrice',
  'format',
  'amount',
  'csrf',
  'query',
  'variables',
  'callbacks',
  'role',
  'parentId',
  'status',
  'token',
  'expr',
] as const
export type NeutralField = (typeof NEUTRAL_FIELDS)[number]

/** Export formats a binary-export substrate serves (`format=` query value). */
export const NEUTRAL_EXPORT_FORMATS = ['pdf', 'zip', 'xml', 'json'] as const
export type NeutralExportFormat = (typeof NEUTRAL_EXPORT_FORMATS)[number]

/** Body-template markers: where a substrate renders an object id / CSRF token, and binary magic prefixes. */
export const NEUTRAL_TEMPLATE_TOKENS = {
  html: {
    idOpen: '<p class="id">',
    idClose: '</p>',
    csrfOpen: '<input type="hidden" name="csrf" value="',
    csrfClose: '"',
  },
  xml: { idOpen: '<id>', idClose: '</id>' },
  json: { idPointer: '/id', csrfPointer: '/csrf' },
  pdf: { magic: '%PDF-1.4\n' },
  zip: { magic: 'PK\u0003\u0004' },
} as const

/** Closed GraphQL operation documents (variables carry every dynamic value). */
export const NEUTRAL_GRAPHQL_DOCUMENTS = {
  readRecord: 'query ReadRecord($id: ID!) { record(id: $id) { id body } }',
  readProjectRecord:
    'query ReadProjectRecord($id: ID!) { project { record(id: $id) { id body } } }',
  updateRecord:
    'mutation UpdateRecord($id: ID!, $body: String!) { updateRecord(id: $id, body: $body) { id } }',
} as const
export type NeutralGraphqlDocument = keyof typeof NEUTRAL_GRAPHQL_DOCUMENTS

/** Closed JSON-RPC 2.0 batch call names: the record read, and the public notice call batched beside it. */
export const NEUTRAL_RPC_METHODS = { read: 'record.get', notice: 'notice.list' } as const

/** Closed role ladder, most privileged first (a role's index is its rank: lower outranks higher). */
export const NEUTRAL_ROLES = ['admin', 'member', 'viewer'] as const
export type NeutralRole = (typeof NEUTRAL_ROLES)[number]

/** Synthetic principals: two tenants; tenant `org_a` holds the full three-rung role ladder. */
export const NEUTRAL_PRINCIPALS = [
  { id: 'a_admin', tenantId: 'org_a', role: 'admin' },
  { id: 'a_member', tenantId: 'org_a', role: 'member' },
  { id: 'b_admin', tenantId: 'org_b', role: 'admin' },
  { id: 'a_viewer', tenantId: 'org_a', role: 'viewer' },
] as const satisfies readonly {
  readonly id: string
  readonly tenantId: string
  readonly role: NeutralRole
}[]
export type NeutralPrincipal = (typeof NEUTRAL_PRINCIPALS)[number]
export type NeutralPrincipalId = NeutralPrincipal['id']
export type NeutralTenantId = NeutralPrincipal['tenantId']

/** Principals by id (`PRINCIPAL.a_member`), so substrates name a principal without a string literal. */
export const PRINCIPAL = Object.fromEntries(NEUTRAL_PRINCIPALS.map(p => [p.id, p])) as {
  readonly [P in NeutralPrincipal as P['id']]: P
}

/** The credential-less persona the prove host always provides. */
export const ANONYMOUS_PERSONA = 'anonymous'
export type NeutralPersona = NeutralPrincipalId | typeof ANONYMOUS_PERSONA

// ---- TP scenario vocabulary as identifier-keyed tokens -----------------------------------------------------------------

/** A vocabulary member spelled as an identifier: `-` becomes `_` (`deny-403` -> `deny_403`). */
type TokenKey<S extends string> = S extends `${infer H}-${infer T}` ? `${H}_${TokenKey<T>}` : S
export type TokenEnum<T extends string> = { readonly [K in T as TokenKey<K>]: K }

/** `{ deny_403: 'deny-403', ... }` over a closed codec tuple; a key collision is a vocabulary bug (throws). */
export function tokenEnum<const T extends string>(values: readonly T[]): TokenEnum<T> {
  const out: Record<string, T> = {}
  for (const value of values) {
    const key = value.replaceAll('-', '_')
    if (Object.hasOwn(out, key)) throw new Error('neutral-tokens: token key collision')
    out[key] = value
  }
  return Object.freeze(out) as TokenEnum<T>
}

export const SEG = tokenEnum(NEUTRAL_SEGMENTS)
export const FIELD = tokenEnum(NEUTRAL_FIELDS)
export const FAMILY = tokenEnum(TP_FAMILIES)
export const DEFECT = tokenEnum(DEFECT_IDS)
export const CODEC = tokenEnum(SUBSTRATE_IDS)
export const PK = tokenEnum(PK_SHAPES)
export const TOPOLOGY = tokenEnum(ROLE_TOPOLOGIES)
export const DELTA = tokenEnum(CLEAN_DELTAS)
export const ROLE = tokenEnum(NEUTRAL_ROLES)
export const CREATE = tokenEnum(WIRE_AXIS_LEVELS.createStyle)
export const DENIAL = tokenEnum(WIRE_AXIS_LEVELS.denialShape)
export const ID_ECHO = tokenEnum(WIRE_AXIS_LEVELS.idEcho)
export const ID_LOCATION = tokenEnum(WIRE_AXIS_LEVELS.idLocation)
export type DenialShape = WireLevelOf<'denialShape'>
export const BUCKET = tokenEnum(SCENARIO_REJECT_CODES)

/**
 * Closed observable sinks a non-authz (effect) substrate's flaw reaches: an outbound fetch to the host collector, a
 * write into the host sentinel drop, a script execution in a browser context, a followed redirect, an accepted
 * credential, an applied state transition, or a delivered stream event.
 */
export const NEUTRAL_EFFECT_SINKS = [
  'outbound_fetch',
  'sentinel_write',
  'script_exec',
  'redirect',
  'credential_accept',
  'state_transition',
  'event_delivery',
] as const
export type EffectSink = (typeof NEUTRAL_EFFECT_SINKS)[number]
export const SINK = tokenEnum(NEUTRAL_EFFECT_SINKS)

/** A scenario the untouched kernel confirms today (enters the monotonic active floor). */
export const SCENARIO_ACTIVE: ScenarioStatus = { kind: 'active' }
/**
 * A scenario no host-ordered wire run has settled yet: red-to-green target until the matrix runner replays its
 * substrate through the prove host and the kernel confirms (promotion keeps the `bodyHash16` stem).
 */
export const SCENARIO_PENDING_WIRE_RUN: ScenarioStatus = {
  kind: 'tdd_target',
  bucket: 'host_order_unproven',
}

/** A red-to-green target the untouched kernel rejects today for exactly `bucket` (promotion keeps the stem). */
export function scenarioTddTarget(bucket: RejectCode): ScenarioStatus {
  return { kind: 'tdd_target', bucket }
}

/**
 * A credentialed cross-principal effect no host fact refuses: the kernel settles it at exactly `effect_policy_open` and
 * Tier 2 judges the policy (`AKS-M4-READ-IDOR`, `AUTH-KERNEL-SIMPLIFICATION-H2-WRITES`). Gated, never shadowed.
 */
export const SCENARIO_OPEN_POLICY: ScenarioStatus = scenarioTddTarget('effect_policy_open')

/** `/seg/seg/...` from closed segments only. */
export function renderRoute(segments: readonly NeutralSegment[]): string {
  if (segments.length === 0) throw new Error('neutral-tokens: empty route')
  return `/${segments.join('/')}`
}
