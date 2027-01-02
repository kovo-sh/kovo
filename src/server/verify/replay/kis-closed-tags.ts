/**
 * Closed tag tables of the persisted causal capsule unions (`layer: verify/replay`).
 *
 * A capsule is untrusted JSON, so its gates read a discriminant as `unknown`. {@link closedTagOf} reads it against the
 * kernel union's own arms: a recorded tag outside the union is the explicit `unrecognized` (the capsule is refused), and
 * a gate switches the rest exhaustively (`assertNever`). An arm added to a kernel union fails to compile here and in its
 * gate until replay decodes it, instead of being refused as if it were a corrupted capsule.
 */
import type {
  CausalProofRequest,
  CrossTenantDeltaRequest,
  TemporalRevocationCausalRequest,
  VisibilityDenial,
} from '../../kernel/index.ts'
import type { AnonymousScopeCustody } from '../../kernel/causal/effects/exported-artifact-read-effect.ts'
import type { AddressCarrier } from '../../kernel/support/object-address-planes.ts'

export type ClosedTags<T extends string> = Readonly<Record<T, true>>

/** The union arm `v` names, or `unrecognized` (absent, not a string, or no arm of the union). */
export const closedTagOf = <T extends string>(
  tags: ClosedTags<T>,
  v: unknown,
): T | 'unrecognized' =>
  typeof v === 'string' && Object.hasOwn(tags, v) ? (v as T) : 'unrecognized'

type Family<F extends CausalProofRequest['family']> = Extract<
  CausalProofRequest,
  { readonly family: F }
>
type ExportedArtifact = Family<'exported_artifact_read'>
type Boundary = Family<'sensitive_disclosure'>['boundary']
type SmallDomainEffect = Family<'small_domain_transition'>['effect']

export const CAUSAL_FAMILIES: ClosedTags<CausalProofRequest['family']> = {
  tenancy_canary: true,
  field_scope_rls: true,
  tenancy_numeric_delta: true,
  intra_tenant_rbac: true,
  repeated_transition: true,
  small_domain_transition: true,
  sensitive_disclosure: true,
  stream_wire_event: true,
  browser_exec: true,
  oob_custody: true,
  blind_exec: true,
  temporal_revocation: true,
  jwt_oauth_bypass: true,
  missing_authentication: true,
  mixed_op_race: true,
  exported_artifact_read: true,
}

export const BOUNDARY_DIMENSIONS: ClosedTags<Boundary['dimension']> = {
  authn: true,
  cross_tenant: true,
  intra_tenant_role: true,
}

export const CREDENTIAL_STANDINGS: ClosedTags<
  Extract<Boundary, { readonly dimension: 'authn' }>['entitlement']['standing']['kind']
> = {
  never_issued: true,
  revoked_grant: true,
  revoked_access_grant: true,
}

export const INTRA_CONTROLS: ClosedTags<
  Extract<Boundary, { readonly dimension: 'intra_tenant_role' }>['control']['kind']
> = {
  role_denied: true,
  sibling_op_denied: true,
  capability_dominance: true,
  policy_toggle_diff: true,
  same_request_withheld: true,
}

export const VISIBILITY_DENIALS: ClosedTags<VisibilityDenial['kind']> = {
  bound_denial: true,
  corroborated_row_withheld: true,
}

export const ANON_MUTATIONS: ClosedTags<Family<'missing_authentication'>['mutation']['kind']> = {
  update: true,
  delete: true,
  create: true,
}

export const DISCLOSURES: ClosedTags<Family<'sensitive_disclosure'>['disclosure']['kind']> = {
  secret_mint: true,
  projection_differential: true,
}

export const AUTHZ_EFFECTS: ClosedTags<
  Extract<
    CausalProofRequest,
    { readonly boundary: unknown; readonly effect: unknown }
  >['effect']['kind']
> = {
  typed_state_delta: true,
  count_dose: true,
  read_disclosure: true,
}

export const REHOME_MOVES: ClosedTags<
  Extract<SmallDomainEffect['target'], { readonly kind: 'rehome' }>['move']['kind']
> = {
  rehome_attach: true,
  rehome_seizure: true,
  collection_removal: true,
  collection_birth: true,
}

type BirthMove = Extract<
  Extract<SmallDomainEffect['target'], { readonly kind: 'rehome' }>['move'],
  { readonly kind: 'collection_birth' }
>
export const ORIGIN_QUIESCENCES: ClosedTags<BirthMove['originQuiesce']['kind']> = {
  broker_origin_quiesced: true,
  unquiesced: true,
}

export const PROBE_FIELDS: ClosedTags<SmallDomainEffect['probeField']['kind']> = {
  none: true,
  request_path: true,
  calibrated_submitter: true,
  calibrated_command: true,
}

export const REVOCATIONS: ClosedTags<
  TemporalRevocationCausalRequest['revocationScope']['revocation']
> = {
  logout: true,
  token_revoke: true,
  password_reset: true,
  account_disable: true,
  grant_revoke: true,
  share_revoke: true,
}

export const CREDENTIAL_ABLATIONS: ClosedTags<
  NonNullable<TemporalRevocationCausalRequest['credentialAblation']>['kind']
> = { single_atom: true, leave_one_out: true, isolated_subset: true }

export const COLD_RESTARTS: ClosedTags<
  NonNullable<TemporalRevocationCausalRequest['restartBoundary']>['restart']['kind']
> = { host_cold_restart: true }

export const STATE_MINTS: ClosedTags<CrossTenantDeltaRequest['hostMints'][number]['kind']> = {
  integer: true,
  date: true,
  string: true,
  boolean: true,
  enum: true,
}

export const DB_BRACKETS: ClosedTags<NonNullable<CrossTenantDeltaRequest['dbRowDiff']>['kind']> = {
  db_row_read: true,
  db_row_diff: true,
}

export const ARTIFACT_TARGET_CUSTODIES: ClosedTags<ExportedArtifact['target']['kind']> = {
  sub_capability: true,
  anon_index: true,
  probe_index: true,
  auth_gated_resource_id: true,
  cross_tenant_template: true,
}

export const EXPORT_MINT_CUSTODIES: ClosedTags<ExportedArtifact['exportMint']['kind']> = {
  sync: true,
  async_poll: true,
}

export const ARTIFACT_PROBE_CUSTODIES: ClosedTags<ExportedArtifact['probeCustody']['kind']> = {
  anonymous: true,
  outsider_tenant: true,
}

export const ANONYMOUS_SCOPE_CUSTODIES: ClosedTags<AnonymousScopeCustody['kind']> = {
  cross_tenant_refused: true,
  single_tenant_scope_unattested: true,
  authenticated_shared: true,
}

export const ADDRESS_PLANES: ClosedTags<AddressCarrier['plane']> = {
  path: true,
  form: true,
  query: true,
  body_json: true,
  header: true,
}
