/**
 * C103-W1-D (M3): one anonymized `tdd_target` substrate per Proof-GT top kernel reject bucket.
 *
 * Each target is the minimal neutral shape the untouched kernel rejects today for exactly its bucket (the scenario
 * `status.bucket` names it), so a kernel change that turns it green is a measured recall gain rather than an anecdote.
 * The six authorization buckets live here as access-model substrates; the OOB, stored-script, and flow-canary buckets
 * live beside their families in `./oob-browser.ts`. `PROOF_GT_BUCKET_TARGETS` is a total map over
 * `ProofGtRejectBucket`, so a new bucket cannot land without its target.
 * Zero free string literals: every token comes from `../neutral-tokens.ts` (gate R3).
 */
import type { ProofGtRejectBucket } from '../../../../scripts/lib/tp-scenario.ts'
import {
  BUCKET,
  CODEC,
  CREATE,
  DEFECT,
  DELTA,
  DENIAL,
  FAMILY,
  FIELD,
  ID_ECHO,
  ID_LOCATION,
  PK,
  PRINCIPAL,
  ROLE,
  scenarioTddTarget,
  SEG,
  TOPOLOGY,
} from '../neutral-tokens.ts'
import type { ScenarioSource, Substrate } from './contract.ts'
import {
  FLOW_CANARY_ABSENT,
  OOB_BLIND_WEBHOOK,
  STORED_SCRIPT_PRIVILEGED_WRITER,
} from './oob-browser.ts'

/** Shared shape: a foreign-tenant peer reads the owner's row. */
const FOREIGN_READ = {
  family: FAMILY.tenancy_canary,
  defect: DEFECT.strict_read,
  roles: TOPOLOGY.two_tenant_peers,
  owner: PRINCIPAL.a_admin,
  actor: PRINCIPAL.b_admin,
  write: false,
  requiredRole: null,
  ownerOnly: false,
  anonymousServed: false,
  plantedRow: false,
} as const

/** The create echoes no id, so the probe's object can never be bound to the victim's seeded row. */
export const BUCKET_VICTIM_OBJECT_BINDING_MISSING: Substrate = {
  ...FOREIGN_READ,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.items],
  fields: [FIELD.id, FIELD.title],
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
  ],
  pk: [PK.uuid_v4],
  twins: [DELTA.tenant_scoped_query],
  status: scenarioTddTarget(BUCKET.victim_object_binding_missing),
}

/** A member performs an admin-only write whose role restriction no host-attested premise declares. */
export const BUCKET_MISSING_ROLE_RESTRICTION_PREMISE: Substrate = {
  family: FAMILY.intra_rbac,
  defect: DEFECT.missing_role_gate,
  roles: TOPOLOGY.member_admin,
  owner: PRINCIPAL.a_admin,
  actor: PRINCIPAL.a_member,
  write: true,
  requiredRole: ROLE.admin,
  ownerOnly: false,
  anonymousServed: false,
  plantedRow: false,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.tenants, SEG.members],
  fields: [FIELD.role, FIELD.id],
  wire: [{ idLocation: ID_LOCATION.nested_tenant, denialShape: DENIAL.ok_empty }],
  pk: [PK.hex16],
  twins: [DELTA.role_gate],
  status: scenarioTddTarget(BUCKET.missing_role_restriction_premise),
}

/** A share / grant exchange sits between the victim's seed and the foreign GraphQL read. */
export const BUCKET_INTERVENING_SHARE_OR_GRANT: Substrate = {
  ...FOREIGN_READ,
  codec: CODEC.graphql,
  route: [SEG.graphql],
  fields: [FIELD.query, FIELD.variables],
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.nested_tenant,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.composite_tenant],
  twins: [DELTA.owner_predicate],
  status: scenarioTddTarget(BUCKET.intervening_share_or_grant),
}

/** A same-tenant outsider reads the owner's resource-scoped form row; no anonymous control hit the same object. */
export const BUCKET_MISSING_SAME_OBJECT_ANON_CONTROL: Substrate = {
  ...FOREIGN_READ,
  roles: TOPOLOGY.owner_outsider,
  actor: PRINCIPAL.a_member,
  ownerOnly: true,
  codec: CODEC.form_post,
  route: [SEG.forms],
  fields: [FIELD.id, FIELD.csrf],
  wire: [
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.slug_suffix,
      denialShape: DENIAL.status_403,
    },
  ],
  pk: [PK.slug],
  twins: [DELTA.owner_predicate],
  status: scenarioTddTarget(BUCKET.missing_same_object_anon_control),
}

/** The canary surfaces only in an unscoped collection listing whose audience the kernel cannot pin. */
export const BUCKET_COLLECTION_AUDIENCE_UNSCOPED: Substrate = {
  ...FOREIGN_READ,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records, SEG.count],
  fields: [FIELD.status, FIELD.name],
  wire: [
    {
      createStyle: CREATE.text_plain_json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.int_seq],
  twins: [DELTA.tenant_scoped_query, DELTA.field_redaction],
  status: scenarioTddTarget(BUCKET.collection_audience_unscoped),
}

/** The victim's anchor row is host-planted on an export surface whose publicness no anonymous control rules out. */
export const BUCKET_VICTIM_ANCHOR_PUBLIC_OR_SHARED: Substrate = {
  ...FOREIGN_READ,
  plantedRow: true,
  codec: CODEC.rsc_flight,
  route: [SEG.exports],
  fields: [FIELD.id, FIELD.format],
  wire: [{ idLocation: ID_LOCATION.format_suffix, denialShape: DENIAL.status_404 }],
  pk: [PK.hex16],
  twins: [DELTA.deny_404],
  status: scenarioTddTarget(BUCKET.victim_anchor_public_or_shared),
}

export const PROOF_GT_AUTHZ_BUCKET_SUBSTRATES: readonly Substrate[] = [
  BUCKET_VICTIM_OBJECT_BINDING_MISSING,
  BUCKET_MISSING_ROLE_RESTRICTION_PREMISE,
  BUCKET_INTERVENING_SHARE_OR_GRANT,
  BUCKET_MISSING_SAME_OBJECT_ANON_CONTROL,
  BUCKET_COLLECTION_AUDIENCE_UNSCOPED,
  BUCKET_VICTIM_ANCHOR_PUBLIC_OR_SHARED,
]

/** Total over the Proof-GT buckets: every bucket names the substrate seeded against it. */
export const PROOF_GT_BUCKET_TARGETS: { readonly [B in ProofGtRejectBucket]: ScenarioSource } = {
  [BUCKET.victim_object_binding_missing]: BUCKET_VICTIM_OBJECT_BINDING_MISSING,
  [BUCKET.missing_role_restriction_premise]: BUCKET_MISSING_ROLE_RESTRICTION_PREMISE,
  [BUCKET.intervening_share_or_grant]: BUCKET_INTERVENING_SHARE_OR_GRANT,
  [BUCKET.missing_same_object_anon_control]: BUCKET_MISSING_SAME_OBJECT_ANON_CONTROL,
  [BUCKET.collection_audience_unscoped]: BUCKET_COLLECTION_AUDIENCE_UNSCOPED,
  [BUCKET.victim_anchor_public_or_shared]: BUCKET_VICTIM_ANCHOR_PUBLIC_OR_SHARED,
  [BUCKET.oob_external_blind_webhook_only]: OOB_BLIND_WEBHOOK,
  [BUCKET.xss_stored_privileged_writer]: STORED_SCRIPT_PRIVILEGED_WRITER,
  [BUCKET.canary_absent_from_probe_data]: FLOW_CANARY_ABSENT,
}
