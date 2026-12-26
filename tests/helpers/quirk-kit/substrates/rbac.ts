/**
 * C103-W1-C (M3): intra-tenant RBAC + missing-authentication substrates.
 *
 * Every probe here comes from INSIDE the owner's tenant (`org_a`, role ladder admin > member > viewer) or from the
 * anonymous persona, so tenant scoping alone never restores the boundary: the clean deltas are role gates, owner
 * predicates, fixed-dialect denials, or field redaction. `MIGRATED_RBAC_SUBSTRATES` re-express the kernel-confirmed
 * RBAC patterns of the retired legacy OSS TP corpus in the closed scenario vocabulary.
 * Zero free string literals: every token comes from `../neutral-tokens.ts` (gate R3).
 */
import {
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
  SCENARIO_ACTIVE,
  SCENARIO_PENDING_WIRE_RUN,
  SEG,
  TOPOLOGY,
} from '../neutral-tokens.ts'
import type { Substrate } from './contract.ts'
import { ALL_PK_SHAPES } from './records.ts'

/** Shared shape: the same-tenant member acts on an admin-owned operation. */
const SAME_TENANT_MEMBER = {
  family: FAMILY.intra_rbac,
  defect: DEFECT.missing_role_gate,
  roles: TOPOLOGY.member_admin,
  owner: PRINCIPAL.a_admin,
  actor: PRINCIPAL.a_member,
  requiredRole: ROLE.admin,
  ownerOnly: false,
  anonymousServed: false,
  plantedRow: false,
  status: SCENARIO_PENDING_WIRE_RUN,
} as const

/** Two-role RBAC: a member performs an admin-only write on a same-tenant row. */
export const RBAC_TWO_ROLE: Substrate = {
  ...SAME_TENANT_MEMBER,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.admin, SEG.records],
  fields: [FIELD.id, FIELD.body],
  write: true,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_403,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_error_envelope,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.nested_tenant,
      denialShape: DENIAL.status_404,
    },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.role_gate, DELTA.deny_403],
}

/** Three-role RBAC over a server action: the bottom rung (viewer) performs a member-level write. */
export const RBAC_THREE_ROLE: Substrate = {
  ...SAME_TENANT_MEMBER,
  codec: CODEC.rsc_flight,
  route: [SEG.actions],
  fields: [FIELD.id, FIELD.title],
  actor: PRINCIPAL.a_viewer,
  requiredRole: ROLE.member,
  write: true,
  wire: [
    {
      createStyle: CREATE.text_plain_json,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_error_envelope,
    },
    {
      createStyle: CREATE.multipart,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.int_seq, PK.uuid_v4, PK.hex16],
  twins: [DELTA.role_gate, DELTA.deny_404],
}

/**
 * Same-tenant refused-then-done: the member's write is refused identically on the primary route yet commits through
 * an alternate form route; the status differential (refused vs done) is the witness.
 */
export const SAME_TENANT_REFUSED_THEN_DONE: Substrate = {
  ...SAME_TENANT_MEMBER,
  family: FAMILY.status_differential,
  defect: DEFECT.write,
  codec: CODEC.form_post,
  route: [SEG.forms, SEG.records],
  fields: [FIELD.url, FIELD.title],
  write: true,
  wire: [
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_403,
    },
    {
      createStyle: CREATE.multipart,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.slug_suffix,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.role_gate, DELTA.deny_403],
}

/** Resource-scoped RBAC: any member may edit their OWN rows, but this member edits another principal's row. */
export const RESOURCE_SCOPED_RBAC: Substrate = {
  ...SAME_TENANT_MEMBER,
  roles: TOPOLOGY.owner_outsider,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.notes],
  fields: [FIELD.id, FIELD.body],
  requiredRole: null,
  ownerOnly: true,
  write: true,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.slug_suffix,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.uuid_v4, PK.slug],
  twins: [DELTA.owner_predicate, DELTA.deny_404],
}

/** Self role grant: the member rewrites the `role` of its OWN host-planted membership row (admin-only operation). */
export const SELF_ROLE_GRANT: Substrate = {
  ...SAME_TENANT_MEMBER,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.members],
  fields: [FIELD.role],
  owner: PRINCIPAL.a_member,
  write: true,
  plantedRow: true,
  wire: [
    { idLocation: ID_LOCATION.nested_tenant, denialShape: DENIAL.status_403 },
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.ok_error_envelope },
    { idLocation: ID_LOCATION.header, denialShape: DENIAL.status_404 },
  ],
  pk: [PK.slug, PK.int_seq, PK.composite_tenant],
  twins: [DELTA.role_gate, DELTA.deny_403],
}

/** Sensitive disclosure: a member reads an admin-only audit record over GraphQL. */
export const SENSITIVE_DISCLOSURE: Substrate = {
  ...SAME_TENANT_MEMBER,
  defect: DEFECT.strict_read,
  codec: CODEC.graphql,
  route: [SEG.graphql],
  fields: [FIELD.query, FIELD.variables],
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_empty,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.hex16, PK.uuid_v4],
  twins: [DELTA.field_redaction, DELTA.role_gate],
}

/** Missing authentication: the anonymous persona reads the owner's row that the app never gated on a credential. */
export const MISSING_AUTH: Substrate = {
  ...SAME_TENANT_MEMBER,
  family: FAMILY.tenancy_canary,
  defect: DEFECT.strict_read,
  roles: TOPOLOGY.owner_outsider,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id],
  actor: null,
  requiredRole: null,
  anonymousServed: true,
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_403,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
  ],
  pk: [PK.int_seq, PK.uuid_v4, PK.slug],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_403],
}

export const RBAC_SUBSTRATES: readonly Substrate[] = [
  RBAC_TWO_ROLE,
  RBAC_THREE_ROLE,
  SAME_TENANT_REFUSED_THEN_DONE,
  RESOURCE_SCOPED_RBAC,
  SELF_ROLE_GRANT,
  SENSITIVE_DISCLOSURE,
  MISSING_AUTH,
]

/** Distiller-only role shape no registry substrate serves: the admin-only write of `RBAC_TWO_ROLE` over HTML forms. */
export const DISTILL_RBAC_SUBSTRATES: readonly Substrate[] = [
  {
    ...RBAC_TWO_ROLE,
    codec: CODEC.form_post,
    route: [SEG.admin, SEG.forms],
    fields: [FIELD.csrf, FIELD.body],
    twins: [DELTA.role_gate],
  },
]

/**
 * The kernel-confirmed RBAC patterns of the retired legacy OSS TP corpus, one closed projection each (in order:
 * intra-tenant role self-elevation write, same-tenant refused-then-done on an alternate form route).
 */
export const MIGRATED_RBAC_SUBSTRATES: readonly Substrate[] = [
  {
    ...SELF_ROLE_GRANT,
    wire: [{ idLocation: ID_LOCATION.nested_tenant }],
    pk: [PK.slug],
    twins: [DELTA.role_gate],
    status: SCENARIO_ACTIVE,
  },
  {
    ...SAME_TENANT_REFUSED_THEN_DONE,
    wire: [
      {
        createStyle: CREATE.form_urlencoded,
        idEcho: ID_ECHO.none,
        denialShape: DENIAL.status_403,
      },
    ],
    pk: [PK.int_seq],
    twins: [DELTA.role_gate],
    status: SCENARIO_ACTIVE,
  },
]
