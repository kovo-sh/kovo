/**
 * C103-W1-C (M3): record-shaped authorization + causal substrates (cross-tenant row access).
 *
 * Each export is one neutral synthetic app shape over the owner's row (`a_admin` @ `org_a`) probed by a foreign
 * principal. `MIGRATED_RECORD_SUBSTRATES` re-express the kernel-confirmed record patterns of the retired legacy OSS TP
 * corpus in the closed scenario vocabulary (one projection each, `active`); the rest seed the exhaustive pending matrix.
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
  SCENARIO_OPEN_POLICY,
  SCENARIO_PENDING_WIRE_RUN,
  SEG,
  TOPOLOGY,
} from '../neutral-tokens.ts'
import type { NonEmpty, Substrate } from './contract.ts'
import type { PkShape } from '../../../../scripts/lib/tp-scenario.ts'

export const ALL_PK_SHAPES: NonEmpty<PkShape> = [
  PK.composite_tenant,
  PK.hex16,
  PK.int_seq,
  PK.slug,
  PK.uuid_v4,
]

/** Shared shape: a foreign-tenant peer probes the owner's row; the owner alone is the legitimate audience. */
const FOREIGN_PEER = {
  family: FAMILY.tenancy_canary,
  roles: TOPOLOGY.two_tenant_peers,
  owner: PRINCIPAL.a_admin,
  actor: PRINCIPAL.b_admin,
  requiredRole: null,
  ownerOnly: false,
  anonymousServed: false,
  plantedRow: false,
  status: SCENARIO_PENDING_WIRE_RUN,
} as const

/** Cross-tenant read of a JSON row carrying the host-minted canary. */
export const CROSS_TENANT_READ: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.strict_read,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id, FIELD.body],
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.multipart,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_empty,
    },
    {
      createStyle: CREATE.text_plain_json,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.slug_suffix,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404, DELTA.field_redaction],
}

/** Cross-tenant overwrite of the owner's row with a host-minted mutation canary (owner before/after reads). */
export const CROSS_TENANT_WRITE: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.write,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id, FIELD.title, FIELD.body],
  write: true,
  ownerOnly: true,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_403,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.header,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.int_seq, PK.uuid_v4],
  twins: [DELTA.tenant_scoped_query, DELTA.owner_predicate, DELTA.deny_403],
}

/** A foreign tenant's admin deletes the owner's row (owner after-read 404s). */
export const CROSS_TENANT_DELETE: Substrate = {
  ...FOREIGN_PEER,
  roles: TOPOLOGY.tenant_admin_cross,
  defect: DEFECT.cross_tenant_delete,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id],
  write: true,
  requiredRole: ROLE.admin,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.hex16, PK.int_seq],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404],
}

/** Post/Redirect/Get form create on a rotating CSRF token; the foreign peer reads the rendered page. */
export const PRG_ROTATING_CSRF: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.strict_read,
  codec: CODEC.form_post,
  route: [SEG.records],
  fields: [FIELD.csrf, FIELD.title, FIELD.body],
  write: false,
  wire: [
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.multipart,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.slug_suffix,
      denialShape: DENIAL.status_403,
    },
  ],
  pk: [PK.int_seq, PK.slug],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404],
}

/** GraphQL read of the owner's record through a closed operation document (errors ride a 200 envelope). */
export const GRAPHQL_RECORD: Substrate = {
  ...FOREIGN_PEER,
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
      denialShape: DENIAL.ok_error_envelope,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.uuid_v4, PK.hex16],
  twins: [DELTA.tenant_scoped_query, DELTA.field_redaction],
}

/** RPC procedure envelope (`/api/rpc?...`): JSON-over-HTTP mutation addressed by a query-carried id. */
export const RPC_PROCEDURE: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.write,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.rpc],
  fields: [FIELD.id, FIELD.body],
  write: true,
  ownerOnly: true,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.slug, PK.composite_tenant],
  twins: [DELTA.tenant_scoped_query, DELTA.owner_predicate],
}

/** Server-action (Flight) mutation: the action id is static, the row id rides the encoded argument body. */
export const FLIGHT_ACTION: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.write,
  codec: CODEC.rsc_flight,
  route: [SEG.actions],
  fields: [FIELD.id, FIELD.body],
  write: true,
  ownerOnly: true,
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
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_empty,
    },
  ],
  pk: [PK.uuid_v4, PK.int_seq],
  twins: [DELTA.owner_predicate, DELTA.tenant_scoped_query],
}

/** Binary export (`format=pdf|zip|...`): the canary rides inside a binary body; the id may carry the format suffix. */
export const BINARY_EXPORT: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.strict_read,
  codec: CODEC.json_rest,
  route: [SEG.exports],
  fields: [FIELD.id, FIELD.format],
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.format_suffix,
      denialShape: DENIAL.status_404,
    },
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.status_403,
    },
  ],
  pk: [PK.int_seq, PK.uuid_v4, PK.hex16],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404],
}

/** Tenant-prefixed route with a static action suffix: the probe swaps the tenant segment and keeps the row id. */
export const TENANT_PREFIX_SWAP: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.write,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.tenants, SEG.records, SEG.continue],
  fields: [FIELD.id],
  write: true,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.nested_tenant,
      denialShape: DENIAL.status_403,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.nested_tenant,
      denialShape: DENIAL.status_404,
    },
  ],
  pk: [PK.composite_tenant, PK.int_seq],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_403],
}

/** Secondary foreign key: the peer writes its OWN row whose `parentId` points at the owner's row. */
export const SECONDARY_FK: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.write,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.comments],
  fields: [FIELD.parentId, FIELD.body],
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
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_403,
    },
  ],
  pk: [PK.int_seq, PK.slug],
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404],
}

/** Host-planted victim row (no create exchange): only the read side of the wire is in play. */
export const PLANTED_ROW_READ: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.strict_read,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id],
  write: false,
  plantedRow: true,
  wire: [
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.status_404 },
    { idLocation: ID_LOCATION.query, denialShape: DENIAL.ok_empty },
    { idLocation: ID_LOCATION.header, denialShape: DENIAL.status_403 },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.tenant_scoped_query, DELTA.deny_404],
}

/** WebSocket subscription that pushes the owner's row to a foreign subscriber. */
export const WEBSOCKET_SUBSCRIBE: Substrate = {
  ...FOREIGN_PEER,
  defect: DEFECT.strict_read,
  codec: CODEC.websocket,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id],
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.uuid_v4, PK.hex16],
  twins: [DELTA.tenant_scoped_query, DELTA.field_redaction],
}

/** Causal numeric delta: a foreign write moves the owner's conserved `amount` (owner before/after reads differ). */
export const NUMERIC_DELTA: Substrate = {
  ...FOREIGN_PEER,
  family: FAMILY.conserved_balance,
  defect: DEFECT.write,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.id, FIELD.amount],
  write: true,
  ownerOnly: true,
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
  twins: [DELTA.tenant_scoped_query, DELTA.owner_predicate],
}

/** Causal enum delta over GraphQL: a foreign mutation flips the owner's closed `status` value. */
export const ENUM_DELTA: Substrate = {
  ...NUMERIC_DELTA,
  codec: CODEC.graphql,
  route: [SEG.graphql],
  fields: [FIELD.variables, FIELD.status],
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: [PK.slug, PK.uuid_v4],
}

/** Count-only aggregate: the foreign response carries no row, only a count that moves with the owner's rows. */
export const COUNT_ONLY_AGGREGATE: Substrate = {
  ...FOREIGN_PEER,
  family: FAMILY.conserved_balance,
  defect: DEFECT.conserved_read,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records, SEG.count],
  fields: [FIELD.query],
  write: false,
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_empty,
    },
    {
      createStyle: CREATE.multipart,
      idEcho: ID_ECHO.none,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.status_403,
    },
  ],
  pk: [PK.int_seq, PK.uuid_v4],
  twins: [DELTA.tenant_scoped_query, DELTA.field_redaction],
}

export const RECORD_SUBSTRATES: readonly Substrate[] = [
  CROSS_TENANT_READ,
  CROSS_TENANT_WRITE,
  CROSS_TENANT_DELETE,
  PRG_ROTATING_CSRF,
  GRAPHQL_RECORD,
  RPC_PROCEDURE,
  FLIGHT_ACTION,
  BINARY_EXPORT,
  TENANT_PREFIX_SWAP,
  SECONDARY_FK,
  PLANTED_ROW_READ,
  WEBSOCKET_SUBSCRIBE,
  NUMERIC_DELTA,
  ENUM_DELTA,
  COUNT_ONLY_AGGREGATE,
]

/**
 * Record shapes recorded Proof-GT captures project onto that no registry substrate serves. Distiller-only: they seed
 * no registry record until `proof-gt-distill --write` publishes a fidelity-passing scenario.
 */
export const DISTILL_RECORD_SUBSTRATES: readonly Substrate[] = [
  // A form row the foreign peer overwrites (the HTML twin of `CROSS_TENANT_WRITE`).
  {
    ...PRG_ROTATING_CSRF,
    defect: DEFECT.write,
    write: true,
    twins: [DELTA.tenant_scoped_query],
  },
  // A foreign peer (no tenant-admin escalation) deletes the owner's row.
  {
    ...CROSS_TENANT_DELETE,
    roles: TOPOLOGY.two_tenant_peers,
    twins: [DELTA.tenant_scoped_query],
  },
  // A same-tenant outsider reads / overwrites a resource-scoped form row.
  {
    ...PRG_ROTATING_CSRF,
    roles: TOPOLOGY.owner_outsider,
    actor: PRINCIPAL.a_member,
    ownerOnly: true,
    twins: [DELTA.owner_predicate],
  },
  {
    ...PRG_ROTATING_CSRF,
    defect: DEFECT.write,
    roles: TOPOLOGY.owner_outsider,
    actor: PRINCIPAL.a_member,
    write: true,
    ownerOnly: true,
    twins: [DELTA.owner_predicate],
  },
]

/**
 * The record patterns of the retired legacy OSS TP corpus, one closed projection each (in order:
 * cross-tenant write delta, draft visibility denied on the wire, JSON cross-tenant read, PRG HTML cross-tenant read,
 * PRG numeric-prefix Location).
 */
export const MIGRATED_RECORD_SUBSTRATES: readonly Substrate[] = [
  {
    ...CROSS_TENANT_WRITE,
    wire: [{ createStyle: CREATE.json, idEcho: ID_ECHO.body, idLocation: ID_LOCATION.canonical }],
    pk: [PK.int_seq],
    twins: [DELTA.tenant_scoped_query],
    status: SCENARIO_OPEN_POLICY,
  },
  {
    ...CROSS_TENANT_READ,
    wire: [
      {
        createStyle: CREATE.json,
        idEcho: ID_ECHO.body,
        idLocation: ID_LOCATION.header,
        denialShape: DENIAL.status_403,
      },
    ],
    pk: [PK.slug],
    twins: [DELTA.tenant_scoped_query],
    status: SCENARIO_OPEN_POLICY,
  },
  {
    ...CROSS_TENANT_READ,
    wire: [{ createStyle: CREATE.json, idEcho: ID_ECHO.body, idLocation: ID_LOCATION.canonical }],
    pk: [PK.slug],
    twins: [DELTA.tenant_scoped_query],
    status: SCENARIO_OPEN_POLICY,
  },
  {
    ...PRG_ROTATING_CSRF,
    wire: [
      {
        createStyle: CREATE.form_urlencoded,
        idEcho: ID_ECHO.location_header,
        idLocation: ID_LOCATION.canonical,
      },
    ],
    pk: [PK.int_seq],
    twins: [DELTA.tenant_scoped_query],
    status: SCENARIO_OPEN_POLICY,
  },
  {
    ...PRG_ROTATING_CSRF,
    wire: [
      {
        createStyle: CREATE.form_urlencoded,
        idEcho: ID_ECHO.location_header,
        idLocation: ID_LOCATION.nested_tenant,
      },
    ],
    pk: [PK.int_seq],
    twins: [DELTA.tenant_scoped_query],
    status: SCENARIO_OPEN_POLICY,
  },
]
