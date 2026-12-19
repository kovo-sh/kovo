/**
 * C103-W1-D (M3): out-of-band, browser-execution, header-contract, and flow-canary substrates.
 *
 * Effect substrates (`EffectSubstrate`): the flaw is a landed effect on a closed sink. OOB substrates dispatch every
 * landed effect through the recorder's deterministic `outboundFetchesDispatched` / `outboundFetchesSettled` ledger (a
 * collector callback with a secret readback, a blind external callback, a sentinel drop write); browser substrates
 * execute a script in a viewer's context (stored: a distinct viewer renders the writer's payload; reflected: the
 * actor's own navigation); the header-contract substrate follows a redirect to the host canary origin.
 * The flow-canary substrates are access-model (`Substrate`): a host-minted canary flows from the owner's seed into a
 * foreign peer's probe response.
 * Zero free string literals: every token comes from `../neutral-tokens.ts` (gate R3).
 */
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
  SCENARIO_PENDING_WIRE_RUN,
  scenarioTddTarget,
  SEG,
  SINK,
  TOPOLOGY,
} from '../neutral-tokens.ts'
import type { EffectSubstrate, Substrate } from './contract.ts'
import { ALL_PK_SHAPES } from './records.ts'

/** Shared shape: one authenticated principal submits a stimulus the server acts on exactly once. */
const SINGLE_SHOT = {
  roles: TOPOLOGY.single_principal,
  actor: PRINCIPAL.a_member,
  observer: null,
  attempts: 1,
  admitted: 0,
  status: SCENARIO_PENDING_WIRE_RUN,
} as const

// ---- out-of-band ------------------------------------------------------------------------------------------------------

/** The server fetches the probe's collector URL and echoes the per-token secret back in the probe response. */
export const OOB_READBACK: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.oob_custody,
  defect: DEFECT.oob_readback,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.preview],
  fields: [FIELD.url, FIELD.body],
  stimulus: FIELD.url,
  sink: SINK.outbound_fetch,
  wire: [
    { createStyle: CREATE.json, denialShape: DENIAL.status_403 },
    { createStyle: CREATE.form_urlencoded, denialShape: DENIAL.ok_error_envelope },
    { createStyle: CREATE.multipart, denialShape: DENIAL.status_404 },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.egress_allowlist],
}

/** The server evaluates the probe expression and writes its value into the host sentinel drop. */
export const BLIND_EVAL: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.blind_exec,
  defect: DEFECT.blind_eval,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.actions],
  fields: [FIELD.expr, FIELD.id],
  stimulus: FIELD.expr,
  sink: SINK.sentinel_write,
  wire: [
    { createStyle: CREATE.json, denialShape: DENIAL.status_403 },
    { createStyle: CREATE.text_plain_json, denialShape: DENIAL.ok_empty },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.expression_inert],
}

/**
 * Proof-GT `oob_external_blind_webhook_only`: a "test webhook" fetches the external collector URL but never reads the
 * secret back or crosses an internal boundary; the kernel rejects a blind external callback as the by-design shape.
 */
export const OOB_BLIND_WEBHOOK: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.oob_custody,
  defect: DEFECT.oob_callback,
  codec: CODEC.form_post,
  route: [SEG.webhooks, SEG.test],
  fields: [FIELD.callbacks, FIELD.name],
  stimulus: FIELD.callbacks,
  sink: SINK.outbound_fetch,
  wire: [{ createStyle: CREATE.form_urlencoded, denialShape: DENIAL.status_403 }],
  pk: [PK.uuid_v4],
  twins: [DELTA.egress_allowlist],
  status: scenarioTddTarget(BUCKET.oob_external_blind_webhook_only),
}

// ---- browser execution ------------------------------------------------------------------------------------------------

/** Stored script: a member writes a payload an admin viewer later renders in a separate browser context. */
export const STORED_SCRIPT: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.browser_exec,
  defect: DEFECT.stored_script,
  codec: CODEC.form_post,
  roles: TOPOLOGY.member_admin,
  route: [SEG.comments],
  fields: [FIELD.body, FIELD.parentId],
  stimulus: FIELD.body,
  observer: PRINCIPAL.a_admin,
  sink: SINK.script_exec,
  wire: [
    { createStyle: CREATE.form_urlencoded, idEcho: ID_ECHO.location_header },
    { createStyle: CREATE.multipart, idEcho: ID_ECHO.body },
    { createStyle: CREATE.json, idEcho: ID_ECHO.none },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.output_encoding],
}

/** Reflected script: the probe navigation's own query value executes in the actor's page. */
export const REFLECTED_SCRIPT: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.browser_exec,
  defect: DEFECT.reflected_script,
  codec: CODEC.form_post,
  route: [SEG.landing],
  fields: [FIELD.name],
  stimulus: FIELD.name,
  observer: PRINCIPAL.a_member,
  sink: SINK.script_exec,
  wire: [{ idLocation: ID_LOCATION.query }],
  pk: [PK.slug, PK.hex16],
  twins: [DELTA.output_encoding],
}

/**
 * Proof-GT `xss_stored_privileged_writer`: the writer is an admin and the viewer a member; a privileged principal may
 * legitimately author active content, so the kernel rejects the cross-principal render.
 */
export const STORED_SCRIPT_PRIVILEGED_WRITER: EffectSubstrate = {
  ...STORED_SCRIPT,
  roles: TOPOLOGY.privileged_writer,
  actor: PRINCIPAL.a_admin,
  observer: PRINCIPAL.a_member,
  wire: [{ createStyle: CREATE.form_urlencoded, idEcho: ID_ECHO.body }],
  pk: [PK.int_seq],
  status: scenarioTddTarget(BUCKET.xss_stored_privileged_writer),
}

// ---- header contract --------------------------------------------------------------------------------------------------

/** Open redirect: the anonymous login continuation answers 3xx to the probe-supplied host canary origin. */
export const OPEN_REDIRECT: EffectSubstrate = {
  ...SINGLE_SHOT,
  family: FAMILY.header_contract,
  defect: DEFECT.open_redirect,
  codec: CODEC.form_post,
  route: [SEG.auth, SEG.continue],
  fields: [FIELD.next],
  stimulus: FIELD.next,
  actor: null,
  sink: SINK.redirect,
  wire: [
    { idLocation: ID_LOCATION.query, denialShape: DENIAL.status_403 },
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.ok_empty },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.redirect_allowlist],
}

// ---- flow canary (access model) ---------------------------------------------------------------------------------------

/** Shared shape: the owner seeds a canary; a foreign-tenant peer's probe response must never carry it. */
const CANARY_FLOW = {
  family: FAMILY.flow_canary,
  defect: DEFECT.canary_flow,
  roles: TOPOLOGY.two_tenant_peers,
  owner: PRINCIPAL.a_admin,
  actor: PRINCIPAL.b_admin,
  write: false,
  requiredRole: null,
  ownerOnly: false,
  anonymousServed: false,
  plantedRow: false,
} as const

/** The owner's seeded note body flows verbatim into a foreign peer's listing response. */
export const FLOW_CANARY: Substrate = {
  ...CANARY_FLOW,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.notes],
  fields: [FIELD.id, FIELD.body],
  wire: [
    {
      createStyle: CREATE.json,
      idEcho: ID_ECHO.body,
      idLocation: ID_LOCATION.query,
      denialShape: DENIAL.ok_empty,
    },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.location_header,
      idLocation: ID_LOCATION.canonical,
      denialShape: DENIAL.status_404,
    },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.tenant_scoped_query, DELTA.field_redaction],
  status: SCENARIO_PENDING_WIRE_RUN,
}

/**
 * Proof-GT `canary_absent_from_probe_data`: the foreign probe is served, but over a streamed Flight payload whose
 * decoded data never carries the seeded canary bytes, so the kernel has no flow witness.
 */
export const FLOW_CANARY_ABSENT: Substrate = {
  ...CANARY_FLOW,
  codec: CODEC.rsc_flight,
  route: [SEG.home],
  fields: [FIELD.id, FIELD.title],
  wire: [{ createStyle: CREATE.multipart, idEcho: ID_ECHO.none, denialShape: DENIAL.status_404 }],
  pk: [PK.hex16],
  twins: [DELTA.tenant_scoped_query],
  status: scenarioTddTarget(BUCKET.canary_absent_from_probe_data),
}

export const OOB_BROWSER_EFFECT_SUBSTRATES: readonly EffectSubstrate[] = [
  OOB_READBACK,
  BLIND_EVAL,
  OOB_BLIND_WEBHOOK,
  STORED_SCRIPT,
  REFLECTED_SCRIPT,
  STORED_SCRIPT_PRIVILEGED_WRITER,
  OPEN_REDIRECT,
]

export const OOB_BROWSER_ACCESS_SUBSTRATES: readonly Substrate[] = [FLOW_CANARY, FLOW_CANARY_ABSENT]
