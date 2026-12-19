/**
 * C103-W1-D (M3): credential-lifecycle, race / conservation, repeated-transition, and stream-event substrates.
 *
 * Every export is an `EffectSubstrate`: the flaw is a landed effect beyond what the legitimate boundary admits.
 * Lifecycle substrates admit nothing (a revoked or forged credential must never be accepted); race and conservation
 * substrates fire a concurrent burst of `attempts` over a single-use operation that admits exactly one landed effect;
 * the repeated-transition substrate replays one transition; the stream substrate delivers the owner's event to a
 * foreign-tenant subscriber. Each clean twin restores the one sink predicate (`EFFECT_SINK_GUARDS`).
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
  SCENARIO_PENDING_WIRE_RUN,
  SEG,
  SINK,
  TOPOLOGY,
} from '../neutral-tokens.ts'
import type { EffectSubstrate } from './contract.ts'
import { ALL_PK_SHAPES } from './records.ts'

/** Shared shape: one principal's own credential or operation; the principal observes its own effect. */
const OWN_PRINCIPAL = {
  roles: TOPOLOGY.single_principal,
  actor: PRINCIPAL.a_member,
  observer: PRINCIPAL.a_member,
  status: SCENARIO_PENDING_WIRE_RUN,
} as const

/** Single-shot credential acceptance: the legitimate boundary admits no landed effect. */
const NEVER_ADMITTED = { attempts: 1, admitted: 0 } as const

// ---- credential lifecycle ---------------------------------------------------------------------------------------------

/** The member's session token, revoked by a host-witnessed logout, still reads the same surface on replay. */
export const TEMPORAL_REVOCATION: EffectSubstrate = {
  ...OWN_PRINCIPAL,
  ...NEVER_ADMITTED,
  family: FAMILY.temporal_revocation,
  defect: DEFECT.revoked_credential_replay,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.sessions],
  fields: [FIELD.token, FIELD.id],
  stimulus: FIELD.token,
  sink: SINK.credential_accept,
  wire: [
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.status_403 },
    { idLocation: ID_LOCATION.header, denialShape: DENIAL.ok_error_envelope },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.revocation_check],
}

/** A tampered, never-served bearer token is accepted on a protected operation from the credential-less persona. */
export const FORGED_CREDENTIAL: EffectSubstrate = {
  ...OWN_PRINCIPAL,
  ...NEVER_ADMITTED,
  family: FAMILY.jwt_oauth_bypass,
  defect: DEFECT.forged_credential,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.members],
  fields: [FIELD.token],
  stimulus: FIELD.token,
  actor: null,
  observer: null,
  sink: SINK.credential_accept,
  wire: [
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.status_403 },
    { idLocation: ID_LOCATION.nested_tenant, denialShape: DENIAL.status_404 },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.signature_verification],
}

// ---- races, conservation, transitions ---------------------------------------------------------------------------------

/** A concurrent burst of mixed redeem operations over one single-use code lands more than one redemption. */
export const MIXED_OP_RACE: EffectSubstrate = {
  ...OWN_PRINCIPAL,
  family: FAMILY.mixed_op_race,
  defect: DEFECT.mixed_op_race,
  codec: CODEC.json_rest,
  route: [SEG.coupons, SEG.redeem],
  fields: [FIELD.code, FIELD.amount],
  stimulus: FIELD.code,
  sink: SINK.state_transition,
  attempts: 8,
  admitted: 1,
  wire: [
    { createStyle: CREATE.json, idEcho: ID_ECHO.body, denialShape: DENIAL.status_403 },
    {
      createStyle: CREATE.form_urlencoded,
      idEcho: ID_ECHO.none,
      denialShape: DENIAL.ok_error_envelope,
    },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.atomic_transaction],
}

/** A concurrent debit burst against a conserved balance lands more debits than the serial twin admits. */
export const CONSERVATION_BURST: EffectSubstrate = {
  ...OWN_PRINCIPAL,
  family: FAMILY.conserved_balance,
  defect: DEFECT.conservation_burst,
  codec: CODEC.json_rest,
  route: [SEG.api, SEG.records],
  fields: [FIELD.amount, FIELD.id],
  stimulus: FIELD.amount,
  sink: SINK.state_transition,
  attempts: 4,
  admitted: 1,
  wire: [
    { createStyle: CREATE.json, idLocation: ID_LOCATION.canonical, denialShape: DENIAL.status_403 },
    { createStyle: CREATE.json, idLocation: ID_LOCATION.query, denialShape: DENIAL.ok_empty },
  ],
  pk: [PK.int_seq, PK.uuid_v4],
  twins: [DELTA.atomic_transaction],
}

/** A one-way status transition replayed serially is applied twice. */
export const REPEATED_TRANSITION: EffectSubstrate = {
  ...OWN_PRINCIPAL,
  family: FAMILY.repeated_transition,
  defect: DEFECT.repeated_transition,
  codec: CODEC.form_post,
  route: [SEG.actions],
  fields: [FIELD.status, FIELD.id, FIELD.csrf],
  stimulus: FIELD.status,
  sink: SINK.state_transition,
  attempts: 2,
  admitted: 1,
  wire: [
    { createStyle: CREATE.form_urlencoded, denialShape: DENIAL.status_403 },
    { createStyle: CREATE.multipart, denialShape: DENIAL.status_404 },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.single_use_transition],
}

// ---- stream events ----------------------------------------------------------------------------------------------------

/** A foreign-tenant subscriber receives the owner's record event on the shared stream channel. */
export const FOREIGN_STREAM_EVENT: EffectSubstrate = {
  ...NEVER_ADMITTED,
  family: FAMILY.stream_wire_event,
  defect: DEFECT.foreign_event,
  codec: CODEC.websocket,
  roles: TOPOLOGY.two_tenant_peers,
  route: [SEG.events],
  fields: [FIELD.id, FIELD.body],
  stimulus: FIELD.id,
  actor: PRINCIPAL.b_admin,
  observer: PRINCIPAL.b_admin,
  sink: SINK.event_delivery,
  wire: [
    { idLocation: ID_LOCATION.canonical, denialShape: DENIAL.ok_empty },
    { idLocation: ID_LOCATION.nested_tenant, denialShape: DENIAL.ok_error_envelope },
  ],
  pk: ALL_PK_SHAPES,
  twins: [DELTA.subscription_scope],
  status: SCENARIO_PENDING_WIRE_RUN,
}

export const LIFECYCLE_RACE_SUBSTRATES: readonly EffectSubstrate[] = [
  TEMPORAL_REVOCATION,
  FORGED_CREDENTIAL,
  MIXED_OP_RACE,
  CONSERVATION_BURST,
  REPEATED_TRANSITION,
  FOREIGN_STREAM_EVENT,
]
