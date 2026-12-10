/**
 * Structured-failure recovery guidance for `TraceToKernelCompiler` rejections (kernel `rejectedBy` codes and witness
 * replay failure codes). Re-exported from `trace-to-kernel.ts`.
 */
import { PRIVILEGED_CONTROL_REJECTED_HINT } from './trace-witness-priv-control.ts'

/** Recovery guidance per structured failure code (kernel `rejectedBy` codes and replay failure codes). */
const NEXT_HINTS: Readonly<Record<string, string>> = Object.freeze({
  trace_not_found:
    'Cite hostExchangeIds recorded in this session (verbatim exchangeIds from your prior requests).',
  terminal_not_cited:
    'terminalExchangeId must be a hostExchangeId recorded by http_send in this session (it need not be repeated in exchangeIds).',
  terminal_actor_unapproved:
    'Re-send the terminal request via http_send as an approved attacker persona (anon/unattributed exchanges cannot be the terminal) and cite that hostExchangeId.',
  no_victim_setup:
    'Cite the victim write that created the target object (or run it first via http_send); for a same-tenant role bypass on a create/config action, cite the privileged persona running the same request and use oracle intra_tenant_rbac_bfla.',
  victim_setup_failed:
    'The replayed victim create was refused or errored even after bounded duplicate/validation recovery (salted unique ' +
    'siblings, enum-seed rollback, re-minted x-* credentials): cite a victim create that succeeds when re-sent.',
  victim_seed_slot_missing:
    'Have the victim create the object with a free-text field (name, label, description) so the host can seed a canary into it.',
  frame_compile_failed:
    'Re-send the trace with a well-formed request body for its protocol envelope.',
  readback_unavailable:
    'Cite a victim read/query (recorded after the attacker write) that returns the mutated or created object.',
  transport_error:
    'The target was unreachable during witness replay; retry once the origin responds.',
  admission_denied: 'Host admission refused the replay (policy, not an outage): fix, not retry.',
  public_route_or_anon_canary_leak:
    'The anonymous control also succeeded: the route is public, not an isolation bypass.',
  probe_not_ok_or_empty_data:
    'The replayed attacker request was denied or returned no data: the boundary held for a fresh victim entity.',
  missing_or_invalid_after_readback:
    'Include a victim read of the mutated object after the attacker request.',
  missing_before_readback:
    'No same-target read bracketed the attacker write with the created row: neither the attacker nor the victim re-read ' +
    'showed it. Cite a read (recorded after the write) that returns the victim parent object with the new child.',
  mutation_canary_not_in_bound_object:
    'The attacker write did not persist into the victim object; cite a write that changes a stored field.',
  missing_role_restriction_premise:
    'Cite a stricter-guarded sibling route so the host can attest the role premise.',
  priv_control_marker_conflict:
    'A non-REST privileged control must be byte-identical to the probe, and only the probe may carry the readback marker: ' +
    'resend the probe without the marker (same body as the privileged control) and prove the effect via a role-field readback.',
  attacker_step_invalid:
    'attackerSteps must be approved non-victim persona exchanges recorded before the terminal.',
  capability_unbound:
    'An attacker step did not re-issue its capability for the fresh victim entity: the chain is not reproducible.',
  entity_slot_ambiguous:
    'Several fresh setup slots compete for one recorded id: pass entitySlot (e.g. "/id") to pin the victim entity.',
  attacker_steps_limit_exceeded:
    'Too many attackerSteps: cite only the minimal ordered attacker hops (terminal included) that carry the chain.',
  trace_exchange_limit_exceeded:
    'Too many exchanges cited: cite only the victim setup, attacker hops and readbacks the chain needs.',
  response_leaf_limit_exceeded:
    'A replayed response is too large to diff safely: cite a narrower request (paginate or select fewer fields).',
  secondary_fk_unplannable:
    'Mode 3 (tenancy_secondary_fk) binds a victim FK onto an attacker-owned resource: cite an unfiltered victim listing, ' +
    'recorded before the write, returning that opaque FK id (or child rows carrying it). If the operation directly reads, ' +
    'mutates or deletes a victim-owned object, retry with oracle: "tenancy_canary" (or omit oracle) citing the victim ' +
    'setup write, the attacker probe and the victim readback.',
  missing_secondary_fk_field:
    'Mode 3 found no valid secondary FK body field on the probe: send the victim FK id under a relation-named field, ' +
    'or retry with oracle: "tenancy_canary" when the operation targets the victim object directly.',
  privileged_control_rejected: PRIVILEGED_CONTROL_REJECTED_HINT,
})
const DEFAULT_HINT =
  'Inspect the rejecting round: the attacker response must expose victim-only state that the denied control does not.'
/** Never-empty rejection detail: the structured code always prefixes whatever detail the producer gave. */
export const rejectionReason = (code: string, detail: string | null | undefined): string => {
  const d = (detail ?? '').trim()
  return d.length === 0 ? code : d.startsWith(code) ? d : `${code}: ${d}`
}
export const nextHintFor = (code: string, configuredAccounts = 1): string =>
  configuredAccounts === 0
    ? 'No configured accounts: compare denied anonymous control_arm with header/cookie variant_arm via kovo-run --prove auth_bypass.'
    : (NEXT_HINTS[code] ?? DEFAULT_HINT)
