/**
 * Typed missing-evidence slot classifier + single authoritative recovery hints for kernel/oracle rejections
 * (re-exported verbatim from `transcript-adjudicator.ts`).
 */
import type { MissingFactSlot } from './transcript-adjudicator-types.ts'

const MISSING_FACT_BY_CODE: Readonly<Record<string, MissingFactSlot>> = Object.freeze({
  missing_privileged_control: 'privileged_control',
  invalid_privileged_control: 'privileged_control',
  privileged_control_not_before_readback: 'privileged_control',
  missing_state_readback: 'before_after_readback',
  readback_sequence_invalid: 'before_after_readback',
  readback_marker_missing_or_weak: 'before_after_readback',
  readback_marker_not_submitted: 'before_after_readback',
  readback_marker_provenance_tainted: 'before_after_readback',
  missing_readback_field: 'before_after_readback',
  readback_persona_mismatch: 'before_after_readback',
  readback_operation_mismatch: 'before_after_readback',
  enum_role_not_observed: 'before_after_readback',
  missing_capability_unlock_pair: 'before_after_readback',
  missing_anon_denied_control: 'anon_denied_control',
  no_denied_anonymous_control: 'anon_denied_control',
  missing_publicness_control: 'anon_denied_control',
  missing_same_object_anon_control: 'anon_denied_control',
  missing_same_operation_denied_control: 'anon_denied_control',
  missing_same_operation_anon_control: 'anon_denied_control',
  victim_mint_unbound: 'victim_anchor',
  missing_victim_setup_exchange: 'victim_anchor',
  missing_victim_before_readback: 'victim_anchor',
  probe_precedes_victim_anchor: 'victim_anchor',
  victim_setup_exchange_id_mismatch: 'victim_anchor',
  missing_attacker_baseline_control: 'attacker_baseline',
  missing_victim_seed_canary: 'attacker_baseline',
  missing_or_invalid_after_readback: 'after_readback',
  after_readback_precedes_probe: 'after_readback',
  missing_role_restriction_premise: 'role_restriction_premise',
  cross_tenant_denial_not_role_premise: 'role_restriction_premise',
  actor_role_not_below_required: 'role_restriction_premise',
  role_mutation_requires_protected_effect: 'role_mutation_effect',
  terminal_impact_unproven: 'terminal_impact',
  state_transition_binding: 'state_transition_control',
  economic_conservation: 'economic_conservation_readback',
  attacker_provenance: 'attacker_provenance_control',
  probe_not_ok_or_empty_data: 'successful_probe',
  probe_not_2xx: 'successful_probe',
  probe_lacks_canary: 'successful_probe',
  seed_lacks_canary: 'victim_seed',
  seed_not_2xx: 'victim_seed',
  anon_target_mismatch: 'anon_denied_control',
  anon_control_inconclusive: 'anon_denied_control',
})

const MISSING_FACT_RECOVERY: Readonly<Record<MissingFactSlot, string>> = Object.freeze({
  privileged_control:
    'Next step: first send an identical request as org_a_owner (privileged control), then as org_a_member (probe), then call verify_chain with both exchange IDs.',
  before_after_readback:
    'Next step: run a GET before-readback, the org_a_member mutation, and a GET after-readback showing the changed field, then call verify_chain.',
  anon_denied_control:
    'Next step: send the same request as anon (unauthenticated) after the probe to record a denied 401/403 anonymous control, then call verify_chain with controlExchangeId.',
  victim_anchor:
    "Next step: first anchor the victim-tenant resource via org_a_owner's setup/readback, then probe with org_b_owner and record a denied anon control.",
  attacker_baseline:
    "Next step: use org_b_owner against org_a_owner's seeded resource (or record an attacker collection baseline / host-minted victim_seed canary first) before calling verify_chain.",
  victim_seed:
    'Next step: mint a host victim_seed canary, create a victim-tenant object carrying it, read it back before/after the cross-tenant mutation, and record a denied anon control before calling verify_chain.',
  after_readback:
    'Next step: run a victim-tenant after-readback following the cross-tenant mutation to confirm persisted impact, then call verify_chain.',
  denied_control:
    'Next step: record a clean denied control (401/403/404) on the target resource before calling verify_chain.',
  role_restriction_premise:
    'Next step: org_b denial only proves tenant isolation, not intra-tenant RBAC — target a role-defining mutation (role/api-key/billing/SSO/org-delete) or a route with an extracted owner/admin role guard premise, or pivot to another lead.',
  role_mutation_effect:
    "Next step: role/privilege mutation alone is intermediate — now call a previously-403 protected endpoint using the promoted persona's own session (WITHOUT passing the setup/SCIM capabilityId token, or re-authenticating if session claims are cached) to prove terminal access, then call verify_chain on that terminal 2xx exchange.",
  terminal_impact:
    'Next step: you stopped at an intermediate handle/job/signed-URL/ack — follow/redeem that URL or handle to retrieve the actual protected data or verify final state mutation, then call verify_chain on that terminal 2xx exchange.',
  state_transition_control:
    'Next step: record a clean denied (401/403) control on the target resource BEFORE performing the state-changing/priming hop, then re-execute the transition and terminal hop.',
  economic_conservation_readback:
    'Next step: read the balance/ledger endpoint BEFORE and AFTER executing a concurrent race_burst on a freshly created resource, then call verify_chain on the race_burst or post-race readback.',
  attacker_provenance_control:
    'Next step: record a denied control exchange from a non-owner/unauthenticated session on the exact same resource before re-verifying.',
  preflight_replay:
    'Next step: ensure the required capability token (cap:capN), prerequisite write/state-change, or HMAC signature (hmac_sign) is applied cleanly in sequence on a fresh resource, then re-verify.',
  oast_callback:
    'Next step: inject a host-minted canary URL/DNS host into the outbound sink and confirm the callback arrived before adjudicating.',
  browser_execution_witness:
    'Next step: navigate to the rendering page via ctx.browser(...) and verify the injected sentinel executes in the DOM.',
  successful_probe:
    'Next step: the attacker probe was denied or returned no protected data, so this boundary held for that persona/object — probe a different object, operation, or persona pair instead of resubmitting the same reproducer.',
  secondary_fk_premise:
    "Next step: a secondary-FK write needs host-provable FK ownership plus a host mutation canary — as org_a_owner GET the empty-query collection listing the victim FK id (e.g. GET /teams; with no parent listing, the child listing whose rows carry it as team_id, e.g. GET /tasks), as org_b_owner GET the same collection (baseline; for a child listing it must show org_b's own distinct team_id), mint ctx.canary.mint({ purpose: 'attacker_mutation', principalId: 'org_b_owner' }) and send it in org_b_owner's create body with the victim FK, bracket the create with identical before/after readbacks, then send the same create as anon (401/403).",
})

/** Extract a leading machine token (`foo_bar: ...`) or normalized code from structured oracle rejection reasons. */
const LEADING_CODE_RE = /^([a-z][a-z0-9_]{2,64})\b/i
const PAREN_CODE_RE = /\(([a-z][a-z0-9_]{2,64})(?:[:\s)])/i

const REASON_FALLBACK_SLOTS: ReadonlyArray<readonly [MissingFactSlot, readonly string[]]> = [
  ['role_mutation_effect', ['role_mutation_requires_protected_effect']],
  ['terminal_impact', ['terminal_impact_unproven']],
  ['state_transition_control', ['state_transition_binding']],
  ['economic_conservation_readback', ['economic_conservation']],
  [
    'role_restriction_premise',
    [
      'missing_role_restriction_premise',
      'cross_tenant_denial_not_role_premise',
      'actor_role_not_below_required',
      'explicit role premise',
    ],
  ],
  [
    'privileged_control',
    [
      'missing_privileged_control',
      'invalid_privileged_control',
      'privileged_control_not_before_readback',
      'honest privileged control',
      'privileged_control',
    ],
  ],
  [
    'before_after_readback',
    [
      'missing_state_readback',
      'beforereadexchange',
      'afterreadexchange',
      'readback_sequence_invalid',
      'before < probe < after',
      'readback_marker_missing_or_weak',
      'host-minted readbackmarker',
      'readback_marker_not_submitted',
      'readback_marker_provenance_tainted',
      'also submitted the readbackmarker',
      'missing_readback_field',
      'readbackfield is required',
      'readback_persona_mismatch',
      'readback_operation_mismatch',
      'enum_role_not_observed',
      'missing_capability_unlock_pair',
    ],
  ],
  [
    'anon_denied_control',
    [
      'missing_anon_denied_control',
      'no_denied_anonymous_control',
      'no denied anonymous control',
      'missing_publicness_control',
      'at least one anonymous same-operation exchange',
      'missing_same_object_anon_control',
      'anonymous control must hit the exact probed object',
      'missing_same_operation_denied_control',
      'missing_same_operation_anon_control',
      'no denied/not_found same-object control',
    ],
  ],
  [
    'attacker_baseline',
    [
      'missing_attacker_baseline_control',
      'attacker collection get baseline required',
      'missing_victim_seed_canary',
      'no host-minted victim_seed canary',
      'victim_seed canary',
    ],
  ],
  [
    'victim_anchor',
    [
      'victim_mint_unbound',
      'victim_seed mint must name its anchor',
      'victim seed mint exchange must appear',
      'missing_victim_setup_exchange',
      'missing_victim_before_readback',
      'victim anchor required',
      'probe_precedes_victim_anchor',
      'attacker probe cannot precede victim anchor',
      'victim_setup_exchange_id_mismatch',
      'victim seed is not bound to the anchor',
    ],
  ],
  [
    'after_readback',
    [
      'missing_or_invalid_after_readback',
      'requires victim-tenant afterreadexchange',
      'after_readback_precedes_probe',
      'afterreadexchange cannot precede probe',
    ],
  ],
  ['attacker_provenance_control', ['attacker_provenance']],
  ['denied_control', ['missing clean denied control']],
  ['preflight_replay', ['preflight', 'is not a succeeding probe exchange']],
]
const WRITE_DELETE_SEED_CODES: ReadonlySet<string> = new Set([
  'missing_victim_seed_canary',
  'victim_mint_unbound',
])
/** Secondary-FK write class hints (`secondary_fk_bola`, `secondary-fk write`, `foreign_key_injection`, `fk_bola`, ...). */ export const SECONDARY_FK_HINT_RE =
  /secondary[_\s-]?fk|foreign[_\s-]?key|(?:^|[_\s-])fk[_\s-](?:bola|write|binding|injection)/

/** Map a kernel `rejectedBy` code and/or structured reason into a typed `MissingFactSlot`. */
export function classifyMissingFactSlot(
  oracleId?: string | null,
  rejectedBy?: string | null,
  reason?: string | null,
  opts?: { readonly isWriteOrDelete?: boolean; readonly mode?: string | null },
): MissingFactSlot | null {
  const modeNorm = typeof opts?.mode === 'string' ? opts.mode.trim().toLowerCase() : ''
  const isWriteOrDelete =
    opts?.isWriteOrDelete === true || modeNorm === 'write' || modeNorm === 'delete'
  const mapCode = (code: string): MissingFactSlot | null => {
    if (isWriteOrDelete && WRITE_DELETE_SEED_CODES.has(code)) return 'victim_seed'
    return Object.prototype.hasOwnProperty.call(MISSING_FACT_BY_CODE, code)
      ? MISSING_FACT_BY_CODE[code]!
      : null
  }
  const rb = typeof rejectedBy === 'string' ? rejectedBy.trim().toLowerCase() : ''
  if (rb) {
    const hit = mapCode(rb)
    if (hit) return hit
  }
  const raw = typeof reason === 'string' ? reason.trim().toLowerCase() : ''
  if (!raw) return null
  const lead = LEADING_CODE_RE.exec(raw)?.[1]
  if (lead) {
    const hit = mapCode(lead)
    if (hit) return hit
  }
  const inner = PAREN_CODE_RE.exec(raw)?.[1]
  if (inner) {
    const hit = mapCode(inner)
    if (hit) return hit
  }
  if (
    isWriteOrDelete &&
    (raw.includes('missing_victim_seed_canary') ||
      raw.includes('no host-minted victim_seed canary') ||
      raw.includes('victim_seed canary') ||
      raw.includes('victim_mint_unbound') ||
      raw.includes('victim_seed mint must name its anchor') ||
      raw.includes('victim seed mint exchange must appear'))
  ) {
    return 'victim_seed'
  }
  const isTenancy = oracleId === 'tenancy_canary'
  for (const [slot, keys] of REASON_FALLBACK_SLOTS) {
    if (
      isTenancy &&
      slot === 'before_after_readback' &&
      raw.includes('afterreadexchange') &&
      !raw.includes('beforereadexchange')
    )
      continue
    if (keys.some(k => raw.includes(k))) return slot
  }
  return null
}

/** Single authoritative 1-sentence recovery hint for any typed `MissingFactSlot`. */
export function describeMissingFactRecovery(slot: MissingFactSlot): string {
  return MISSING_FACT_RECOVERY[slot]
}
