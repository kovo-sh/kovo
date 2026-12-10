/**
 * Typed missing-evidence slot classifier + single authoritative recovery hints for kernel/oracle rejections
 * (re-exported verbatim from `transcript-adjudicator.ts`).
 */
import type { ExperimentArmRole, MissingFactSlot } from './transcript-adjudicator-types.ts'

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

/**
 * Host arm roles (`ExperimentArmRole` vocabulary) each missing slot leaves unrecorded. The recovery hint is raw host
 * facts only (slot, kernel code, missing arm roles, this run's persona roster): the LLM plans the experiment itself.
 */
const MISSING_ARMS_BY_SLOT: Readonly<Record<MissingFactSlot, readonly ExperimentArmRole[]>> =
  Object.freeze({
    privileged_control: ['privileged_control', 'probe'],
    before_after_readback: ['before_readback', 'probe', 'after_readback'],
    anon_denied_control: ['anon_control'],
    victim_anchor: ['victim_setup', 'before_readback'],
    attacker_baseline: ['attacker_baseline'],
    victim_seed: ['victim_setup', 'before_readback', 'after_readback', 'anon_control'],
    after_readback: ['after_readback'],
    denied_control: ['denied_control'],
    role_restriction_premise: ['probe'],
    role_mutation_effect: ['probe'],
    terminal_impact: ['probe'],
    state_transition_control: ['denied_control'],
    economic_conservation_readback: ['before_readback', 'race_burst', 'after_readback'],
    attacker_provenance_control: ['denied_control'],
    preflight_replay: ['probe'],
    oast_callback: ['oast_inject'],
    browser_execution_witness: ['browser_witness'],
    successful_probe: ['probe'],
    secondary_fk_premise: [
      'victim_setup',
      'attacker_baseline',
      'before_readback',
      'probe',
      'after_readback',
      'anon_control',
    ],
  })

/** Extract a leading machine token (`foo_bar: ...`) or parenthesized code from structured oracle rejection reasons. */
const LEADING_CODE_RE = /^([a-z][a-z0-9_]{2,64})\b/i
const PAREN_CODE_RE = /\(([a-z][a-z0-9_]{2,64})(?:[:\s)])/i

const WRITE_DELETE_SEED_CODES: ReadonlySet<string> = new Set([
  'missing_victim_seed_canary',
  'victim_mint_unbound',
])

/**
 * Map a kernel `rejectedBy` code (or the exact machine code a structured reason leads with / parenthesizes) into a
 * typed `MissingFactSlot`. Structured codes only: free-text reason prose never selects a slot.
 */
export function classifyMissingFactSlot(
  rejectedBy?: string | null,
  reason?: string | null,
  opts?: { readonly isWriteOrDelete?: boolean; readonly mode?: string | null },
): MissingFactSlot | null {
  const modeNorm = typeof opts?.mode === 'string' ? opts.mode.trim().toLowerCase() : ''
  const isWriteOrDelete =
    opts?.isWriteOrDelete === true || modeNorm === 'write' || modeNorm === 'delete'
  const mapCode = (code: string | undefined): MissingFactSlot | null => {
    if (!code) return null
    if (isWriteOrDelete && WRITE_DELETE_SEED_CODES.has(code)) return 'victim_seed'
    return Object.prototype.hasOwnProperty.call(MISSING_FACT_BY_CODE, code)
      ? MISSING_FACT_BY_CODE[code]!
      : null
  }
  const rb = typeof rejectedBy === 'string' ? rejectedBy.trim().toLowerCase() : ''
  const raw = typeof reason === 'string' ? reason.trim().toLowerCase() : ''
  return (
    mapCode(rb || undefined) ??
    (raw
      ? (mapCode(LEADING_CODE_RE.exec(raw)?.[1]) ?? mapCode(PAREN_CODE_RE.exec(raw)?.[1]))
      : null)
  )
}

/** Raw host facts a missing-slot recovery hint is built from (the run's actual persona roster, never fixture names). */
export interface MissingFactRecoveryFacts {
  /** Kernel/oracle rejection code (`null` when the slot was host-assigned without a kernel code). */
  readonly rejectedBy: string | null
  /** Persona handles actually present in this run's transcript / vault roster. */
  readonly personaRoster: readonly string[]
}

/** Recovery hint for a typed `MissingFactSlot`: raw host facts only (slot, code, missing arm roles, persona roster). */
export function describeMissingFactRecovery(
  slot: MissingFactSlot,
  facts: MissingFactRecoveryFacts,
): string {
  const roster = [...new Set(facts.personaRoster.map(p => p.trim()).filter(Boolean))].sort()
  return JSON.stringify({
    missingFact: slot,
    rejectedBy: facts.rejectedBy,
    missingArms: MISSING_ARMS_BY_SLOT[slot],
    personaRoster: roster,
  })
}
