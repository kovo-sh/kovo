/**
 * The closed verdict-fact vocabulary and the wire-reading guide both review tiers use (Tier 2 Judged `submit-verdict.ts`
 * / `case-file.ts`, Tier 3 Source-Evidenced `source-evidence/**`): one frozen array per fact, so the two tools can never
 * offer different values. Neutral by construction: this module imports no tier file (guard:
 * `scripts/static-invariants/tier3-source-evidence-isolation.mts`, `NEUTRAL_HELPERS`).
 */

/**
 * Whether production code on the executed branch explicitly checks a platform-global / cross-tenant authority flag:
 * `none` (no such check on that branch), `checked_and_held` (the check runs and this actor holds the authority),
 * `bypassed_or_misapplied` (the check exists but is bypassed or misapplied for this actor).
 */
export type PlatformGlobalAuthority = 'none' | 'checked_and_held' | 'bypassed_or_misapplied'
/** Exhaustive over the union: a member added to {@link PlatformGlobalAuthority} without a row is a `tsc` error. */
const PLATFORM_GLOBAL_AUTHORITY_TABLE: Readonly<Record<PlatformGlobalAuthority, true>> = {
  none: true,
  checked_and_held: true,
  bypassed_or_misapplied: true,
}
export const PLATFORM_GLOBAL_AUTHORITIES: readonly PlatformGlobalAuthority[] = Object.freeze(
  Object.keys(PLATFORM_GLOBAL_AUTHORITY_TABLE) as PlatformGlobalAuthority[],
)

/**
 * What the branch this exchange executed returns or does: `tenant_private_or_state_change` (it changes state, or its
 * response exposes tenant-private or restricted records or fields), `public_lookup_or_form_defaults` (it changes no state
 * and returns only non-sensitive lookup identifiers / labels, static form defaults, allowed-value lists or metadata).
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_DATA = Object.freeze([
  'tenant_private_or_state_change',
  'public_lookup_or_form_defaults',
] as const)
export type ExecutedBranchData = (typeof EXECUTED_BRANCH_DATA)[number]

/**
 * What production code decides for the branch this exchange executed: `restricted_or_bypassed` (a restriction governs
 * that branch, or a same-entity sibling / shared policy restricts it, and it is bypassed or misapplied for this actor),
 * `explicitly_open_branch` (the source deliberately routes this request onto a branch that skips the restriction by
 * design), `authorized_by_role_or_scope` (the executed branch itself grants this actor's role or scope this action or
 * these fields; a sibling branch's extra guard or another entity's filter never overrules it), `unspecified` (the
 * source states none of these). Only `restricted_or_bypassed` pairs with EXPLICIT_RESTRICTION_VIOLATED.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const EXECUTED_BRANCH_POLICIES = Object.freeze([
  'restricted_or_bypassed',
  'explicitly_open_branch',
  'authorized_by_role_or_scope',
  'unspecified',
] as const)
export type ExecutedBranchPolicy = (typeof EXECUTED_BRANCH_POLICIES)[number]

/**
 * What production code restricts that the verdict rests on: `same_entity_read_restricted` (a read or query of the SAME
 * entity / record type this exchange returned or mutated denies or filters out this actor class),
 * `explicit_read_grant_or_write_only` (reads of that entity are granted unconditionally or explicitly to this actor
 * and only writes are guarded), `different_entity_only` (the only restriction found filters or guards a DIFFERENT
 * entity), `none` (no restriction found). Only `same_entity_read_restricted` pairs with EXPLICIT_RESTRICTION_VIOLATED.
 */
// @syntactic-regex: wire-grammar JSON Schema `enum` of the submit_verdict tool call — closed ADT discriminants, never a semantic classifier
export const RESTRICTION_BASES = Object.freeze([
  'same_entity_read_restricted',
  'explicit_read_grant_or_write_only',
  'different_entity_only',
  'none',
] as const)
export type RestrictionBasis = (typeof RESTRICTION_BASES)[number]

/** The four structured facts of one verdict call (every consumer reads them together: none is dropped after decoding). */
export interface VerdictFacts {
  readonly platformGlobalAuthority: PlatformGlobalAuthority
  readonly executedBranchData: ExecutedBranchData
  readonly executedBranchPolicy: ExecutedBranchPolicy
  readonly restrictionBasis: RestrictionBasis
}

/** How to read the projected wire case file (`projectDefenseCaseFile`): stated verbatim to every reviewer shown one. */
export const WIRE_READING_GUIDE = `\
The case file states the contract a differential verifier checked, the operation, the parties (persona, tenant,
provisioned role and role rank), the recorded exchange timeline, and every recorded response (status + body).
A row with slot=prior is an earlier state change of the run that touches the probed object or this actor: check
whether it granted this actor the access (e.g. a share, an invitation or a role change) before calling it a violation.
It may also list observed denials: other routes on the same origin where the recorded wire shows this actor, or
a same-tenant persona of any rank, refused (401/403) an object another persona was served (2xx). They are raw
observations, not conclusions. rank_vs_actor is the host-computed rank of the refused persona relative to this actor
(self, lower, equal, higher, unknown): a refusal of an equal or higher peer restricts this actor too, while a lower
or unknown one says nothing about this actor's own authority.
Denials of OTHER objects are listed apart: their refused request does not name the probed object, so they refuse
a different object (e.g. another team's record) and are never a policy denial on the probed object.
Not-found responses (404) for the probed object are listed apart too: the record may have been deleted or be absent as
well as hidden, so a 404 alone never proves a restriction; only source that hides the record from this actor class does.`
