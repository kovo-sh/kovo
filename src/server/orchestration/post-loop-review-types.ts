/**
 * Pure shared data types of the post-loop review phase (run close, after the agent loop settled): what the Tier 2
 * Judged pass did with each stored lead, so the Tier 3 Source-Evidenced pass reviews only leads no model has argued
 * yet and never spends a second LLM call on a lead Tier 2 already reviewed. Zero runtime code, zero imports: neither
 * tier's verdict, gate or store types cross through here (`tier3-source-evidence-isolation`).
 */

/**
 * One stored lead's Tier 2 outcome, keyed by `verification_leads.id`. The arms split on whether a model argued it:
 *   - `corroborated`: the Defense-Attorney judged it and the host gate minted a Tier 2 row (it is Tier 2, never Tier 3);
 *   - `attorney_abstained`: a model reviewed it and the host settled `abstain` (`reason` is the Tier 2 abstain code),
 *     so a Tier 3 re-review would be a duplicate call;
 *   - `source_only`: the wire shows a success status and no live effect, so no Tier 2 review exists for it: Tier 3's;
 *   - `wire_gate_refused`: the `$0` host wire gate refused its witness (`reason` is the gate code) before any model call;
 *   - `skipped_budget_or_wall`: judgeable, but the pass's operator budget or wall closed before any model settled it;
 *   - `no_witness_snapshot`: its witness snapshot could not be rebuilt, so the pass never argued it.
 */
export type Tier2LeadDisposition =
  | {
      readonly kind: 'corroborated'
      readonly leadId: string
      readonly packetSha256: string
    }
  | {
      readonly kind: 'attorney_abstained'
      readonly leadId: string
      readonly reason: string
      readonly packetSha256: string
    }
  | { readonly kind: 'source_only'; readonly leadId: string }
  | { readonly kind: 'wire_gate_refused'; readonly leadId: string; readonly reason: string }
  | { readonly kind: 'skipped_budget_or_wall'; readonly leadId: string }
  | { readonly kind: 'no_witness_snapshot'; readonly leadId: string }

/** Every stored lead the Tier 2 pass settled, keyed by its `leadId` (a lead absent from the map was never judgeable). */
export type Tier2LeadDispositionMap = ReadonlyMap<string, Tier2LeadDisposition>
