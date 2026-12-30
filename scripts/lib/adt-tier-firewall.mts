/**
 * C111 W1-E verdict-tier brand firewall tables + per-node rule (consumed by `scripts/check-adt-boundary-bans.mts`).
 *
 * - `HostVerifiedPremise` is referenced only by its allowlisted minters (a counterfactual replay or any other module
 *   never handles one), and a premise's `hostVerified` flag is never written as a bare `true`.
 * - The lower verdict tiers (Tier 2 `PolicyCorroboratedVerdict`, Tier 3 `SourceEvidencedVerdict`, the kernel's Suspected
 *   `WireHitUnboundCandidate`) never enter the Tier 1 confirmation persistence seam, whose only input is a
 *   `KernelConfirmedVerdict`.
 * - Tier 3 `SourceEvidencedVerdict` never enters the Tier 2 Judged verdict / thin wire / storage seam either, so a
 *   stored source-only row can never be persisted or exported as a Judged corroboration. The one review pass
 *   (`REVIEW_COORDINATOR_FILES`) names neither tier brand: it can only pass a minted verdict on.
 * Brand casts between tiers are already refused by `scripts/check-brand-casts.ts`; the import-graph half of the Tier 3
 * isolation is `scripts/static-invariants/tier3-source-evidence-isolation.mts`.
 */
import ts from 'typescript-v6'
import { unwrapExpression } from './ts-unwrap-expression.mts'

const SERVER = 'src/server'

const HOST_VERIFIED_PREMISE = 'HostVerifiedPremise'
/** C111 W2-Brands: a premise's `hostVerified` flag is written only through `attestHostVerifiedPremise` (never `true`). */
const HOST_VERIFIED_FLAG = 'hostVerified'
const HOST_VERIFIED_PREMISE_MINTERS: ReadonlySet<string> = new Set([
  `${SERVER}/core/host-verified-premise.ts`,
])
/** Input types that demand the minted flag: they may name the brand, never write the flag. */
const HOST_VERIFIED_PREMISE_CONSUMERS: ReadonlySet<string> = new Set([
  `${SERVER}/kernel/oracles/self-grant/types.ts`,
])
const SOURCE_EVIDENCED_BRAND = 'SourceEvidencedVerdict'
const LOWER_TIER_BRANDS: ReadonlySet<string> = new Set([
  'PolicyCorroboratedVerdict',
  SOURCE_EVIDENCED_BRAND,
  'WireHitUnboundCandidate',
])
const CONFIRM_SEAM_FILES: ReadonlySet<string> = new Set([
  `${SERVER}/verify/finding-sink.ts`,
  `${SERVER}/engine/coding-swarm/seam-host-receipt.ts`,
  `${SERVER}/engine/coding-swarm/shared-plane-receipts.ts`,
  `${SERVER}/verify/inline/exec-verify-finding-store.ts`,
])
/** The one post-loop review: it hands each case to the Tier 2 mint and record sink, and names no tier brand. */
export const REVIEW_COORDINATOR_FILES: ReadonlySet<string> = new Set([
  `${SERVER}/verify/policy-corroboration/attorney-runner.ts`,
  `${SERVER}/orchestration/run-session-judged.ts`,
])
/** The Tier 2 Judged verdict, thin wire and store. */
export const JUDGED_SEAM_FILES: ReadonlySet<string> = new Set([
  `${SERVER}/verify/policy-corroboration/verdict.ts`,
  `${SERVER}/verify/policy-corroboration/thin-wire-effect.ts`,
  `${SERVER}/storage/repos/policy-corroborated-assessments.ts`,
])

export const TIER_FIREWALL_GUIDANCE = {
  'host-verified-premise-mint': 'Only HOST_VERIFIED_PREMISE_MINTERS handle HostVerifiedPremise.',
  'structural-host-verified-write':
    'Write a premise flag as hostVerified: attestHostVerifiedPremise(kind) (core/host-verified-premise.ts), never a bare true.',
  'lower-tier-verdict-crossing':
    'The confirmation seam persists KernelConfirmedVerdict (Tier 1) only; Tier 2/3 brands stay CI-exit-0 telemetry.',
  'coordinator-names-tier-brand':
    'The post-loop review only passes minted verdicts to their sink; settle in verdict.ts.',
  'tier3-into-judged-crossing':
    'The Tier 2 Judged seam handles PolicyCorroboratedVerdict only; Tier 3 SourceEvidencedVerdict persists to source_evidenced_findings.',
} as const
export type TierFirewallRule = keyof typeof TIER_FIREWALL_GUIDANCE

/** Text hints: a production file naming none of these can never break a tier-firewall rule (cheap prefilter). */
export const TIER_FIREWALL_HINTS: readonly string[] = [
  HOST_VERIFIED_PREMISE,
  HOST_VERIFIED_FLAG,
  ...LOWER_TIER_BRANDS,
]

/** The tier-firewall rule a node breaks in repo-relative `file` (`null` = none). */
export function tierBrandRule(file: string, node: ts.Node): TierFirewallRule | null {
  if (
    ts.isPropertyAssignment(node) &&
    (ts.isIdentifier(node.name) || ts.isStringLiteral(node.name)) &&
    node.name.text === HOST_VERIFIED_FLAG &&
    unwrapExpression(node.initializer).kind === ts.SyntaxKind.TrueKeyword &&
    !HOST_VERIFIED_PREMISE_MINTERS.has(file)
  ) {
    return 'structural-host-verified-write'
  }
  if (!ts.isIdentifier(node)) return null
  if (
    node.text === HOST_VERIFIED_PREMISE &&
    !HOST_VERIFIED_PREMISE_MINTERS.has(file) &&
    !HOST_VERIFIED_PREMISE_CONSUMERS.has(file)
  ) {
    return 'host-verified-premise-mint'
  }
  if (CONFIRM_SEAM_FILES.has(file) && LOWER_TIER_BRANDS.has(node.text))
    return 'lower-tier-verdict-crossing'
  if (REVIEW_COORDINATOR_FILES.has(file) && LOWER_TIER_BRANDS.has(node.text))
    return 'coordinator-names-tier-brand'
  if (JUDGED_SEAM_FILES.has(file) && node.text === SOURCE_EVIDENCED_BRAND)
    return 'tier3-into-judged-crossing'
  return null
}
