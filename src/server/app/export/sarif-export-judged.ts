/**
 * c111 Tier 1.5 **Judged** SARIF rows (`tierSection: 'policy_corroborated'`): one `kind: 'review'`, `level: 'none'` row per
 * stored `policy_corroborated_assessments` row, under the disjoint `KOVO-JUDGED-policy-corroborated` rule. A Judged row
 * is advisory corroboration, never a Tier 1 Proven finding: it never enters `confirmedCount`, never becomes a `fail`
 * row, and never changes a CI exit code (`ciExitPolicy: 0`).
 */
import { exportedTierSpec, JUDGED_EXPORTED_TIER } from '../../../lead.ts'
import { redact } from '../../redact.ts'
import type { StoredPolicyCorroboratedAssessment } from '../../storage/repos/policy-corroborated-assessments.ts'
import type { SarifResult } from './sarif-export-types.ts'
import type { SarifResultContext } from './sarif-export-results.ts'

const JUDGED_RULE_ID = 'KOVO-JUDGED-policy-corroborated'
const JUDGED_SPEC = exportedTierSpec(JUDGED_EXPORTED_TIER)
/** `Tier 1.5 Judged`, read from the one exported tier ADT (`src/lead.ts#exportedTierSpec`). */
const JUDGED_DISPLAY = `${JUDGED_SPEC.displayTier} ${JUDGED_SPEC.label}`

export function buildPolicyCorroboratedSarifResult(
  ctx: Pick<SarifResultContext, 'secrets' | 'ensureRule'>,
  assessment: StoredPolicyCorroboratedAssessment,
): SarifResult {
  const { secrets } = ctx
  const ruleIndex = ctx.ensureRule(JUDGED_RULE_ID, () => ({
    id: JUDGED_RULE_ID,
    name: 'PolicyCorroborated/ExplicitRestrictionViolated',
    shortDescription: {
      text: `${JUDGED_DISPLAY} policy corroboration (advisory, not a confirmed finding)`,
    },
    fullDescription: {
      text:
        'A blind Defense-Attorney review, re-verified against SHA-256-attested executable source lines, judged that ' +
        'observed wire access violates an explicit source restriction. Advisory only: not wire-proven by Kovo.',
    },
    help: {
      text: 'Review the cited source lines and reproduce before acting. This is not a confirmed finding.',
      markdown: `**${JUDGED_DISPLAY} (advisory).** Review the cited lines and reproduce; Kovo did not wire-prove this.`,
    },
    defaultConfiguration: { level: 'none' },
    properties: { tags: ['security', 'kovo-policy-corroborated'], precision: 'medium' },
  }))
  const operation = `${assessment.method} ${assessment.pathTemplate}`
  return {
    ruleId: JUDGED_RULE_ID,
    ruleIndex,
    kind: 'review',
    level: 'none',
    message: {
      text: redact(
        `[${JUDGED_DISPLAY} — advisory, not confirmed] ${operation} (${assessment.origin}): explicit restriction violated`,
        secrets,
      ),
    },
    locations: assessment.citedSpans.map(span => ({
      physicalLocation: {
        artifactLocation: { uri: span.path },
        region: { startLine: span.startLine, endLine: span.endLine },
      },
    })),
    properties: {
      kovo: {
        tierSection: 'policy_corroborated',
        tier: assessment.tier,
        exportedTier: JUDGED_EXPORTED_TIER,
        ciExitPolicy: assessment.ciExitPolicy,
        runtimeConfirmed: false,
        countsTowardConfirmed: false,
        leadId: assessment.leadId,
        origin: assessment.origin,
        method: assessment.method,
        pathTemplate: assessment.pathTemplate,
        operationKey: assessment.operationKey,
        label: assessment.label,
        steelmanDefense: redact(assessment.steelmanDefense, secrets),
        packetSha256: assessment.packetSha256,
        citedSpans: assessment.citedSpans,
      },
    },
  }
}
