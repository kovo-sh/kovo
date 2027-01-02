/**
 * c111 Tier 2 **Live Verified** SARIF rows (`tierSection: 'policy_corroborated'`): one `kind: 'review'`, `level: 'none'`
 * row per stored `policy_corroborated_assessments` row, under the disjoint `KOVO-JUDGED-policy-corroborated` rule. A Tier 2 row
 * is advisory corroboration, never a Tier 1 Proven finding: it never enters `confirmedCount`, never becomes a `fail`
 * row, and never changes a CI exit code (`ciExitPolicy: 0`). Its CVSS grade is a `properties.kovo` field only: no rule
 * `security-severity`, which code-scanning gates read.
 */
import { exportedTierSpec, LIVE_VERIFIED_EXPORTED_TIER } from '../../../lead.ts'
import { redact } from '../../redact.ts'
import { cweOfJudgedClass } from '../../verify/judged-lead-class.ts'
import type { AttributedAssessment } from './judged-actor-persona.ts'
import { judgedGradeFieldsOf } from './leads-export.ts'
import type { SarifResult } from './sarif-export-types.ts'
import type { SarifResultContext } from './sarif-export-results.ts'

const JUDGED_RULE_ID = 'KOVO-JUDGED-policy-corroborated'
const SPEC = exportedTierSpec(LIVE_VERIFIED_EXPORTED_TIER)
/** `Tier 2 Live Verified`, read from the one exported tier ADT (`src/lead.ts#exportedTierSpec`). */
const DISPLAY = `${SPEC.displayTier} ${SPEC.label}`

export function buildPolicyCorroboratedSarifResult(
  ctx: Pick<SarifResultContext, 'secrets' | 'ensureRule'>,
  assessment: AttributedAssessment,
): SarifResult {
  const { secrets } = ctx
  const ruleIndex = ctx.ensureRule(JUDGED_RULE_ID, () => ({
    id: JUDGED_RULE_ID,
    name: 'PolicyCorroborated/ExplicitRestrictionViolated',
    shortDescription: {
      text: `${DISPLAY} policy corroboration (advisory, not a confirmed finding)`,
    },
    fullDescription: {
      text:
        'A blind Defense-Attorney review, re-verified against SHA-256-attested executable source lines, judged that ' +
        'observed wire access violates an explicit source restriction. Advisory only: not wire-proven by Kovo.',
    },
    help: {
      text: 'Review the cited source lines and reproduce before acting. This is not a confirmed finding.',
      markdown: `**${DISPLAY} (advisory).** Review the cited lines and reproduce; Kovo did not wire-prove this.`,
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
        `[${DISPLAY} — advisory, not confirmed] ${operation} (${assessment.origin}): explicit restriction violated`,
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
        exportedTier: assessment.exportedTier,
        ciExitPolicy: assessment.ciExitPolicy,
        runtimeConfirmed: false,
        countsTowardConfirmed: false,
        leadId: assessment.leadId,
        origin: assessment.origin,
        method: assessment.method,
        pathTemplate: assessment.pathTemplate,
        operationKey: assessment.operationKey,
        actorPersona: assessment.actorPersona,
        label: assessment.label,
        cwe: cweOfJudgedClass(assessment.verifiedCitedDefectClass ?? assessment.standing.vulnClass),
        confidence: assessment.confidence,
        reasoning: redact(assessment.reasoning, secrets),
        ...judgedGradeFieldsOf(assessment),
        packetSha256: assessment.packetSha256,
        citedSpans: assessment.citedSpans,
      },
    },
  }
}
