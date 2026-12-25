/**
 * SARIF rule taxonomy: severity -> SARIF level / security-severity score,
 * and the canonical rule id used by every failing SARIF result.
 */
import type { Finding, OwaspCategory } from '../../../domain.ts'
import { cvssV31Severity } from '../../../shared/cvss-v31.ts'
import { OWASP_CATEGORY_LABELS, resolveVulnTaxonomy } from '../../../vuln-taxonomy.ts'
import type { SarifFindingInput } from './sarif-export-types.ts'

/**
 * Lowest CVSS v3.1 score inside each qualitative band: the never-inflating `security-severity` of a legacy finding
 * that carries no calibrated `cvssScore` (or whose operator-overridden severity left its CVSS band).
 */
const UNCALIBRATED_BAND_FLOOR: Readonly<Record<Finding['severity'], number>> = {
  critical: 9,
  high: 7,
  medium: 4,
  low: 0.1,
  informational: 0,
}

/**
 * SARIF `security-severity` (numeric string, one decimal): the finding's deterministic CVSS v3.1 base score when it
 * falls in the effective severity band, else the band floor.
 */
export function sarifSecuritySeverity(
  finding: Pick<SarifFindingInput, 'cvssScore'>,
  effectiveSeverity: Finding['severity'],
): string {
  const score = finding.cvssScore
  const calibrated =
    typeof score === 'number' &&
    Number.isFinite(score) &&
    score >= 0 &&
    score <= 10 &&
    cvssV31Severity(score) === effectiveSeverity
  return (calibrated ? score : UNCALIBRATED_BAND_FLOOR[effectiveSeverity]).toFixed(1)
}

export function severityToSarifLevel(severity: Finding['severity']): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error'
  if (severity === 'medium') return 'warning'
  return 'note'
}

/** SARIF rule id / name / CWE number for a finding (exported for the taxonomy exhaustiveness contract gate). */
export function canonicalRuleId(finding: SarifFindingInput): {
  id: string
  name: string
  cweNumber?: string
} {
  const owaspTitle = finding.category
    ? OWASP_CATEGORY_LABELS[finding.category as OwaspCategory]
    : undefined
  // Class-shaped categories (grader keys such as `unrestricted_upload`) resolve through the canonical taxonomy.
  const taxonomy = finding.category && !owaspTitle ? resolveVulnTaxonomy(finding.category) : null
  const rawCwe = finding.cwe?.trim().toUpperCase()
  if (rawCwe && /^CWE-\d{1,5}$/.test(rawCwe)) {
    const num = rawCwe.slice(4)
    return {
      id: rawCwe,
      name: finding.category
        ? `${rawCwe} (${owaspTitle ?? taxonomy?.categoryTitle ?? finding.category})`
        : rawCwe,
      cweNumber: num,
    }
  }
  if (taxonomy)
    return {
      id: taxonomy.cwe,
      name: `${taxonomy.cwe} (${taxonomy.title})`,
      cweNumber: taxonomy.cwe.slice(4),
    }
  return { id: 'KOVO-UNKNOWN-CWE', name: 'Finding without a declared CWE' }
}
