/**
 * Tier 3 **Source-Evidenced** SARIF rows (`tierSection: 'source_evidenced'`): one `kind: 'review'`, `level: 'none'` row
 * per open `source_evidenced_findings` row, under the disjoint `KOVO-SOURCE-EVIDENCED` rule, located at the committed
 * lines the host verified. Advisory only: never wire-proven, never in `confirmedCount`, never a `fail` row, and never a
 * CI exit code (`ciExitPolicy: 0`). `buildSarifLog` redacts the finished log.
 */
import { exportedTierSpec, SOURCE_EVIDENCED_EXPORTED_TIER } from '../../../lead.ts'
import type { StoredSourceEvidencedFinding } from '../../storage/repos/source-evidenced-findings.ts'
import { buildSourceEvidencedExportRecord } from './leads-export.ts'
import type { SarifResultContext } from './sarif-export-results.ts'
import type { SarifResult } from './sarif-export-types.ts'

const SOURCE_EVIDENCED_RULE_ID = 'KOVO-SOURCE-EVIDENCED'
const SPEC = exportedTierSpec(SOURCE_EVIDENCED_EXPORTED_TIER)
const DISPLAY = `${SPEC.displayTier} ${SPEC.label}`

export function buildSourceEvidencedSarifResult(
  ctx: Pick<SarifResultContext, 'ensureRule'>,
  finding: StoredSourceEvidencedFinding,
): SarifResult {
  const ruleIndex = ctx.ensureRule(SOURCE_EVIDENCED_RULE_ID, () => ({
    id: SOURCE_EVIDENCED_RULE_ID,
    name: 'SourceEvidenced/Defect',
    shortDescription: { text: `${DISPLAY} defect (advisory, not a confirmed finding)` },
    fullDescription: {
      text:
        'A blind review argued this defect from production source, and every cited line was re-read at the pinned ' +
        'commit. Advisory only: not wire-proven by Kovo.',
    },
    help: {
      text: 'Review the cited source lines and reproduce before acting. This is not a confirmed finding.',
      markdown: `**${DISPLAY} (advisory).** Review the cited lines and reproduce; Kovo did not wire-prove this.`,
    },
    defaultConfiguration: { level: 'none' },
    properties: { tags: ['security', 'kovo-source-evidenced'], precision: 'medium' },
  }))
  const { tier, title, ...record } = buildSourceEvidencedExportRecord(finding)
  return {
    ruleId: SOURCE_EVIDENCED_RULE_ID,
    ruleIndex,
    kind: 'review',
    level: 'none',
    message: { text: `[${DISPLAY} — advisory, not wire-proven] ${title} (${record.origin})` },
    locations: record.citedSpans.map(span => ({
      physicalLocation: {
        artifactLocation: { uri: span.path },
        region: { startLine: span.startLine, endLine: span.endLine },
      },
    })),
    properties: { kovo: { tierSection: 'source_evidenced', exportedTier: tier, ...record } },
  }
}
