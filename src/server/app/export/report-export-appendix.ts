import { randomUUID } from 'node:crypto'
import type { PatchProposalSummary, ReportBody } from '../../../domain.ts'
import {
  callerCompatibilityLabels,
  checkLabels,
  dynamicRetestLabels,
  findingVerificationTier,
  owaspCategoryTitles,
  owaspStatusLabels,
  patchStatusLabels,
  retestVerdictLabels,
  suppliedResponseLabel,
  verificationTierLabels,
} from '../../../report-summary.ts'
import { formatCoverageGapMarkdown } from '../../discovery/audit/coverage-gaps.ts'
import type { CoverageGapReport } from '../../discovery/audit/coverage-gaps.ts'
import { exportablePatchDiff, zdrAltersPatchCode } from '../../remediation/patch-code-redaction.ts'
import type { ReportExportContext, ReportFindingsView } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
import { sha256Hex } from './receipt-export-common.ts'
import { evidenceLabels, inline, linkTo } from './report-export-markdown.ts'

/** Report-version snapshots the facade resolves before rendering (patches, open proof gaps, operational gaps). */
export interface ReportTailInputs {
  readonly patchProposals: readonly PatchProposalSummary[]
  readonly openProofGaps: NonNullable<ReportBody['openProofGaps']>
  readonly operationalGaps: CoverageGapReport
}

const PATCH_EXPORT_BLOCKED_LINE =
  '_Patch diff export blocked: the verified diff contains credential material, so a redacted copy would not be the verified patch._'

/**
 * Evidence appendix digests are stamped only after the whole-document export redaction pass, so each published
 * SHA-256 covers exactly the shipped (redacted) JSON block. JSON.stringify never emits a raw newline inside a value,
 * and every prose line is escaped by `inline`, so this separator only ever precedes an appendix JSON block.
 */
const EVIDENCE_SHA_PLACEHOLDER = '[[kovo-evidence-sha256]]'
const EVIDENCE_BLOCK_OPEN = `\n**SHA-256 of the JSON below** \`${EVIDENCE_SHA_PLACEHOLDER}\`\n\n~~~json\n`
const EVIDENCE_BLOCK_CLOSE = '\n~~~\n'

function stampEvidenceDigests(redactedContent: string): string {
  const [head = '', ...blocks] = redactedContent.split(EVIDENCE_BLOCK_OPEN)
  const stamped = blocks.map(block => {
    const end = block.indexOf(EVIDENCE_BLOCK_CLOSE)
    if (end === -1)
      throw new Error('Evidence appendix block lost its closing fence during export redaction.')
    const sha = sha256Hex(block.slice(0, end))
    return `\n**SHA-256 of the JSON below** \`${sha}\`\n\n~~~json\n${block}`
  })
  return [head, ...stamped].join('')
}

/**
 * Post-redaction finalization of the whole-document export pass: stamps evidence appendix digests over the redacted
 * JSON, then restores verified diffs. Verified diffs are emitted as opaque tokens so the prose redaction pass never
 * rewrites code. In ZDR mode a diff the ZDR scrub would alter is blocked (never shipped altered); otherwise the diff
 * already passed exact-value-only redaction byte-identically.
 */
export function restoreVerifiedPatchDiffs(
  redactedContent: string,
  verifiedDiffs: ReadonlyMap<string, string>,
  secrets: ReportExportContext['secrets'],
  zdr: boolean,
): string {
  let content = stampEvidenceDigests(redactedContent)
  for (const [token, diff] of verifiedDiffs) {
    const shipped =
      zdr && zdrAltersPatchCode(diff, secrets)
        ? PATCH_EXPORT_BLOCKED_LINE
        : ['~~~diff', diff, '~~~'].join('\n')
    content = content.split(token).join(shipped)
  }
  return content
}

/**
 * Remediation plan, verified patch diffs, open proof gaps, and the OWASP coverage matrix.
 * Returns the verified-diff token map the caller must pass to `restoreVerifiedPatchDiffs` after redaction.
 */
export function appendRemediationSections(
  lines: string[],
  ctx: ReportExportContext,
  view: ReportFindingsView,
  inputs: ReportTailInputs,
): ReadonlyMap<string, string> {
  const verifiedDiffs = new Map<string, string>()
  const tokenNonce = randomUUID().slice(0, 8)
  const { secrets, body, approved } = ctx
  const {
    findings,
    confirmedFindings,
    staticVerifiedFindings,
    confirmedProminent,
    confirmedHeaderPosture,
  } = view
  const { patchProposals, openProofGaps } = inputs
  if (confirmedFindings.length || staticVerifiedFindings.length) {
    lines.push('## Remediation plan', '')
    const orderedRemediation = [
      ...confirmedProminent,
      ...staticVerifiedFindings,
      ...confirmedHeaderPosture,
    ]
    for (const [index, finding] of orderedRemediation.entries()) {
      const tier = findingVerificationTier(finding)
      lines.push(
        `${index + 1}. **${inline(finding.title, secrets)}**${tier ? ` [${verificationTierLabels[tier]}]` : ''} — ${inline(finding.remediation, secrets)} Recheck: ${inline(finding.recheck ?? 'repeat the verified replay check after the change.', secrets)}`,
      )
    }
    lines.push('')
  }

  if (patchProposals.length) {
    lines.push('## Verified Patch Diffs', '')
    for (const patch of patchProposals) {
      const finding = findings.find(f => f.id === patch.findingId)
      const title = finding ? finding.title : patch.findingId
      lines.push(
        `### ${inline(title, secrets)} · ${inline(patch.repo, secrets)}`,
        '',
        `- **Patch status** ${inline(patchStatusLabels[patch.status], secrets)} · **Caller compatibility** ${inline(callerCompatibilityLabels[patch.callerCompatibility], secrets)} · **Dynamic retest** ${inline(dynamicRetestLabels[patch.dynamicRetestVerdict], secrets)}`,
        ...(patch.codeLocations.length
          ? [
              `- **Locations** ${patch.codeLocations.map(l => `\`${l.file}:${l.startLine}-${l.endLine}\``).join(', ')}`,
            ]
          : []),
        ...(patch.reviewNotes ? [`- **Review notes** ${inline(patch.reviewNotes, secrets)}`] : []),
        '',
      )
      // Diffs are code: never shipped altered (patch-code-redaction.ts); a blocked diff is replaced by a note.
      const exportDiff = exportablePatchDiff(patch, secrets)
      if (exportDiff === null) {
        lines.push(PATCH_EXPORT_BLOCKED_LINE, '')
      } else if (patch.status === 'approved' && patch.diff.trim()) {
        const token = `[[kovo-verified-diff ${tokenNonce} ${verifiedDiffs.size}]]`
        verifiedDiffs.set(token, exportDiff)
        lines.push(token, '')
      } else if (patch.status === 'withheld') {
        lines.push(
          '_Patch diff withheld automatically by independent Patch Reviewer because it may break legitimate callers or failed a verification gate._',
          '',
        )
      }
    }
  }

  if (openProofGaps.length) {
    lines.push(
      '## Open Proof Gaps',
      '',
      '| Host | Category | Proof Gap Reason | Summary |',
      '| :--- | :--- | :--- | :--- |',
    )
    for (const gap of openProofGaps) {
      const catLabel =
        owaspCategoryTitles[gap.category as keyof typeof owaspCategoryTitles] ?? gap.category
      lines.push(
        `| ${inline(gap.origin, secrets)} | ${inline(catLabel, secrets)} | ${inline(gap.proofGapReason, secrets)} | ${inline(gap.summary, secrets)} |`,
      )
    }
    lines.push('')
  }

  if (body.owaspCoverage?.length) {
    lines.push(
      '## OWASP & API Top 10 coverage matrix',
      '',
      '| Host | Category | Status | Enforcing Control / Proof Gap | Summary |',
      '| :--- | :--- | :--- | :--- | :--- |',
    )
    for (const entry of body.owaspCoverage.filter(e => approved.has(e.origin))) {
      const detail = entry.enforcingControl
        ? `Control: ${entry.enforcingControl}`
        : entry.proofGapReason
          ? `Gap: ${entry.proofGapReason}`
          : '—'
      lines.push(
        `| ${inline(entry.origin, secrets)} | ${inline(owaspCategoryTitles[entry.category] ?? entry.category, secrets)} | ${inline(owaspStatusLabels[entry.status] ?? entry.status, secrets)} | ${inline(detail, secrets)} | ${inline(entry.summary, secrets)} |`,
      )
    }
    lines.push('')
  }
  return verifiedDiffs
}

/** Baseline host coverage, retests, coverage gaps, methodology, and the numbered evidence appendices. */
export function appendCoverageAndEvidenceSections(
  lines: string[],
  ctx: ReportExportContext,
  view: ReportFindingsView,
  evidence: ReportEvidenceRegistry,
  inputs: ReportTailInputs,
) {
  const { run, secrets, body, approved, runRetests } = ctx
  const { findings } = view
  const { attachments, evidenceLinks } = evidence
  const { operationalGaps } = inputs
  lines.push('## Baseline host coverage', '')
  for (const row of body.coverage.filter(item => approved.has(item.origin))) {
    const ids = [row.evidenceId, row.analysisEvidenceId, row.accessEvidence?.id].filter(
      (item): item is string => Boolean(item),
    )
    const links = evidenceLinks(row.origin, ids)
    lines.push(`### ${inline(row.origin, secrets)}`, '', `- ${inline(row.status, secrets)}`)
    if (row.accessEvidence?.recordedAt)
      lines.push(
        '- **Access decisions recorded** ' + inline(row.accessEvidence.recordedAt, secrets),
      )
    if (links) lines.push('- **Evidence** ' + links)
    for (const check of row.checks ?? []) {
      lines.push(
        `- **${inline(check.title, secrets)}** · ${checkLabels[check.status]}`,
        ...(check.status === 'untested'
          ? []
          : [`  - **Observed** ${inline(check.observed ?? 'Unavailable', secrets)}`]),
        `  - **Expected** ${inline(check.expected, secrets)}`,
        `  - ${inline(check.reason, secrets)}`,
      )
    }
    lines.push('')
  }

  if (runRetests.length) {
    lines.push('## Fix verification retests', '')
    for (const rt of runRetests) {
      const f = findings.find(item => item.id === rt.findingId)
      if (!f) continue
      const rtLinks = evidenceLinks(f.origin, rt.evidenceIds, rt.exchangeIds)
      lines.push(
        `- **${inline(f.title, secrets)}** (${inline(f.origin, secrets)}) · **${inline(retestVerdictLabels[rt.verdict], secrets)}** · ${new Date(rt.createdAt).toISOString()} — ${inline(rt.summary, secrets)}${rtLinks ? ' · ' + rtLinks : ''}`,
      )
    }
    lines.push('')
  }

  if (body.gaps.length)
    lines.push('## Coverage gaps', '', ...body.gaps.map(gap => '- ' + inline(gap, secrets)), '')

  if (operationalGaps.totalGaps > 0) {
    lines.push(formatCoverageGapMarkdown(operationalGaps))
  }

  lines.push(
    '## Methodology and limitations',
    '',
    '- Kovo evaluated only the approved hosts, capability tier, personas, and recorded evidence identified in this report.',
    '- A confirmed finding strictly requires a deterministic Zero-LLM Replay Verification or air-gapped baseline comparison linked to its source evidence. Model commentary and CVE version matches alone cannot confirm a finding.',
    '- All target network traffic and headless browser requests were mediated by the host RequestBroker with DNS-rebinding defense, persona credential isolation, and secret redaction.',
    '- Inconclusive, ruled-out, not-applicable, and untested checks are retained in coverage instead of being treated as passes.',
    '- This evidence-led review is not a guarantee that no other vulnerability exists. New routes, authenticated roles, application state, and infrastructure changes can alter the result.',
    '',
  )

  if (attachments.size) lines.push('## Evidence & redacted exchange appendices', '')
  for (const entry of attachments.values()) {
    lines.push(`### Evidence ${entry.number}`, '')
    if (!entry.json) {
      lines.push('Supporting record unavailable for this report version.', '')
      continue
    }
    const label =
      entry.label ??
      (entry.kind === 'observation' && run.sourceMode === 'prepared'
        ? suppliedResponseLabel
        : entry.kind && evidenceLabels[entry.kind]) ??
      'Evidence'
    lines.push(
      `${label} · ${inline(entry.origin, secrets)}`,
      '',
      ...(entry.sources?.length ? ['**Inputs** ' + entry.sources.map(linkTo).join(' · '), ''] : []),
      `**SHA-256 of the JSON below** \`${EVIDENCE_SHA_PLACEHOLDER}\``,
      '',
      '~~~json',
      entry.json,
      '~~~',
      '',
    )
  }
}
