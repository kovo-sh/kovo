import { createHash, randomUUID } from 'node:crypto'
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
import { formatCoverageGapMarkdown } from './coverage-gaps/coverage-gaps.ts'
import type { CoverageGapReport } from './coverage-gaps/coverage-gaps.ts'
import { exportablePatchDiff, zdrAltersPatchCode } from '../../remediation/patch-code-redaction.ts'
import type { NamedSecret } from '../../redact.ts'
import type { ReportExportContext, ReportFindingsView } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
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
 * Verified diffs are emitted as opaque tokens so the whole-document prose redaction pass never rewrites code;
 * `restoreVerifiedPatchDiffs` swaps them back after that pass. In ZDR mode a diff the ZDR scrub would alter is
 * blocked (never shipped altered); otherwise the diff already passed exact-value-only redaction byte-identically.
 */
export function restoreVerifiedPatchDiffs(
  redactedContent: string,
  verifiedDiffs: ReadonlyMap<string, string>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): string {
  let content = redactedContent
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
 * Hashed evidence blocks (digest line + fenced JSON) are emitted as opaque tokens so the whole-document prose
 * redaction pass never edits bytes after they were hashed; the JSON was already redacted structurally under the
 * same export policy (`createReportEvidenceRegistry`). Swaps each token back verbatim after that pass.
 */
export function restoreHashedEvidenceBlocks(
  redactedContent: string,
  hashedBlocks: ReadonlyMap<string, string>,
): string {
  let content = redactedContent
  for (const [token, block] of hashedBlocks) content = content.split(token).join(block)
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
  const { policy, body, approved } = ctx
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
        `${index + 1}. **${inline(finding.title, policy)}**${tier ? ` [${verificationTierLabels[tier]}]` : ''} — ${inline(finding.remediation, policy)} Recheck: ${inline(finding.recheck ?? 'repeat the verified replay check after the change.', policy)}`,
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
        `### ${inline(title, policy)} · ${inline(patch.repo, policy)}`,
        '',
        `- **Patch status** ${inline(patchStatusLabels[patch.status], policy)} · **Caller compatibility** ${inline(callerCompatibilityLabels[patch.callerCompatibility], policy)} · **Dynamic retest** ${inline(dynamicRetestLabels[patch.dynamicRetestVerdict], policy)}`,
        ...(patch.codeLocations.length
          ? [
              `- **Locations** ${patch.codeLocations.map(l => `\`${l.file}:${l.startLine}-${l.endLine}\``).join(', ')}`,
            ]
          : []),
        ...(patch.reviewNotes ? [`- **Review notes** ${inline(patch.reviewNotes, policy)}`] : []),
        '',
      )
      // Diffs are code: never shipped altered (patch-code-redaction.ts); a blocked diff is replaced by a note.
      const exportDiff = exportablePatchDiff(patch, policy.secrets)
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
        `| ${inline(gap.origin, policy)} | ${inline(catLabel, policy)} | ${inline(gap.proofGapReason, policy)} | ${inline(gap.summary, policy)} |`,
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
        `| ${inline(entry.origin, policy)} | ${inline(owaspCategoryTitles[entry.category] ?? entry.category, policy)} | ${inline(owaspStatusLabels[entry.status] ?? entry.status, policy)} | ${inline(detail, policy)} | ${inline(entry.summary, policy)} |`,
      )
    }
    lines.push('')
  }
  return verifiedDiffs
}

/**
 * Baseline host coverage, retests, coverage gaps, methodology, and the numbered evidence appendices.
 * Returns the hashed-block token map the caller must pass to `restoreHashedEvidenceBlocks` after redaction.
 */
export function appendCoverageAndEvidenceSections(
  lines: string[],
  ctx: ReportExportContext,
  view: ReportFindingsView,
  evidence: ReportEvidenceRegistry,
  inputs: ReportTailInputs,
): ReadonlyMap<string, string> {
  const hashedBlocks = new Map<string, string>()
  const tokenNonce = randomUUID().slice(0, 8)
  const { run, policy, body, approved, runRetests } = ctx
  const { findings } = view
  const { attachments, evidenceLinks } = evidence
  const { operationalGaps } = inputs
  lines.push('## Baseline host coverage', '')
  for (const row of body.coverage.filter(item => approved.has(item.origin))) {
    const ids = [row.evidenceId, row.analysisEvidenceId, row.accessEvidence?.id].filter(
      (item): item is string => Boolean(item),
    )
    const links = evidenceLinks(row.origin, ids)
    lines.push(`### ${inline(row.origin, policy)}`, '', `- ${inline(row.status, policy)}`)
    if (row.accessEvidence?.recordedAt)
      lines.push('- **Access decisions recorded** ' + inline(row.accessEvidence.recordedAt, policy))
    if (links) lines.push('- **Evidence** ' + links)
    for (const check of row.checks ?? []) {
      lines.push(
        `- **${inline(check.title, policy)}** · ${checkLabels[check.status]}`,
        ...(check.status === 'untested'
          ? []
          : [`  - **Observed** ${inline(check.observed ?? 'Unavailable', policy)}`]),
        `  - **Expected** ${inline(check.expected, policy)}`,
        `  - ${inline(check.reason, policy)}`,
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
        `- **${inline(f.title, policy)}** (${inline(f.origin, policy)}) · **${inline(retestVerdictLabels[rt.verdict], policy)}** · ${new Date(rt.createdAt).toISOString()} — ${inline(rt.summary, policy)}${rtLinks ? ' · ' + rtLinks : ''}`,
      )
    }
    lines.push('')
  }

  if (body.gaps.length)
    lines.push('## Coverage gaps', '', ...body.gaps.map(gap => '- ' + inline(gap, policy)), '')

  if (operationalGaps.totalGaps > 0 || operationalGaps.unstoredEvents !== undefined) {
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
    const sha = createHash('sha256').update(entry.json).digest('hex')
    const label =
      entry.label ??
      (entry.kind === 'observation' && run.sourceMode === 'prepared'
        ? suppliedResponseLabel
        : entry.kind && evidenceLabels[entry.kind]) ??
      'Evidence'
    lines.push(
      `${label} · ${inline(entry.origin, policy)}`,
      '',
      ...(entry.sources?.length ? ['**Inputs** ' + entry.sources.map(linkTo).join(' · '), ''] : []),
    )
    const token = `[[kovo-hashed-evidence ${tokenNonce} ${hashedBlocks.size}]]`
    hashedBlocks.set(
      token,
      [`**SHA-256 of the JSON below** \`${sha}\``, '', '~~~json', entry.json, '~~~'].join('\n'),
    )
    lines.push(token, '')
  }
  return hashedBlocks
}
