import type { Finding } from '../../../domain.ts'
import { capabilityTierLabel, reportEvidenceSource } from '../../../report-summary.ts'
import { unfinishedNote } from '../../../shared/unfinished-checks.ts'
import type { ReportExportContext, ReportFindingsView } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
import { appendFindingMarkdown } from './report-export-finding.ts'
import { buildReviewedLeadsAppendix, loadRunReviewedLeads } from './leads-export.ts'
import { runBrowserStarts } from './run-browser-starts.ts'
import { inline } from './report-export-markdown.ts'

/** Title block, executive summary, Fix first, approved scope, and threat-model prioritization. */
export function buildReportHeaderLines(
  ctx: ReportExportContext,
  view: ReportFindingsView,
): string[] {
  const { run, report, policy, body, createdAt, approved } = ctx
  const { coverage, confirmed, staticVerified, chainConfirmed, priority, plan } = view
  const { confirmedFindings, staticVerifiedFindings, severityCounts, staticSeverityCounts } = view
  const lost = unfinishedNote(run)
  const browser = runBrowserStarts(ctx.storage, run.id)
  const lines = [
    `# Kovo v3 ${report.partial ? 'partial' : 'complete'} report`,
    '',
    `**${confirmed} runtime/baseline confirmed ${confirmed === 1 ? 'finding' : 'findings'}**` +
      `${chainConfirmed ? ` (${chainConfirmed} multi-step ${chainConfirmed === 1 ? 'chain' : 'chains'})` : ''}` +
      `${staticVerified ? ` · **${staticVerified} static-verified ${staticVerified === 1 ? 'finding' : 'findings'}**` : ''}`,
    '',
    ...(coverage ? [inline(coverage, policy), ''] : []),
    ...(browser.kind === 'failed' ? [browser.note, ''] : []),
    ...(lost === null ? [] : [lost, '']),
    `- **Run** ${run.id}`,
    `- **Report version** ${report.version}`,
    `- **Saved** ${new Date(createdAt).toISOString()}`,
    `- **Goal** ${inline(body.goal, policy)}`,
    `- **Capability tier** ${inline(capabilityTierLabel(body.capabilityTier), policy)}`,
    `- **Scope revision** ${body.scopeRevision} · **Goal revision** ${body.goalRevision}`,
    `- **Evidence source** ${inline(reportEvidenceSource(body.selectedChecks), policy)}`,
    ...(plan ? ['- ' + inline(plan, policy)] : []),
    ...(body.metrics
      ? [
          `- **Execution metrics** ${body.metrics.turnsUsed} turns · ${body.metrics.requestsUsed} brokered requests · ${body.metrics.factsRecorded} facts` +
            ` · ${body.metrics.chainStepsCompleted} chain steps completed (${body.metrics.chainStepsUntested} untested) · $${body.metrics.spentUsd.toFixed(2)} USD`,
          ...(body.metrics.judgingUsd === undefined
            ? []
            : [
                `- **Cost** $${(body.metrics.spentUsd - body.metrics.judgingUsd).toFixed(2)} for the main part of the scan · ` +
                  `$${body.metrics.judgingUsd.toFixed(2)} for judging what it found`,
              ]),
        ]
      : []),
    '',
    '## Executive summary',
    '',
    ...(confirmedFindings.length || staticVerifiedFindings.length
      ? [
          ...(confirmedFindings.length
            ? [
                `${confirmedFindings.length} evidence-backed ${confirmedFindings.length === 1 ? 'finding was' : 'findings were'} confirmed within the approved scope via Zero-LLM deterministic verification. ` +
                  `${severityCounts.length ? 'The confirmed severity distribution is listed below.' : ''}`,
                '',
                ...severityCounts,
                '',
              ]
            : []),
          ...(staticVerifiedFindings.length
            ? [
                `${staticVerifiedFindings.length} additional white-box ${staticVerifiedFindings.length === 1 ? 'finding was' : 'findings were'} verified statically via deterministic offline AST/SAST re-execution (\`static_verified\` tier — distinct from runtime confirmation).`,
                '',
                ...staticSeverityCounts,
                '',
              ]
            : []),
        ]
      : [
          'No evidence-backed security gap was confirmed in the completed checks. This does not mean the approved assets are free of vulnerabilities.',
          '',
        ]),
    ...(priority
      ? [
          '## Fix first',
          '',
          ...(priority.finding
            ? [
                `**${inline(priority.label, policy)}** · ${inline(priority.finding.origin, policy)}`,
                '',
                inline(priority.finding.remediation, policy),
              ]
            : [inline(priority.label, policy), '', '[Findings](#findings)']),
        ]
      : []),
    '',
    '## Approved scope',
    '',
    ...(approved.size
      ? [...approved].map(origin => '- ' + inline(origin, policy))
      : ['No approved hosts.']),
    '',
  ]

  if (body.threatModel?.length) {
    lines.push(
      '## Threat model prioritization',
      '',
      '| Host | Risk tier | Surface tags | Rationale |',
      '| :--- | :--- | :--- | :--- |',
    )
    for (const entry of body.threatModel.filter(e => approved.has(e.origin))) {
      lines.push(
        `| ${inline(entry.origin, policy)} | **${inline(entry.riskTier, policy)}** | ${inline(entry.surfaceTags.join(', ') || 'general', policy)} | ${inline(entry.rationale, policy)} |`,
      )
    }
    lines.push('')
  }
  return lines
}

/** Findings, header-posture tables, static-verified advisories, reviewed leads, and suppressed triage items. */
export function appendReportFindingSections(
  lines: string[],
  ctx: ReportExportContext,
  view: ReportFindingsView,
  evidence: ReportEvidenceRegistry,
) {
  const { policy } = ctx
  const { evidenceLinks } = evidence
  const { findings, confirmedProminent, confirmedHeaderPosture, staticAdvisoryProminent } = view
  const { unverifiedProminent, otherHeaderPosture, suppressedItems } = view
  lines.push('## Findings', '')
  if (!findings.length) {
    lines.push('No findings recorded.', '')
  } else if (!confirmedProminent.length && !confirmedHeaderPosture.length) {
    if (staticAdvisoryProminent.length) {
      lines.push(
        'No runtime-confirmed findings were recorded. Static-verified advisories are listed separately below.',
        '',
      )
    } else if (!otherHeaderPosture.length) {
      lines.push('No runtime-confirmed findings were recorded.', '')
    } else {
      lines.push(
        'No Medium, High, Critical, or non-header findings were recorded. Baseline HTTP security header posture is summarized below.',
        '',
      )
    }
  } else if (!confirmedProminent.length && confirmedHeaderPosture.length) {
    lines.push(
      'No Medium, High, Critical, or non-header findings were recorded. Baseline HTTP security header posture is summarized below.',
      '',
    )
  }
  for (const finding of confirmedProminent) {
    appendFindingMarkdown(lines, finding, ctx, evidence)
  }

  const renderHeaderPostureTable = (items: Finding[]) => {
    lines.push(
      '### HTTP Security Header Posture (Baseline Hygiene)',
      '',
      'Repetitive per-origin missing-header baseline checks (CSP, frame protection, `X-Content-Type-Options`, `Referrer-Policy`, and `Server` disclosure) are consolidated below:',
      '',
      '| Host | Severity | Status | Summary | Evidence |',
      '| :--- | :--- | :--- | :--- | :--- |',
    )
    for (const posture of items) {
      const links = evidenceLinks(posture.origin, posture.evidenceIds, posture.exchangeIds ?? [])
      lines.push(
        `| ${inline(posture.origin, policy)} | ${inline(posture.severity, policy)} | ${inline(posture.status, policy)} | ${inline(posture.reason, policy)} | ${links || '—'} |`,
      )
    }
    lines.push('')
  }

  if (confirmedHeaderPosture.length) {
    renderHeaderPostureTable(confirmedHeaderPosture)
  }

  if (staticAdvisoryProminent.length) {
    lines.push(
      '## Static-Verified Advisories',
      '',
      'The following items were verified deterministically via offline static AST/SAST analysis (`static_verified` tier) and are strictly separated from runtime-confirmed findings.',
      '',
    )
    for (const finding of staticAdvisoryProminent) {
      appendFindingMarkdown(lines, finding, ctx, evidence)
    }
  }

  const reviewed = loadRunReviewedLeads(ctx.storage, ctx.run.id, o => ctx.approved.has(o))
  lines.push(...buildReviewedLeadsAppendix(reviewed, policy))

  if (unverifiedProminent.length || otherHeaderPosture.length) {
    lines.push(
      '## Other Observations (Not Confirmed Findings)',
      '',
      'Dismissed observations and non-confirmed header posture retained for audit completeness (not confirmed findings).',
      '',
    )
    for (const finding of unverifiedProminent) {
      appendFindingMarkdown(lines, finding, ctx, evidence)
    }
    if (otherHeaderPosture.length) {
      renderHeaderPostureTable(otherHeaderPosture)
    }
  }

  if (suppressedItems.length) {
    lines.push(
      '## Suppressed Findings (Operator Triage)',
      '',
      'Findings marked `false_positive` or `accepted_risk` by operator triage are excluded from confirmed counts, Fix first, and remediation priority:',
      '',
    )
    for (const item of suppressedItems) {
      const f = item.finding
      const note = f.operatorTriage?.notes?.trim()
      lines.push(
        `- **${inline(f.title, policy)}** (${inline(f.origin, policy)}) · **Triage** \`${item.suppressedBy}\` · **Effective severity** ${inline(item.effectiveSeverity, policy)}${note ? ` — ${inline(note, policy)}` : ''}`,
      )
    }
    lines.push('')
  }
}
