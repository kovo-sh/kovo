import type { Finding, SecurityPolicyDisclaimer } from '../../../domain.ts'
import {
  findingVerificationTier,
  owaspCategoryTitles,
  retestVerdictLabels,
  verificationTierLabels,
} from '../../../report-summary.ts'
import type { ReportExportContext } from './report-export-context.ts'
import type { ReportEvidenceRegistry } from './report-export-evidence.ts'
import type { RedactionPolicy } from '../../redact.ts'
import { codeSpan, inline } from './report-export-markdown.ts'

type ReplaySpecRow = NonNullable<ReturnType<ReportExportContext['runSpecs']['get']>>

/** What the finding is called: its class, else the name of its category. */
const classNameOf = ({ id, category = '' }: Finding, ctx: ReportExportContext): string =>
  ctx.reproductions.get(id)?.className ??
  owaspCategoryTitles[category as keyof typeof owaspCategoryTitles] ??
  category

/** What the repository's committed policy says about the boundary, stated beside the finding without changing it. */
function policyDisclaimerLines(
  stated: SecurityPolicyDisclaimer | null | undefined,
  policy: RedactionPolicy,
): string[] {
  if (!stated) return []
  const at = codeSpan(`${stated.path}:${stated.startLine}-${stated.endLine}`, policy)
  return [
    `- **Repository policy statement** ${at} at commit ${codeSpan(stated.commitSha, policy)}: "${inline(stated.disclaimedBoundaryQuote, policy)}"`,
    `  - **Cited lines** ${inline(stated.verbatimExcerpt, policy)}`,
    `  - **Why it may apply** ${inline(stated.rationale, policy)}`,
    '  - This statement is for your review only. It does not change the result above.',
  ]
}

/** Append one finding's Markdown block (summary bullets, then the fact + replay chain timeline). */
export function appendFindingMarkdown(
  lines: string[],
  finding: Finding,
  ctx: ReportExportContext,
  evidence: ReportEvidenceRegistry,
) {
  const { policy, runSpecs, retestsByFinding } = ctx
  const { evidenceLinks } = evidence
  const links = evidenceLinks(finding.origin, finding.evidenceIds, finding.exchangeIds ?? [])
  const specRow = finding.replaySpecId ? runSpecs.get(finding.replaySpecId) : undefined
  const latestRetest = retestsByFinding.get(finding.id)?.[0]
  const tier = findingVerificationTier(finding)
  lines.push(
    `### ${inline(finding.title, policy)}`,
    '',
    `- **Host** ${inline(finding.origin, policy)}`,
    `- **Severity** ${inline(finding.severity, policy)} · **Status** ${inline(finding.status, policy)}${tier ? ` · **Verification tier** ${inline(verificationTierLabels[tier], policy)}` : ''}${finding.findingKind === 'multi_step_chain' ? ' · **Type** Multi-step chain' : ''}`,
    ...(finding.category
      ? [
          `- **Class** ${inline(classNameOf(finding, ctx), policy)}${finding.cwe ? ` · ${inline(finding.cwe, policy)}` : ''}`,
        ]
      : []),
    ...(finding.confidence
      ? [
          `- **Confidence** ${inline(finding.confidence, policy)}${finding.confidenceRationale ? ` — ${inline(finding.confidenceRationale, policy)}` : ''}`,
        ]
      : []),
    ...(finding.check
      ? [
          `- **Observed** ${inline(finding.check.observed ?? 'Unavailable', policy)}`,
          `- **Expected** ${inline(finding.check.expected, policy)}`,
        ]
      : []),
    `- **Result** ${inline(finding.reason, policy)}`,
    ...(finding.impact ? [`- **Impact** ${inline(finding.impact, policy)}`] : []),
    ...(finding.counterevidence
      ? [`- **Counterevidence** ${inline(finding.counterevidence, policy)}`]
      : []),
    ...(finding.severityChangeConditions
      ? [`- **Severity change conditions** ${inline(finding.severityChangeConditions, policy)}`]
      : []),
    ...(finding.runtimeProofGap
      ? [`- **Runtime proof gap** ${inline(finding.runtimeProofGap, policy)}`]
      : []),
    ...(finding.codeLocations?.length
      ? [
          `- **Code locations** ${finding.codeLocations.map(loc => `\`${loc.repo}/${loc.file}:${loc.startLine}${loc.endLine > loc.startLine ? `-${loc.endLine}` : ''}\``).join(', ')}`,
        ]
      : []),
    ...policyDisclaimerLines(finding.securityPolicyDisclaimer, policy),
    ...(finding.verification ? [`- **Verification** ${inline(finding.verification, policy)}`] : []),
    ...(specRow
      ? [`- **Replay spec** \`${specRow.spec.kind}\` · SHA-256 \`${specRow.specSha256}\``]
      : []),
    ...(latestRetest
      ? [
          `- **Latest Verify Fix retest** ${inline(retestVerdictLabels[latestRetest.verdict], policy)} ` +
            `(${new Date(latestRetest.createdAt).toISOString()}) — ${inline(latestRetest.summary, policy)}`,
        ]
      : []),
    `- **${finding.status === 'confirmed' || finding.status === 'static_verified' ? 'Remediation' : 'Follow-up'}** ${inline(finding.remediation, policy)}`,
    ...(finding.recheck ? [`- **Check the fix** ${inline(finding.recheck, policy)}`] : []),
    ...(links ? ['- **Evidence** ' + links] : []),
    '',
  )

  if (finding.chainFactIds?.length || specRow) {
    appendChainTimeline(lines, finding, specRow, ctx)
  }
}

function appendChainTimeline(
  lines: string[],
  finding: Finding,
  specRow: ReplaySpecRow | undefined,
  ctx: ReportExportContext,
) {
  const { policy, runFacts, approved } = ctx
  lines.push('#### Chain timeline', '')
  let stepNum = 1
  for (const fId of finding.chainFactIds ?? []) {
    const fact = runFacts.get(fId)
    if (!fact || fact.tainted || !approved.has(fact.origin)) continue
    lines.push(
      `${stepNum++}. **[Fact · ${inline(fact.kind, policy)}]** ${inline(fact.origin, policy)} — ${inline(fact.summary, policy)}`,
    )
  }
  if (specRow) {
    // A proof's spec names one request twice; the steps read from the evidence are the whole way.
    const found = ctx.reproductions.get(finding.id)?.reproduction
    if (specRow.spec.kind === 'http_chain' && found?.kind === 'steps') {
      for (const { text, look } of found.steps)
        lines.push(`${stepNum++}. ${inline(`${text} ${look}`, policy)}`)
    } else if (specRow.spec.kind === 'http_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ${inline(step.role, policy)}]** \`${step.request.method}\` ${inline(step.request.origin + step.request.pathAndQuery, policy)} — ${inline(step.description, policy)}`,
        )
      }
    } else if (specRow.spec.kind === 'browser_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ${inline(step.role, policy)} · ${inline(step.action, policy)}]** ${inline(step.origin + (step.pathAndQuery ?? ' (reusePage)'), policy)} — ${inline(step.description, policy)}`,
        )
      }
    } else if (specRow.spec.kind === 'race_burst') {
      if (specRow.spec.controlStep) {
        lines.push(
          `${stepNum++}. **[Replay · control]** \`${specRow.spec.controlStep.request.method}\` ${inline(specRow.spec.controlStep.request.origin + specRow.spec.controlStep.request.pathAndQuery, policy)} — ${inline(specRow.spec.controlStep.description, policy)}`,
        )
      }
      const [firstReq] = specRow.spec.burst
      if (firstReq)
        lines.push(
          `${stepNum++}. **[Replay · race_burst (${specRow.spec.burst.length}x concurrent)]** ` +
            `\`${firstReq.method}\` ${inline(firstReq.origin + firstReq.pathAndQuery, policy)}`,
        )
      if (specRow.spec.postCheckStep) {
        lines.push(
          `${stepNum++}. **[Replay · post-check]** \`${specRow.spec.postCheckStep.request.method}\` ${inline(specRow.spec.postCheckStep.request.origin + specRow.spec.postCheckStep.request.pathAndQuery, policy)} — ${inline(specRow.spec.postCheckStep.description, policy)}`,
        )
      }
    } else if (specRow.spec.kind === 'rce_proof') {
      lines.push(
        `${stepNum++}. **[Replay · control]** \`${specRow.spec.controlStep.request.method}\` ${inline(specRow.spec.controlStep.request.origin + specRow.spec.controlStep.request.pathAndQuery, policy)} — ${inline(specRow.spec.controlStep.description, policy)}`,
      )
      lines.push(
        `${stepNum++}. **[Replay · ${inline(specRow.spec.proofMode, policy)} probe]** \`${specRow.spec.probeStep.request.method}\` ${inline(specRow.spec.probeStep.request.origin + specRow.spec.probeStep.request.pathAndQuery, policy)} — ${inline(specRow.spec.probeStep.description, policy)}`,
      )
    } else if (specRow.spec.kind === 'sql_boolean_diff') {
      lines.push(
        `${stepNum++}. **[Replay · sql_boolean_diff]** \`${specRow.spec.method}\` ${inline(specRow.spec.targetOrigin + specRow.spec.pathAndQuery, policy)} (3 randomized boolean pairs)`,
      )
    } else if (specRow.spec.kind === 'ws_chain') {
      for (const step of specRow.spec.steps) {
        lines.push(
          `${stepNum++}. **[Replay · ws_chain · ${inline(step.role, policy)}]** ${inline(step.origin + step.pathAndQuery, policy)} — ${inline(step.description, policy)}`,
        )
      }
    } else if (specRow.spec.kind === 'upload_probe') {
      lines.push(
        `${stepNum++}. **[Replay · upload_probe]** \`${specRow.spec.uploadStep.method}\` ${inline(specRow.spec.uploadStep.origin + specRow.spec.uploadStep.pathAndQuery, policy)} (${inline(specRow.spec.uploadStep.filename, policy)})` +
          ` → fetch ${inline(specRow.spec.fetchStep.request.origin + specRow.spec.fetchStep.request.pathAndQuery, policy)}`,
      )
    } else if (specRow.spec.kind === 'static_ast_proof') {
      lines.push(
        `${stepNum++}. **[Static AST · ${inline(specRow.spec.engine, policy)}]** \`${specRow.spec.repo}/${specRow.spec.file}:${specRow.spec.startLine}-${specRow.spec.endLine}\` — ${inline(specRow.spec.runtimeProofGap, policy)}`,
      )
    } else {
      const target =
        'targetOrigin' in specRow.spec && typeof specRow.spec.targetOrigin === 'string'
          ? specRow.spec.targetOrigin
          : specRow.spec.origin
      lines.push(
        `${stepNum++}. **[Replay · ${inline(specRow.spec.kind, policy)}]** ${inline(target, policy)}`,
      )
    }
  }
  lines.push('')
}
