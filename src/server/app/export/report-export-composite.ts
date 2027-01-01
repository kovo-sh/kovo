import type {
  PortableCompositeEdgeBinding,
  PortableCompositeReceiptRecord,
  UndecodableCompositeProof,
  UnreadableRetestArtifact,
} from '../../receipt-export.ts'
import { type RedactionPolicy, redactExportText } from '../../redact.ts'
import { codeSpan, inline } from './report-export-markdown.ts'

function formatEdgeBindingDetail(
  edge: PortableCompositeEdgeBinding,
  policy: RedactionPolicy,
): string {
  const d = edge.bindingDetail
  if (edge.kind === 'value_binding') {
    const parts: string[] = []
    if (d.capabilityHandle) parts.push(`capability ${codeSpan(d.capabilityHandle, policy)}`)
    if (d.valueDigest) {
      // kovo-cap: render:digest-preview-in-markdown-badge
      parts.push(`digest ${codeSpan(d.valueDigest.slice(0, 16) + '...', policy)}`)
    }
    return parts.join(', ') || 'host-signed value handoff'
  }
  if (edge.kind === 'derived_crypto_binding') {
    const parts: string[] = []
    if (d.sourceCapabilityId) parts.push(`source ${codeSpan(d.sourceCapabilityId, policy)}`)
    if (d.derivedCapabilityId) parts.push(`derived ${codeSpan(d.derivedCapabilityId, policy)}`)
    if (d.alg) parts.push(`alg ${codeSpan(d.alg, policy)}`)
    return parts.join(', ') || 'host-attested crypto derivation'
  }
  if (edge.kind === 'state_transition_binding') {
    const parts: string[] = []
    if (d.entityId) parts.push(`entity ${codeSpan(d.entityId, policy)}`)
    if (d.mutationKind) parts.push(`mutation ${codeSpan(d.mutationKind, policy)}`)
    if (d.ablationExchangeIds?.length)
      parts.push(`${d.ablationExchangeIds.length} ablation control(s)`)
    return parts.join(', ') || 'clean-session ablation state transition'
  }
  const parts: string[] = []
  if (d.channel) parts.push(`channel ${codeSpan(d.channel, policy)}`)
  if (d.correlationId) parts.push(`correlation ${codeSpan(d.correlationId, policy)}`)
  return parts.join(', ') || 'async pivot correlation'
}

/**
 * Render already-normalized multi-hop composite chains (`Hop 1 -> ... -> Terminal Impact`) as Markdown.
 * The facade normalizes every input into a `PortableCompositeReceiptRecord` first.
 */
export function renderCompositeChainMarkdown(
  records: readonly PortableCompositeReceiptRecord[],
  policy: RedactionPolicy,
): string {
  const lines: string[] = ['## Multi-Hop Causal Chains', '']
  for (const record of records) {
    const heading = record.title
      ? `${inline(record.title, policy)} (${codeSpan(record.chainId, policy)})`
      : `Chain ${codeSpan(record.chainId, policy)} — ${codeSpan(record.terminalVulnClass, policy)}`

    const modeBadge =
      record.replayMode === 'fresh_clean_replay'
        ? record.confirmed
          ? '`[Mode-A Verified]` (fresh_clean_replay)'
          : '`[Mode-A Unverified]` (fresh_clean_replay)'
        : record.confirmed
          ? '`[Mode-B Verified]` (one_shot_transcript)'
          : '`[Mode-B Unverified]` (one_shot_transcript)'

    const hopSequence = record.hops
      .map(hop => `Hop ${hop.order} (${codeSpan(hop.hopId, policy)})`)
      .join(' -> ')

    lines.push(
      `### ${heading}`,
      '',
      `- **Terminal class** ${codeSpan(record.terminalVulnClass, policy)}${record.severity ? ` · **Severity** ${inline(record.severity, policy)}` : ''}${record.cwe ? ` · **CWE** ${codeSpan(record.cwe, policy)}` : ''} · **Hops** ${record.hopCount}`,
      `- **Verification** ${modeBadge}${record.verificationReason ? ` — ${inline(record.verificationReason, policy)}` : ''}`,
    )
    if (record.patchBrokeHopId) {
      const verdictText = record.patchRetestVerdict ? ` (${record.patchRetestVerdict})` : ''
      lines.push(
        `- **Patch retest** Chain broken at ${codeSpan(record.patchBrokeHopId, policy)} (\`patchBrokeHopId\`: ${codeSpan(record.patchBrokeHopId, policy)})${verdictText}`,
      )
    } else if (record.patchRetestVerdict) {
      const compText = record.compositeVerdict
        ? ` (${codeSpan(record.compositeVerdict, policy)})`
        : ''
      lines.push(`- **Patch retest** ${inline(record.patchRetestVerdict, policy)}${compText}`)
    }
    lines.push(
      `- **DAG path** ${hopSequence} -> **Terminal Impact** (${codeSpan(record.terminalImpact.terminalHopId, policy)})`,
      '',
      '| Hop | Hop ID | Surface | Actor | Target | Causal Binding | Delta |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |',
    )

    const incomingByHop = new Map<string, PortableCompositeEdgeBinding[]>()
    for (const edge of record.causalEdges) {
      const arr = incomingByHop.get(edge.toHopId) ?? []
      arr.push(edge)
      incomingByHop.set(edge.toHopId, arr)
    }

    for (const hop of record.hops) {
      const incoming = incomingByHop.get(hop.hopId) ?? []
      const bindingCell =
        incoming.length > 0
          ? incoming
              .map(e => `${codeSpan(e.fromHopId, policy)} --[${codeSpan(e.kind, policy)}]-->`)
              .join('; ')
          : 'Root'
      const targetStr = `${hop.method ? `${hop.method} ` : ''}${hop.origin}${hop.pathAndQuery ?? ''}`
      const actorCell = hop.actor ? codeSpan(hop.actor, policy) : '_derived-capability_'
      const hopTag = [
        `Hop ${hop.order}`,
        ...(hop.hopId === record.terminalImpact.terminalHopId ? ['**(Terminal)**'] : []),
        ...(record.patchBrokeHopId === hop.hopId ? ['**(Patch broke here)**'] : []),
      ].join(' ')
      lines.push(
        `| ${hopTag} | ${codeSpan(hop.hopId, policy)} | ${codeSpan(hop.surface, policy)} | ${actorCell} | ${codeSpan(targetStr, policy)} | ${bindingCell} | ${inline(hop.claimedDelta, policy)} |`,
      )
    }

    lines.push(
      '',
      `- **Terminal Impact** (${codeSpan(record.terminalImpact.terminalHopId, policy)}): ${inline(record.terminalImpact.claimedImpact, policy)}`,
    )
    if (record.causalEdges.length > 0) {
      lines.push('', '#### Causal Edge Bindings', '')
      for (const edge of record.causalEdges) {
        const verifiedTag =
          edge.verified === true ? ' · verified' : edge.verified === false ? ' · unverified' : ''
        lines.push(
          `- ${codeSpan(edge.fromHopId, policy)} -> ${codeSpan(edge.toHopId, policy)} (${codeSpan(edge.kind, policy)}${verifiedTag}) — ${formatEdgeBindingDetail(edge, policy)}`,
        )
      }
    }
    lines.push('')
  }

  const raw = lines.join('\n')
  return redactExportText(raw, policy)
}

/** Name every confirmed finding whose stored composite proof failed to decode, so its missing chain is never silent. */
export function renderUndecodableCompositesMarkdown(
  items: readonly UndecodableCompositeProof[],
  policy: RedactionPolicy,
): string {
  return [
    '## Undecodable Composite Receipts',
    '',
    'These stored multi-hop proofs failed schema decoding, so their causal chains are missing from this report.',
    '',
    ...items.flatMap(item => [
      `- Finding ${codeSpan(item.findingId, policy)} · replay spec ${codeSpan(item.replaySpecId, policy)}`,
      ...item.issues.map(issue => `  - ${inline(issue, policy)}`),
    ]),
    '',
  ].join('\n')
}

/** Name every retest artifact of a confirmed finding that could not be read, so its missing verdict is never silent. */
export function renderUnreadableRetestArtifactsMarkdown(
  items: readonly UnreadableRetestArtifact[],
  policy: RedactionPolicy,
): string {
  return [
    '## Unreadable Retest Artifacts',
    '',
    'These files could not be read, so a multi-step retest verdict or broken step they hold is missing from this report.',
    '',
    ...items.map(
      item =>
        `- Finding ${codeSpan(item.findingId, policy)} · retest ${codeSpan(item.retestId, policy)} · artifact ${codeSpan(item.artifactId, policy)} (${item.code})`,
    ),
    '',
  ].join('\n')
}
