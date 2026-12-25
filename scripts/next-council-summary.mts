/**
 * Human-readable summary renderer for `scripts/next-council-gate.mjs` (non-`--json` CLI output). Pure: it formats an
 * already-evaluated gate result and performs no I/O.
 */

interface SummaryCandidate {
  readonly rank: number
  readonly impactScore: number
  readonly topic: string
  readonly title: string
  readonly trigger: string
  readonly leaseStatus: string
  readonly evidence: readonly string[]
}

export interface NextCouncilSummaryInput {
  readonly action: string
  readonly reason: string
  readonly staleReasons?: readonly string[]
  readonly refreshPlan?: readonly { readonly app: string; readonly node?: string | null }[]
  readonly signals?: { readonly staleLaunchedCouncils?: readonly string[] }
  readonly recommendedCluster?: string
  readonly researchRoom?: string
  readonly trajectoryAudit?: { readonly reasons: readonly string[] }
  readonly instruction?: string
  readonly fnHunt?: {
    readonly slug?: string
    readonly shards?: readonly { readonly path: string }[]
  }
  readonly candidates?: readonly SummaryCandidate[]
}

export function renderSummary(r: NextCouncilSummaryInput): string {
  const lines = [`next-council-gate: ${r.action} (${r.reason})`]
  if (r.action === 'REFRESH_DATA_FIRST') {
    lines.push(`  stale: ${r.staleReasons!.join(', ')}`)
    lines.push(
      `  refresh: ${r.refreshPlan!.map(p => `${p.app}@${p.node ?? 'any_node'}`).join(' ')}`,
    )
  }
  const staleLaunched = r.signals?.staleLaunchedCouncils ?? []
  if (staleLaunched.length)
    lines.push(`  stale launched (not in priorities.md): ${staleLaunched.join(' ')}`)
  if (r.action === 'AUTO_BL_AUDIT')
    lines.push(`  bl-audit: src/server/${r.recommendedCluster} -> ${r.researchRoom}`)
  if (r.action === 'AUTO_FN_HUNT')
    lines.push(`  fn-hunt: ${r.fnHunt!.slug} -> ${r.fnHunt!.shards!.map(s => s.path).join(' ')}`)
  if (r.action === 'RECOMMEND_TRAJECTORY_AUDIT')
    lines.push(`  trajectory-audit: ${r.trajectoryAudit!.reasons.join(', ')} -> ${r.instruction}`)
  for (const c of r.candidates ?? []) {
    lines.push(
      `  #${c.rank} [${c.impactScore}] ${c.topic} — ${c.title} (${c.trigger}, ${c.leaseStatus})`,
    )
    for (const e of c.evidence.slice(0, 3)) lines.push(`      · ${e}`)
  }
  return lines.join('\n')
}
