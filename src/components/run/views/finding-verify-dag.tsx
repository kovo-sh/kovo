/**
 * Finding verification gates (Verify Fix / Generate patch) and the composite multi-hop proof DAG summary + card,
 * shared by FindingInspector, ReportView and the lazily loaded proof viewers.
 */
import type { ReactNode } from 'react'
import { Tag } from '../display.tsx'
import { StatusGlyph } from '../glyphs.tsx'
import { Icon } from '../icons.tsx'
import { normFStatus } from '../meta.ts'
import type { FindingRow } from '../model.ts'
import { cn } from '../tw.ts'
import { AccessSequenceCard } from './finding-proof-cards.tsx'

/** Unified Verify Fix gate across FindingInspector and ReportView: server requires runtime-confirmed finding + `replaySpecId`. */
export function canVerifyFix(f: Pick<FindingRow, 'status' | 'replaySpecId'>): boolean {
  return (
    f.status !== 'static_verified' &&
    normFStatus(f.status) === 'confirmed' &&
    Boolean(f.replaySpecId)
  )
}

/** Unified Generate Verified Patch gate across FindingInspector and ReportView. */
export function canGeneratePatch(f: Pick<FindingRow, 'status' | 'codeLocations'>): boolean {
  return (
    (f.status === 'confirmed' || f.status === 'static_verified') &&
    (f.codeLocations?.length ?? 0) > 0
  )
}

/** SHA-256 of the 0-LLM Verify Fix predicate compiled at confirmation (persisted inside `proof_receipt` JSON), if any. */
export function compiledPredicateShaOf(proofReceipt: unknown): string | null {
  const compiled =
    proofReceipt && typeof proofReceipt === 'object'
      ? (proofReceipt as { compiledPredicate?: { predicateSha256?: unknown } | null })
          .compiledPredicate
      : null
  return typeof compiled?.predicateSha256 === 'string' && compiled.predicateSha256
    ? compiled.predicateSha256
    : null
}
export const TIER_L: Record<string, string> = {
  runtime_confirmed: 'Runtime confirmed',
  static_verified: 'Static advisory',
  baseline_confirmed: 'Baseline confirmed',
}
export const RETEST_L: Record<string, string> = {
  reproduced: 'Still reproducible',
  fixed: 'Verified fixed',
  inconclusive: 'Inconclusive',
}
export const RETEST_ST: Record<string, string> = {
  reproduced: 'failed',
  fixed: 'fixed',
  inconclusive: 'inconclusive',
}
export const RETEST_TONE: Record<string, string> = { reproduced: 'text-danger', fixed: 'text-ok' }

const PATCH_BROKE_HOP_FALLBACK_RE = /\bpatchBrokeHopId\s*[:=]\s*["']?([A-Za-z0-9._:-]{1,128})["']?/i
export const EXCHANGES_PAGE_SIZE = 12
export const EVIDENCE_PAGE_SIZE = 8

export interface CompositeDagHopSummary {
  order: number
  hopId: string
  surface: string
  origin: string
  method: string | null
  pathAndQuery: string | null
  actor: string | null
  claimedDelta: string
  producedCapabilities: string[]
  consumedCapabilities: string[]
  isTerminal: boolean
  patchBrokeHere: boolean
  /** Broker exchanges recorded for this hop (used to show the hop's final HTTP status). */
  exchangeIds: string[]
}

export interface CompositeDagEdgeSummary {
  fromHopId: string
  toHopId: string
  kind: string
  capabilityHandles: string[]
  detail: string
  verified: boolean | null
}

export interface CompositeDagSummary {
  chainId: string
  terminalVulnClass: string
  replayMode: 'fresh_clean_replay' | 'one_shot_transcript'
  confirmed: boolean | null
  terminalOracleFamily: string | null
  verificationReason: string | null
  failedStage: string | null
  terminalHopId: string
  claimedImpact: string
  patchBrokeHopId: string | null
  patchRetestVerdict: string | null
  hops: CompositeDagHopSummary[]
  edges: CompositeDagEdgeSummary[]
}

/** Operator copy for composite causal-edge kinds (card bindings + `CompositeDagRail` labels). */
export const EDGE_KIND_LABEL: Record<string, string> = {
  value_binding: 'value binding',
  derived_crypto_binding: 'derived crypto',
  state_transition_binding: 'state transition',
  async_pivot_binding: 'async pivot',
}

function asStringList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    : []
}

function orderDagHops<T extends { hopId: string }>(
  hops: readonly T[],
  edges: ReadonlyArray<{ fromHopId: string; toHopId: string }>,
): T[] {
  if (hops.length <= 1 || edges.length === 0) return [...hops]
  const byId = new Map(hops.map((h, idx) => [h.hopId, { hop: h, idx }]))
  const inDeg = new Map(hops.map(h => [h.hopId, 0]))
  const adj = new Map<string, string[]>(hops.map(h => [h.hopId, []]))
  for (const edge of edges) {
    if (!byId.has(edge.fromHopId) || !byId.has(edge.toHopId) || edge.fromHopId === edge.toHopId)
      continue
    adj.get(edge.fromHopId)!.push(edge.toHopId)
    inDeg.set(edge.toHopId, (inDeg.get(edge.toHopId) ?? 0) + 1)
  }
  const ready = hops.filter(h => (inDeg.get(h.hopId) ?? 0) === 0).map(h => h.hopId)
  const ordered: T[] = []
  const visited = new Set<string>()
  while (ready.length > 0) {
    ready.sort((a, b) => (byId.get(a)?.idx ?? 0) - (byId.get(b)?.idx ?? 0))
    const current = ready.shift()!
    if (visited.has(current)) continue
    visited.add(current)
    const entry = byId.get(current)
    if (entry) ordered.push(entry.hop)
    for (const next of adj.get(current) ?? []) {
      const nextDeg = (inDeg.get(next) ?? 0) - 1
      inDeg.set(next, nextDeg)
      if (nextDeg === 0) ready.push(next)
    }
  }
  for (const hop of hops) {
    if (!visited.has(hop.hopId)) ordered.push(hop)
  }
  return ordered
}

/** Browser-safe extractor for multi-hop `CompositeProofReceipt` DAG metadata attached to a replay spec row. */
export function extractCompositeProofSummary(
  replaySpec:
    | {
        proofReceipt?: unknown
        proofVerdict?: string | null
        lastVerificationDiff?: unknown
      }
    | null
    | undefined,
  retests: ReadonlyArray<{
    verdict?: string | null
    summary?: string | null
    patchBrokeHopId?: string | null
  }> = [],
): CompositeDagSummary | null {
  const rawProof = replaySpec?.proofReceipt
  if (!rawProof || typeof rawProof !== 'object') return null
  const envelope = rawProof as Record<string, unknown>
  const candidate =
    envelope.compositeReceipt && typeof envelope.compositeReceipt === 'object'
      ? (envelope.compositeReceipt as Record<string, unknown>)
      : Array.isArray(envelope.hops) && typeof envelope.chainId === 'string'
        ? envelope
        : null
  if (
    !candidate ||
    typeof candidate.chainId !== 'string' ||
    !Array.isArray(candidate.hops) ||
    candidate.hops.length === 0
  ) {
    return null
  }

  const verification =
    envelope.compositeVerification && typeof envelope.compositeVerification === 'object'
      ? (envelope.compositeVerification as Record<string, unknown>)
      : null
  const hopActors =
    envelope.hopActors && typeof envelope.hopActors === 'object'
      ? (envelope.hopActors as Record<string, unknown>)
      : {}
  const terminalImpact =
    candidate.terminalImpact && typeof candidate.terminalImpact === 'object'
      ? (candidate.terminalImpact as Record<string, unknown>)
      : {}
  const rawEdges = Array.isArray(candidate.causalEdges) ? candidate.causalEdges : []
  const verifiedEdgesRaw = Array.isArray(verification?.verifiedEdges)
    ? verification!.verifiedEdges
    : []
  const edgeVerifiedByKey = new Map<string, boolean>()
  for (const ve of verifiedEdgesRaw) {
    if (!ve || typeof ve !== 'object') continue
    const rec = ve as Record<string, unknown>
    if (
      typeof rec.fromHopId === 'string' &&
      typeof rec.toHopId === 'string' &&
      typeof rec.kind === 'string' &&
      typeof rec.verified === 'boolean'
    ) {
      edgeVerifiedByKey.set(`${rec.fromHopId}->${rec.toHopId}:${rec.kind}`, rec.verified)
    }
  }

  const latestRetest = retests[0]
  let patchBrokeHopId: string | null =
    typeof envelope.patchBrokeHopId === 'string' && envelope.patchBrokeHopId.trim()
      ? envelope.patchBrokeHopId.trim()
      : null
  if (!patchBrokeHopId && latestRetest) {
    if (typeof latestRetest.patchBrokeHopId === 'string' && latestRetest.patchBrokeHopId.trim()) {
      patchBrokeHopId = latestRetest.patchBrokeHopId.trim()
    } else if (typeof latestRetest.summary === 'string') {
      const m = PATCH_BROKE_HOP_FALLBACK_RE.exec(latestRetest.summary)
      if (m?.[1]) patchBrokeHopId = m[1]
    }
  }

  const parsedEdges: CompositeDagEdgeSummary[] = rawEdges
    .filter((e): e is Record<string, unknown> => Boolean(e && typeof e === 'object'))
    .map(edge => {
      const fromHopId = typeof edge.fromHopId === 'string' ? edge.fromHopId : ''
      const toHopId = typeof edge.toHopId === 'string' ? edge.toHopId : ''
      const kind = typeof edge.kind === 'string' ? edge.kind : 'value_binding'
      const capabilityHandles = [
        edge.capabilityHandle,
        edge.sourceCapabilityId,
        edge.derivedCapabilityId,
      ].filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      const detailParts: string[] = []
      if (typeof edge.alg === 'string' && edge.alg) detailParts.push(`alg ${edge.alg}`)
      if (typeof edge.valueDigest === 'string' && edge.valueDigest)
        detailParts.push(`digest ${edge.valueDigest.slice(0, 12)}…`)
      if (typeof edge.entityId === 'string' && edge.entityId)
        detailParts.push(`entity ${edge.entityId}`)
      if (typeof edge.mutationKind === 'string' && edge.mutationKind)
        detailParts.push(edge.mutationKind)
      if (Array.isArray(edge.ablationExchangeIds) && edge.ablationExchangeIds.length > 0) {
        detailParts.push(`${edge.ablationExchangeIds.length} ablation ctrl`)
      }
      if (typeof edge.channel === 'string' && edge.channel) detailParts.push(edge.channel)
      if (typeof edge.correlationId === 'string' && edge.correlationId)
        detailParts.push(`corr ${edge.correlationId}`)
      const verified = edgeVerifiedByKey.get(`${fromHopId}->${toHopId}:${kind}`) ?? null
      return {
        fromHopId,
        toHopId,
        kind,
        capabilityHandles,
        detail: detailParts.join(' · '),
        verified,
      }
    })
    .filter(e => e.fromHopId.length > 0 && e.toHopId.length > 0)

  const rawHops = candidate.hops
    .filter((h): h is Record<string, unknown> =>
      Boolean(
        h && typeof h === 'object' && typeof (h as Record<string, unknown>).hopId === 'string',
      ),
    )
    .map(h => ({
      hopId: String(h.hopId),
      raw: h,
    }))
  if (rawHops.length === 0) return null

  const terminalHopId =
    typeof terminalImpact.terminalHopId === 'string' && terminalImpact.terminalHopId
      ? terminalImpact.terminalHopId
      : rawHops[rawHops.length - 1]!.hopId
  const orderedHops = orderDagHops(rawHops, parsedEdges)

  const hops: CompositeDagHopSummary[] = orderedHops.map(({ hopId, raw }, idx) => {
    const target =
      raw.target && typeof raw.target === 'object' ? (raw.target as Record<string, unknown>) : {}
    const actorRaw = hopActors[hopId]
    return {
      order: idx + 1,
      hopId,
      surface: typeof raw.surface === 'string' && raw.surface ? raw.surface : 'http',
      origin: typeof target.origin === 'string' ? target.origin : '',
      method: typeof target.method === 'string' && target.method ? target.method : null,
      pathAndQuery:
        typeof target.pathAndQuery === 'string' && target.pathAndQuery ? target.pathAndQuery : null,
      actor: typeof actorRaw === 'string' && actorRaw.trim() ? actorRaw.trim() : null,
      claimedDelta: typeof raw.claimedDelta === 'string' ? raw.claimedDelta : '',
      producedCapabilities: asStringList(raw.producedCapabilities),
      consumedCapabilities: asStringList(raw.consumedCapabilities),
      isTerminal: hopId === terminalHopId,
      patchBrokeHere: patchBrokeHopId === hopId,
      exchangeIds: [
        ...asStringList(raw.exchangeIds),
        ...(hopId === terminalHopId && typeof terminalImpact.terminalExchangeId === 'string'
          ? [terminalImpact.terminalExchangeId]
          : []),
      ],
    }
  })

  const replayMode: 'fresh_clean_replay' | 'one_shot_transcript' =
    candidate.replayMode === 'one_shot_transcript' ? 'one_shot_transcript' : 'fresh_clean_replay'
  const diffVerdict =
    replaySpec?.lastVerificationDiff && typeof replaySpec.lastVerificationDiff === 'object'
      ? (replaySpec.lastVerificationDiff as { verdict?: unknown }).verdict
      : undefined
  const confirmed: boolean | null =
    typeof verification?.confirmed === 'boolean'
      ? verification.confirmed
      : replaySpec?.proofVerdict === 'confirmed' || diffVerdict === 'confirmed'
        ? true
        : replaySpec?.proofVerdict === 'dismissed' ||
            replaySpec?.proofVerdict === 'inconclusive' ||
            replaySpec?.proofVerdict === 'needs_review'
          ? false
          : null
  const terminalOracleFamily =
    typeof verification?.terminalOracleFamily === 'string' && verification.terminalOracleFamily
      ? verification.terminalOracleFamily
      : typeof terminalImpact.oracleFamily === 'string' && terminalImpact.oracleFamily
        ? terminalImpact.oracleFamily
        : null

  return {
    chainId: candidate.chainId,
    terminalVulnClass:
      typeof candidate.terminalVulnClass === 'string'
        ? candidate.terminalVulnClass
        : 'composite_chain',
    replayMode,
    confirmed,
    terminalOracleFamily,
    verificationReason:
      typeof verification?.reason === 'string' && verification.reason ? verification.reason : null,
    failedStage:
      typeof verification?.failedStage === 'string' && verification.failedStage
        ? verification.failedStage
        : null,
    terminalHopId,
    claimedImpact:
      typeof terminalImpact.claimedImpact === 'string' && terminalImpact.claimedImpact
        ? terminalImpact.claimedImpact
        : typeof terminalImpact.summary === 'string'
          ? terminalImpact.summary
          : '',
    patchBrokeHopId,
    patchRetestVerdict: typeof latestRetest?.verdict === 'string' ? latestRetest.verdict : null,
    hops,
    edges: parsedEdges,
  }
}

/**
 * Multi-hop CompositeProofReceipt card shared by FindingInspector and ReportView: one surface with the
 * chain header, the hop timeline (`children`, normally the lazily loaded `CompositeDagRail`) and the
 * terminal impact. Without a rail (static / SSR contexts) it lists the causal bindings inline.
 * `variant="plain"` (Finding inspector) renders the same chain as a plain-English attack sequence and
 * leaves chain ids / replay mode / oracle family to the inspector's Technical details.
 */
export function CompositeProofDagCard({
  summary,
  title,
  compact = false,
  variant = 'technical',
  children,
}: {
  summary: CompositeDagSummary
  title?: string
  compact?: boolean
  variant?: 'technical' | 'plain'
  children?: ReactNode
}) {
  if (variant === 'plain') {
    return (
      <AccessSequenceCard
        steps={summary.hops.length}
        confirmed={summary.confirmed}
        claimedImpact={summary.claimedImpact || null}
      >
        {children}
      </AccessSequenceCard>
    )
  }
  const modeLabel =
    summary.replayMode === 'fresh_clean_replay' ? 'Mode-A · fresh replay' : 'Mode-B · transcript'
  const oracleLabel =
    summary.confirmed === true
      ? 'Terminal oracle: Confirmed'
      : summary.confirmed === false
        ? `Terminal oracle: Unverified${summary.failedStage ? ` (${summary.failedStage})` : ''}`
        : 'Terminal oracle: Recorded'
  const bindings = [
    ...new Set(
      summary.edges.flatMap(e => [
        (EDGE_KIND_LABEL[e.kind] ?? e.kind) + (e.verified === true ? ' ✓' : ''),
        ...e.capabilityHandles,
      ]),
    ),
  ]

  return (
    <div
      data-slot="composite-proof-dag"
      className={cn(
        'min-w-0 rounded-[8px] border border-line bg-sunk/60',
        compact ? 'mb-2.5 p-2.5' : 'mb-4 p-3',
      )}
    >
      <div className="mb-2.5 flex min-w-0 flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-fg">
          <Icon name="chain" className="text-fg-muted" />
          {title ? title : 'Multi-hop proof chain'}
        </span>
        <span
          className="min-w-0 max-w-full truncate font-mono text-[11px] text-fg-subtle"
          title={summary.chainId}
        >
          {summary.chainId}
        </span>
        <Tag
          tone={
            summary.confirmed === true ? 'accent' : summary.confirmed === false ? 'warn' : undefined
          }
        >
          <StatusGlyph
            status={
              summary.confirmed === true
                ? 'confirmed'
                : summary.confirmed === false
                  ? 'inconclusive'
                  : 'pending'
            }
          />
          {oracleLabel}
        </Tag>
        <Tag>{modeLabel}</Tag>
        {summary.terminalOracleFamily && <Tag>{summary.terminalOracleFamily}</Tag>}
        {summary.patchBrokeHopId && <Tag tone="warn">Patch broke at {summary.patchBrokeHopId}</Tag>}
      </div>
      {children ??
        (bindings.length > 0 && (
          <div
            data-slot="dag-bindings"
            className="flex min-w-0 flex-wrap gap-x-2 font-mono text-[11px] text-fg-muted"
          >
            {bindings.map(b => (
              <span key={b} className="min-w-0 max-w-full truncate" title={b}>
                {b}
              </span>
            ))}
          </div>
        ))}
      {(summary.claimedImpact || summary.verificationReason) && (
        <div className="mt-2.5 border-t border-line pt-2 text-[11.5px] leading-[17px] text-fg-muted">
          {summary.claimedImpact && (
            <div className="[overflow-wrap:anywhere]">
              <b className="font-medium text-fg">Terminal impact ({summary.terminalHopId}):</b>{' '}
              {summary.claimedImpact}
            </div>
          )}
          {summary.verificationReason && (
            <div className="mt-0.5 text-fg-subtle [overflow-wrap:anywhere]">
              {summary.verificationReason}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
