import { normalizeCompositeTerminalEndpoint as normRouteFam } from '../../composite-terminal.ts'
import { evaluateCompositeChainCompletenessGuard } from '../support/conversion-guards.ts'
import { HostFactLog } from '../../host-fact-log.ts'
import { resolveDeferredDiffArms } from './composite-clean-replay.ts'
import { sha256Hex } from '../invariants/index.ts'
import { proofReceiptSchema } from '../../proof-receipt.ts'
import type { ProofReceipt, ReceiptVerification } from '../../proof-receipt.ts'
import {
  buildCapOriginIndex,
  inferSupplementalHostCausalEdges,
  partitionNonCausalControlHops,
} from '../../v8-oracle-hydrate.ts'
import type { DagRcpt } from '../support/hydrate-6.ts'
import {
  type HostSignedTranscript,
  type CompositeVerifyOptions,
  type CompositeReceiptVerification,
  type ReplayMode,
  type CompositeFailureStage,
  type VerifiedEdgeResult,
  compositeProofReceiptSchema,
  type AnyRec,
  sameCredIdentity,
  probeActorOf,
  isLoginCap,
  ANON_RE,
  buildCanonicalAliasResolver,
  type HopReceipt,
  type HopSurface,
  type CompositeProofReceipt,
} from './composite-receipt-1.ts'
import {
  collectEntryDigests,
  validateDagTopology,
  indexTranscript,
  verifyCitations,
  type EdgeBase,
  recordHopCapabilities,
  collectHopOutputs,
  verifyHopTargetsAgainstExchanges,
  deriveSignedTerminalOrigin,
} from './composite-receipt-2.ts'
import { verifyCausalEdge, buildReceiptCtx } from './composite-receipt-3.ts'
import { verifyAttackerProvenance } from './composite-receipt-4.ts'
import { verifyReplayMode } from './composite-receipt-5.ts'
import { verifyTerminalImpactGate } from './composite-receipt-6.ts'

export function verifyCompositeReceipt(
  rawReceipt: unknown,
  hostTranscript: HostSignedTranscript,
  options: CompositeVerifyOptions = {},
): CompositeReceiptVerification {
  const failFor = (
    r: {
      chainId: string
      terminalVulnClass: string
      replayMode: ReplayMode
      hops: readonly unknown[]
    },
    failedStage: CompositeFailureStage,
    reason: string,
    verifiedEdges: VerifiedEdgeResult[] = [],
    terminalVerification?: ReceiptVerification,
    rejectedBy?: string,
    missingEvidence?: string[],
  ): CompositeReceiptVerification => ({
    confirmed: false,
    chainId: r.chainId,
    terminalVulnClass: r.terminalVulnClass,
    replayMode: r.replayMode,
    modeBVerified: false,
    hopCount: r.hops.length,
    verifiedEdges,
    failedStage,
    reason,
    ...(rejectedBy ? { rejectedBy } : {}),
    ...(missingEvidence?.length ? { missingEvidence } : {}),
    ...(terminalVerification ? { terminalVerification } : {}),
  })
  const parsed = compositeProofReceiptSchema.safeParse(rawReceipt)
  if (!parsed.success) {
    const issues = parsed.error.issues
      .slice(0, 2)
      .map(i => `${i.path.join('.') || 'receipt'} ${i.message}`)
      .join('; ')
    const rawHops =
      rawReceipt &&
      typeof rawReceipt === 'object' &&
      !Array.isArray(rawReceipt) &&
      Object.hasOwn(rawReceipt, 'hops') &&
      Array.isArray((rawReceipt as AnyRec).hops)
        ? (rawReceipt as { hops: unknown[] }).hops
        : []
    const lastT = (
      rawHops[rawHops.length - 1] as { target?: { pathAndQuery?: unknown } } | undefined
    )?.target?.pathAndQuery
    const rawTerm = typeof lastT === 'string' ? normRouteFam(lastT) : ''
    return failFor(
      {
        chainId: 'invalid',
        terminalVulnClass: 'invalid',
        replayMode: 'fresh_clean_replay',
        hops: [],
      },
      'schema',
      `Schema validation failed: ${issues}${rawTerm ? ` (terminalRoute=${rawTerm})` : ''}`.slice(
        0,
        400,
      ),
    )
  }
  const factLog = options.factLog ?? HostFactLog.fromTranscript(hostTranscript)
  // The parsed hops satisfy DagHop at runtime; zod's `?: T | undefined` only differs under exactOptionalPropertyTypes.
  const { causalReceipt, excludedControlHopIds, explicitEdgeCount } = partitionNonCausalControlHops(
    parsed.data as typeof parsed.data & DagRcpt,
    hostTranscript,
    parsed.data.causalEdges.length,
  )
  const { receipt, extraInferredEdges } = inferSupplementalHostCausalEdges(
    causalReceipt,
    hostTranscript,
    {
      collectDigests: (e, side) => collectEntryDigests(e, side, undefined, 'exclude'),
      normRouteFam,
      sameCredIdentity,
      probeActorOf,
      isLoginCap,
    },
  )
  const totalInferredCount = extraInferredEdges.length
  const fail = (
    st: CompositeFailureStage,
    reason: string,
    ves: VerifiedEdgeResult[] = [],
    tv?: ReceiptVerification,
    rb?: string,
    me?: string[],
  ) => failFor(receipt, st, reason, ves, tv, rb, me)
  const dagRes = validateDagTopology(receipt)
  if (!dagRes.ok) return fail('dag_topology', dagRes.reason)
  const idx = indexTranscript(hostTranscript),
    citeErr = verifyCitations(parsed.data, extraInferredEdges, idx, options.signingKey)
  if (citeErr) return fail('transcript_integrity', citeErr)
  const { dag } = dagRes,
    verifiedEdges: VerifiedEdgeResult[] = [],
    knownCaps = new Set<string>(),
    dagMintedDigests = new Set<string>()
  const capIdx = buildCapOriginIndex(idx.entriesById.values(), ANON_RE),
    alias = buildCanonicalAliasResolver(options, idx.entriesById.values())
  const hopIds = (h: HopReceipt) => [...h.exchangeIds, ...h.oobEventIds, ...h.browserTraceIds]
  for (const hopId of dag.topoOrder) {
    for (const { edgeIndex, edge } of dag.incomingByHop.get(hopId) ?? []) {
      const fromHop = dag.hopsById.get(edge.fromHopId)!,
        toHop = dag.hopsById.get(edge.toHopId)!
      const base: EdgeBase = {
        edgeIndex,
        kind: edge.kind,
        fromHopId: edge.fromHopId,
        toHopId: edge.toHopId,
        fromEx: hopIds(fromHop),
        toEx: hopIds(toHop),
      }
      const res = verifyCausalEdge(
        base,
        edge,
        fromHop,
        toHop,
        idx,
        knownCaps,
        dagMintedDigests,
        capIdx,
        receipt,
        alias,
        options.signingKey,
      )
      verifiedEdges.push(res)
      if (!res.verified) return fail('edge_binding', res.reason, verifiedEdges)
    }
    const hopObj = dag.hopsById.get(hopId)!
    recordHopCapabilities(hopObj, idx, knownCaps, hopId === receipt.terminalImpact.terminalHopId)
    for (const out of collectHopOutputs(hopObj, idx, dagMintedDigests))
      for (const d of out.digests) dagMintedDigests.add(d)
  }
  const targetRes = verifyHopTargetsAgainstExchanges(
    receipt,
    idx.entriesById,
    idx.tracesById,
    idx.oobById,
  )
  if (!targetRes.ok) return fail('transcript_integrity', targetRes.reason, verifiedEdges)
  const rc = buildReceiptCtx(
    receipt,
    dag,
    idx,
    factLog,
    hostTranscript,
    options,
    capIdx,
    alias,
    verifiedEdges,
  )
  const provRes = verifyAttackerProvenance(rc)
  if (!provRes.ok)
    return fail('attacker_provenance', provRes.reason, verifiedEdges, undefined, provRes.rejectedBy)
  const replayRes = verifyReplayMode(rc)
  if (!replayRes.ok) return fail('replay_mode', replayRes.reason, verifiedEdges)
  const termRes = verifyTerminalImpactGate(
    rc,
    provRes,
    explicitEdgeCount,
    causalReceipt.causalEdges.length,
  )
  if (!termRes.ok)
    return fail(
      'terminal_impact',
      termRes.reason,
      verifiedEdges,
      termRes.terminalVerification,
      termRes.rejectedBy,
      termRes.missingEvidence,
    )
  const diffErr = resolveDeferredDiffArms(replayRes, rc, termRes.terminalVerification)
  if (diffErr) return fail('replay_mode', diffErr, verifiedEdges)
  const chainErr = evaluateCompositeChainCompletenessGuard({
    hopCount: receipt.hops.length,
    causalEdgeCount: receipt.causalEdges.length,
    terminalVulnClass: receipt.terminalVulnClass,
    // QA c60-d04255e722: the guard binds the terminal gate's own exchange (`rc.termEx`, `receiptTerminalExchange`), never a
    // second resolver: a trailing 2xx semantic-denial probe would otherwise become the guard's terminal and mask the chain.
    termEx: rc.termEx,
    postChainReadbacks: [
      ...new Set([
        ...rc.rbIds.map(id => idx.entriesById.get(id)),
        ...receipt.hops[0]!.exchangeIds.map(id => idx.entriesById.get(id)).filter(
          e => e?.step.arm !== 'control',
        ),
      ]),
    ],
  })
  if (chainErr) {
    return fail(
      'dag_topology',
      chainErr,
      verifiedEdges,
      termRes.terminalVerification,
      'multi_hop_chain_incomplete',
      ['upstream_causal_hop_or_downstream_export_hop'],
    )
  }
  const terminalOrigin = deriveSignedTerminalOrigin(receipt, idx.entriesById)
  const { ok: _ok, terminalVerification, ...termFields } = termRes
  const termMeta = { ...termFields, ...(terminalOrigin ? { terminalOrigin } : {}) }
  return {
    confirmed: true,
    chainId: receipt.chainId,
    terminalVulnClass: receipt.terminalVulnClass,
    replayMode: receipt.replayMode,
    modeBVerified: receipt.replayMode === 'one_shot_transcript',
    hopCount: receipt.hops.length,
    verifiedEdges,
    reason: `CompositeProofReceipt confirmed (${receipt.hops.length} hop(s), ${verifiedEdges.length} verified causal edge(s), mode=${receipt.replayMode}).`,
    ...termMeta,
    ...(terminalVerification ? { terminalVerification } : {}),
    evidence: {
      topoOrder: dag.topoOrder,
      roots: dag.roots,
      derivedCapabilities: provRes.derivedCapabilities,
      ...(totalInferredCount ? { autoInferredEdgeCount: totalInferredCount } : {}),
      ...(excludedControlHopIds.length ? { excludedControlHopIds } : {}),
      ...termMeta,
    },
  }
}

export function singleReceiptToComposite(
  rawReceipt: ProofReceipt,
  options?: {
    chainId?: string
    surface?: HopSurface
    replayMode?: ReplayMode
    benchmarkMode?: boolean
  },
): CompositeProofReceipt {
  const receipt = proofReceiptSchema.parse(rawReceipt)
  const surface: HopSurface =
    options?.surface ??
    (receipt.browserTraceIds.length > 0
      ? 'browser'
      : receipt.oobEventIds.length > 0
        ? 'webhook'
        : receipt.target.pathAndQuery?.includes('/graphql')
          ? 'graphql'
          : 'http')
  const digest = sha256Hex(
    JSON.stringify({
      v: receipt.vulnClass,
      o: receipt.target.origin,
      p: receipt.target.pathAndQuery ?? '',
      ex: receipt.exchangeIds,
      oob: receipt.oobEventIds,
      tr: receipt.browserTraceIds,
    }),
  ).slice(0, 16)
  return compositeProofReceiptSchema.parse({
    chainId: options?.chainId ?? `single:${digest}`,
    terminalVulnClass: receipt.vulnClass,
    hops: [
      {
        hopId: 'hop_1',
        surface,
        target: receipt.target,
        exchangeIds: receipt.exchangeIds,
        oobEventIds: receipt.oobEventIds,
        browserTraceIds: receipt.browserTraceIds,
        claimedDelta: receipt.claimedDelta,
        proofReceipt: receipt,
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      claimedImpact: receipt.claimedDelta,
      proofReceipt: receipt,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
    replayMode: options?.replayMode ?? 'fresh_clean_replay',
    ...(options?.benchmarkMode !== undefined ? { benchmarkMode: options.benchmarkMode } : {}),
  })
}
