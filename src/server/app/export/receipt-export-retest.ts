/**
 * Portable ProofReceipt export — composite patch-retest metadata resolution and extraction of
 * persisted `CompositeProofReceipt` records from `replay_specs` / `retest_runs`.
 */
import { z } from 'zod'
import {
  isKnownCompositeVerdict,
  mapCompositeVerdictToRetestVerdict,
  parseCompositeRetestObject,
  resolveCompositeRetestMeta,
} from '../../../shared/composite-retest-meta.ts'
import { assertNever } from '../../../shared/run-status.ts'
import {
  compositeProofReceiptSchema,
  type CausalEdgeKind,
} from '../../core/receipts/receipt-schemas.ts'
import type { NamedSecret } from '../../redact.ts'
import type { replaySpecs, retestRuns } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import { scrubText } from './receipt-export-common.ts'
import type {
  CompositeReceiptExportInput,
  PortablePatchRetestProof,
  StoredCompositeProof,
  UndecodableCompositeProof,
} from './receipt-export-types.ts'

// Pure resolver lives in `src/shared/` so the UI DAG summary obeys the same fail-closed rules.
export { isKnownCompositeVerdict, mapCompositeVerdictToRetestVerdict }

export function loadRetestCompositeArtifacts(
  storage: Store,
  runId: string,
  retestRows: ReadonlyArray<typeof retestRuns.$inferSelect>,
): Map<string, Record<string, unknown>> {
  const retestArtifactsById = new Map<string, Record<string, unknown>>()
  for (const rt of retestRows) {
    for (const evId of rt.evidenceIds ?? []) {
      if (retestArtifactsById.has(evId)) continue
      try {
        const art = storage.artifact(runId, evId)
        const parsed = JSON.parse(art.content) as unknown
        if (
          parsed &&
          typeof parsed === 'object' &&
          (parsed as Record<string, unknown>).kind === 'composite_patch_retest'
        ) {
          retestArtifactsById.set(evId, parsed as Record<string, unknown>)
        }
      } catch {
        /* non-JSON or missing artifact */
      }
    }
  }
  return retestArtifactsById
}

/** Exhaustive over the edge union: a new kind is a compile error here until listed. */
const EDGE_KINDS = {
  value_binding: 'value_binding',
  derived_crypto_binding: 'derived_crypto_binding',
  state_transition_binding: 'state_transition_binding',
  async_pivot_binding: 'async_pivot_binding',
} as const satisfies { readonly [K in CausalEdgeKind]: K }

/** The persisted composite envelope: its receipt plus the host annotations the exports read beside it. */
const storedCompositeEnvelopeSchema = z.object({
  compositeReceipt: compositeProofReceiptSchema,
  compositeVerification: z
    .object({
      confirmed: z.boolean().optional(),
      modeBVerified: z.boolean().optional(),
      reason: z.string().optional(),
      verifiedEdges: z
        .array(
          z.object({
            edgeIndex: z.number(),
            kind: z.enum(EDGE_KINDS),
            fromHopId: z.string(),
            toHopId: z.string(),
            verified: z.boolean(),
            reason: z.string(),
            evidence: z.record(z.string(), z.unknown()).optional(),
          }),
        )
        .optional(),
    })
    .nullish(),
  hopActors: z.record(z.string(), z.string().nullable()).nullish(),
})

/**
 * The one decoder of a persisted composite proof (nested `compositeReceipt`, or the legacy inline `hops` + `chainId`
 * form). Backing classification and every export read this result, so they can never disagree on a damaged chain.
 */
export function decodeStoredCompositeProof(rawProof: unknown): StoredCompositeProof {
  if (!rawProof || typeof rawProof !== 'object') return { kind: 'absent' }
  const obj = rawProof as Record<string, unknown>
  const candidate =
    obj.compositeReceipt ??
    (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
  if (candidate === undefined) return { kind: 'absent' }
  const parsed = storedCompositeEnvelopeSchema.safeParse({
    compositeReceipt: candidate,
    compositeVerification: obj.compositeVerification,
    hopActors: obj.hopActors,
  })
  if (!parsed.success) {
    return {
      kind: 'undecodable',
      issues: parsed.error.issues.map(issue => `${issue.path.join('.')}: ${issue.message}`),
    }
  }
  return {
    kind: 'decoded',
    receipt: parsed.data.compositeReceipt,
    verification: parsed.data.compositeVerification ?? null,
    hopActors: parsed.data.hopActors ?? {},
  }
}

/**
 * Extract persisted `CompositeProofReceipt` records from `replaySpecs` and matching `retestRuns`
 * using structured `patchBrokeHopId` and `compositeVerdict` metadata (selecting the newest
 * authoritative finding-level retest by `createdAt` and falling back cleanly only for legacy
 * pre-Q8 records that lack structured fields). A stored chain that fails to decode is returned in `undecodable`.
 */
export function extractStoreCompositeReceipts(
  specRows: ReadonlyArray<typeof replaySpecs.$inferSelect>,
  retestRows: ReadonlyArray<typeof retestRuns.$inferSelect> = [],
  findingsById?: ReadonlyMap<string, { title?: string; severity?: string; cwe?: string | null }>,
  retestArtifactsById?: ReadonlyMap<string, Record<string, unknown>>,
): { receipts: CompositeReceiptExportInput[]; undecodable: UndecodableCompositeProof[] } {
  const retestsByFinding = new Map<string, Array<typeof retestRuns.$inferSelect>>()
  for (const rt of retestRows) {
    const arr = retestsByFinding.get(rt.findingId) ?? []
    arr.push(rt)
    retestsByFinding.set(rt.findingId, arr)
  }
  for (const arr of retestsByFinding.values()) {
    if (arr.length > 1) {
      arr.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0))
    }
  }

  const receipts: CompositeReceiptExportInput[] = []
  const undecodable: UndecodableCompositeProof[] = []
  for (const specRow of specRows) {
    const rawProof: unknown = specRow.proofReceipt
    const decoded = decodeStoredCompositeProof(rawProof)
    switch (decoded.kind) {
      case 'absent':
        break
      case 'undecodable':
        undecodable.push({
          findingId: specRow.findingId,
          replaySpecId: specRow.id,
          issues: decoded.issues,
        })
        break
      case 'decoded': {
        const findingMeta = findingsById?.get(specRow.findingId)
        const latestRetest = (retestsByFinding.get(specRow.findingId) ?? [])[0]
        const proofObj = rawProof as Record<string, unknown>
        const meta = resolveCompositeRetestMeta(proofObj, latestRetest, retestArtifactsById)
        receipts.push({
          findingId: specRow.findingId,
          title: findingMeta?.title ?? null,
          severity: findingMeta?.severity ?? null,
          cwe: findingMeta?.cwe ?? null,
          receipt: decoded.receipt,
          ...(decoded.verification ? { verification: decoded.verification } : {}),
          hopActors: decoded.hopActors,
          ...(meta.patchBrokeHopId ? { patchBrokeHopId: meta.patchBrokeHopId } : {}),
          ...(meta.patchRetestVerdict ? { patchRetestVerdict: meta.patchRetestVerdict } : {}),
          ...(meta.compositeVerdict ? { compositeVerdict: meta.compositeVerdict } : {}),
        })
        break
      }
      default:
        assertNever(decoded)
    }
  }
  return { receipts, undecodable }
}

/**
 * Redact one finding's `retest_runs` rows into portable patch-retest proofs, preferring structured
 * composite retest metadata (row first, then linked `composite_patch_retest` artifacts).
 */
export function buildPortablePatchRetests(
  rows: ReadonlyArray<typeof retestRuns.$inferSelect>,
  retestArtifactsById: ReadonlyMap<string, Record<string, unknown>>,
  secrets: readonly NamedSecret[],
  zdr: boolean,
): PortablePatchRetestProof[] {
  return rows.map(rt => {
    const rtDirect = parseCompositeRetestObject(rt)
    let rtStruct = rtDirect
    if (!rtStruct.hasStructured) {
      for (const evId of rt.evidenceIds ?? []) {
        const art = retestArtifactsById.get(evId)
        if (art) {
          const parsed = parseCompositeRetestObject(art)
          if (parsed.hasStructured) {
            rtStruct = parsed
            break
          }
        }
      }
    }
    const effectiveVerdict = rtStruct.compositeVerdict
      ? mapCompositeVerdictToRetestVerdict(rtStruct.compositeVerdict)
      : rt.verdict
    const effectiveHopId = rtStruct.compositeVerdict
      ? rtStruct.compositeVerdict === 'fixed' && rtStruct.patchBrokeHopId
        ? scrubText(rtStruct.patchBrokeHopId, secrets, zdr)
        : null
      : rtStruct.hasStructured && effectiveVerdict === 'fixed' && rtStruct.patchBrokeHopId
        ? scrubText(rtStruct.patchBrokeHopId, secrets, zdr)
        : undefined
    return {
      retestId: rt.id,
      verdict: effectiveVerdict,
      summary: scrubText(rt.summary, secrets, zdr),
      exchangeIds: [...rt.exchangeIds],
      testedAt: new Date(rt.createdAt).toISOString(),
      ...(rtStruct.compositeVerdict ? { compositeVerdict: rtStruct.compositeVerdict } : {}),
      ...(effectiveHopId !== undefined ? { patchBrokeHopId: effectiveHopId } : {}),
    }
  })
}
