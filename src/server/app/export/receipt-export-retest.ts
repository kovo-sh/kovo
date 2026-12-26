/**
 * Portable ProofReceipt export — composite patch-retest metadata resolution and extraction of
 * persisted `CompositeProofReceipt` records from `replay_specs` / `retest_runs`.
 */
import {
  isKnownCompositeVerdict,
  mapCompositeVerdictToRetestVerdict,
  parseCompositeRetestObject,
  resolveCompositeRetestMeta,
} from '../../../shared/composite-retest-meta.ts'
import { compositeProofReceiptSchema } from '../../core/receipts/receipt-schemas.ts'
import type { NamedSecret } from '../../redact.ts'
import type { replaySpecs, retestRuns } from '../../storage/schema.ts'
import type { Store } from '../../store.ts'
import { scrubText } from './receipt-export-common.ts'
import type {
  CompositeReceiptExportInput,
  PortablePatchRetestProof,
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

/**
 * Extract persisted `CompositeProofReceipt` records from `replaySpecs` and matching `retestRuns`
 * using structured `patchBrokeHopId` and `compositeVerdict` metadata (selecting the newest
 * authoritative finding-level retest by `createdAt` and falling back cleanly only for legacy
 * pre-Q8 records that lack structured fields).
 */
export function extractStoreCompositeReceipts(
  specRows: ReadonlyArray<typeof replaySpecs.$inferSelect>,
  retestRows: ReadonlyArray<typeof retestRuns.$inferSelect> = [],
  findingsById?: ReadonlyMap<string, { title?: string; severity?: string; cwe?: string | null }>,
  retestArtifactsById?: ReadonlyMap<string, Record<string, unknown>>,
): CompositeReceiptExportInput[] {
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

  const extracted: CompositeReceiptExportInput[] = []
  for (const specRow of specRows) {
    const rawProof = specRow.proofReceipt as unknown
    if (!rawProof || typeof rawProof !== 'object') continue
    const obj = rawProof as Record<string, unknown>
    const candidate =
      obj.compositeReceipt ??
      (Array.isArray(obj.hops) && typeof obj.chainId === 'string' ? obj : undefined)
    if (!candidate) continue
    const parsed = compositeProofReceiptSchema.safeParse(candidate)
    if (!parsed.success) continue

    const findingMeta = findingsById?.get(specRow.findingId)
    const latestRetest = (retestsByFinding.get(specRow.findingId) ?? [])[0]
    const meta = resolveCompositeRetestMeta(obj, latestRetest, retestArtifactsById)
    const rawVer = obj.compositeVerification as
      | CompositeReceiptExportInput['verification']
      | undefined
    const hopActors =
      obj.hopActors && typeof obj.hopActors === 'object'
        ? (obj.hopActors as Record<string, string | null>)
        : undefined

    extracted.push({
      findingId: specRow.findingId,
      title: findingMeta?.title ?? null,
      severity: findingMeta?.severity ?? null,
      cwe: findingMeta?.cwe ?? null,
      receipt: parsed.data,
      ...(rawVer ? { verification: rawVer } : {}),
      ...(hopActors ? { hopActors } : {}),
      ...(meta.patchBrokeHopId ? { patchBrokeHopId: meta.patchBrokeHopId } : {}),
      ...(meta.patchRetestVerdict ? { patchRetestVerdict: meta.patchRetestVerdict } : {}),
      ...(meta.compositeVerdict ? { compositeVerdict: meta.compositeVerdict } : {}),
    })
  }
  return extracted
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
