/** What a finding's proof says, and the fix prompt built from it: the same one from the Findings pane and the Report. */
import type { RunModel, FindingRow } from '../model.ts'
import { normFStatus, SEV_LABEL, stLabel } from '../meta.ts'
import { receiptTargetCurl } from './finding-proof-cards.tsx'
import {
  buildFindingFixPrompt,
  classifyProofFamily,
  extractRateLimitProof,
  extractUploadPolicyProof,
  hopStatus,
  presentFinding,
  reproExchangeIdFor,
  reproTargetOf,
} from './finding-proof-model.ts'
import type { ReproTarget } from './finding-proof-model.ts'
import { extractCompositeProofSummary } from './finding-verify-dag.tsx'
import { reproScriptFor } from './queue-read.tsx'

/** Oracle-aware proof: the proof family, its parsed evidence and how the finding is worded from it. */
export function findingProofOf(f: FindingRow, model: RunModel) {
  const { replaySpecs, retestRuns } = model.detail
  const replay = replaySpecs.find(
    r => (f.replaySpecId && r.id === f.replaySpecId) || r.findingId === f.id,
  )
  const retests = retestRuns
    .filter(r => r.findingId === f.id)
    .sort((a, b) => b.createdAt - a.createdAt)
  const receipt = replay?.proofReceipt
  const compositeDag = extractCompositeProofSummary(replay, retests)
  const family = classifyProofFamily(f, receipt, Boolean(compositeDag))
  const upload = family === 'upload_policy' ? extractUploadPolicyProof(f, receipt) : null
  const rateLimit = family === 'xff_ratelimit' ? extractRateLimitProof(f, receipt) : null
  const view = presentFinding(f, family, {
    upload,
    rateLimit,
    steps: compositeDag?.hops.length,
    claimedImpact: compositeDag?.claimedImpact,
    proofReceipt: receipt,
  })
  const reproId = reproExchangeIdFor(family, { upload, rateLimit }, f.exchangeIds ?? [], id =>
    model.exchangeById.has(id),
  )
  const reproFallback = reproTargetOf(receipt)
  return {
    replay,
    retests,
    compositeDag,
    family,
    upload,
    rateLimit,
    view,
    reproId,
    reproFallback,
  }
}

/** Only a cited proof exchange or the receipt's own target (labeled "not replayed"), never an unrelated `GET /`. */
export async function findingCurl(
  f: FindingRow,
  model: RunModel,
  { reproId, reproFallback }: { reproId?: string; reproFallback: ReproTarget | null },
): Promise<string | null> {
  if (reproId) {
    const exchange = model.exchangeById.get(reproId)
    const out = await reproScriptFor(model.run.id, f.id, reproId, exchange).catch(() => null)
    if (out) return out
  }
  return receiptTargetCurl(reproFallback)
}

export function findingLink(runId: string, id: string): string {
  return `${window.location.origin}/runs/${encodeURIComponent(runId)}?view=findings&sel=finding:${encodeURIComponent(id)}`
}

/** The redacted Markdown fix prompt for the user's own coding agent. */
export async function findingFixPrompt(f: FindingRow, model: RunModel): Promise<string> {
  const proof = findingProofOf(f, model)
  const { compositeDag } = proof
  return buildFindingFixPrompt(f, {
    proofReceipt: proof.replay?.proofReceipt,
    family: proof.family,
    presentation: proof.view,
    upload: proof.upload,
    rateLimit: proof.rateLimit,
    steps: compositeDag
      ? compositeDag.hops.map(h => ({
          actor: h.actor,
          method: h.method,
          origin: h.origin,
          path: h.pathAndQuery,
          claim: h.claimedDelta,
          status: hopStatus(h.exchangeIds, id => model.exchangeById.get(id)?.status),
        }))
      : null,
    claimedImpact: compositeDag?.claimedImpact ?? null,
    curl: await findingCurl(f, model, proof),
    statusLabel: stLabel(normFStatus(f.status)),
    severityLabel: SEV_LABEL[f.severity] ?? null,
    link: findingLink(model.run.id, f.id),
  })
}
