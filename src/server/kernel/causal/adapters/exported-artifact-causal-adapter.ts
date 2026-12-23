/**
 * KU-4: the `exported_artifact_read` causal family (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). A credential-free download of the file an owner's export produced from a private record, cited by
 * host exchange id over the round's complete raw ledger (`causal-request-sealer.ts` seals it and mints every arm).
 *
 * The adapter only resolves citations (an uncited arm or other-write id unwinds to the sealer's `arm_uncited`) and builds
 * ONE `effect_controlled` spec; every rule is the effect leaf's (`../effects/exported-artifact-read-effect.ts`): the
 * host-minted canary custody, the credential-free and other-tenant refusals it judges as its own control, the export's
 * minting of the probe's target, source invariance + attachment semantics, and the anti-capability-URL law. The request
 * is plain JSON data, so a replay hands the unchanged kernel the same request and re-derives the same verdict.
 */
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import type { FactEvidenceProjection } from '../../support/typed-outcome.ts'
import type { ExportedArtifactReadInput } from '../effects/exported-artifact-read-effect.ts'
import { evaluateCausalProof, type CausalProofEvaluation } from '../evaluator.ts'
import type { PremiseHandoff } from '../premise-chain.ts'
import type { Citation, CitedPremise } from './intra-tenant-causal-sealer.ts'

/** The leaf's input (every arm a host exchange id; `probe` is the claim's probe) over the round's whole ledger. */
export interface ExportedArtifactCausalRequest extends ExportedArtifactReadInput {
  readonly family: 'exported_artifact_read'
  /** Every host-recorded exchange of the round (the broker's complete origin record over the proof span). */
  readonly ledger: readonly RawFactExchangeInput[]
  readonly premises: readonly CitedPremise[]
}

type Cite = Pick<Citation, 'arm' | 'ids'>
const idOf = (cite: Cite, id: string): string => cite.arm(id).fact.exchangeId

/** The target custody, a listing resolved to a sealed arm (an untagged one fails in the leaf). */
function targetCustody(
  t: ExportedArtifactReadInput['target'],
  cite: Cite,
): ExportedArtifactReadInput['target'] {
  const custody: ExportedArtifactReadInput['target'] | undefined = t
  return custody?.kind === 'anon_index' || custody?.kind === 'probe_index'
    ? { kind: custody.kind, index: idOf(cite, custody.index) }
    : t
}

/** A queued export's job poll series, each poll resolved to a sealed arm (an untagged one fails in the leaf). */
function exportMint(
  m: ExportedArtifactReadInput['exportMint'],
  cite: Cite,
): ExportedArtifactReadInput['exportMint'] {
  const mint: ExportedArtifactReadInput['exportMint'] | undefined = m
  return mint?.kind === 'async_poll' && Array.isArray(mint.pollSeries)
    ? {
        ...mint,
        jobPoll: idOf(cite, mint.jobPoll),
        pollSeries: mint.pollSeries.map(id => idOf(cite, id)),
      }
    : m
}

/** An outsider probe's credential-free replay resolved to a sealed arm (an untagged one fails in the leaf). */
function probeCustody(
  c: ExportedArtifactReadInput['probeCustody'],
  cite: Cite,
): ExportedArtifactReadInput['probeCustody'] {
  const custody: ExportedArtifactReadInput['probeCustody'] | undefined = c
  return custody?.kind === 'outsider_tenant'
    ? { ...custody, anonProbeDenied: idOf(cite, custody.anonProbeDenied) }
    : c
}

/** Settles one `exported_artifact_read` request on its sealed projection (every cited id resolved through `cite`). */
export function adaptExportedArtifactRead(
  req: ExportedArtifactCausalRequest,
  p: FactEvidenceProjection,
  cite: Cite,
  premises: readonly PremiseHandoff[],
): CausalProofEvaluation {
  const a: ExportedArtifactReadInput = {
    canary: req.canary,
    plant: cite.arm(req.plant).fact.exchangeId,
    sourceReadBefore: cite.arm(req.sourceReadBefore).fact.exchangeId,
    exportTrigger: cite.arm(req.exportTrigger).fact.exchangeId,
    sourceReadAfter: cite.arm(req.sourceReadAfter).fact.exchangeId,
    probe: cite.arm(req.probe).fact.exchangeId,
    anonPlantDenied: cite.arm(req.anonPlantDenied).fact.exchangeId,
    anonExportDenied: cite.arm(req.anonExportDenied).fact.exchangeId,
    anonSourceDenied: cite.arm(req.anonSourceDenied).fact.exchangeId,
    anonSourceDeniedAfter: cite.arm(req.anonSourceDeniedAfter).fact.exchangeId,
    outsiderSourceDenied: cite.arm(req.outsiderSourceDenied).fact.exchangeId,
    outsiderExportDenied: cite.arm(req.outsiderExportDenied).fact.exchangeId,
    target: targetCustody(req.target, cite),
    otherWrites: cite.ids(req.otherWrites),
    exportMint: exportMint(req.exportMint, cite),
    probeCustody: probeCustody(req.probeCustody, cite),
  }
  return evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe: cite.arm(req.probe),
      effect: { kind: 'exported_artifact_read', input: a },
      premises,
    },
    p,
  )
}
