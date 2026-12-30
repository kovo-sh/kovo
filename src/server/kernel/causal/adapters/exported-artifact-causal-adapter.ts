/**
 * KU-4: the `exported_artifact_read` causal family (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex,
 * zero-wordlist). A credential-free download of the file an owner's export produced from a private record, cited by
 * host exchange id over the round's complete raw ledger (`causal-request-sealer.ts` seals it and mints every arm).
 *
 * The adapter only resolves citations (an uncited arm or other-write id unwinds to the sealer's `arm_uncited`; every arm
 * of every custody is cited, so the sealer's write floor never counts a named arm) and builds ONE `effect_controlled` spec; every rule is the effect leaf's (`../effects/exported-artifact-read-effect.ts`): the
 * host-minted canary custody, the credential-free and other-tenant refusals it judges as its own control, the export's
 * minting of the probe's target, source invariance + attachment semantics, and the anti-capability-URL law. The request
 * is plain JSON data, so a replay hands the unchanged kernel the same request and re-derives the same verdict.
 */
import type { RawFactExchangeInput } from '../../fact-graph/types.ts'
import {
  statusReading,
  statusReadingAdmits,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../../support/typed-outcome.ts'
import type {
  CrossTenantRefusalControls,
  ExportedArtifactReadInput,
} from '../effects/exported-artifact-read-effect.ts'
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

/** The target custody, a listing or template peers resolved to sealed arms (an untagged one fails in the leaf). */
function targetCustody(
  t: ExportedArtifactReadInput['target'],
  cite: Cite,
): ExportedArtifactReadInput['target'] {
  const custody: ExportedArtifactReadInput['target'] | undefined = t
  switch (custody?.kind) {
    case 'anon_index':
    case 'probe_index':
      return { kind: custody.kind, index: idOf(cite, custody.index) }
    case 'cross_tenant_template': {
      const { kind, peerExport, peerDownload } = custody
      return { kind, peerExport: idOf(cite, peerExport), peerDownload: idOf(cite, peerDownload) }
    }
    case 'sub_capability':
    case 'auth_gated_resource_id':
      return custody
    default: {
      const untagged: undefined = custody
      void untagged
      return t
    }
  }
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

const refusals = (r: CrossTenantRefusalControls, cite: Cite): CrossTenantRefusalControls => ({
  outsiderSourceDenied: idOf(cite, r.outsiderSourceDenied),
  outsiderExportDenied: idOf(cite, r.outsiderExportDenied),
})

/** The probe custody's refusals and credential-free replay resolved to sealed arms (an untagged one fails in the leaf). */
function probeCustody(
  c: ExportedArtifactReadInput['probeCustody'],
  cite: Cite,
): ExportedArtifactReadInput['probeCustody'] {
  const custody: ExportedArtifactReadInput['probeCustody'] | undefined = c
  if (custody?.kind === 'outsider_tenant') {
    const anonProbeDenied = idOf(cite, custody.anonProbeDenied)
    return { ...custody, anonProbeDenied, ...refusals(custody, cite) }
  }
  if (custody?.kind !== 'anonymous') return c
  const scope: typeof custody.scope | undefined = custody.scope
  return scope?.kind === 'cross_tenant_refused'
    ? { kind: 'anonymous', scope: { kind: scope.kind, ...refusals(scope, cite) } }
    : c
}

/**
 * A served, cookie-less safe read whose body the host holds as bytes (a downloaded archive). Its text is unsealed, which
 * alone would make it a poisoning exchange, yet its wire status proves no redirect: it granted nothing, like any safe
 * `2xx` read, so the write floor skips it. Whether those bytes show the canary stays the leaf's own check.
 */
export function servesHeldBytes(p: FactEvidenceProjection, arm: CustodyArm): boolean {
  if ((arm.fact.responseBinary ?? null) === null) return false
  const op = p.view.decodedOperation(arm.ref)
  if (!op.ok || !op.value.isReadOperation) return false
  const cookies = p.view.wireHeaders(arm.ref, 'response', 'set-cookie')
  if ('kind' in cookies || cookies.length > 0) return false
  return statusReadingAdmits(statusReading(p.view.read(p.view.status(arm.ref))), 'credit')
}

/** The request's leaf input, every id resolved through `cite`. */
export function citeExportedArtifactRead(
  req: ExportedArtifactCausalRequest,
  cite: Cite,
): ExportedArtifactReadInput {
  return {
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
    target: targetCustody(req.target, cite),
    otherWrites: cite.ids(req.otherWrites),
    exportMint: exportMint(req.exportMint, cite),
    probeCustody: probeCustody(req.probeCustody, cite),
  }
}

/** Settles one cited `exported_artifact_read` input for its sealed `probe` arm. */
export function adaptExportedArtifactRead(
  input: ExportedArtifactReadInput,
  p: FactEvidenceProjection,
  probe: CustodyArm,
  premises: readonly PremiseHandoff[],
): CausalProofEvaluation {
  return evaluateCausalProof(
    {
      boundary: 'effect_controlled',
      probe,
      effect: { kind: 'exported_artifact_read', input },
      premises,
    },
    p,
  )
}
