/**
 * The causal evaluator's forged-credential stages (`layer: kernel` k2; pure, sync, zero-I/O, zero-regex, zero-wordlist):
 * the `baseline_private_leaf_read` effect (2B-Pre-2k2) and, for a JWT in one query / body slot (C-44, no credential
 * header carries it), the spec and custody checks that stand in for the header plane's credential atoms.
 */
import { all, evaluateObligationTree, need, quiet } from '../primitives/obligation-core.ts'
import {
  collectJsonLeavesBounded,
  walkJsonLeavesBounded,
  type JsonLeaf,
} from '../support/bounded-json-walk.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import { formattedMintTokenOf } from '../support/formatted-canary-custody.ts'
import { readRequestSlot, type RequestSlotCarrier } from '../support/jwt-wire-carrier.ts'
import {
  foldSealedOutcome,
  outcomeAdmits,
  slotRequestOf,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { sealedBodyText } from '../wire-leaves.ts'
import { probeCredentialCustodyOf } from './credential-custody.ts'
import { fail, primitiveMiss, type Fail } from './evaluator-stage-kit.ts'
import type {
  ActorEntitlement,
  CausalProofSpec,
  DimensionBoundedEffect,
} from './evaluator-helpers.ts'
import { withholdsCanary, type BoundaryDimension } from './neg-control.ts'
import { codecDocumentOf } from './sealed-owner-read.ts'

/** 2B-Pre-2k2: the forged probe re-sends the host-issued baseline's whole read after it, write-quiet. */
const PRIVATE_LEAF_READ = all(
  need({ kind: 'before', a: 'baseline', b: 'probe' }, 'probe_precedes_baseline'),
  need(
    { kind: 'same', a: 'baseline', b: 'probe', axis: ['origin', 'object', 'operation'] },
    'probe_unbound_to_baseline',
  ),
  need({ kind: 'whole', a: 'baseline' }, 'baseline_not_whole'),
  need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
  quiet('baseline', 'probe', 'otherWrites', 'leaf_window_intruded'),
)
/** C-44: the same, the exact `object` replaced by byte equality outside the probe's slot ({@link sameSansSlot}). */
const SLOT_PRIVATE_LEAF_READ = all(
  need({ kind: 'before', a: 'baseline', b: 'probe' }, 'probe_precedes_baseline'),
  need(
    { kind: 'same', a: 'baseline', b: 'probe', axis: ['origin', 'operation'] },
    'probe_unbound_to_baseline',
  ),
  need({ kind: 'whole', a: 'baseline' }, 'baseline_not_whole'),
  need({ kind: 'whole', a: 'probe' }, 'probe_not_whole'),
  quiet('baseline', 'probe', 'otherWrites', 'leaf_window_intruded'),
)

/** The baseline is the probe's request apart from the slot: it omits the slot, or carries its own token there. */
function sameSansSlot(
  p: FactEvidenceProjection,
  slot: RequestSlotCarrier,
  baseline: CustodyArm,
  probe: CustodyArm,
): boolean {
  const [b, q] = [baseline, probe].map(a => readRequestSlot(slot, slotRequestOf(p, a)))
  if (q?.kind !== 'token' || b === undefined || b.kind === 'ambiguous') return false
  return b.kind === 'absent' ? b.rest === q.rest : b.frame === q.frame && b.token !== q.token
}

/** The arm's whole response never carries `v` (raw or JSON spelling, or a decoded JSON leaf); an unread body serves it. */
function withholds(p: FactEvidenceProjection, arm: CustodyArm, v: JsonLeaf['value']): boolean {
  const text = sealedBodyText(p.view, arm.ref, 'response')
  if (text === null || text.includes(String(v)) || text.includes(JSON.stringify(v))) return false
  const doc = codecDocumentOf(p, arm)
  const seen = doc.kind === 'json' ? walkJsonLeavesBounded(doc.root, l => l.value === v) : null
  return seen === null || (seen.kind === 'ok' && !seen.value)
}

const CONTROL_AFTER_BASELINE = need({ kind: 'before', a: 'baseline', b: 'ctrl' }, 'unbound')

/** A host canary draw: the prefixed seed grammar, or a strict host format laying out an equally random hex draw. */
function isHostCanary(c: string): boolean {
  const hex = formattedMintTokenOf(c)?.hexBody
  return isHighEntropyTenancyCanary(c) || isHighEntropyTenancyCanary(`kovo_tc_${hex ?? ''}`)
}

/**
 * CC0405-D3: why the registered canary witnesses no private serve, before the documents are read (`null`: it may). The
 * probe never sent it in any spelling (a page greeting the unverified token's own claim only echoes), and every withheld
 * arm's whole response lacks it. Each of them also follows the baseline: an earlier one may predate the canary's plant,
 * or a shared cache the baseline's own response then filled.
 */
function canaryGap(
  p: FactEvidenceProjection,
  e: Extract<DimensionBoundedEffect, { readonly kind: 'baseline_private_leaf_read' }>,
  canary: string,
): string | null {
  if (!isHostCanary(canary)) return 'canary_not_host_drawn'
  const sent = sealedBodyText(p.view, e.probe.ref, 'request')
  const { pathAndQuery, requestHeaders } = e.probe.fact
  const planes = [sent ?? canary, pathAndQuery, ...Object.values(requestHeaders).flat()]
  if (planes.some(t => carriesCanaryBytes(String(t), canary))) return 'canary_sent_by_probe'
  if (e.withheld.length === 0 || !e.withheld.every(w => withholdsCanary(p, w, canary)))
    return 'canary_not_withheld'
  const late = e.withheld.every(w => {
    const arms = { baseline: e.baseline.fact.exchangeId, ctrl: w.fact.exchangeId }
    return evaluateObligationTree(CONTROL_AFTER_BASELINE, p.view, { arms, groups: {} }).ok
  })
  return late ? null : 'canary_control_precedes_baseline'
}

/**
 * 2B-Pre-2k2: a forged credential's served read of the host-issued baseline's operation serves every baseline leaf path
 * (legacy `tampered_shape_mismatch`) and re-serves >= 1 baseline leaf no withheld (anonymous / invalid-credential) arm
 * carries (a public leaf is no disclosure). Stages 2 and 3 carry the boundary: the effect adds 0 bits. CC0405-D3: with a
 * registered canary ({@link canaryGap}) that leaf must carry it, and two non-JSON documents may both serve it instead.
 */
export function privateLeafStage(
  p: FactEvidenceProjection,
  e: Extract<DimensionBoundedEffect, { readonly kind: 'baseline_private_leaf_read' }>,
  slot: RequestSlotCarrier | null,
): Fail | { readonly entropyBits: number } {
  const miss = (reason: string) =>
    primitiveMiss('causal_effect_unwitnessed', 'baseline_private_leaf_read', reason)
  const arms = { baseline: e.baseline.fact.exchangeId, probe: e.probe.fact.exchangeId }
  const ctx = { arms, groups: { otherWrites: e.otherWrites } }
  const r =
    slot === null
      ? evaluateObligationTree(PRIVATE_LEAF_READ, p.view, ctx)
      : evaluateObligationTree(SLOT_PRIVATE_LEAF_READ, p.view, ctx)
  if (!r.ok) return fail('causal_effect_unwitnessed', r)
  if (slot !== null && !sameSansSlot(p, slot, e.baseline, e.probe))
    return miss('probe_unbound_to_baseline')
  const op = p.view.decodedOperation(e.probe.ref)
  if (!op.ok || !op.value.isReadOperation) return miss('probe_not_read_operation')
  if (!outcomeAdmits(foldSealedOutcome(p.view, e.baseline.ref), 'ok', 'credit'))
    return miss('baseline_unserved')
  if (probeCredentialCustodyOf(p, e.baseline).kind !== 'host_issued')
    return miss('baseline_not_host_issued')
  const { canary } = e
  const gap = canary === null ? null : canaryGap(p, e, canary)
  if (gap !== null) return miss(gap)
  const [base, probe] = [codecDocumentOf(p, e.baseline), codecDocumentOf(p, e.probe)]
  if (canary !== null && base.kind !== 'json' && probe.kind !== 'json') {
    const served = [e.baseline, e.probe].every(a =>
      sealedBodyText(p.view, a.ref, 'response')?.includes(canary),
    )
    return served ? { entropyBits: 0 } : miss('private_leaf_unwitnessed')
  }
  const bl = base.kind === 'json' ? collectJsonLeavesBounded(base.root) : null
  const pl = probe.kind === 'json' ? collectJsonLeavesBounded(probe.root) : null
  if (bl?.kind !== 'ok' || pl?.kind !== 'ok') return miss('leaf_document_unread')
  const served = new Map(pl.value.map(l => [l.path, l.value]))
  if (bl.value.length === 0 || bl.value.some(l => !served.has(l.path)))
    return miss('probe_shape_diverged')
  const leak = bl.value.some(
    l =>
      served.get(l.path) === l.value &&
      (canary === null || String(l.value).includes(canary)) &&
      e.withheld.every(w => withholds(p, w, l.value)),
  )
  return leak ? { entropyBits: 0 } : miss('private_leaf_unwitnessed')
}

/**
 * C-44: a request-slot credential backs only a never-issued forgery's own effect: the private-leaf read, or one typed
 * round whose only write is the probe (another round's write could carry a genuine token in its slot).
 */
export function slotSpecMiss<D extends BoundaryDimension>(
  spec: CausalProofSpec<D, DimensionBoundedEffect>,
): Fail | null {
  const { effect } = spec
  const e: ActorEntitlement<BoundaryDimension> = spec.entitlement
  const forged = e.kind === 'credential_custody' && e.standing.kind === 'never_issued'
  const own =
    effect.kind === 'baseline_private_leaf_read' ||
    (effect.kind === 'typed_state_delta' &&
      effect.rounds.every(r => r.write.fact.exchangeId === spec.claim.probe.fact.exchangeId))
  return forged && own
    ? null
    : primitiveMiss('causal_spec_malformed', 'spec', 'request_slot_unsupported')
}

/** C-44: broker custody attests the arm sent no credential header, cookie or host-custody query value beside its slot. */
export function slotCustodyMiss(p: FactEvidenceProjection, arm: CustodyArm): Fail | null {
  const custody = probeCredentialCustodyOf(p, arm).kind
  if (custody === 'credential_absent') return null
  return primitiveMiss(
    'causal_boundary_uncontrolled',
    'actor_entitlement',
    custody === 'unattested' ? 'probe_credential_unattested' : 'ambient_credential_present',
  )
}
