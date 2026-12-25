/**
 * Proof-GT clean-twin pair accounting (C105 W0 `proof-gt-audit`, Change 7 / Edge E10; PROOF-GT-LIVE-ACCOUNTING): a
 * confirmed ground-truth finding counts as provable at 0 FP ONLY when every one of its clean twins (decoys whose
 * `pairedFindingIds` name it within the same `app`; legacy decoys without paired ids join on their own `findingId`)
 * was replayed and EXPLICITLY rejected by the kernel, or when its oracle embeds the clean twin in its own snapshot
 * (`TwinProvenance`) and the whole decoy gate passed. An absent twin, an unreplayable twin, or a confirming twin each get
 * their own closed `PairDisposition` arm, never silent credit. The replay report's hard gate is
 * `decoysChecked > 0 && fpP0 === 0 && explicitlyRejectedTwins === decoysChecked`: every decoy must be a kernel
 * rejection, not merely "not confirmed", and zero replayed decoys is no evidence, never a pass.
 *
 * Also hosts `denseReplayResults`, the dense-array check the forked replay pool runs before folding its results.
 */
import type { ProofGtReplayVerdict } from './proof-gt-cassette.mts'

/** The ONE replay-report schema: `proof-gt-replay --baseline`, the post-land hook, and the falsifiers all pin it. */
export const PROOF_GT_REPORT_SCHEMA = 'proof_gt_replay_report_v2'

export type ProofGtVerdictKind = ProofGtReplayVerdict['kind']

/**
 * Oracles whose clean twin is embedded in the finding's OWN snapshot (the kernel already evaluated the inert twin inside
 * the capsule) rather than recorded as a separate decoy cassette. Closed oracle identifiers, not a heuristic.
 */
export type SelfTwinOracle = 'browser_exec' | 'header_contract' | 'terminal'
const SELF_TWIN_ORACLES: ReadonlySet<string> = new Set<SelfTwinOracle>([
  'browser_exec',
  'header_contract',
  'terminal',
])
const asSelfTwinOracle = (oracle: string): SelfTwinOracle | null =>
  SELF_TWIN_ORACLES.has(oracle) ? (oracle as SelfTwinOracle) : null

/** Where a finding's clean-twin evidence lives (closed: there is no "assume clean" arm). */
export type TwinProvenance =
  | {
      readonly kind: 'external_decoy_cassettes'
      readonly matchedTwinIds: readonly string[]
      readonly twinVerdicts: readonly ProofGtVerdictKind[]
    }
  | { readonly kind: 'in_snapshot_clean_twin'; readonly oracle: SelfTwinOracle }
  | { readonly kind: 'unpaired_external_required' }

/** Closed disposition of one ground-truth finding against its clean twins. */
export type PairDisposition =
  | { readonly kind: 'eligible'; readonly rejectedTwins: number }
  | { readonly kind: 'eligible_self_twin'; readonly oracle: SelfTwinOracle }
  | {
      readonly kind: 'target_unconfirmed'
      readonly target: Exclude<ProofGtVerdictKind, 'confirmed'>
    }
  | { readonly kind: 'twin_absent' }
  | { readonly kind: 'twin_unreplayable'; readonly unreplayableTwins: number }
  | { readonly kind: 'twin_confirmed'; readonly confirmedTwins: number }

export type PairDispositionKind = PairDisposition['kind']

export const PAIR_DISPOSITION_KINDS: readonly PairDispositionKind[] = [
  'eligible',
  'eligible_self_twin',
  'target_unconfirmed',
  'twin_absent',
  'twin_unreplayable',
  'twin_confirmed',
]

function assertNever(v: never, what: string): never {
  throw new Error(`unknown proof-gt ${what} ${JSON.stringify(v)}`)
}

function classifyExternalTwins(twinVerdicts: readonly ProofGtVerdictKind[]): PairDisposition {
  if (twinVerdicts.length === 0) return { kind: 'twin_absent' }
  let confirmed = 0
  let unreplayable = 0
  for (const v of twinVerdicts) {
    switch (v) {
      case 'confirmed':
        confirmed++
        break
      case 'unreplayable':
        unreplayable++
        break
      case 'rejected':
        break
      default:
        assertNever(v, 'verdict')
    }
  }
  if (confirmed > 0) return { kind: 'twin_confirmed', confirmedTwins: confirmed }
  if (unreplayable > 0) return { kind: 'twin_unreplayable', unreplayableTwins: unreplayable }
  return { kind: 'eligible', rejectedTwins: twinVerdicts.length }
}

/**
 * External twins: `eligible` requires a confirmed target AND >= 1 twin AND every twin explicitly rejected; a confirming
 * twin outranks an unreplayable one (a reproduced FP, not merely missing evidence). An in-snapshot clean twin is
 * `eligible_self_twin` (credited only under the bundle-wide decoy gate, see `pairAccounting`); a finding whose oracle
 * needs an external twin and has none is `twin_absent`.
 */
export function classifyPair(
  targetVerdict: ProofGtVerdictKind,
  provenance: TwinProvenance,
): PairDisposition {
  if (targetVerdict !== 'confirmed') return { kind: 'target_unconfirmed', target: targetVerdict }
  switch (provenance.kind) {
    case 'external_decoy_cassettes':
      return classifyExternalTwins(provenance.twinVerdicts)
    case 'in_snapshot_clean_twin':
      return { kind: 'eligible_self_twin', oracle: provenance.oracle }
    case 'unpaired_external_required':
      return { kind: 'twin_absent' }
    default:
      return assertNever(provenance, 'twin provenance')
  }
}

export interface DecoyGate {
  readonly decoysChecked: number
  readonly fpP0: number
  readonly explicitlyRejectedTwins: number
  /** `decoysChecked > 0 && fpP0 === 0 && explicitlyRejectedTwins === decoysChecked`. */
  readonly passed: boolean
}

/** The 0-FP hard gate over every replayed decoy verdict (orphan decoys included); no decoy verdict never passes. */
export function decoyGate(decoyVerdicts: readonly ProofGtVerdictKind[]): DecoyGate {
  const fpP0 = decoyVerdicts.filter(v => v === 'confirmed').length
  const explicitlyRejectedTwins = decoyVerdicts.filter(v => v === 'rejected').length
  const decoysChecked = decoyVerdicts.length
  return {
    decoysChecked,
    fpP0,
    explicitlyRejectedTwins,
    passed: decoysChecked > 0 && fpP0 === 0 && explicitlyRejectedTwins === decoysChecked,
  }
}

export interface PairRow {
  readonly caseId: string
  readonly app: string
  readonly findingId: string
  /** Foundry `paired_finding_ids`: the ground-truth finding ids a decoy is the clean twin of (empty = legacy). */
  readonly pairedFindingIds: readonly string[]
  readonly isDecoy: boolean
  /** The snapshot's kernel oracle (`KernelInputSnapshotV1.oracle`). */
  readonly kernelOracle: string
  readonly verdictKind: ProofGtVerdictKind
}

const pairKey = (app: string, findingId: string): string => `${app}\0${findingId}`

/** Join keys of a decoy: every `(app, pairedId)`, or the legacy `(app, findingId)` when it carries no paired ids. */
const decoyKeys = (r: PairRow): readonly string[] =>
  r.pairedFindingIds.length > 0
    ? r.pairedFindingIds.map(id => pairKey(r.app, id))
    : [pairKey(r.app, r.findingId)]

/** Per-row twin provenance of every ground-truth finding (decoys map to null). */
function twinProvenances(rows: readonly PairRow[]): (TwinProvenance | null)[] {
  const twins = new Map<string, PairRow[]>()
  for (const r of rows) {
    if (!r.isDecoy) continue
    for (const k of new Set(decoyKeys(r))) {
      const list = twins.get(k)
      if (list === undefined) twins.set(k, [r])
      else list.push(r)
    }
  }
  return rows.map(r => {
    if (r.isDecoy) return null
    const matched = twins.get(pairKey(r.app, r.findingId)) ?? []
    if (matched.length > 0) {
      return {
        kind: 'external_decoy_cassettes',
        matchedTwinIds: matched.map(t => t.caseId),
        twinVerdicts: matched.map(t => t.verdictKind),
      }
    }
    const oracle = asSelfTwinOracle(r.kernelOracle)
    return oracle === null
      ? { kind: 'unpaired_external_required' }
      : { kind: 'in_snapshot_clean_twin', oracle }
  })
}

/**
 * Accounting self-check. `zero_twin_key_overlap`: decoys and confirmed findings exist, at least one decoy belongs to an
 * oracle that needs an EXTERNAL twin, yet no finding joins any decoy by key, so every external pair silently collapses
 * to `twin_absent` (the 0/136 `DECOY-NNN` vs `VULN-NNN` key-schema mismatch). `no_decoys_replayed`: the rows hold no
 * decoy (a findings-only bundle or filter), so 0 FP is unproven and the decoy gate did not pass.
 */
export interface AccountingHealth {
  readonly status: 'ok' | 'zero_twin_key_overlap' | 'no_decoys_replayed'
  /** Findings that joined >= 1 external decoy by key (any verdict). */
  readonly externalKeyOverlap: number
  readonly decoysChecked: number
  readonly confirmedFindings: number
  /** Raw (pre-gate) dispositions; credit additionally requires the decoy gate. */
  readonly selfTwinnedEligible: number
  readonly externalPairedEligible: number
}

export interface PairAccounting {
  readonly dispositions: readonly (PairDisposition | null)[]
  /** Per row: true iff this finding counts toward `provable0fp`. */
  readonly credited: readonly boolean[]
  readonly gate: DecoyGate
  readonly provable0fp: number
  /** Credited counts: `external + selfTwinned === provable0fp`; both 0 whenever `fpP0 > 0`. */
  readonly provableBreakdown: { readonly externalPaired: number; readonly selfTwinned: number }
  readonly accountingHealth: AccountingHealth
}

/**
 * The ONE pair-accounting fold. Strict 0.0% FP: any confirming decoy (`fpP0 > 0`) credits ZERO provable findings; an
 * external pair is credited when `eligible` under `fpP0 === 0`; a self-twin only when the whole decoy gate passed.
 */
export function pairAccounting(rows: readonly PairRow[]): PairAccounting {
  const provenances = twinProvenances(rows)
  const dispositions = provenances.map((p, i) =>
    p === null ? null : classifyPair(rows[i]!.verdictKind, p),
  )
  const gate = decoyGate(rows.filter(r => r.isDecoy).map(r => r.verdictKind))
  let externalPairedEligible = 0
  let selfTwinnedEligible = 0
  let externalKeyOverlap = 0
  let externalPaired = 0
  let selfTwinned = 0
  const credited = dispositions.map((d, i) => {
    if (provenances[i]?.kind === 'external_decoy_cassettes') externalKeyOverlap++
    if (d === null) return false
    if (d.kind === 'eligible') {
      externalPairedEligible++
      if (gate.fpP0 === 0) return (externalPaired++, true)
    } else if (d.kind === 'eligible_self_twin') {
      selfTwinnedEligible++
      if (gate.passed) return (selfTwinned++, true)
    }
    return false
  })
  const confirmedFindings = rows.filter(r => !r.isDecoy && r.verdictKind === 'confirmed').length
  const externalDecoys = rows.some(r => r.isDecoy && asSelfTwinOracle(r.kernelOracle) === null)
  const broken =
    confirmedFindings > 0 &&
    externalDecoys &&
    externalKeyOverlap === 0 &&
    externalPairedEligible === 0
  return {
    dispositions,
    credited,
    gate,
    provable0fp: externalPaired + selfTwinned,
    provableBreakdown: { externalPaired, selfTwinned },
    accountingHealth: {
      status:
        gate.decoysChecked === 0 ? 'no_decoys_replayed' : broken ? 'zero_twin_key_overlap' : 'ok',
      externalKeyOverlap,
      decoysChecked: gate.decoysChecked,
      confirmedFindings,
      selfTwinnedEligible,
      externalPairedEligible,
    },
  }
}

/**
 * Dense fold of index-addressed replay results: `merged` must hold exactly `total` defined slots. `.map()` /
 * `Array.from` over a holey array skip or paper over holes, so this checks every index explicitly and fails closed.
 */
export function denseReplayResults<T>(merged: readonly (T | undefined)[], total: number): T[] {
  if (merged.length !== total) {
    throw new Error(
      `proof-gt replay: ${merged.length} result slot(s) for ${total} dispatched cassette(s)`,
    )
  }
  const out: T[] = []
  for (let i = 0; i < merged.length; i++) {
    const r = merged[i]
    if (!(i in merged) || r === undefined)
      throw new Error(`proof-gt replay: missing result for cassette ${i}`)
    out.push(r)
  }
  return out
}
