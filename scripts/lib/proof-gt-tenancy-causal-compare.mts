/**
 * P2-2C P-2e: offline side-by-side replay of every recorded `schemaVersion: 1` tenancy-family Proof-GT cassette through
 * the legacy `evaluateTenancyCanary` replay (`replayCassette`) AND the causal `evaluateTenancyCanaryEffect`
 * (`tenancyCausalReplayOfSnapshot`, the shared lossless mapper), so the legacy `tenancy-canary.ts` deletion (2C-2) is
 * measured on recorded cassettes before it lands. `scripts/proof-gt-replay.mts --compare-tenancy-causal` drives it.
 *
 * Pure and `$0`: zero network, zero LLM. The 0.0% FP gate is strict: ANY decoy confirmed by either path fails it. Every
 * legacy-confirmed finding the causal effect does not confirm is bucketed by its exact typed `unmapped` / rejection
 * reason (`tenancyCausalBucket`). Fails closed: malformed records, duplicate `caseId`s, and snapshots the single reader
 * refuses throw `ProofGtCassetteError`; any other throw while replaying is the kernel throwing (`ProofGtKernelThrew`).
 */
import { kernelFamilyOf } from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { tenancyCausalBucket } from './legacy-tenancy-canary-causal.ts'
import { ProofGtCassetteError, streamProofGtCassetteRecords } from './proof-gt-cassette-stream.mts'
import {
  cassetteSelected,
  decodeCassetteRecord,
  type ProofGtCassetteV1,
  type ProofGtReplaySelection,
  replayCassette,
} from './proof-gt-cassette.mts'
import { tenancyCausalReplayOfSnapshot } from './proof-gt-legacy-v1-upcast.mts'
import { ProofGtKernelThrew } from './proof-gt-replay-worker.mts'

export const TENANCY_CAUSAL_COMPARE_SCHEMA = 'proof_gt_tenancy_causal_compare_v1'

/** One replayed tenancy cassette: the legacy verdict and the causal effect's bucket side by side. */
export interface TenancyCausalCompareCase {
  readonly caseId: string
  readonly app: string
  readonly isDecoy: boolean
  readonly legacyConfirmed: boolean
  readonly causalConfirmed: boolean
  /** `confirmed`, `rejected:<code>:<reason>`, or `unmapped:<kind>[:<mode|slot>]`. */
  readonly causal: string
}

export interface TenancyCausalCompareReport {
  readonly schema: typeof TENANCY_CAUSAL_COMPARE_SCHEMA
  readonly cassettes: string
  readonly cassettesLoaded: number
  readonly tenancyCases: number
  readonly findings: number
  readonly decoys: number
  readonly legacy: { readonly confirmedTp: number; readonly confirmedDecoys: number }
  readonly causal: { readonly confirmedTp: number; readonly confirmedDecoys: number }
  /** Findings the causal effect confirms that the legacy replay rejects. */
  readonly causalOnlyTp: number
  /** Legacy-confirmed findings the causal effect does not confirm, by exact causal bucket. */
  readonly legacyTpNotCausal: Readonly<Record<string, number>>
  /** Every decoy either path confirms (the strict 0.0% FP gate). */
  readonly fpDecoys: readonly {
    readonly caseId: string
    readonly legacy: boolean
    readonly causal: boolean
  }[]
  readonly gatePassed: boolean
  readonly cases: readonly TenancyCausalCompareCase[]
}

/** Cheap pre-filter on the raw capsule's `oracle` tag; `tenancyCausalReplayOfSnapshot` stays the authoritative check. */
const rawTenancyFamily = (c: ProofGtCassetteV1): boolean => {
  const oracle = (c.snapshot as { readonly oracle?: unknown }).oracle
  return typeof oracle === 'string' && kernelFamilyOf(oracle) === 'tenancy_canary'
}

function compareOne(c: ProofGtCassetteV1, where: string): TenancyCausalCompareCase | null {
  try {
    const { snapshot, verdict } = replayCassette(c)
    const causal = tenancyCausalReplayOfSnapshot(snapshot)
    if (causal === null) return null
    return {
      caseId: c.caseId,
      app: c.app,
      isDecoy: c.isDecoy,
      legacyConfirmed: verdict.kind === 'confirmed',
      causalConfirmed: causal.kind === 'confirmed',
      causal: tenancyCausalBucket(causal),
    }
  } catch (err) {
    if (err instanceof ProofGtCassetteError) throw err
    const text = err instanceof Error ? err.message : String(err)
    throw new ProofGtKernelThrew(`${where}: kernel threw during tenancy causal compare: ${text}`, {
      cause: err,
    })
  }
}

/** Replay every selected tenancy-family cassette under `path` through both paths (see the module doc). */
export async function compareTenancyCausal(
  path: string,
  select: ProofGtReplaySelection,
): Promise<TenancyCausalCompareReport> {
  const seen = new Set<string>()
  const cases: TenancyCausalCompareCase[] = []
  for await (const record of streamProofGtCassetteRecords(path)) {
    const c = decodeCassetteRecord(record)
    if (seen.has(c.caseId)) throw new ProofGtCassetteError(`duplicate cassette caseId ${c.caseId}`)
    seen.add(c.caseId)
    if (!cassetteSelected(c, select) || !rawTenancyFamily(c)) continue
    const row = compareOne(c, record.where)
    if (row !== null) cases.push(row)
  }
  const findings = cases.filter(r => !r.isDecoy)
  const decoys = cases.filter(r => r.isDecoy)
  const legacyTpNotCausal: Record<string, number> = {}
  for (const r of findings)
    if (r.legacyConfirmed && !r.causalConfirmed)
      legacyTpNotCausal[r.causal] = (legacyTpNotCausal[r.causal] ?? 0) + 1
  const fpDecoys = decoys
    .filter(r => r.legacyConfirmed || r.causalConfirmed)
    .map(r => ({ caseId: r.caseId, legacy: r.legacyConfirmed, causal: r.causalConfirmed }))
  return {
    schema: TENANCY_CAUSAL_COMPARE_SCHEMA,
    cassettes: path,
    cassettesLoaded: seen.size,
    tenancyCases: cases.length,
    findings: findings.length,
    decoys: decoys.length,
    legacy: {
      confirmedTp: findings.filter(r => r.legacyConfirmed).length,
      confirmedDecoys: decoys.filter(r => r.legacyConfirmed).length,
    },
    causal: {
      confirmedTp: findings.filter(r => r.causalConfirmed).length,
      confirmedDecoys: decoys.filter(r => r.causalConfirmed).length,
    },
    causalOnlyTp: findings.filter(r => r.causalConfirmed && !r.legacyConfirmed).length,
    legacyTpNotCausal: Object.fromEntries(
      Object.entries(legacyTpNotCausal).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])),
    ),
    fpDecoys,
    gatePassed: fpDecoys.length === 0,
    cases,
  }
}

/** The stdout text summary of a compare report. */
export function renderTenancyCausalCompare(r: TenancyCausalCompareReport): string {
  const out = [
    `proof-gt-replay tenancy-causal: tenancyCases=${r.tenancyCases} findings=${r.findings} decoys=${r.decoys} ` +
      `legacyTp=${r.legacy.confirmedTp} causalTp=${r.causal.confirmedTp} causalOnlyTp=${r.causalOnlyTp} ` +
      `legacyFp=${r.legacy.confirmedDecoys} causalFp=${r.causal.confirmedDecoys} ` +
      `gate=${r.gatePassed ? 'pass' : 'FAIL'} loaded=${r.cassettesLoaded}`,
  ]
  for (const [bucket, n] of Object.entries(r.legacyTpNotCausal))
    out.push(`  legacy-tp-not-causal ${bucket}: ${n}`)
  for (const d of r.fpDecoys)
    out.push(`FP_DECOY ${d.caseId} legacy=${d.legacy} causal=${d.causal}`)
  return `${out.join('\n')}\n`
}
