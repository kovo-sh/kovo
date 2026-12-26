/**
 * Host verify-plane KIS wiring + body codec shared by live tenancy / RBAC verification.
 *
 * `liveKernelKisTaps` is the ONE live Kernel-Input Snapshot wiring for host-brokered tenancy / RBAC /
 * header_contract / causal_authz (browser_exec included) verification
 * (`persistV11Kis`, best-effort and secret-free), and `parseJsonSafe` decodes a raw JSON or clean RSC Flight NDJSON
 * response body. The offline v11 claim adjudicator that used to live here had no production caller and is deleted;
 * golden replays call the pure kernel oracles directly (`scripts/lib/golden-kernel-corpus.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { readFlightRows } from '../../core/http/flight-framing.ts'
import { decodeNextFlightPayload, isFlightMediaType } from '../../core/http/next-flight.ts'
import type {
  CausalProofFacadeResult, CausalProofRequest, IntraTenantRbacInput,
  IntraTenantRbacVerdict, TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import {
  captureCausalProofSnapshot, captureIntraTenantRbacSnapshot,
  captureTenancyCanarySnapshot, saveKernelInputSnapshot,
  type KernelInputSnapshotV1, type KisCaptureMeta, type KisOracle, type KisPersona,
} from '../replay/kernel-input-snapshot.ts'
import { ContractViolationError } from '../../core/contracts/index.ts'
import {
  checkKisParity, readBackPersistedKis, type KisReadBack, type KisReadBackStore,
} from '../replay/kis-live-parity.ts'
import type { KernelInputSnapshotRow } from '../../store.ts'
import { captureScenarioSnapshot, type KisScenarioEvaluation } from '../replay/kis-extended-capsules.ts'
import type { SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'

/** Persona roster a KIS capture records (handle -> vault persona; secrets are never read). */
type KisPersonas = ReadonlyMap<string, ResolvedPersona>

/** Structured result of one best-effort KIS persist (secret-free: codes and sizes only). */
export type V11KisPersistResult =
  | {
    readonly saved: true; readonly oracle: KisOracle; readonly snapshotId: KisSnapshotId
    /** The stored row, read back out of the store and replayed. */
    readonly readBack: KisReadBack
  }
  | {
    readonly saved: false; readonly oracle: KisOracle
    /** The decisive probe of the capsule that was lost; `null`: the capture itself failed, so none is known. */
    readonly probe: string | null
    readonly reason: 'snapshot_over_cap' | 'run_storage_ceiling_clipped' | 'persist_failed'
    readonly bytes?: number; readonly errorName?: string
  }

/** A `kernel_input_snapshots` row id minted by the run store's insert (never a caller- or model-supplied string). */
export type KisSnapshotId = string & { readonly __brand: 'KisSnapshotId' }
/** Brand the id of a row the run store itself just inserted. */
const kisSnapshotIdOf = (row: KernelInputSnapshotRow): KisSnapshotId =>
  row.id as KisSnapshotId
/** Seam settlements that never reached a kernel evaluation (the round was refused before any oracle ran). */
export type PreKernelStage =
  | 'oracle_unroutable' | 'seam_fact_log_absent'
/** Why a kernel-evaluated settlement has no persisted KIS capsule (replay counts it as `unreplayableNewRun`). */
export type KisUncapturedReason = 'no_decisive_probe' | 'no_snapshot_for_probe' | 'storage_ceiling_clipped'
/**
 * Emit-time linkage of one final verdict (`v9.option7.verify_result_linkage`) to the KIS capsule its decisive kernel
 * evaluation persisted. FP firewall: a `pre_kernel_reject` NEVER carries a confirmed verdict (enforced at emit time
 * and by `scripts/lib/replay-gate2-transcripts.mts`).
 */
export type VerifyResultLinkage =
  | { readonly kind: 'linked'; readonly kisId: KisSnapshotId }
  | { readonly kind: 'pre_kernel_reject'; readonly stage: PreKernelStage }
  | { readonly kind: 'uncaptured'; readonly reason: KisUncapturedReason }
/** The linkage variants a kernel-evaluated settlement may carry (a pre-kernel reject is never one of them). */
export type KernelVerdictLinkage = Exclude<VerifyResultLinkage, { readonly kind: 'pre_kernel_reject' }>

/** Where live `tenancy_canary` / `intra_tenant_rbac_bfla` kernel inputs land (`kernel_input_snapshots` in `kovo.sqlite`). */
export interface V11KisSink {
  readonly store: KisReadBackStore
  readonly runId: string
  readonly opId?: string | null
  /** Structured persist outcome, saved or not; a callback that throws surfaces as a secret-free `process.emitWarning`. */
  readonly onResult: (result: V11KisPersistResult) => void
}

/** `err`'s name, for a structured report; a `soundness` breach is no diagnostic failure and rethrows. */
function reportableErrorName(err: unknown): string {
  if (err instanceof ContractViolationError && err.violation.severity === 'soundness') throw err
  return err instanceof Error ? err.name : typeof err
}

/**
 * Best-effort diagnostic capture: a capture / sanitize / persist failure is reported structurally (never swallowed,
 * never thrown) so diagnostic persistence can never fail an adjudication. The one exception is a `soundness` contract:
 * a live rejection whose saved copy confirms (`kis-live-parity.ts`) throws, after the row was reported. Returns the
 * reported result; `null`: no sink is bound.
 */
export function persistV11Kis(
  ctx: { readonly kisSink: V11KisSink | undefined; readonly personas: KisPersonas }, oracle: KisOracle,
  capture: (personas: readonly KisPersona[]) => KernelInputSnapshotV1,
): V11KisPersistResult | null {
  const sink = ctx.kisSink
  if (!sink) return null
  let result: V11KisPersistResult
  let live: KernelInputSnapshotV1 | null = null
  try {
    const personas: KisPersona[] = [...ctx.personas].map(([handle, p]) => ({
      handle, tenantRef: p.tenantRef ?? null, role: typeof p.privilege === 'string' && p.privilege.trim() ? p.privilege : null,
    }))
    live = capture(personas)
    const saved = saveKernelInputSnapshot(sink.store, live, { runId: sink.runId })
    result = saved.saved
      ? { saved: true, oracle, snapshotId: kisSnapshotIdOf(saved.row), readBack: readBackPersistedKis(sink.store, saved.row, live) }
      : { saved: false, oracle, probe: live.claims.probe, reason: saved.reason, bytes: saved.bytes }
  } catch (err) {
    result = {
      saved: false, oracle, probe: live?.claims.probe ?? null, reason: 'persist_failed', errorName: reportableErrorName(err),
    }
  }
  try {
    sink.onResult(result)
  } catch (err) {
    process.emitWarning(`KIS onResult callback threw (${reportableErrorName(err)})`, { code: 'KOVO_KIS_PERSIST' })
  }
  if (live !== null && result.saved) checkKisParity(live, result.readBack.parity)
  return result
}

/** Observer callbacks of `evaluateLiveTenancyOrRbac` (structurally identical to its `onRbacKernel` / `onTenancyCanaryEvaluated`). */
export interface LiveKernelKisTaps {
  readonly onRbacKernel: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void
  readonly onTenancyCanaryEvaluated: (
    i: TenancyCanaryInput, v: TenancyCanaryVerdict, b: SealedHostBindingLedger, c: RunGrantIsolationCustody,
  ) => void
  readonly onProjectorSettled: (s: KernelInputSnapshotV1) => void
  readonly onCausalProofEvaluated: (r: CausalProofRequest, v: CausalProofFacadeResult) => void
  readonly onScenarioOracleEvaluated: (e: KisScenarioEvaluation) => void
}

/** A projector-captured capsule under the run's opId and persona roster (a rostered handle wins over a wire-derived one). */
function withRunContext(s: KernelInputSnapshotV1, opId: string | null, roster: readonly KisPersona[]): KernelInputSnapshotV1 {
  const known = new Set(roster.map(p => p.handle))
  return { ...s, opId: opId ?? s.opId, personas: [...roster, ...s.personas.filter(p => !known.has(p.handle))] }
}

/**
 * The ONE live KIS wiring for host-brokered tenancy / RBAC verification: every kernel evaluation (confirmed AND
 * rejected) persists a secret-free capsule through `persistV11Kis`. `getSink` is read per evaluation so a lazily
 * minted run sink (`verify_finding`) is honoured; an absent sink makes both taps inert.
 */
export function liveKernelKisTaps(
  getSink: () => V11KisSink | undefined, personas: KisPersonas,
): LiveKernelKisTaps {
  // `opId: null` falls back to the kernel's protocol-aware `operationKey` inside the capture.
  const tap = (oracle: KisOracle, capture: (opId: string | null, ps: readonly KisPersona[]) => KernelInputSnapshotV1): void => {
    const kisSink = getSink()
    persistV11Kis({ kisSink, personas }, oracle, ps => capture(kisSink?.opId ?? null, ps))
  }
  return {
    onRbacKernel: (i, v) => tap('intra_tenant_rbac_bfla', (opId, ps) => captureIntraTenantRbacSnapshot(i, v, { opId, personas: ps })),
    onTenancyCanaryEvaluated: (i, v, bindingLedger, runGrantCustody) =>
      tap('tenancy_canary', (opId, ps) => captureTenancyCanarySnapshot(i, v, { opId, personas: ps, bindingLedger, runGrantCustody })),
    onProjectorSettled: s => tap(s.oracle, (opId, ps) => withRunContext(s, opId, ps)),
    onCausalProofEvaluated: (r, v) => tap('causal_authz', (opId, ps) => captureCausalProofSnapshot(r, v, { opId, personas: ps })),
    onScenarioOracleEvaluated: e => tap(e.family, (opId, ps) => captureScenarioSnapshot(e, { opId, personas: ps })),
  }
}

/** Real wire facts of a recorded response: its response headers and the request origin (host fact log). */
interface RecordedResponseWire {
  readonly headers: Readonly<Record<string, string>>
  readonly origin: string
}

/**
 * Parse a raw JSON object/array body, or an RSC Flight body (its first data row, `undefined` on any error /
 * auth-denial / redirect frame). With `wire` and a `text/x-component` response the Flight decode reads the real
 * headers and request origin; a header-less body decodes as Flight only when the shared framer (`readFlightRows`)
 * frames all of it, untruncated. Anything else is `undefined`.
 */
export function parseJsonSafe(raw: string | null | undefined, wire?: RecordedResponseWire): unknown {
  if (!raw) return undefined
  const t = raw.trim()
  if (!t) return undefined
  if (t[0] === '{' || t[0] === '[') { try { return JSON.parse(t) } catch { return undefined } }
  if (wire && isFlightMediaType(wire.headers)) return decodeNextFlightPayload(raw, undefined, wire.origin)
  const framed = readFlightRows(t)
  return !framed.truncated && framed.unframed === 0 && framed.rows.length > 0 ? decodeNextFlightPayload(t) : undefined
}
