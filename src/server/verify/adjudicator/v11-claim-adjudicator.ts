/**
 * Host verify-plane KIS wiring + body codec shared by live tenancy / RBAC verification.
 *
 * `liveKernelKisTaps` is the ONE live Kernel-Input Snapshot wiring for host-brokered tenancy / RBAC / browser_exec /
 * header_contract / causal_authz verification
 * (`persistV11Kis`, best-effort and secret-free), and `parseJsonSafe` decodes a raw JSON or clean RSC Flight NDJSON
 * response body. The offline v11 claim adjudicator that used to live here had no production caller and is deleted;
 * golden replays call the pure kernel oracles directly (`scripts/lib/golden-kernel-corpus.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { readFlightRows } from '../../core/http/flight-framing.ts'
import { decodeNextFlightPayload, isFlightMediaType } from '../../core/http/next-flight.ts'
import type {
  CausalProofFacadeResult, CausalProofRequest, HeaderContractInput, HeaderContractVerdict, IntraTenantRbacInput,
  IntraTenantRbacVerdict, TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import type {
  NonAuthzSnapshotRequest, NonAuthzSnapshotTap, NonAuthzSnapshotVerdict,
} from '../inline/non-authz-dispatch.ts'
import {
  captureBrowserExecSnapshot, captureCausalProofSnapshot, captureHeaderContractSnapshot, captureIntraTenantRbacSnapshot,
  captureOobCustodySnapshot,
  captureTenancyCanarySnapshot, saveKernelInputSnapshot,
  type KernelInputSnapshotV1, type KisCaptureMeta, type KisPersona, type KisStoreLike,
} from '../replay/kernel-input-snapshot.ts'
import { captureScenarioSnapshot, type KisScenarioEvaluation } from '../replay/kis-extended-capsules.ts'
import type { SealedHostBindingLedger } from '../coding-prove/prove-binding-ledger.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'

/** Persona roster a KIS capture records (handle -> vault persona; secrets are never read). */
type KisPersonas = ReadonlyMap<string, ResolvedPersona>

/** Structured result of one best-effort KIS persist (secret-free: codes and sizes only). */
export type V11KisPersistResult =
  | { readonly saved: true; readonly oracle: string; readonly snapshotId: string }
  | { readonly saved: false; readonly oracle: string; readonly reason: 'snapshot_over_cap' | 'persist_failed'; readonly bytes?: number; readonly errorName?: string }

/** A `kernel_input_snapshots` row id minted by the run store's insert (never a caller- or model-supplied string). */
export type KisSnapshotId = string & { readonly __brand: 'KisSnapshotId' }
/** Brand the id of a row the run store itself just inserted. */
export const kisSnapshotIdOf = (row: ReturnType<KisStoreLike['insertKernelInputSnapshot']>): KisSnapshotId =>
  row.id as KisSnapshotId
/** Seam settlements that never reached a kernel evaluation (the round was refused before any oracle ran). */
export type PreKernelStage = 'oracle_unroutable' | 'seam_fact_log_absent' | 'auto_matrix_no_wire_leak'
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
  readonly store: KisStoreLike
  readonly runId: string
  readonly opId?: string | null
  /** Structured persist outcome; when absent, failures surface as a secret-free `process.emitWarning`. */
  readonly onResult?: (result: V11KisPersistResult) => void
}

/**
 * Best-effort diagnostic capture: a capture / sanitize / persist failure is reported structurally (never swallowed,
 * never thrown) so diagnostic persistence can never fail an adjudication.
 */
export function persistV11Kis(
  ctx: { readonly kisSink: V11KisSink | undefined; readonly personas: KisPersonas }, oracle: string,
  capture: (personas: readonly KisPersona[]) => KernelInputSnapshotV1,
): void {
  const sink = ctx.kisSink
  if (!sink) return
  let result: V11KisPersistResult
  try {
    const personas: KisPersona[] = [...ctx.personas].map(([handle, p]) => ({
      handle, tenantRef: p.tenantRef ?? null, role: typeof p.privilege === 'string' && p.privilege.trim() ? p.privilege : null,
    }))
    const saved = saveKernelInputSnapshot(sink.store, capture(personas), { runId: sink.runId })
    result = saved.saved
      ? { saved: true, oracle, snapshotId: saved.row.id }
      : { saved: false, oracle, reason: saved.reason, bytes: saved.bytes }
  } catch (err) {
    result = { saved: false, oracle, reason: 'persist_failed', errorName: err instanceof Error ? err.name : typeof err }
  }
  try {
    if (sink.onResult) sink.onResult(result)
    else if (!result.saved) process.emitWarning(`KIS ${oracle} snapshot not persisted: ${result.reason}`, { code: 'KOVO_KIS_PERSIST' })
  } catch (err) {
    process.emitWarning(`KIS onResult callback threw (${err instanceof Error ? err.name : typeof err})`, { code: 'KOVO_KIS_PERSIST' })
  }
}

/** C94 M6: one non-authz kernel evaluation -> its family's key-safe capsule (exhaustive over the recorded families). */
function captureNonAuthzSnapshot(
  req: NonAuthzSnapshotRequest, v: NonAuthzSnapshotVerdict, meta: KisCaptureMeta,
): KernelInputSnapshotV1 {
  switch (req.family) {
    case 'browser_exec': return captureBrowserExecSnapshot(req.input, v, meta)
    case 'oob_custody': return captureOobCustodySnapshot(req.input, v, meta)
    default: {
      const unrecorded: never = req
      throw new TypeError(`kis: no capsule for non-authz family ${JSON.stringify(unrecorded)}`)
    }
  }
}

/** Observer callbacks of `evaluateLiveTenancyOrRbac` (structurally identical to its `onRbacKernel` / `onTenancyCanaryEvaluated`). */
export interface LiveKernelKisTaps {
  readonly onRbacKernel: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void
  readonly onTenancyCanaryEvaluated: (
    i: TenancyCanaryInput, v: TenancyCanaryVerdict, b: SealedHostBindingLedger, c: RunGrantIsolationCustody,
  ) => void
  readonly onNonAuthzEvaluated: NonAuthzSnapshotTap
  readonly onHeaderContractEvaluated: (i: HeaderContractInput, v: HeaderContractVerdict) => void
  readonly onCausalProofEvaluated: (r: CausalProofRequest, v: CausalProofFacadeResult) => void
  readonly onScenarioOracleEvaluated: (e: KisScenarioEvaluation) => void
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
  const tap = (oracle: string, capture: (opId: string | null, ps: readonly KisPersona[]) => KernelInputSnapshotV1): void => {
    const kisSink = getSink()
    persistV11Kis({ kisSink, personas }, oracle, ps => capture(kisSink?.opId ?? null, ps))
  }
  return {
    onRbacKernel: (i, v) => tap('intra_tenant_rbac_bfla', (opId, ps) => captureIntraTenantRbacSnapshot(i, v, { opId, personas: ps })),
    onTenancyCanaryEvaluated: (i, v, bindingLedger, runGrantCustody) =>
      tap('tenancy_canary', (opId, ps) => captureTenancyCanarySnapshot(i, v, { opId, personas: ps, bindingLedger, runGrantCustody })),
    onNonAuthzEvaluated: (req, v) => tap(req.family, (opId, ps) => captureNonAuthzSnapshot(req, v, { opId, personas: ps })),
    onHeaderContractEvaluated: (i, v) =>
      tap('header_contract', (opId, ps) => captureHeaderContractSnapshot(i, v, { opId, personas: ps })),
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
