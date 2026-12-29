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
import type { NonceReflection } from '../../core/coverage/nonce-reflection.ts'
import { readFlightRows } from '../../core/http/flight-framing.ts'
import { decodeNextFlightPayload, isFlightMediaType } from '../../core/http/next-flight.ts'
import type {
  CausalProofFacadeResult, CausalProofRequest, TenancyCanaryInput,
  TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import { captureCausalProofSnapshot, captureTenancyCanarySnapshot, type KernelInputSnapshotV1, type KisOracle, type KisPersona } from '../replay/kernel-input-snapshot.ts'
import type { KisReadBack, KisReadBackStore } from '../replay/kis-live-parity.ts'
import type { KisOperation, KisSaveThread } from '../replay/kis-save-thread.ts'
import { captureScenarioSnapshot, type KisScenarioEvaluation } from '../replay/kis-extended-capsules.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'
import type { ProberIdentitiesByPersona } from '../fact-log-prober-identity.ts'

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

/** Where live `tenancy_canary` kernel inputs land (`kernel_input_snapshots` in `kovo.sqlite`). */
export interface V11KisSink {
  readonly store: KisReadBackStore
  readonly runId: string
  /** Structured persist outcome, saved or not; a callback that throws surfaces as a secret-free `process.emitWarning`. */
  readonly onResult: (result: V11KisPersistResult) => void
}

/** Where the capsules of one run go, and on which thread they are made. */
export interface KisSaveContext {
  readonly saves: KisSaveThread
  /** Read when a save's turn comes, so it sees what every earlier save of the run stored; `undefined`: none is bound. */
  readonly kisSink: () => V11KisSink | undefined
  readonly personas: KisPersonas
  /** Which operation the row is stored under. */
  readonly operation: KisOperation
}

/**
 * Best-effort diagnostic capture: taken now, saved in its turn off the event loop (`kis-save-thread.ts`). A capture /
 * sanitize / persist failure is reported structurally (never swallowed, never thrown) so diagnostic persistence can never
 * fail an adjudication. The one exception is a `soundness` contract: a live rejection whose saved copy confirms
 * (`kis-live-parity.ts`) rejects, after the row was reported, here and at `KisSaveThread.drain`. Resolves to the reported
 * result; `null`: no sink is bound.
 */
export function persistV11Kis(
  ctx: KisSaveContext, oracle: KisOracle, capture: (personas: readonly KisPersona[]) => KernelInputSnapshotV1,
): Promise<V11KisPersistResult | null> {
  const personas = (): KisPersona[] => [...ctx.personas].map(([handle, p]) => ({
    handle, tenantRef: p.tenantRef ?? null, role: typeof p.privilege === 'string' && p.privilege.trim() ? p.privilege : null,
  }))
  const { operation, kisSink: sink } = ctx
  return ctx.saves.save({ oracle, operation, sink, capture: () => capture(personas()) })
}

/** Observer callbacks of `evaluateLiveTenancyOrRbac` (structurally identical to its `onTenancyCanaryEvaluated`). */
export interface LiveKernelKisTaps {
  readonly onTenancyCanaryEvaluated: (
    i: TenancyCanaryInput, v: TenancyCanaryVerdict, c: RunGrantIsolationCustody, ids: ProberIdentitiesByPersona,
  ) => void
  readonly onProjectorSettled: (s: KernelInputSnapshotV1) => void
  readonly onCausalProofEvaluated: (r: CausalProofRequest, v: CausalProofFacadeResult, n?: NonceReflection) => void
  readonly onScenarioOracleEvaluated: (e: KisScenarioEvaluation) => void
}

/** A projector-captured capsule under the run's persona roster (a rostered handle wins over a wire-derived one). */
function withRoster(s: KernelInputSnapshotV1, roster: readonly KisPersona[]): KernelInputSnapshotV1 {
  const known = new Set(roster.map(p => p.handle))
  return { ...s, personas: [...roster, ...s.personas.filter(p => !known.has(p.handle))] }
}

/**
 * The ONE live KIS wiring for host-brokered tenancy / RBAC verification: every kernel evaluation (confirmed AND
 * rejected) persists a secret-free capsule through `persistV11Kis`. A tap only starts its save: whoever settles on the
 * evaluation awaits `ctx.saves.drain()` first, which is also where a save's `soundness` breach is thrown.
 */
export function liveKernelKisTaps(ctx: KisSaveContext): LiveKernelKisTaps {
  // Every capture leaves `opId` to the kernel's protocol-aware `operationKey`, or `null`.
  const tap = (oracle: KisOracle, capture: (ps: readonly KisPersona[]) => KernelInputSnapshotV1): void =>
    void persistV11Kis(ctx, oracle, capture)
  return {
    onTenancyCanaryEvaluated: (i, v, runGrantCustody, personaIdentities) =>
      tap('tenancy_canary', personas => captureTenancyCanarySnapshot(i, v, { personas, runGrantCustody, personaIdentities })),
    onProjectorSettled: s => tap(s.oracle, ps => withRoster(s, ps)),
    onCausalProofEvaluated: (r, v, nonceReflection) =>
      tap('causal_authz', personas => captureCausalProofSnapshot(r, v, { personas, nonceReflection })),
    onScenarioOracleEvaluated: e => tap(e.family, personas => captureScenarioSnapshot(e, { personas })),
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
