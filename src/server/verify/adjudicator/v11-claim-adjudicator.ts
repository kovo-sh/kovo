/**
 * Host verify-plane KIS wiring + body codec shared by live tenancy / RBAC verification.
 *
 * `liveKernelKisTaps` is the ONE live Kernel-Input Snapshot wiring for host-brokered tenancy / RBAC verification
 * (`persistV11Kis`, best-effort and secret-free), and `parseJsonSafe` decodes a raw JSON or clean RSC Flight NDJSON
 * response body. The offline v11 claim adjudicator that used to live here had no production caller and is deleted;
 * golden replays call the pure kernel oracles directly (`scripts/lib/golden-kernel-corpus.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import type {
  IntraTenantRbacInput, IntraTenantRbacVerdict, TenancyCanaryInput, TenancyCanaryVerdict,
} from '../../kernel/index.ts'
import {
  captureIntraTenantRbacSnapshot, captureTenancyCanarySnapshot, saveKernelInputSnapshot,
  type KernelInputSnapshotV1, type KisPersona, type KisStoreLike,
} from '../replay/kernel-input-snapshot.ts'

/** Persona roster a KIS capture records (handle -> vault persona; secrets are never read). */
type KisPersonas = ReadonlyMap<string, ResolvedPersona>

/** Structured result of one best-effort KIS persist (secret-free: codes and sizes only). */
export type V11KisPersistResult =
  | { readonly saved: true; readonly oracle: string; readonly snapshotId: string }
  | { readonly saved: false; readonly oracle: string; readonly reason: 'snapshot_over_cap' | 'persist_failed'; readonly bytes?: number; readonly errorName?: string }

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

/** Observer callbacks of `evaluateLiveTenancyOrRbac` (structurally identical to its `onRbacKernel` / `onTenancyCanaryEvaluated`). */
export interface LiveKernelKisTaps {
  readonly onRbacKernel: (i: IntraTenantRbacInput, v: IntraTenantRbacVerdict) => void
  readonly onTenancyCanaryEvaluated: (i: TenancyCanaryInput, v: TenancyCanaryVerdict) => void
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
    onTenancyCanaryEvaluated: (i, v) => tap('tenancy_canary', (opId, ps) => captureTenancyCanarySnapshot(i, v, { opId, personas: ps })),
  }
}

/** Next.js RSC Flight NDJSON row (`<hex id>:<payload>`); decoded only by the shared `extractNextActionFlightData` path. */
const FLIGHT_ROW_LINE_RE = /^[0-9a-f]{1,8}:/i
const FLIGHT_MEDIA: Readonly<Record<string, string>> = Object.freeze({ 'content-type': 'text/x-component' })

/**
 * Parse a raw JSON object/array body, or a clean RSC Flight NDJSON body (every non-empty line an `<id>:<payload>` row:
 * its first data row, `undefined` on any error / auth-denial / redirect frame). Anything else is `undefined`.
 */
export function parseJsonSafe(raw: string | null | undefined): unknown {
  if (!raw) return undefined
  const t = raw.trim()
  if (!t) return undefined
  if (t[0] === '{' || t[0] === '[') { try { return JSON.parse(t) } catch { return undefined } }
  const rows = t.split(/\r?\n/).filter(l => l.trim().length > 0)
  return rows.every(l => FLIGHT_ROW_LINE_RE.test(l)) ? extractNextActionFlightData(FLIGHT_MEDIA, t) : undefined
}
