/**
 * The seam's RBAC premise + KIS ports (extracted from `seam-kernel-port.ts`, C62-CORE a):
 *
 *   - `createRoleWitnessPort`  -> the run's live role-denial ledger bound as the prove host's `getRoleDenialWitnesses`.
 *                                 `bound` exposes BOTH host-recorded same-tenant denial witnesses and the ledger's
 *                                 attested custody-anchored alive probe target per `(credKey, origin)`; a seam without
 *                                 a ledger is explicitly `unavailable` (no silent empty-ledger fallback). C105 W0: the
 *                                 ledger may also hold Phase-0 captures (`backfillRoleDenialLedgerFromPhase0`, bound to
 *                                 attested fingerprint + auth generation) whose ids the round's fact log never holds, so
 *                                 the prove host's fact-log merge refuses them (`unsequenced`); `dispatchOrderOf` stays
 *                                 the ledger's own order and never vouches for a backfilled hop's host position.
 *   - `seamKernelSnapshotPort` -> the run's KIS store as the prove host's kernel-snapshot tap (every family the port
 *                                 exposes), bounded by the caller's registered `KIS_RUN_STORAGE_CEILING_BYTES`
 *                                 (`run-safety-budgets.ts`), plus the run's emit-time `VerifyResultLinkage` ledger
 *                                 (decisive probe exchange -> `KisSnapshotId`; once the ceiling clips, an unlinked
 *                                 probe links as `storage_ceiling_clipped`).
 *   - `reportSeamVerdict`      -> one final verdict -> `v9.option7.verify_result` + its linkage record.
 */
import type { KernelInputSnapshotInsert, KernelInputSnapshotRow } from '../../store.ts'
import type { ProveKernelSnapshotPort } from '../../verify/coding-prove/prove-host-core.ts'
import type { ProveRoleWitnessPort } from '../../verify/coding-prove/prove-host-ports.ts'
import {
  kisSnapshotIdOf,
  liveKernelKisTaps,
  type KernelVerdictLinkage,
  type KisSnapshotId,
  type PreKernelStage,
  type V11KisSink,
  type VerifyResultLinkage,
} from '../../verify/adjudicator/v11-claim-adjudicator.ts'
import { liveKisSink } from '../../verify/replay/live-kis-sink.ts'
import {
  KIS_CAS_CODEC,
  KIS_EXCHANGE_TAG,
  KIS_SUBTREE_TAG,
  KisExchangeIntegrityError,
  kisInsertExchangeResolver,
  parseKisSubtree,
  resolveKisExchange,
  type KisExchangeResolver,
} from '../../verify/replay/kis-v3-store-codec.ts'
import type { V9Option7ExecutionSeam } from '../index.ts'
import type { LiveRoleDenialLedger } from '../live-role-denial-ledger.ts'
import { assertNever } from './seam-contracts.ts'
import type { HostConfirmedProofReceipt } from './seam-host-receipt.ts'
import { targetRouteFieldsOf, type VerdictTargetRoute } from './seam-verdict-target-route.ts'
import type { VerifySettlementSource } from './swarm-floor.ts'

/** The ledger surface the role-witness port reads (the run's `LiveRoleDenialLedger`). */
type RoleWitnessLedger = Pick<
  LiveRoleDenialLedger,
  'witnesses' | 'aliveProbeTarget' | 'dispatchOrderOf'
>

export function createRoleWitnessPort(ledger: RoleWitnessLedger | null): ProveRoleWitnessPort {
  if (!ledger) return { kind: 'unavailable', reason: 'seam_live_role_denial_ledger_absent' }
  return {
    kind: 'bound',
    witnesses: filter => ledger.witnesses(filter),
    aliveProbeTarget: (credKey, origin) => ledger.aliveProbeTarget(credKey, origin),
    dispatchOrderOf: ex => ledger.dispatchOrderOf(ex),
  }
}

/** The run's emit-time verdict -> KIS linkage (read once per final verdict). */
export interface SeamKisLinkage {
  linkOf(probeExchangeId: string | null): KernelVerdictLinkage
}

const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** One `kis-cas/v3` node, dereferenced (digest-verified) iff it is a content-addressed `subtree` / `exchange` ref. */
function derefKisNode(node: unknown, resolve: KisExchangeResolver): unknown {
  if (!isRecord(node) || Object.keys(node).length !== 2) return node
  if (node.$kis === KIS_SUBTREE_TAG) return parseKisSubtree(resolveKisExchange(resolve, node.sha256))
  if (node.$kis === KIS_EXCHANGE_TAG) return resolveKisExchange(resolve, node.sha256)
  return node
}

/**
 * The decisive probe exchange id a just-persisted `kis-cas/v3` capsule cites (`claims.probe`), read from its top-level
 * JSON over the insert's own content-addressed bodies: only `claims` (and `probe`) are dereferenced, never the capsule's
 * `facts`. Fail closed (`null`) on any other codec, a non-string probe, a tagged `claims`, or an integrity failure.
 */
function persistedProbeOf(
  insert: KernelInputSnapshotInsert,
  row: KernelInputSnapshotRow,
): string | null {
  const resolve = kisInsertExchangeResolver(insert.exchanges)
  try {
    const root: unknown = JSON.parse(row.snapshotJson)
    if (!isRecord(root) || root.codec !== KIS_CAS_CODEC) return null
    const claims = derefKisNode(root.claims, resolve)
    if (!isRecord(claims) || '$kis' in claims) return null
    const probe = derefKisNode(claims.probe, resolve)
    return typeof probe === 'string' && probe !== '' ? probe : null
  } catch (err) {
    if (err instanceof SyntaxError || err instanceof TypeError) return null
    if (err instanceof KisExchangeIntegrityError) return null
    throw err
  }
}

/**
 * The run's KIS store as the prove host's kernel-snapshot tap: each host kernel evaluation the port exposes (confirmed
 * AND rejected) persists the same secret-free capsule (`liveKisSink`), so the lead tap's `premise_gap` admission
 * replays a rejection and `scripts/check-kis-flips.mts` replays every capsule offline. Write-only: the tap never
 * reads or alters a verdict. Every persisted capsule's store-minted `KisSnapshotId` is indexed by its decisive probe exchange
 * (latest evaluation wins), bounded by `ceilingBytes` of persisted capsule JSON per run.
 */
export function seamKernelSnapshotPort(
  seam: V9Option7ExecutionSeam,
  runId: string,
  bump: (name: string) => void,
  ceilingBytes: number,
): { readonly port: ProveKernelSnapshotPort; readonly linkage: SeamKisLinkage } {
  // Run-scoped: owned by the run's kernel port and released with it; entries bounded by `ceilingBytes`.
  const byProbe = new Map<string, KisSnapshotId>()
  // c111 W0-B: content-addressed bodies already stored for the run (each counted once; bounded by `ceilingBytes`).
  const storedDigests = new Set<string>()
  let persistedBytes = 0
  let clipped = 0
  const linkage: SeamKisLinkage = {
    linkOf: probe => {
      if (probe === null) return { kind: 'uncaptured', reason: 'no_decisive_probe' }
      const kisId = byProbe.get(probe)
      if (kisId) return { kind: 'linked', kisId }
      // Once the ceiling clipped a capsule, an unlinked probe is never claimed as a plain capture gap.
      return {
        kind: 'uncaptured',
        reason: clipped > 0 ? 'storage_ceiling_clipped' : 'no_snapshot_for_probe',
      }
    },
  }
  const personas = seam.swarmRuntime?.personas
  if (!personas) return { port: { kind: 'unavailable', reason: 'seam_personas_absent' }, linkage }
  const getSink = (): V11KisSink | undefined => {
    const sink = liveKisSink(seam.storage, runId)
    if (!sink) return undefined
    if (persistedBytes >= ceilingBytes) {
      bump('kis.run_storage_ceiling_clipped')
      if (++clipped === 1) {
        const detail = { ceilingBytes, persistedBytes }
        seam.storage.event(
          runId,
          'kis.run_storage_ceiling_clipped',
          'KIS run storage ceiling reached',
          detail,
        )
      }
      return undefined
    }
    const store = sink.store
    return {
      ...sink,
      store: {
        insertKernelInputSnapshot: insert => {
          const row = store.insertKernelInputSnapshot(insert)
          persistedBytes += Buffer.byteLength(row.snapshotJson, 'utf8')
          for (const e of insert.exchanges) {
            if (storedDigests.has(e.sha256)) continue
            storedDigests.add(e.sha256)
            persistedBytes += Buffer.byteLength(e.body, 'utf8')
          }
          const probe = persistedProbeOf(insert, row)
          if (probe === null) bump('kis.snapshot_probe_unreadable')
          else byProbe.set(probe, kisSnapshotIdOf(row))
          return row
        },
      },
    }
  }
  const taps = liveKernelKisTaps(getSink, personas)
  const port: ProveKernelSnapshotPort = {
    kind: 'bound',
    onRbacKernel: taps.onRbacKernel,
    onTenancyCanaryEvaluated: taps.onTenancyCanaryEvaluated,
    onNonAuthzEvaluated: taps.onNonAuthzEvaluated,
    onHeaderContractEvaluated: taps.onHeaderContractEvaluated,
    onCausalProofEvaluated: taps.onCausalProofEvaluated,
    onScenarioOracleEvaluated: taps.onScenarioOracleEvaluated,
  }
  return { port, linkage }
}

/** How a final verdict reached settlement: through a kernel evaluation, or refused before any oracle ran. */
export type SeamVerdictPath =
  | { readonly kind: 'kernel'; readonly probeExchangeId: string | null }
  | { readonly kind: 'pre_kernel'; readonly stage: PreKernelStage }

/**
 * Emit-time linkage of one final verdict. FP firewall: a pre-kernel path carrying a confirmed verdict is a seam
 * invariant breach and throws (fail closed: no `pre_kernel_reject` record can ever carry a confirmation).
 */
export function verifyResultLinkageOf(
  confirmed: boolean,
  path: SeamVerdictPath,
  kis: SeamKisLinkage,
): VerifyResultLinkage {
  switch (path.kind) {
    case 'kernel':
      return kis.linkOf(path.probeExchangeId)
    case 'pre_kernel':
      if (confirmed)
        throw new Error(`pre_kernel_reject (${path.stage}) cannot carry a confirmed verdict`)
      return { kind: 'pre_kernel_reject', stage: path.stage }
    default:
      return assertNever(path, 'SeamVerdictPath')
  }
}

/** The seam surface one verdict report writes to (`seam.onEvent` + the bridge counter sink). */
export interface SeamVerdictSink {
  readonly seam: Pick<V9Option7ExecutionSeam, 'onEvent'>
  readonly kis: SeamKisLinkage
  bump(name: string): void
}

/**
 * One final seam verdict -> the run's structured verdict event (`v9.option7.verify_result`, the same secret-free
 * stream), so run forensics / recall / coverage readers see every prove-host and single-hop settlement, followed by
 * its `v9.option7.verify_result_linkage` record (the verdict + its `VerifyResultLinkage`, the offline replay's join).
 * Codes and ids only (never request / response material); neither event alters the verdict. `source` tags the caller
 * (`floor` single-hop differential vs. `agent_prove` proof script) so readers never conflate them; `target` stamps the
 * fact-log-sealed route (`targetMethod` + query-stripped `targetPath`, else the named gap) on both events.
 */
export function reportSeamVerdict(
  sink: SeamVerdictSink,
  mode: HostConfirmedProofReceipt['settlement'],
  source: VerifySettlementSource,
  v: {
    readonly confirmed: boolean
    readonly oracle: string
    readonly reasonCode: string | null
    readonly failedStage: string
    readonly findingId: string | null
    /** A rejected two-round proof's `rejectionFacts.witness.kind`; `null`: confirmed, single-hop or no witness. */
    readonly witnessKind: string | null
  },
  path: SeamVerdictPath,
  target: VerdictTargetRoute,
): void {
  const route = targetRouteFieldsOf(target)
  const linkage = verifyResultLinkageOf(v.confirmed, path, sink.kis)
  const outcome = v.confirmed ? 'confirmed' : 'rejected'
  sink.seam.onEvent?.(
    'v9.option7.verify_result',
    `${v.oracle} ${outcome}`,
    v.confirmed
      ? {
          verified: true,
          outcome,
          mode,
          source,
          oracleId: v.oracle,
          findingId: v.findingId,
          ...route,
        }
      : {
          verified: false,
          outcome,
          mode,
          source,
          oracleId: v.oracle,
          failedStage: v.failedStage,
          rejectedBy: v.reasonCode ?? 'kernel_rejected',
          reason: v.reasonCode ?? 'kernel_rejected',
          witnessKind: v.witnessKind,
          ...route,
        },
  )
  const detail = {
    verified: v.confirmed,
    outcome,
    mode,
    source,
    oracleId: v.oracle,
    linkage,
    ...route,
  }
  sink.seam.onEvent?.('v9.option7.verify_result_linkage', `${v.oracle} ${linkage.kind}`, detail)
  // Final-verdict tally (the verify layer's `coding_prove.reject.witness_kind.*` counts rejected-round diagnostics).
  if (!v.confirmed) sink.bump(`coding_prove.verify_result.witness_kind.${v.witnessKind ?? 'none'}`)
  if (linkage.kind === 'linked') sink.bump('kis.verify_result_linked_count')
  else sink.bump(`kis.verify_result_${linkage.kind}_count`)
}
