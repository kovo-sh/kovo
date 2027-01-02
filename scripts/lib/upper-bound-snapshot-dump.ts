/**
 * `--dump-snapshot` export for `scripts/oracle-upper-bound.ts`: selects ONE sealed `kernel_input_snapshots` capsule
 * for a run — strictly the capsule of the case's settled (attributed) verdict, else `null` — and writes it verbatim to disk before the temporary
 * store is torn down, so a Proof-GT cassette can replay it offline against the unchanged kernel at `$0`.
 *
 * The exported value is the capsule as hydrated by the single reader `readKernelInputSnapshot` (content-addressed
 * `kis_exchanges` bodies digest-verified), re-encoded self-contained (`kis-tagged/v1`), so
 * `readKernelInputSnapshot(JSON.stringify(dump), KIS_INLINE_ONLY)` reproduces the very `KernelInputSnapshotV1` the kernel saw.
 * Rows that fail structural validation are never selected (fail closed: no lossy or unparseable capsule escapes),
 * including a canary whose planted-row slot does not decode through `kis-planted-row-codec.ts`. A pre-C106 SWEEP2
 * capsule's untagged planted row is exported verbatim as `legacy_pk_only` (read compat: never upgraded to custody).
 */
import { mkdirSync, renameSync, writeFileSync } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import type { KernelInputSnapshotRow } from '../../src/server/store.ts'
import type { ProveSettlementKind } from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { resolveOracleRoute } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { KIS_CAUSAL_ORACLE } from '../../src/server/verify/replay/kis-causal-capsule.ts'
import type { KisAuthzCoreCapsule } from '../../src/server/verify/replay/kis-authz-core-shape.ts'
import type { KisScenarioFamily } from '../../src/server/verify/replay/kis-extended-capsules.ts'
import type { ProtocolStateOracleId } from '../../src/server/kernel/oracles/protocol-state-helpers.ts'
import type { KisRecordedCallFamily } from '../../src/server/verify/replay/kis-recorded-call-capsules.ts'
import {
  inlineKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisKernelFamily,
  readKernelInputSnapshot,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'
import { assertNever } from '../../src/server/run-status.ts'
import type { UpperBoundAttemptAttribution } from './upper-bound-external-case.ts'

/** The `Store` reader the dump needs (rows come back ordered by the store's atomic per-run `attempt_index`). */
export interface UpperBoundSnapshotStore {
  listKernelInputSnapshots(runId: string): readonly KernelInputSnapshotRow[]
  readKisExchange(runId: string, sha256: string): string | null
}

const canonical = (name: string): string => resolveOracleRoute(name)?.canonical ?? name.trim()

/** Every persisted `kernel_input_snapshots.oracle` capsule family (closed: a new family must declare its scope). */
type PersistedKisOracle =
  | KisKernelFamily
  | KisAuthzCoreCapsule['family']
  | 'access_control'
  | 'header_contract'
  | 'matrix_sweep'
  | 'oob_custody'
  | typeof KIS_CAUSAL_ORACLE
  | Exclude<KisScenarioFamily, KisRecordedCallFamily>
  // A directly called oracle's capsule is persisted under its claim's own route name.
  | ProtocolStateOracleId
  | 'auth_state_machine'
  | 'browser_csrf'

/**
 * Which prove settlements seal a capsule family. Capsules persist KERNEL oracle names while attempts carry ROUTE
 * names, so a capsule stands for an attempt iff the attempt route's settlement seals that family:
 *  - `settlements`: the route settlement kinds whose live evaluation taps this family (empty = no prove settlement
 *    seals it: legacy / floor-only families never stand for a designated verdict);
 *  - `own_route`: the capsule's own oracle name is a route and only that exact route seals it (a shared `terminal`
 *    settlement must not let one terminal route adopt another's capsule).
 */
type CapsuleScope =
  | { readonly kind: 'settlements'; readonly settlements: readonly ProveSettlementKind[] }
  | { readonly kind: 'own_route' }

const sealedBy = (...settlements: ProveSettlementKind[]): CapsuleScope => ({
  kind: 'settlements',
  settlements,
})

const CAPSULE_SCOPE: Readonly<Record<PersistedKisOracle, CapsuleScope>> = {
  cross_account_enrollment: sealedBy('cross_account_enrollment'),
  // Tenancy kernel (read / write / handle-squat rounds).
  tenancy_canary: sealedBy('tenancy'),
  // The AuthZ cores (`settleOnAuthzCore`): the primary judges of a tenancy and of a tenant-wide RBAC round.
  authz_effect: sealedBy('tenancy'),
  wire_rbac: sealedBy('intra_tenant_rbac'),
  // The RBAC route's `sealedAs`: a rejected round that left no kernel input (`kis-host-gap-capsule.ts`).
  access_control: sealedBy('intra_tenant_rbac'),
  // Causal authz: tenancy write delta / canary-less write, RBAC transitions, protocol-state race, field-level disclosure,
  // browser execution (P2-2B-3: `browser_exec` settles only as a causal capsule).
  causal_authz: sealedBy(
    'tenancy',
    'intra_tenant_rbac',
    'protocol_state',
    'field_scope_rls',
    'browser_exec',
  ),
  // Same-tenant refused-then-done scenario: an intra-tenant authz verdict.
  same_tenant_refused_then_done: sealedBy('intra_tenant_rbac'),
  header_contract: sealedBy('header_contract'),
  oob_custody: { kind: 'own_route' },
  // No prove settlement taps these families.
  flow_canary: sealedBy(),
  matrix_sweep: sealedBy(),
  // Recorded calls: one settlement judges several routes, so a capsule stands for its own route alone.
  economic_conservation: { kind: 'own_route' },
  browser_csrf: { kind: 'own_route' },
  auth_state_machine: { kind: 'own_route' },
  jwt_oauth_bypass: { kind: 'own_route' },
  protocol_state: { kind: 'own_route' },
  csrf_bypass: { kind: 'own_route' },
  serial_twin_race: { kind: 'own_route' },
  mixed_op_race: { kind: 'own_route' },
  authority_twin_mass_assign: { kind: 'own_route' },
  step_up_bypass: { kind: 'own_route' },
  prerequisite_omission: { kind: 'own_route' },
  forced_session_invalidation: { kind: 'own_route' },
  credential_redemption: { kind: 'own_route' },
  query_differential: sealedBy('query_differential'),
  field_scope_rls: sealedBy('field_scope_rls'),
  self_role_grant: sealedBy('intra_tenant_rbac'),
}

/** Whether a capsule persisted under `capsuleOracle` can stand for a verdict settled under route `attemptOracle`. */
export function capsuleSealableByRoute(capsuleOracle: string, attemptOracle: string): boolean {
  if (!Object.hasOwn(CAPSULE_SCOPE, capsuleOracle)) return false
  const scope = CAPSULE_SCOPE[capsuleOracle as PersistedKisOracle]
  switch (scope.kind) {
    case 'own_route':
      return canonical(capsuleOracle) === canonical(attemptOracle)
    case 'settlements': {
      // A route-less (v8 label) attempt settles through the terminal fallback.
      const settlement = resolveOracleRoute(attemptOracle)?.settlement ?? 'terminal'
      return scope.settlements.includes(settlement)
    }
    default:
      return assertNever(scope)
  }
}

/**
 * The capsule of the case's SETTLED verdict, or `null`. Only an attributed designated verdict settles a case, and only
 * a structurally valid capsule its route's settlement seals (`capsuleSealableByRoute`) whose sealed `verdict.confirmed` equals the settled
 * verdict may stand for it (latest such row wins). There is deliberately no cross-oracle / "latest capsule" fallback:
 * a run also seals capsules for floor probes, and exporting one of those for a case whose settled
 * oracle sealed none (or sealed the opposite verdict) makes offline replay disagree with the live verdict — e.g. a
 * live-rejected case replaying as a confirmed FP. Unscored runs have no settled verdict and export `null`.
 */
export function extractRunKernelSnapshot(
  storage: UpperBoundSnapshotStore,
  runId: string,
  attempt: UpperBoundAttemptAttribution,
): unknown | null {
  if (attempt.kind === 'unscored') return null
  const resolve = (sha256: string): string | null => storage.readKisExchange(runId, sha256)
  let picked: KernelInputSnapshotV1 | null = null
  for (const r of [...storage.listKernelInputSnapshots(runId)].sort(
    (a, b) => a.attemptIndex - b.attemptIndex,
  )) {
    if (!capsuleSealableByRoute(r.oracle, attempt.oracle)) continue
    const read = readKernelInputSnapshot(r.snapshotJson, resolve)
    if (read.ok && read.snapshot.verdict.confirmed === attempt.confirmed) picked = read.snapshot
  }
  return picked ? inlineKernelInputSnapshot(picked) : null
}

/** Atomic `0o600` write of `<json>\n` (`null\n` when the run sealed no capsule), creating parent directories. */
export function writeSnapshotDump(filePath: string, snapshot: unknown | null): void {
  const dir = dirname(filePath)
  mkdirSync(dir, { recursive: true })
  const tmp = join(dir, `.${basename(filePath)}.${process.pid}.tmp`)
  writeFileSync(tmp, `${JSON.stringify(snapshot)}\n`, { mode: 0o600 })
  renameSync(tmp, filePath)
}
