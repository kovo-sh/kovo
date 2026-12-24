/**
 * Capture of a tenancy corpus fixture under the arm-identity schema the fixture was recorded with. Production capture
 * stamps every capsule post-W1, so an arm with no identity reads `fact_log_unbound` and never binds. A parity corpus
 * fixture that predates W1 records no identity on ANY arm: its authentic capsule is unstamped, and the KIS reader mints
 * the `legacy_pre_w1` marker for it (the reading the live kernel gives the same in-memory arms).
 */
import { mapTenancyExchanges } from '../../scripts/lib/legacy-tenancy-canary-causal.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/support/tenancy-types.ts'
import {
  captureTenancyCanarySnapshot,
  type KernelInputSnapshotV1,
  type KisCaptureMeta,
} from '../../src/server/verify/replay/kernel-input-snapshot.ts'

/** True when any arm of `input` recorded an identity (attested, unattested or `null`): a post-W1 fixture. */
function recordsArmIdentity(input: TenancyCanaryInput): boolean {
  let recorded = false
  mapTenancyExchanges(input, x => {
    if ('armIdentity' in x && x.armIdentity !== undefined) recorded = true
    return x
  })
  return recorded
}

/** The production capsule of `input`, un-stamped only when the fixture is wholly pre-W1 (else verbatim, fail closed). */
export function captureCorpusTenancySnapshot(
  input: TenancyCanaryInput,
  verdict: Parameters<typeof captureTenancyCanarySnapshot>[1],
  meta: KisCaptureMeta = {},
): KernelInputSnapshotV1 {
  const captured = captureTenancyCanarySnapshot(input, verdict, meta)
  if (recordsArmIdentity(input)) return captured
  const { armIdentitySchemaVersion: _stamp, ...capsule } = captured
  return {
    ...capsule,
    facts: captured.facts.map(({ armIdentity: _unbound, ...fact }) => fact),
  } as KernelInputSnapshotV1
}
