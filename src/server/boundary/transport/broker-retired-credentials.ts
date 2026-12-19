/**
 * Run custody exclusion of the redeemed-token and ephemeral caller channels: the SHA-256 digests (full value + every
 * RFC 9110 bare form, `addVaultSecretDigests`) of every credential value the host custodies or custodied this run, so
 * no channel that admits a caller-presented bearer can ever admit one of them:
 *  - run-registered secrets (`getRegisteredSecrets`: live jar cookies / CSRF, pinned secrets);
 *  - principal custody history (`PrincipalCustodyStore.scrubDescriptors`: every persona secret, its rotation history,
 *    isolated / cloned session headers and rotated clone cookies);
 *  - isolated login generations (`IsolatedSessionCache.generationCustody`: every frozen login's minted values);
 *  - retired jar credentials ({@link RetiredCredentialDigests}): a jar value that left the redaction table stays
 *    excluded for the rest of the run.
 */
import { RETIRED_CREDENTIAL_DIGEST_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import type { NamedSecret } from '../../redact.ts'
import { getPrincipalCustodyStore } from '../custody/principal.ts'
import { addVaultSecretDigests } from './broker-ephemeral-tokens.ts'
import type { SecondOrderStore } from './canary-broker-types.ts'

const RETIRED_CREDENTIALS_SATURATED_EVENT = 'broker.retired_credentials.saturated'

/** Per-run digests of retired jar credential values (released with the run, `disposeRun`). */
export class RetiredCredentialDigests {
  private readonly byRun = new Map<string, Set<string>>()
  private readonly saturatedRuns = new Set<string>()

  /** Record one retired value; past the registered per-run ceiling the run is saturated (reported once). */
  record(runKey: string, value: string, store: SecondOrderStore | undefined): void {
    if (this.saturatedRuns.has(runKey)) return
    const next = new Set<string>()
    addVaultSecretDigests(next, value)
    const held = this.byRun.get(runKey) ?? new Set<string>()
    for (const digest of next) {
      if (held.has(digest)) continue
      if (held.size >= RETIRED_CREDENTIAL_DIGEST_BUDGETS.maxDigestsPerRun) {
        this.saturatedRuns.add(runKey)
        store?.event(
          runKey === 'default' ? null : runKey,
          RETIRED_CREDENTIALS_SATURATED_EVENT,
          'Retired jar credential digests reached RETIRED_CREDENTIAL_DIGEST_BUDGETS; redeemed tokens refused.',
          { runId: runKey, maxDigestsPerRun: RETIRED_CREDENTIAL_DIGEST_BUDGETS.maxDigestsPerRun },
        )
        return
      }
      held.add(digest)
    }
    if (held.size > 0) this.byRun.set(runKey, held)
  }

  /** True once the run's retired set overflowed: no exclusion is complete, so redemption fails closed. */
  saturated(runKey: string): boolean {
    return this.saturatedRuns.has(runKey)
  }

  addTo(digests: Set<string>, runKey: string): void {
    for (const digest of this.byRun.get(runKey) ?? []) digests.add(digest)
  }

  disposeRun(runKey: string): void {
    this.byRun.delete(runKey)
    this.saturatedRuns.delete(runKey)
  }

  clear(): void {
    this.byRun.clear()
    this.saturatedRuns.clear()
  }
}

/**
 * Every run custody exclusion digest of `runKey` (module doc): `custodied` carries the broker-held live values
 * (registered secrets + isolated login generations); principal custody and retired jar digests are added here.
 */
export function runCustodyExclusionDigests(
  runKey: string,
  custodied: readonly NamedSecret[],
  retired: RetiredCredentialDigests,
): Set<string> {
  const digests = new Set<string>()
  for (const secret of custodied) addVaultSecretDigests(digests, secret.value)
  for (const secret of getPrincipalCustodyStore(runKey)?.scrubDescriptors() ?? [])
    addVaultSecretDigests(digests, secret.value)
  retired.addTo(digests, runKey)
  return digests
}
