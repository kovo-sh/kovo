/**
 * Test-only observation of `RequestBroker` / `CanaryBroker` internals. Production exposes no diagnostic
 * accessors for these (the persona-scope mismatch channel is the `broker.persona_scope_mismatch` storage
 * event); tests read the per-run maps directly to pin `disposeRun` cleanup and ledger contents.
 */
import type { RequestBroker } from '../../src/server/boundary/transport/broker.ts'
import { normalizeRunKey } from '../../src/server/boundary/transport/broker-types.ts'
import type { CanaryBroker } from '../../src/server/boundary/transport/canary-broker.ts'
import type { TransportConfig } from '../../src/server/boundary/transport/transport.ts'
import type { OobRelayStatus } from '../../src/server/storage/oob-relay-types.ts'

export interface PersonaScopeMismatchRecord {
  origin: string
  expected: string
  observed: string
  source: string
}

interface BrokerRunStateInternals {
  sessionJars: Map<string, { runId: string }>
  latestScopeRevisionByRun: Map<string, number>
  personaSessionOwnersByRun: Map<string, Map<string, unknown>>
  /** `origin\0expected\0observed\0source` of every mismatch the run reported. */
  personaScopeMismatchKeysByRun: Map<string, Set<string>>
  ephemeralTokenDigestsByRun: Map<string, Map<string, unknown>>
  transportConfig: TransportConfig
}

function internals(broker: RequestBroker): BrokerRunStateInternals {
  return broker as unknown as BrokerRunStateInternals
}

/** Per-run state sizes; every count must be zero (and `hasScopeRevision` false) after `disposeRun`. */
export function brokerRunStateCounts(broker: RequestBroker, runId: string) {
  const key = normalizeRunKey(runId)
  const state = internals(broker)
  let sessionJars = 0
  for (const jar of state.sessionJars.values()) if (jar.runId === key) sessionJars += 1
  return {
    sessionJars,
    hasScopeRevision: state.latestScopeRevisionByRun.has(key),
    personaSessionOwners: state.personaSessionOwnersByRun.get(key)?.size ?? 0,
    personaScopeMismatches: state.personaScopeMismatchKeysByRun.get(key)?.size ?? 0,
    ephemeralTokenDigests: state.ephemeralTokenDigestsByRun.get(key)?.size ?? 0,
    redactedSecrets: broker.getRegisteredSecrets(runId).length,
  }
}

/** Persona-scope mismatches recorded for one run, or across all runs when `runId` is omitted. */
export function brokerPersonaScopeMismatches(
  broker: RequestBroker,
  runId?: string,
): PersonaScopeMismatchRecord[] {
  const ledger = internals(broker).personaScopeMismatchKeysByRun
  const keys =
    runId === undefined
      ? [...ledger.values()].flatMap(seen => [...seen])
      : [...(ledger.get(normalizeRunKey(runId)) ?? [])]
  return keys.map(key => {
    const [origin = '', expected = '', observed = '', source = ''] = key.split('\0')
    return { origin, expected, observed, source }
  })
}

/** The broker's resolved (env + options) transport configuration. */
export function brokerTransportConfig(broker: RequestBroker): TransportConfig {
  return internals(broker).transportConfig
}

/** Relay counters (pending / delivered / promoted) of the canary broker's OOB relay. */
export function canaryRelayCounters(broker: CanaryBroker): OobRelayStatus {
  return (
    broker as unknown as { oobRelayInstance: { status(): OobRelayStatus } }
  ).oobRelayInstance.status()
}
