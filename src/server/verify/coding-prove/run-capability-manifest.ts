/**
 * Typed run capability manifest wiring (`layer: verify`, c85 W0-CAP): projects host-observed run facts (the
 * `kovo.personas` view, the OOB carriers the run's broker can mint, the browser binding) into the kernel's
 * `RunCapabilityManifest`. Pairing witnesses and the oracle availability verdict live in the kernel
 * (`kernel/support/oracle-availability.ts`); this module only binds host fact types to the kernel's closed unions, so a
 * host carrier or browser kind the kernel does not declare is a compile error here.
 */
import {
  witnessedPersonaPairings,
  type CapabilityPersonaFact,
  type RunCapabilityManifest,
} from '../../kernel/support/oracle-availability.ts'
import type { ProveBrowserBinding } from './prove-host-core.ts'
import type { ProveOobCarrier } from './prove-host-ports.ts'

/** Host-observed run facts the manifest is derived from. */
export interface RunCapabilityFacts {
  /** The `kovo.personas` view (configured personas, then `anonymous`); `privilegeRank` = `SandboxPersonaView.rank`. */
  readonly personas: readonly CapabilityPersonaFact[]
  /** Every carrier the run's canary broker can mint (empty: no broker backs the run). */
  readonly oobCarriers: Iterable<ProveOobCarrier>
  readonly browser: ProveBrowserBinding['kind']
}

/** Derive the run's capability manifest from host-observed facts. */
export function buildRunCapabilityManifest(facts: RunCapabilityFacts): RunCapabilityManifest {
  return Object.freeze({
    personaPairings: new Set(witnessedPersonaPairings(facts.personas)),
    oobCarriers: new Set(facts.oobCarriers),
    browser: facts.browser,
  })
}
