/** The run capability facts a `--dry-run` prints beside its registry contract (`layer: verify`). */
import {
  evaluateOracleAvailability,
  type RunCapabilityManifest,
} from '../../kernel/support/oracle-availability.ts'
import { ROUTE_ORACLE_SPECS, v8FamilySpecOf } from './oracle-spec-registry.ts'
import { V8_PERSONAS } from './oracle-spec-v8-rows.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import { capabilityPersonaFactsOf } from './prove-host-helpers.ts'
import { resolveOracleRoute } from './prove-oracle-routing.ts'
import { buildRunCapabilityManifest } from './run-capability-manifest.ts'

/** The run's capability manifest: `kovo.personas` view, the OOB carriers the custody port attests, the browser kind. */
function capabilityManifestOf(core: ProveHostCore): RunCapabilityManifest {
  const oob = core.oobCustody
  return buildRunCapabilityManifest({
    personas: capabilityPersonaFactsOf(core.personaMap.values()),
    oobCarriers:
      oob.kind === 'unavailable'
        ? []
        : oob.internalSentinel().kind === 'bound'
          ? ['live', 'imds']
          : ['live'],
    browser: core.browser.kind,
  })
}

/** Dry-run capability fact of a registry oracle: typed missing keys only, never a gate or a verdict. */
export function capabilityLinesOf(core: ProveHostCore, oracle: string): readonly string[] {
  const canonical = resolveOracleRoute(oracle)?.canonical
  const spec = v8FamilySpecOf(oracle) ?? ROUTE_ORACLE_SPECS.find(s => s.canonicalName === canonical)
  if (!spec) return []
  const v = evaluateOracleAvailability(spec, capabilityManifestOf(core), V8_PERSONAS)
  return [v.available ? 'capability: available' : `capability: missing ${v.missing.join(', ')}`]
}
