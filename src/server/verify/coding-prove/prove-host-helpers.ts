/** C101-W0-HEADROOM-EXTRACT: persona capability verdicts and the V8 recompilation switch, moved verbatim from `prove-host.ts`. */
import { setFlagsFromString } from 'node:v8'
import type { OracleCapabilityStatus } from './prove-oracle-routing.ts'
import {
  evaluateOracleAvailability,
  type CapabilityPersonaFact,
  type OracleAvailability,
} from '../../kernel/support/oracle-availability.ts'
import { ORACLE_SPEC_REGISTRY } from './oracle-spec-registry.ts'
import { MINT_CONTRACT } from './prove-mint-contract.ts'
import { V8_PERSONAS } from './oracle-spec-v8-rows.ts'
import { ANONYMOUS_PERSONA } from './persona-aliases.ts'
import { declaredPersonaRank, type PrivilegePersona } from './prove-persona-privilege.ts'
import { buildRunCapabilityManifest } from './run-capability-manifest.ts'

export const ORACLE_AVAILABLE: OracleCapabilityStatus = Object.freeze({ available: true })

type CapabilityPersonaSource = PrivilegePersona & { readonly tenant: string | null }

/**
 * The capability manifest's persona facts (c85): the `kovo.personas` view projection (configured personas, then
 * `anonymous` unless configured; `privilegeRank` = `declaredPersonaRank`), so the prove host and the swarm prompt's
 * run facts read one persona topology.
 */
export function capabilityPersonaFactsOf(
  personas: Iterable<CapabilityPersonaSource>,
): readonly CapabilityPersonaFact[] {
  const facts = [...personas].map(p => ({
    id: p.id,
    tenant: p.tenant,
    authenticated: p.authenticated,
    privilegeRank: declaredPersonaRank(p),
  }))
  if (facts.some(p => p.id === ANONYMOUS_PERSONA)) return facts
  return [
    ...facts,
    { id: ANONYMOUS_PERSONA, tenant: null, authenticated: false, privilegeRank: null },
  ]
}

/**
 * The kernel capability verdict of every registry oracle on the persona dimension alone (the swarm prompt's run
 * facts): every carrier and a bound browser, so only an unwitnessed persona pairing can be missing; the host's real
 * carrier and browser facts surface in its dry run.
 */
export function personaCapabilityVerdicts(
  personas: Iterable<CapabilityPersonaSource>,
): ReadonlyMap<string, OracleAvailability> {
  const manifest = buildRunCapabilityManifest({
    personas: capabilityPersonaFactsOf(personas),
    oobCarriers: MINT_CONTRACT.oobCarriers,
    browser: 'bound',
  })
  return new Map(
    ORACLE_SPEC_REGISTRY.map(s => [
      s.canonicalName,
      evaluateOracleAvailability(s, manifest, V8_PERSONAS),
    ]),
  )
}

let concurrentRecompilationDisabled = false

/**
 * Disable V8's background TurboFan/Maglev recompilation thread once per process: on Node 26 it races
 * `CompilationDependencies::Commit` across concurrent `node:vm` prove realms (fatal `shared_->object()` abort).
 * Idempotent; unexpected flag errors propagate (fail closed).
 */
export function disableConcurrentV8Recompilation(): true {
  if (!concurrentRecompilationDisabled) {
    setFlagsFromString('--no-concurrent-recompilation')
    concurrentRecompilationDisabled = true
  }
  return concurrentRecompilationDisabled
}
