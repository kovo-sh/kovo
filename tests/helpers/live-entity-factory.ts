/**
 * Test-only run entity factory port for `verify_finding` / witness-seed harnesses: a run-registry factory whose
 * `mintAndBind` re-learns from the wire catalog + Plane-1 vault before each mint (the shape the witness seed consumes).
 */
import type { CapturedWireVaultPort } from '../../src/server/core/ports/run-graph.ts'
import {
  getRunCanaryRegistry,
  type RunEntityFactory,
} from '../../src/server/engine/entity-factory.ts'
import type { WorldSetupTransport } from '../../src/server/engine/engine-types.ts'
import type { PersonaObjectLedger } from '../../src/server/engine/persona-object-ledger.ts'
import type { WireTemplateCatalog } from '../../src/server/engine/wire-template-catalog.ts'

export type TestEntityFactoryPort = Pick<
  RunEntityFactory,
  'mintAndBind' | 'harvestBaselinePair' | 'learnFromExchanges'
>

export function createTestEntityFactory(input: {
  readonly runId: string
  readonly personaLedger: PersonaObjectLedger
  readonly wireCatalog: WireTemplateCatalog | null
  readonly vault: Pick<CapturedWireVaultPort, 'listTemplates'> | null
  readonly allowedOrigins: readonly string[]
  readonly transport: WorldSetupTransport
  readonly mintCanary: (persona: string, purpose: string) => string
}): { readonly factory: RunEntityFactory; readonly port: TestEntityFactoryPort } {
  const factory = getRunCanaryRegistry(input.runId).createFactory({
    ledger: input.personaLedger,
    transport: input.transport,
    allowedOrigins: input.allowedOrigins,
    catalog: input.wireCatalog,
    mintCanary: input.mintCanary,
  })
  const port: TestEntityFactoryPort = {
    mintAndBind: (...args) => {
      factory.learnFromCatalog()
      factory.learnFromVault(input.vault)
      return factory.mintAndBind(...args)
    },
    harvestBaselinePair: (...a) => factory.harvestBaselinePair(...a),
    learnFromExchanges: exchanges => factory.learnFromExchanges(exchanges),
  }
  return { factory, port }
}
