/**
 * Test seeding for `HostCoverageLedger` through its production primitives only: black-box discovery edges
 * (`observeDiscoveryEdges`, `blackbox_frontier` rows) and host-registered exact signatures (`register`, the path
 * multiplexed wire templates take), tiered by the shared structural `impactTier` lattice.
 */
import {
  impactTier,
  isTerminalOutcome,
  paramShapeHash,
} from '../../src/server/core/coverage/coverage-summary.ts'
import type {
  CoverageActor,
  DiscoveryEdgeSeed,
  HostCoverageLedger,
} from '../../src/server/core/coverage/host-coverage-ledger.ts'
import { coverageObligationKey } from '../../src/server/core/coverage/prove-outcome-classifier.ts'
import type {
  CoverageObligation,
  CoverageObligationSignature,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { isStateChangingMethod } from '../../src/server/core/http/method-semantics.ts'

export const discoveryEdge = (
  origin: string,
  method: string | null,
  pathTemplate: string,
): DiscoveryEdgeSeed => ({
  species: `endpoint|${pathTemplate}`,
  source: 'GET /',
  origin,
  pathTemplate,
  method,
})

export interface RegisteredRoute {
  readonly method: string
  readonly pathTemplate: string
  readonly guarded: boolean
  readonly paramSlots: readonly { readonly name: string; readonly location: string }[]
}

/** Register one exact obligation per (route, oracle family, actor) at its structural impact tier. */
export function registerRoutes(
  ledger: HostCoverageLedger,
  scope: {
    readonly origin: string
    readonly actors: readonly CoverageActor[]
    readonly families: readonly string[]
  },
  routes: readonly RegisteredRoute[],
): number {
  let registered = 0
  for (const r of routes)
    for (const oracleFamily of scope.families)
      for (const actor of scope.actors) {
        const tier = impactTier({
          stateChanging: isStateChangingMethod(r.method),
          guarded: r.guarded,
          callerControlledInput: r.paramSlots.length > 0,
          actorAuthenticated: actor.authenticated,
        })
        const signature = {
          origin: scope.origin,
          method: r.method,
          pathTemplate: r.pathTemplate,
          actorRole: actor.role,
          oracleFamily,
          paramOrBodyShapeHash: paramShapeHash(r.paramSlots),
        }
        ledger.register(signature, tier)
        registered += 1
      }
  return registered
}

/** The terminal obligation of exactly this signature in the exported ledger, else `null`. */
export function settledRow(
  ledger: HostCoverageLedger,
  signature: CoverageObligationSignature,
): CoverageObligation | null {
  const key = coverageObligationKey(signature)
  const row = ledger.exportSnapshot().obligations.find(o => o.key === key)
  return row && isTerminalOutcome(row.outcome) ? row : null
}
