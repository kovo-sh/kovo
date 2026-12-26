/** Canonical fake members of a `CrossSiteOriginPageSession` whose one page the host witnessed whole. */
import type { CrossSiteCdpWitness } from '../../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { PageWitness } from '../../src/server/boundary/browser/cross-site-origin-server.ts'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireLog,
} from '../../src/server/core/ports/browser-witness.ts'

/** `wireLog` of a context that lost nothing. */
export const losslessWire = (exchanges: readonly unknown[]) => (): CrossSiteWireLog => ({
  kind: 'lossless',
  exchanges: exchanges as readonly CrossSiteRecordedWireExchange[],
})

export const witnessedAs = (target: 'page' | 'popup', witness: unknown): PageWitness => ({
  kind: 'witnessed',
  target,
  witness: witness as CrossSiteCdpWitness,
})

/** `witnesses` of a context whose root page opened no popup. */
export const rootWitness = (witness: unknown) => (): readonly PageWitness[] => [
  witnessedAs('page', witness),
]
