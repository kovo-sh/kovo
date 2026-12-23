/**
 * The path an explore exchange surfaces (`layer: verify`): the host-sent `pathAndQuery` under the exchange's exact
 * scrub, with every host-owned segment (a mint, a carried credential, a planted canary) folded to `:id`. A scrubbed
 * mint would otherwise surface as its per-round handle, a phantom route the run ledger never sees twice; this is the
 * same shape a prove round's `wireRoute` reads (`prove-wire-diff.ts`).
 */
import {
  foldHostMarkers,
  foldRewrittenSegments,
  splitPathTail,
} from '../../core/url/host-marker-path.ts'

export function exploreWirePathOf(pathAndQuery: string, scrub: (text: string) => string): string {
  const [pathname, tail] = splitPathTail(pathAndQuery)
  const scrubbed = scrub(pathname)
  return foldHostMarkers(`${foldRewrittenSegments(pathname, scrubbed) ?? scrubbed}${scrub(tail)}`)
}
