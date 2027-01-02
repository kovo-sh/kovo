/**
 * The write marker a round's probe carried (`layer: verify`; a pure reading of host mint custody, no verdict). A round may
 * mint a control canary beside the probe's own, so a marker is attributed by the handle the host recorded on the probe's
 * request (`usedHandles`), never by its mint position.
 */
import { assertNever } from '../../../run-status.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import type { ProveCanaryMint } from './prove-exchange-custody-leaves.ts'

declare const probeMarker: unique symbol
/** Plaintext of a `mutationCanary` the probe's request carried; only {@link probeMarkerOf} mints one. */
export type ProbeMarker = string & { readonly [probeMarker]: true }

export type ProbeMarkerRead =
  | { readonly kind: 'carried'; readonly marker: ProbeMarker }
  | { readonly kind: 'none' }
  | { readonly kind: 'several'; readonly handles: readonly string[] }

/** The one `mutationCanary` `probe` carried; `none` / `several` name no marker (never a guess). */
export function probeMarkerOf(
  canaries: readonly ProveCanaryMint[],
  probe: Pick<RecordedProveExchange, 'usedHandles'> | undefined,
): ProbeMarkerRead {
  const carried = canaries.filter(
    c => c.kind === 'mutationCanary' && probe?.usedHandles.includes(c.handle) === true,
  )
  const [only] = carried
  if (only === undefined) return { kind: 'none' }
  if (carried.length > 1) return { kind: 'several', handles: carried.map(c => c.handle) }
  return { kind: 'carried', marker: only.plaintext as ProbeMarker }
}

/**
 * {@link probeMarkerOf} beside the round's control: of several carried canaries, the marker is the one the control did not
 * carry (a value both arms sent tells them apart in nothing). None or several probe-only canaries stay `several`.
 */
export function probeMarkerBesideControlOf(
  canaries: readonly ProveCanaryMint[],
  probe: Pick<RecordedProveExchange, 'usedHandles'>,
  control: Pick<RecordedProveExchange, 'usedHandles'> | undefined,
): ProbeMarkerRead {
  const read = probeMarkerOf(canaries, probe)
  if (read.kind !== 'several' || control === undefined) return read
  const probeOnly = canaries.filter(c => !control.usedHandles.includes(c.handle))
  const own = probeMarkerOf(probeOnly, probe)
  return own.kind === 'carried' ? own : read
}

/** The marker of a `carried` reading, else `null`. */
export function carriedMarkerOf(read: ProbeMarkerRead): ProbeMarker | null {
  switch (read.kind) {
    case 'carried':
      return read.marker
    case 'none':
    case 'several':
      return null
    default:
      return assertNever(read)
  }
}

/** Rejection fact of a probe that carried several markers (`''` for any other reading). */
export const severalMarkersFact = (read: ProbeMarkerRead): string =>
  read.kind === 'several'
    ? `the probe carried ${read.handles.length} mutationCanary handles (${read.handles.join(', ')}), so none is its one marker`
    : ''
