/**
 * The phases a prove round ran (`layer: verify`, pure): `setup` (repeatable), `control` and `probe` records in host order,
 * by recorded exchange id. A record is written once its phase ended and its exchange was attributed, so a refused or
 * aborted phase leaves none.
 *
 * What a probe phase anchors on is a {@link ProbeAnchor}. It says WHAT the round marked, never which claim the round
 * makes: a cross-site recording's claim is read off its CDP facts alone (`prove-cross-site-surface.ts`), whatever the
 * anchor is.
 */
import { assertNever } from '../../../shared/run-status.ts'

/** What a round's probe is anchored on. */
export type ProbeAnchor =
  | { readonly kind: 'none' }
  /** One recorded exchange. */
  | { readonly kind: 'exchange'; readonly exchangeId: string }
  /** The arms one `kovo.sync` barrier released together. */
  | { readonly kind: 'barrier'; readonly armIds: readonly string[] }
  /** One cross-site page window: its hops are Chromium's own, so no recorded exchange can stand for it. */
  | { readonly kind: 'cross_site_window'; readonly windowId: string }

const NO_ANCHOR: ProbeAnchor = Object.freeze({ kind: 'none' })

/** An exchange a record names: its id and the persona whose jar sent it. */
export interface PhaseExchangeRef {
  readonly exchangeId: string
  readonly actorPersona: string
}

export type PhaseRecord =
  /** `planted`: the setup's writes that carried one of the round's owner canaries. */
  | { readonly phase: 'setup'; readonly planted: readonly PhaseExchangeRef[] }
  | { readonly phase: 'control'; readonly exchange: PhaseExchangeRef }
  | {
      readonly phase: 'probe'
      readonly anchor: Exclude<ProbeAnchor, { kind: 'none' }>
      readonly beforeRead: string | null
      readonly afterRead: string | null
    }

export interface RoundPhaseLedger {
  readonly records: PhaseRecord[]
}
export const newRoundPhaseLedger = (): RoundPhaseLedger => ({ records: [] })

/** One completed differential: the recorded exchange id each of its slots holds (`null`: slot not bound). */
export interface DiffCallRecord {
  readonly victimSetup: string | null
  /** `null`: the call declared no `control` (host-synthesized negative controls only). */
  readonly control: string | null
  readonly beforeRead: string | null
  readonly probe: string
  readonly afterRead: string | null
}

/**
 * The ONE owner canary-planting setup write of `records` (`null`: none, several, or another persona's). The owner is the
 * control's persona, else the planting persona itself.
 */
export function ownerPlantOf(records: readonly PhaseRecord[]): string | null {
  const planted = records.flatMap(r => (r.phase === 'setup' ? r.planted : []))
  const control = records.find(r => r.phase === 'control')
  const [plant, ...more] = planted
  if (plant === undefined || more.length > 0) return null
  const owner = control?.exchange.actorPersona ?? plant.actorPersona
  return plant.actorPersona === owner ? plant.exchangeId : null
}

/** The differential `records` ran, or `null` when its probe is anchored on no single recorded exchange. */
export function differentialOf(records: readonly PhaseRecord[]): DiffCallRecord | null {
  const probe = records.findLast(r => r.phase === 'probe')
  if (probe === undefined || probe.anchor.kind !== 'exchange') return null
  return {
    victimSetup: ownerPlantOf(records),
    control: records.find(r => r.phase === 'control')?.exchange.exchangeId ?? null,
    beforeRead: probe.beforeRead,
    probe: probe.anchor.exchangeId,
    afterRead: probe.afterRead,
  }
}

/**
 * The round's anchor. A marked exchange or barrier outranks a cross-site window in either order: the script chose it as
 * the claim's own request, while a window only says that a page was driven.
 */
export function probeAnchorOf({ records }: RoundPhaseLedger): ProbeAnchor {
  let window: ProbeAnchor = NO_ANCHOR
  for (const r of records.toReversed()) {
    if (r.phase !== 'probe') continue
    switch (r.anchor.kind) {
      case 'exchange':
      case 'barrier':
        return r.anchor
      case 'cross_site_window':
        if (window.kind === 'none') window = r.anchor
        break
      default:
        return assertNever(r.anchor, 'ProbeAnchor')
    }
  }
  return window
}
