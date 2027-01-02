/**
 * The browser pivot of a round's chain (`layer: verify`, pure over round custody): a write that stored a host-minted
 * `kovo.mint('browserExecNonce')` is bound to the armed `user.newPage()` navigations of that same nonce. Read from host
 * custody only: a distinct viewer persona (never the planter), a nonce that reached the page through server state alone
 * (never the visit's own URL, typed steps, or a viewer-sent exchange), and the plant completed strictly before the visit
 * began in host order.
 */
import { canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import {
  hostSpanOf,
  strictlyBeforeByHostOrder,
  type HostOrderArm,
  type HostSpanStamp,
} from '../../kernel/support/host-order.ts'
import { carriesNonceOf } from './prove-browser-exec-judged-class.ts'
import {
  executingPageOf,
  silenceUnobserved,
  storedTwinParityDrift,
} from './prove-browser-exec-twin-controls.ts'
import { findHandlePlantingWrites } from './prove-browser-planting-write.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  navigatedUrlsOf,
  type BrowserAttestationRecord,
  type BrowserExecNonceMintRecord,
  type RoundState,
} from './prove-round-state.ts'

/** The round's committed writes that stored a host-minted browser nonce, in ledger order: the hops of its pivot chain. */
export function noncePlantingHopsOf(
  state: Pick<RoundState, 'exchanges' | 'browserExecNonces'>,
): readonly RecordedProveExchange[] {
  const planted = new Set(
    state.browserExecNonces.flatMap(m =>
      findHandlePlantingWrites(state.exchanges, state.exchanges.length, m.handle).map(
        w => w.exchange,
      ),
    ),
  )
  return state.exchanges.filter(ex => planted.has(ex))
}

/** Host refusals of a chain's browser pivot (a planted nonce no eligible armed navigation binds). */
type ChainBrowserPivotRefusalCode =
  | 'chain_async_pivot_ambiguous'
  | 'chain_async_pivot_planter_ambiguous'
  | 'chain_async_pivot_twin_missing'
  | 'chain_async_pivot_twin_fired'
  | 'chain_async_pivot_twin_uncontrolled'
  | 'chain_async_pivot_unbound'
  | 'chain_async_pivot_self_viewer'
  | 'chain_async_pivot_self_delivered'
  | 'chain_async_pivot_out_of_order'

/**
 * The chain's `async_pivot_binding/browser_trace` edge: no hop planted a `browser_exec` nonce, a planted nonce bound to
 * its eligible armed navigations (`sourceStep` = the last hop that sent it), or the refusal naming the first failing
 * custody check.
 */
export type ChainBrowserPivot =
  | { readonly kind: 'none' }
  | {
      readonly kind: 'bound'
      readonly sourceStep: number
      readonly mint: BrowserExecNonceMintRecord
      readonly navigations: readonly BrowserAttestationRecord[]
    }
  | {
      readonly kind: 'refused'
      readonly code: ChainBrowserPivotRefusalCode
      readonly detail: string
    }

/** Host custody ports of the pivot: a recorded exchange's host clock span. */
interface ChainPivotPorts {
  readonly spanOf: (exchangeId: string) => HostSpanStamp
}

const pivotRefused = (code: ChainBrowserPivotRefusalCode, detail: string): ChainBrowserPivot => ({
  kind: 'refused',
  code,
  detail,
})

/** The navigation fetched the nonce itself (URL or typed step), so its execution proves nothing about stored state. */
const navigationCarriesNonce = (nav: BrowserAttestationRecord): boolean =>
  nav.stepsCarryNonce ||
  navigatedUrlsOf(nav).some(
    u => u.includes(nav.attestationNonce) || u.includes(encodeURIComponent(nav.attestationNonce)),
  )

/** The navigation never executed the nonce: no counted callback, no verified callback provenance. */
const navigationSilent = (nav: BrowserAttestationRecord): boolean =>
  nav.callbackCount === 0 && nav.callback === null

/**
 * Sole planter: the source hop is the ONLY committed planting write (a non-read exchange carrying the nonce handle
 * that answered 2xx / PRG, `findHandlePlantingWrites`) among every round exchange recorded before the viewer
 * navigation began: another chain hop, an ablation decoy or an off-chain write that stored the nonce too could be the
 * markup the viewer executed, so the execution is not the source hop's.
 */
const plantedSolelyBy = (
  state: Pick<RoundState, 'exchanges'>,
  nav: BrowserAttestationRecord,
  mint: BrowserExecNonceMintRecord,
  source: RecordedProveExchange,
): boolean => {
  const writes = findHandlePlantingWrites(state.exchanges, nav.priorExchangeCount, mint.handle)
  return writes.length === 1 && writes[0]!.exchange === source
}

/**
 * The navigation's pre-plant clean twin (the single-hop stored settlement's B3 twin, `storedTwinParityDrift`): a
 * `control` visit armed with the same nonce, silent on a page the host observed settle, that never delivered the
 * nonce itself, rendered the navigation's page under its request fingerprint (persona, origin, route template, query
 * key shape) and completed strictly before the planting hop was sent (host span order; legacy: the plant was not yet
 * recorded when the twin started). Its silence proves the page did not execute the nonce before the plant.
 */
function cleanTwinOf(
  nav: BrowserAttestationRecord,
  twins: readonly BrowserAttestationRecord[],
  mint: BrowserExecNonceMintRecord,
  sourceArm: HostOrderArm,
  sourceIndex: number,
): BrowserAttestationRecord | undefined {
  if (executingPageOf(nav) === null) return undefined
  return twins.find(
    t =>
      t.navigationId !== nav.navigationId &&
      navigationSilent(t) &&
      // A page the binding never reached could not have reported an execution: no clean twin.
      t.binding.kind === 'attached' &&
      !silenceUnobserved(t) &&
      !carriesNonceOf(t, mint) &&
      executingPageOf(t) !== null &&
      storedTwinParityDrift(nav, t, mint.nonce) === null &&
      strictlyBeforeByHostOrder(
        { span: hostSpanOf(t.startedAtMs, t.endedAtMs) },
        sourceArm,
        () => sourceIndex >= 0 && t.priorExchangeCount <= sourceIndex,
      ),
  )
}

/**
 * Derive the browser pivot of a chain's `hops` from round custody. Fails closed: two distinct planted nonces, a nonce
 * several chain hops carried, a nonce with no armed probe navigation, only chain actors as viewers, a viewer that
 * delivered the nonce itself, no viewer navigation that began strictly after the plant completed (host span order
 * under the navigation's recorded `priorExchangeCount` custody: the plant is among the exchanges that completed before
 * the visit started), a plant another committed write shared (`plantedSolelyBy`), a fired same-nonce clean twin, or
 * no bound navigation with its pre-plant clean twin (`cleanTwinOf`).
 */
export function chainBrowserPivotOf(
  state: Pick<RoundState, 'exchanges' | 'browserExecNonces' | 'browserAttestations'>,
  hops: readonly RecordedProveExchange[],
  ports: ChainPivotPorts,
): ChainBrowserPivot {
  const planted = state.browserExecNonces.filter(m =>
    hops.some(ex => ex.usedHandles.includes(m.handle)),
  )
  if (planted.length === 0) return { kind: 'none' }
  if (planted.length > 1) {
    return pivotRefused(
      'chain_async_pivot_ambiguous',
      `${planted.length} distinct browserExecNonce handles were planted by chain hops`,
    )
  }
  const mint = planted[0]!
  const carrying = hops.filter(ex => ex.usedHandles.includes(mint.handle)).length
  if (carrying > 1) {
    return pivotRefused(
      'chain_async_pivot_planter_ambiguous',
      `${carrying} chain hops carried the planted browserExecNonce (a sole planting hop is required)`,
    )
  }
  const sourceStep = hops.findIndex(ex => ex.usedHandles.includes(mint.handle))
  const source = hops[sourceStep]!
  const armed = state.browserAttestations.filter(
    nav => nav.attestationNonce === mint.nonce && nav.roleTag !== 'control',
  )
  if (armed.length === 0) {
    return pivotRefused(
      'chain_async_pivot_unbound',
      `no armed user.newPage probe navigation carried the nonce hop ${sourceStep} planted`,
    )
  }
  const actors = new Set(hops.map(ex => canonicalPersonaId(ex.actorPersona)))
  const viewers = armed.filter(nav => !actors.has(canonicalPersonaId(nav.persona)))
  if (viewers.length === 0) {
    return pivotRefused(
      'chain_async_pivot_self_viewer',
      'every armed navigation was driven by a chain actor (a distinct viewer persona is required)',
    )
  }
  const viewerSent = (nav: BrowserAttestationRecord): boolean =>
    state.exchanges.some(
      ex =>
        ex.usedHandles.includes(mint.handle) &&
        canonicalPersonaId(ex.actorPersona) === canonicalPersonaId(nav.persona),
    )
  const stored = viewers.filter(nav => !navigationCarriesNonce(nav) && !viewerSent(nav))
  if (stored.length === 0) {
    return pivotRefused(
      'chain_async_pivot_self_delivered',
      'every viewer navigation delivered the nonce itself (URL, typed step or its own exchange)',
    )
  }
  const sourceIndex = state.exchanges.indexOf(source)
  const sourceArm: HostOrderArm = { span: ports.spanOf(source.exchangeId) }
  const navigations = stored.filter(nav =>
    strictlyBeforeByHostOrder(
      sourceArm,
      { span: hostSpanOf(nav.startedAtMs, nav.endedAtMs) },
      () => sourceIndex >= 0 && sourceIndex < nav.priorExchangeCount,
    ),
  )
  if (navigations.length === 0) {
    return pivotRefused(
      'chain_async_pivot_out_of_order',
      `no viewer navigation began after hop ${sourceStep} completed in host order`,
    )
  }
  const sole = navigations.filter(nav => plantedSolelyBy(state, nav, mint, source))
  if (sole.length === 0) {
    return pivotRefused(
      'chain_async_pivot_planter_ambiguous',
      `hop ${sourceStep} is not the sole committed write of the nonce before any viewer navigation`,
    )
  }
  const twins = state.browserAttestations.filter(
    nav => nav.attestationNonce === mint.nonce && nav.roleTag === 'control',
  )
  if (twins.length === 0) {
    return pivotRefused(
      'chain_async_pivot_twin_missing',
      "no role 'control' clean-twin navigation was armed with the planted nonce",
    )
  }
  if (!twins.every(navigationSilent)) {
    return pivotRefused(
      'chain_async_pivot_twin_fired',
      'a clean-twin navigation armed with the planted nonce executed it (the page runs it regardless of the plant)',
    )
  }
  const controlled = sole.filter(
    nav => cleanTwinOf(nav, twins, mint, sourceArm, sourceIndex) !== undefined,
  )
  if (controlled.length === 0) {
    return pivotRefused(
      'chain_async_pivot_twin_uncontrolled',
      `no bound viewer navigation has a silent same-page clean twin completed before hop ${sourceStep} was sent`,
    )
  }
  return { kind: 'bound', sourceStep, mint, navigations: controlled }
}
