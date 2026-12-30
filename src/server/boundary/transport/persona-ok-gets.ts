/**
 * The persona's witnessed GETs: every exact request (template AND query) that answered a credential-dependent `2xx` in
 * the run, with its latest known answer. One map holds them all, so a request is never both `ok` and `refused`.
 * Entries are ordered by their last `2xx`, oldest first. The run-bounded budget is shared fairly between routes: once
 * full, the oldest refused page is given up first, then a route holding many queries (`?page=1..n`) gives up its
 * newest one to a route holding fewer, so no route is starved by another's queries.
 */
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { CustodyExchange } from './persona-auth-custody-types.ts'
import type { LivenessTemplate } from './persona-custody-host.ts'
import { carrierOf, livenessOf } from './persona-death-corroboration.ts'
import {
  livenessKey,
  livenessRouteKey,
  sameLivenessRequest,
  searchOf,
} from './persona-liveness-request.ts'

/**
 * `refused` = answered dead since its last `2xx`. Whether the page or the whole session was refused is unknown (an
 * outage heals), so it stays a last-resort death witness.
 */
export type WitnessedGetStatus = 'ok' | 'refused'

export interface WitnessedGet {
  readonly template: LivenessTemplate
  /** Wire credential carrier its last `2xx` exchange rode. */
  readonly carrier: string
  readonly status: WitnessedGetStatus
}

/** The route part of a stored `livenessKey` (its exact query cut off). */
const routeKeyOf = (key: string, t: LivenessTemplate): string =>
  key.slice(0, key.length - searchOf(t.pathAndQuery).length)

export class PersonaWitnessStore {
  /** `livenessKey` -> witnessed GET, in the order of the last `2xx` (oldest first). */
  private readonly gets = new Map<string, WitnessedGet>()

  /** Record the `2xx` of `x`. `false` = the full budget lost a witness (`x` itself, or the one it displaced). */
  recordOk(x: CustodyExchange): boolean {
    const key = livenessKey(x.personaKey, x)
    const full =
      !this.gets.delete(key) && this.gets.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates
    if (full) {
      const evicted = this.evictable(livenessRouteKey(x.personaKey, x.template))
      if (evicted === undefined) return false
      this.gets.delete(evicted)
    }
    this.gets.set(key, { template: livenessOf(x), carrier: carrierOf(x), status: 'ok' })
    return !full
  }

  /** A witnessed GET answered dead. `true` only when it was `ok` until now. */
  markRefused(key: string): boolean {
    const known = this.gets.get(key)
    if (known?.status !== 'ok') return false
    this.gets.set(key, { ...known, status: 'refused' })
    return true
  }

  /** A host probe of a witnessed GET answered `2xx`: `ok` again, on the carrier it was witnessed with. */
  markOk(key: string): void {
    const known = this.gets.get(key)
    if (known === undefined) return
    this.gets.delete(key)
    this.gets.set(key, { ...known, status: 'ok' })
  }

  /** The `ok` GET of exactly `x`, else the newest `ok` other query of its template that `usable` accepts. */
  findLive(
    personaKey: string,
    x: Pick<LivenessTemplate, 'template' | 'pathAndQuery'>,
    usable: (t: LivenessTemplate) => boolean,
  ): LivenessTemplate | undefined {
    const live = this.candidatesFor(personaKey).filter(
      w => w.status === 'ok' && w.template.template === x.template,
    )
    const known =
      live.find(w => sameLivenessRequest(w.template, x)) ?? live.find(w => usable(w.template))
    return known?.template
  }

  /** Every witnessed GET of the persona, newest `2xx` first. */
  candidatesFor(personaKey: string): WitnessedGet[] {
    const prefix = `${personaKey}\0`
    return [...this.gets]
      .filter(([key]) => key.startsWith(prefix))
      .map(([, w]) => w)
      .reverse()
  }

  disposeRun(runKey: string): void {
    const prefix = `${runKey}\0`
    for (const key of [...this.gets.keys()]) if (key.startsWith(prefix)) this.gets.delete(key)
  }

  /**
   * What a full store gives up for a new GET of `route`: the oldest refused page, else the newest query of the route
   * holding the most, when that route holds at least two more than `route`.
   */
  private evictable(route: string): string | undefined {
    const held = new Map<string, { count: number; newest: string }>()
    for (const [key, w] of this.gets) {
      if (w.status === 'refused') return key
      const of = routeKeyOf(key, w.template)
      held.set(of, { count: (held.get(of)?.count ?? 0) + 1, newest: key })
    }
    let most = { count: (held.get(route)?.count ?? 0) + 1, newest: undefined as string | undefined }
    for (const entry of held.values()) if (entry.count > most.count) most = entry
    return most.newest
  }
}
