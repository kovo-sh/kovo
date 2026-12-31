/** The routes a lead names, and its `SwarmBoard` dedup key: two posts are one lead only when every part of it is equal. */
import { createHash } from 'node:crypto'
import type { LeadAuthorship } from '../../core/ports/kovo-scan-runtime.ts'
import type { CanonicalOperationKey } from '../../core/url/lead-operation-key.ts'
import type { LeadAnchor } from './swarm-board.ts'
import { mutatedInputLabel, type SettleableLead } from './worker-prefix-fork.ts'

/** How grave its poster reads a lead's flaw to be: shown as posted, and never a rank the host orders or drops leads by. */
export type LeadImpact = 'critical' | 'high' | 'medium' | 'low'
const LEAD_IMPACTS: readonly LeadImpact[] = ['critical', 'high', 'medium', 'low']

/** The `--impact` values, as the usage and a reply to a misspelled one name them. */
export const LEAD_IMPACT_FORM = LEAD_IMPACTS.join('|')

/** `raw` as an impact in any letter case (`null`: it is none). */
export function leadImpactOf(raw: string): LeadImpact | null {
  const spelled = raw.trim().toLowerCase()
  return LEAD_IMPACTS.find(impact => impact === spelled) ?? null
}

/** Every route a lead names, its primary one first (`[]`: it names none). */
export const leadRoutesOf = ({
  route,
  routes,
}: Pick<LeadAnchor, 'route' | 'routes'>): readonly CanonicalOperationKey[] =>
  routes ?? (route === null ? [] : [route])

/** An anchor's route fields: `routes` is set only when there are several, so a lead on one route has one spelling. */
export function anchorRoutesOf(
  named: readonly CanonicalOperationKey[],
): Pick<LeadAnchor, 'route' | 'routes'> {
  const routes = [...new Set(named)]
  const route = routes[0] ?? null
  return routes.length > 1 ? { route, routes } : { route }
}

/** The lead once per route it names, each as a lead on that route: what is matched to one route is matched to any of them. */
export const leadOnEachRoute = <L extends Pick<LeadAnchor, 'route' | 'routes'>>(
  lead: L,
): readonly L[] =>
  lead.routes === undefined ? [lead] : lead.routes.map(route => ({ ...lead, route }))

/** sha256 of a lead text with whitespace runs folded. */
const leadTextHash = (text: string): string =>
  createHash('sha256').update(text.split(/\s+/).filter(Boolean).join(' ')).digest('hex')

/**
 * The author kind is part of the key: a host note never swallows a worker's own lead as its duplicate. A lead on several
 * routes is the same lead in whatever order they were given, so its key holds them sorted and no posted path of the first.
 * Its impact is no part of the key: a lead tagged anew is the same lead.
 */
export function leadDedupKey(
  lead: SettleableLead & {
    readonly authorship: LeadAuthorship
    readonly area: string
    readonly routePath: string | null
  },
  text: string,
): string {
  const { authorship, area, origin, routePath, oracle, input } = lead
  const routes = leadRoutesOf(lead)
  const named = input.kind === 'named' ? mutatedInputLabel(input.input) : null
  const at = routes.length > 1 ? [[...routes].sort().join('\n'), null] : [lead.route, routePath]
  const anchor = [origin, ...at, oracle, named].map(part => part ?? '')
  return [authorship.kind, area, ...anchor, leadTextHash(text)].join('\u0000')
}
