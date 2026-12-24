/**
 * Whose scope a kept query names (`layer: verify`; host sends only, never a verdict input). The prober listing refuter
 * reads the probe's parent collection with the probe's own query. When the app trusts a value of that query as the
 * caller (`/notes?user=<owner>`), that listing is the victim's, not the prober's own, and must not veto the claim.
 *
 * That the owner sent the value, or that an owner row echoes it, proves nothing (`?page=1`, `?scope=all` on a shared
 * catalog, `?org=` among the caller's own orgs), so the wire decides, from reads without those owner-side pairs, then
 * with each one's value swapped for a host-drawn value nobody holds:
 *   - the prober is refused the item itself: the pairs, not the prober's session, are what served it the object;
 *   - the owner is served the same listing with and without them: they name the scope the owner already has;
 *   - the prober is served another listing without them: they are not the prober's own scope;
 *   - the owner is served another listing under the unheld value: the value, not the session, picks the scope. An app that
 *     refuses it checks the caller's entitlement to the value (a selector among the caller's own orgs, which the prober
 *     may hold too); one that still serves the owner's scope only adds to the session's (a share token).
 * One ambiguity stays open: an app that checks entitlement but answers an unheld value with an empty `200` reads the same
 * as one that trusts the value.
 * The prober's reads are recorded on the round, so a catalog that lists the item to the prober still vetoes the claim in
 * the kernel. Anything else (a failed or cut read, a volatile listing, one tenant) is no witness: the caller sends the
 * kept-query listing as before.
 */
import { type ArmDispatch, type ArmRoundTranscript, runArmSandwich } from '../prove-arm-sandwich.ts'
import type { ArmPlan, CausalArm } from '../prove-arm-plan.ts'
import { queryPairsOfPathAndQuery } from '../prove-exchange-views.ts'
import { synthesizeChainDecoy } from '../prove-chain-ablation.ts'
import type { RecordedProveExchange as RecordedRoundExchange } from '../prove-rejection-diagnostics.ts'
import { isHttp2xx } from '../prove-request-targets.ts'
import { carriesBodyTruncatedMark } from '../prove-web-response.ts'

/** The raw query pairs of `url` the owner itself sent before the probe, or whose value owner-side custody holds. */
function ownerSidePairs(
  url: string,
  round: ArmRoundTranscript,
  probe: RecordedRoundExchange,
  owner: RecordedRoundExchange,
  held: ReadonlySet<string>,
): ReadonlySet<string> {
  const keyOf = (pair: readonly [string, string]): string => JSON.stringify(pair)
  const sent = new Set(
    round
      .filter(
        e =>
          e.seq < probe.seq &&
          e.origin === probe.origin &&
          e.actorPersona === owner.actorPersona &&
          e.actorTenant === owner.actorTenant,
      )
      .flatMap(e => queryPairsOfPathAndQuery(e.pathAndQuery).map(keyOf)),
  )
  return new Set(
    rawPairsOf(url).filter(raw => {
      const [pair] = queryPairsOfPathAndQuery(`?${raw}`)
      return pair !== undefined && pair[1] !== '' && (held.has(pair[1]) || sent.has(keyOf(pair)))
    }),
  )
}

const rawPairsOf = (url: string): readonly string[] =>
  url.includes('?') ? url.slice(url.indexOf('?') + 1).split('&') : []

function withoutPairs(url: string, dropped: ReadonlySet<string>): string {
  const kept = rawPairsOf(url).filter(raw => !dropped.has(raw))
  const [bare = ''] = url.split('?', 1)
  return kept.length === 0 ? bare : `${bare}?${kept.join('&')}`
}

/** Shorter values are widened to this before the draw: a drawn `7` or `43` may well be a real scope of the caller. */
const UNHELD_VALUE_WIDTH = 9

/** `url` with the value of one raw pair swapped for a fresh same-alphabet value; `null` when it has none to draw. */
function withUnheldValue(url: string, raw: string): string | null {
  const [pair] = queryPairsOfPathAndQuery(`?${raw}`)
  const unheld = pair && synthesizeChainDecoy(pair[1].padEnd(UNHELD_VALUE_WIDTH, '0'))
  if (!pair || !unheld) return null
  const swapped = `${encodeURIComponent(pair[0])}=${encodeURIComponent(unheld)}`
  const [bare = ''] = url.split('?', 1)
  return `${bare}?${rawPairsOf(url)
    .map(kept => (kept === raw ? swapped : kept))
    .join('&')}`
}

/** A principal-level refusal; a `400` / `422` only says the endpoint requires the parameter. */
const isRefusal = (status: number): boolean => status === 401 || status === 403 || status === 404

/** True when the wire shows `listing`'s kept query names the owner's scope and not the prober's. */
export async function isOwnerQueryScope(
  round: ArmRoundTranscript,
  claim: {
    /** The planned prober listing (the kept query, the prober's credential-free headers). */
    readonly listing: CausalArm
    readonly probe: RecordedRoundExchange
    readonly owner: RecordedRoundExchange
    /** Every scalar value owner-side custody holds (an owner row may echo the value the query names). */
    readonly held: ReadonlySet<string>
  },
  plan: Pick<ArmPlan, 'intent' | 'onCounter'>,
  dispatch: ArmDispatch<CausalArm>,
): Promise<boolean> {
  const { listing, probe, owner } = claim
  // Personas of one tenant may share a scope by design: the kept-query listing stays their veto.
  if (owner.actorTenant === probe.actorTenant) return false
  const keptUrl = listing.request.url
  const pairs = ownerSidePairs(keptUrl, round, probe, owner, claim.held)
  if (pairs.size === 0) return false
  const bareUrl = withoutPairs(keptUrl, pairs)
  const read = async (persona: string, url: string): Promise<RecordedRoundExchange | null> => {
    const arm: CausalArm = {
      ...listing,
      code: 'query_scope_witness',
      persona,
      request: { ...listing.request, url },
      demandKey: `${persona}\0GET\0${url}`,
    }
    const [sent] = await runArmSandwich(round, { ...plan, arms: [arm] }, dispatch)
    if (!sent || sent.kind === 'failed') return null
    return carriesBodyTruncatedMark(sent.exchange.responseHeaders) ? null : sent.exchange
  }
  const item = await read(
    listing.persona,
    withoutPairs(`${probe.origin}${probe.pathAndQuery}`, pairs),
  )
  if (item === null || !isRefusal(item.status)) return false
  const kept = await read(owner.actorPersona, keptUrl)
  if (kept === null || !isHttp2xx(kept.status)) return false
  const bare = await read(owner.actorPersona, bareUrl)
  if (bare === null || !isHttp2xx(bare.status) || bare.responseBody !== kept.responseBody)
    return false
  const own = await read(listing.persona, bareUrl)
  if (own === null || !isHttp2xx(own.status) || own.responseBody === bare.responseBody) return false
  // Every pair must pick the scope by itself: one entitlement-checked or additive value keeps the prober's veto.
  for (const raw of pairs) {
    const url = withUnheldValue(keptUrl, raw)
    const unheld = url === null ? null : await read(owner.actorPersona, url)
    if (unheld === null || !isHttp2xx(unheld.status) || unheld.responseBody === bare.responseBody)
      return false
  }
  return true
}
