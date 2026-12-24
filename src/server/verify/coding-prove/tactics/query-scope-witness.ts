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
 *     may hold too); one that still serves the owner's scope only adds to the session's (a share token);
 *   - the owner is served the prober's own listing, prober rows included, under a value only the prober's side holds. An
 *     app that filters by the value AND the caller's entitlements answers any unheld value with an empty `200`, so that
 *     read alone proves nothing: with no prober-side value or no prober row to serve, the veto stays.
 * One ambiguity stays open: two tenants that are each entitled to the other's scope, when no owner exchange of the round
 * shows the owner's side holding the prober's value, read the same as an app that trusts the value.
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
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
  tryParseJson,
} from '../support/json-leaves.ts'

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

/** A fresh same-alphabet value nobody holds; `null` when `value` has none to draw. */
const unheldValueOf = (value: string): string | null =>
  synthesizeChainDecoy(value.padEnd(UNHELD_VALUE_WIDTH, '0')) || null

/** `url` with the value of its raw pair `raw` (named `key`) swapped for `value`. */
function withValue(url: string, raw: string, key: string, value: string): string {
  const swapped = `${encodeURIComponent(key)}=${encodeURIComponent(value)}`
  const [bare = ''] = url.split('?', 1)
  return `${bare}?${rawPairsOf(url)
    .map(kept => (kept === raw ? swapped : kept))
    .join('&')}`
}

const bodyOf = (e: RecordedRoundExchange): unknown => e.responseJson ?? tryParseJson(e.responseBody)

const sameActor = (a: RecordedRoundExchange, b: RecordedRoundExchange): boolean =>
  a.origin === b.origin && a.actorPersona === b.actorPersona && a.actorTenant === b.actorTenant

/**
 * The prober's counterparts of the owner's `[key, value]`: what the prober itself sent under `key`, and what it was
 * served at the field where the same request served the owner `value`. A value the owner's side also holds or sent is
 * no counterpart (a scope both are entitled to).
 */
function proberSideValues(
  round: ArmRoundTranscript,
  claim: {
    readonly probe: RecordedRoundExchange
    readonly owner: RecordedRoundExchange
    readonly held: ReadonlySet<string>
  },
  [key, value]: readonly [string, string],
): readonly string[] {
  const fieldOf = (e: RecordedRoundExchange, [path]: ScalarLeaf): string =>
    JSON.stringify([e.method.toUpperCase(), e.path, path])
  const own = round.filter(e => sameActor(e, claim.owner))
  const ownerSent = new Set(
    own.flatMap(e => queryPairsOfPathAndQuery(e.pathAndQuery).map(([, v]) => v)),
  )
  const fields = new Set(
    own.flatMap(e =>
      scalarLeaves(bodyOf(e))
        .filter(([, v]) => String(v) === value)
        .map(leaf => fieldOf(e, leaf)),
    ),
  )
  const values = round
    .filter(e => sameActor(e, claim.probe))
    .flatMap(e => [
      ...queryPairsOfPathAndQuery(e.pathAndQuery).flatMap(([k, v]) => (k === key ? [v] : [])),
      ...scalarLeaves(bodyOf(e)).flatMap(leaf =>
        fields.has(fieldOf(e, leaf)) ? [String(leaf[1])] : [],
      ),
    ])
  return [...new Set(values)].filter(
    v => v !== '' && v !== value && !claim.held.has(v) && !ownerSent.has(v),
  )
}

/** The scalar values inside `body`'s array rows (an envelope may echo the scope's name with no row served). */
function rowValuesOf(body: unknown): readonly string[] {
  if (Array.isArray(body)) return scalarLeaves(body).map(([, v]) => String(v))
  if (body === null || typeof body !== 'object') return []
  return Object.values(body).flatMap(rowValuesOf)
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
  const picksScope = async (raw: string): Promise<boolean> => {
    const [pair] = queryPairsOfPathAndQuery(`?${raw}`)
    const drawn = pair ? unheldValueOf(pair[1]) : null
    if (!pair || drawn === null) return false
    const unheld = await read(owner.actorPersona, withValue(keptUrl, raw, pair[0], drawn))
    if (unheld === null || !isHttp2xx(unheld.status) || unheld.responseBody === bare.responseBody)
      return false
    const elsewhere = new Set(
      [bare, unheld].flatMap(e => scalarLeaves(bodyOf(e)).map(([, v]) => String(v))),
    )
    const proberRows = rowValuesOf(bodyOf(own)).filter(v => !elsewhere.has(v))
    for (const value of proberSideValues(round, claim, pair)) {
      if (!proberRows.some(v => v !== value)) continue
      const crossed = await read(owner.actorPersona, withValue(keptUrl, raw, pair[0], value))
      if (
        crossed !== null &&
        isHttp2xx(crossed.status) &&
        crossed.responseBody === own.responseBody
      )
        return true
    }
    return false
  }
  try {
    for (const raw of pairs) if (!(await picksScope(raw))) return false
    return true
  } catch (err) {
    // An unwalkable body shows no prober row: fail closed (the prober's veto stays).
    if (err instanceof NonAuthzLeafDepthExceededError) return false
    throw err
  }
}
