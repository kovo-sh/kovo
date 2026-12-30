/**
 * The owner write an anonymous private read (CWE-306, `oracles/missing-authentication-unauth-read.ts`) anchors on (pure, fail
 * closed). A served `2xx` write anchors by itself. A Post-Redirect-Get `302` / `303` (`exchangeIsPostRedirectGet`, the one
 * shared fold) proves nothing alone: a failed create bounces back to its form the same way. It anchors only when its own
 * request sent the canary and the owner's sealed readback (`afterReadExchange`) shows the canary stored:
 *   - the readback is a plain `200` read (no method override, no `206` / `207`) by the same persona, tenant and
 *     credential on the same authority, surely sent after the write completed, whose own request never carries the canary;
 *   - it is no one-shot flash replay of the rejected form input: either its canary record's own id is the server-minted
 *     id the write's `Location` names (`extractServerMintedLocationId`; a flash replays only submitted input), or an
 *     earlier such readback, itself surely after the write, already showed the canary;
 *     earlier such readback, itself surely after the write, already showed the canary, or it is the owner's own download
 *     of the file the anonymous probe got (same request, same bytes: a flash never reaches a caller with no session);
 *   - the anonymous probe is a read answered in a format the readback can be compared with ({@link isSameFormat}), or in
 *     the very bytes of such a download.
 */
import { readFlightStream } from '../../core/http/flight-framing.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { isFlightMediaType } from '../../core/http/next-flight.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { isPlainOkStatus } from '../../protocol/wire-outcome.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import { isHttp2xx, servedBesideRefusal } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { anchorPublicOrShared } from './anchor-wire-control.ts'
import { requestSends } from './canary-request-planes.ts'
import { innermostCanaryObjectId, responseLeaf } from './canary-object-custody.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { sealedRequestOf, sealedResponseJsonReadings } from './principal-planes.ts'
import { sanitizedSubsetVeto } from './canary-sanitized-subset.ts'
import { extractServerMintedLocationId } from './created-location-id.ts'
import { decodeHtmlAttrPlane } from './html-attr-planes.ts'
import { authorityOf, factOf, isStale, rawHdr } from './missing-authentication-request-authority.ts'
import { stripErrorSubtrees } from './tenancy-response-leaf-primitives.ts'
import { ownerAnchorCarriesCanary, seqOrder } from './tenancy-secondary-fk-primitives.ts'
import type { TenancyCanaryExchange, TenancyCanaryInput } from './tenancy-types.ts'
import { isMethodOverridden, sameBodyReading } from './tenancy-visibility-helpers.ts'
import { mutationMayHaveCommitted } from './tenancy-window-soundness.ts'
import { isAnonExchange, normStr } from './tenant-identity.ts'
import { exchangeIsPostRedirectGet } from './typed-outcome.ts'

type Ex = TenancyCanaryExchange

/**
 * `served`: the write's own response is the owner's record. `redirected`: a proven PRG write, whose record is the
 * owner's `readback`; `landings` are the owner's own views of the write's `Location`. `unverified`: no anchor; `detail`
 * names the failed premise.
 */
export type OwnerWriteAnchor =
  | { readonly kind: 'served' }
  | {
      readonly kind: 'redirected'
      readonly readback: Ex
      readonly readbackFact: FactExchange
      readonly landings: readonly FactExchange[]
    }
  | { readonly kind: 'unverified'; readonly detail: string }

const unverified = (detail: string): OwnerWriteAnchor => ({ kind: 'unverified', detail })
const surelyBefore = (a: Ex, b: Ex): boolean => seqOrder(a, b).kind === 'discharged'

/** Same persona, tenant and non-empty wire credential. */
const sameOwnerSession = (a: Ex, b: Ex): boolean =>
  !isAnonExchange(a) &&
  !isAnonExchange(b) &&
  [a.actorPersona, a.actorTenant, a.credentialFingerprint].every(v => normStr(v) !== '') &&
  normStr(a.actorPersona) === normStr(b.actorPersona) &&
  normStr(a.actorTenant) === normStr(b.actorTenant) &&
  normStr(a.credentialFingerprint) === normStr(b.credentialFingerprint)

/** The fact of `read` when it is the owner's own served read after `anchor` whose request never sent `canary`. */
function ownerReadAfter(
  graph: EvidenceFactGraph,
  anchor: Ex,
  anchorFact: FactExchange,
  read: Ex,
  canary: string,
): FactExchange | null {
  const f = factOf(graph, read)
  return !!f &&
    !isStale(read) &&
    f.isReadOperation &&
    !isMethodOverridden(f) &&
    // A `206` is a whole outcome over part of the record: the part it leaves out may hold an audience or a private field.
    isPlainOkStatus(f.status) &&
    f.semanticOutcome === 'ok' &&
    !f.hasTypedDenialError &&
    sameOwnerSession(read, anchor) &&
    authorityOf(f, rawHdr(read, 'host')) === authorityOf(anchorFact, rawHdr(anchor, 'host')) &&
    surelyBefore(anchor, read) &&
    !requestSends(f, canary)
    ? f
    : null
}

const mediaEssence = (f: FactExchange): string =>
  (headerCI(f.responseHeaders, 'content-type').split(';')[0] ?? '').trim().toLowerCase()

/** The whole body as one comparable value, or `null` when it is empty, cut or decoded with a loss. */
function wholeBytes(f: FactExchange): string | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  if (f.responseBinary)
    return f.responseBinary.truncated ? null : `b:${f.responseBinary.bodyBase64}`
  const text = sealFactCustodyView([f])?.responseText(f) ?? ''
  return text === '' || text.includes('\uFFFD') ? null : `t:${text}`
}

/** Both responses are the same file: one declared media type no veto decodes (never a page), and the same bytes. */
function isSameFile(a: FactExchange, b: FactExchange): boolean {
  const type = mediaEssence(a)
  if (type === '' || type === 'text/html' || type !== mediaEssence(b)) return false
  if (responseLeaf(a) !== undefined || responseLeaf(b) !== undefined) return false
  const bytes = wholeBytes(a)
  return bytes !== null && bytes === wholeBytes(b)
}

/**
 * Both responses decode to a data leaf (JSON, Flight), both are HTML pages, which no veto decodes, or both are the same
 * file ({@link isSameFile}). Across formats neither an audience the undecoded side names nor a private field the
 * anonymous side left out can be seen.
 */
function isSameFormat(a: FactExchange, b: FactExchange): boolean {
  const [da, db] = [a, b].map(f => responseLeaf(f) !== undefined)
  if (da || db) return da === db
  return [a, b].every(f => hasMediaType(f.responseHeaders, 'text/html')) || isSameFile(a, b)
}

/** `read` answers the write's `Location`: the page a browser shows after the redirect. */
function isLandingOf(anchorFact: FactExchange, read: FactExchange): boolean {
  const base = URL.parse(anchorFact.pathAndQuery, normStr(anchorFact.origin))
  const target = base && URL.parse(headerCI(anchorFact.responseHeaders, 'location'), base)
  const seen = URL.parse(read.pathAndQuery, normStr(read.origin))
  if (!target || !seen) return false
  target.hash = ''
  seen.hash = ''
  return target.href === seen.href
}

/** Some owner page of `write` holds an `href` (no character reference) onto the probe's own origin and path. */
export function ownerPageLinksProbe(
  write: OwnerWriteAnchor,
  anchorFact: FactExchange,
  probeFact: FactExchange,
): boolean {
  const target = URL.parse(probeFact.pathAndQuery, normStr(probeFact.origin))
  const pages = [
    anchorFact,
    ...(write.kind === 'redirected' ? [write.readbackFact, ...write.landings] : []),
  ]
  const trimmed = (u: URL): string => u.pathname.replace(/\/+$/, '')
  return pages.some(page => {
    if (responseLeaf(page) !== undefined) return false
    const text = sealFactCustodyView([page])?.responseText(page) ?? null
    const plane = text ? decodeHtmlAttrPlane(text) : null
    const base = URL.parse(page.pathAndQuery, normStr(page.origin))
    if (plane?.kind !== 'decoded' || !base || !target) return false
    return plane.attrs.some(a => {
      if (a.name !== 'href' || a.value.includes('&')) return false
      const u = URL.parse(a.value.trim(), base)
      return !!u && u.origin === target.origin && trimmed(u) === trimmed(target)
    })
  })
}

/** Judge the owner write `anchor` (see module doc); `graph` holds the whole round. */
export function assessOwnerWriteAnchor(
  graph: EvidenceFactGraph,
  anchor: Ex,
  anchorFact: FactExchange,
  input: TenancyCanaryInput,
): OwnerWriteAnchor {
  const { victimCanary: canary, afterReadExchange: readback } = input
  if (isAnonExchange(anchor)) return unverified('the owner write is anonymous')
  if (anchorFact.isReadOperation) return unverified('the owner setup is a read, not a write')
  if (anchorFact.method.toUpperCase() === 'DELETE') return unverified('the owner setup is a DELETE')
  if (isHttp2xx(anchorFact.status)) return { kind: 'served' }
  if (!exchangeIsPostRedirectGet(anchorFact))
    return unverified('the owner write was answered neither 2xx nor a same-origin 302 / 303')
  if (!requestSends(anchorFact, canary))
    return unverified('the redirected owner write never sent the canary')
  const readOf = (x: Ex) => ownerReadAfter(graph, anchor, anchorFact, x, canary)
  const shows = (x: Ex): boolean => {
    const f = readOf(x)
    return f !== null && ownerAnchorCarriesCanary(x, f, canary)
  }
  const readbackFact = readback && factOf(graph, readback)
  if (!readback || !readbackFact || !shows(readback))
    return unverified('no later owner readback shows the redirected write stored the canary')
  // The sanitized-view veto compares owner reads of these two pools, and reads a created copy against the write's own
  // response, which a redirect leaves empty: a readback outside the pools, or a probe that is no read, stays silent.
  const readbackKey = oracleFactId(readback)
  const compared = [...(input.transcript ?? []), ...(input.controlExchanges ?? [])]
  if (!compared.some(x => oracleFactId(x) === readbackKey))
    return unverified('the owner readback is not in the host transcript')
  const probeFact = factOf(graph, input.probeExchange)
  if (!probeFact?.isReadOperation)
    return unverified('a redirected owner write anchors only a read probe')
  // The owner's own download of what the anonymous caller got: the probe's request, answered with the same file.
  const isDownloaded =
    isHttp2xx(probeFact.status) &&
    compared.some(x => {
      const f = readOf(x)
      return (
        f !== null &&
        f.method === probeFact.method &&
        f.pathAndQuery === probeFact.pathAndQuery &&
        sameBodyReading(f, probeFact) &&
        isSameFile(f, probeFact) &&
        shows(x)
      )
    })
  if (isHttp2xx(probeFact.status) && !isDownloaded && !isSameFormat(readbackFact, probeFact))
    return unverified('the owner readback and the anonymous read are in formats nothing compares')
  const recordId = innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(readbackFact)), canary)
  const mintedRecord =
    recordId !== null && extractServerMintedLocationId(anchorFact, graph.exchanges) === recordId
  const isShownBefore = (input.transcript ?? []).some(x => surelyBefore(x, readback) && shows(x))
  const landings = compared.flatMap(x => {
    const f = readOf(x)
    return f && isLandingOf(anchorFact, f) ? [f] : []
  })
  return mintedRecord || isShownBefore || isDownloaded
    ? { kind: 'redirected', readback, readbackFact, landings }
    : unverified('the only owner readback may be a one-shot flash of the submitted form')
}

/** An owner exchange beside its fact. */
interface OwnerExchange {
  readonly ex: Ex
  readonly fact: FactExchange
}
/** The fact whose response holds the owner's record: a redirected write's readback, else the write itself. */
export const ownerRecordOf = (write: OwnerWriteAnchor, anchorFact: FactExchange): FactExchange =>
  write.kind === 'redirected' ? write.readbackFact : anchorFact

/** Known non-data Flight framing row prefixes (`next-flight.ts`: hints, client modules, framed `T` text chunks). */
const isFrameworkFlightRow = (payload: string, text: string | undefined): boolean =>
  payload === '' ||
  payload.startsWith(':N') ||
  payload.startsWith('I[') ||
  payload.startsWith('HL[') ||
  payload.startsWith('HS[') ||
  payload.startsWith('HI[') ||
  payload.startsWith('H[') ||
  (payload === 'T' && text !== undefined)

/** Every JSON row of a served Flight view after its decoded leaf, or `null` when any part of the view is unread. */
function flightReading(fact: FactExchange): readonly unknown[] | null {
  const leaf = responseLeaf(fact)
  const text = sealFactCustodyView([fact])?.responseText(fact) ?? null
  const stream = text === null ? null : readFlightStream(text)
  if (leaf === undefined || stream?.kind !== 'whole' || stream.unframed > 0) return null
  const docs = stream.rows
    .filter(({ payload, text: chunk }) => !isFrameworkFlightRow(payload, chunk))
    .map(({ payload }) =>
      parseWireJsonText(
        payload.startsWith('D{') || payload.startsWith('W{') ? payload.slice(1) : payload,
      ),
    )
  if (docs.some(doc => doc.kind === 'invalid_or_truncated')) return null
  const rows = docs.flatMap(doc =>
    doc.kind === 'unique'
      ? [doc.value]
      : doc.kind === 'duplicate_key'
        ? [doc.firstWins, doc.lastWins]
        : [],
  )
  return [leaf, ...rows]
}

const isJsonMediaType = (headers: FactExchange['responseHeaders']): boolean =>
  Object.entries(headers ?? {}).some(([k, v]) => {
    if (k.trim().toLowerCase() !== 'content-type') return false
    const mt = (v.split(';', 1)[0] ?? '').trim().toLowerCase()
    return mt === 'application/json' || mt.endsWith('+json')
  })

/**
 * `fact` once per reading the audience veto must face. A Flight (`text/x-component`) response keeps no parsed JSON: its
 * decoded leaf stands in. For a redirected write every Flight row and every reading of a repeated JSON key counts, and a
 * served view that is cut or does not decode is `null` (it may name a public audience).
 */
function audienceReadingsOf(
  fact: FactExchange,
  isRedirected: boolean,
): readonly FactExchange[] | null {
  const isFlight = isFlightMediaType(fact.responseHeaders)
  if (!isRedirected) {
    const leaf = isFlight ? responseLeaf(fact) : undefined
    return [leaf === undefined ? fact : { ...fact, responseJson: leaf }]
  }
  if (!isHttp2xx(fact.status)) return [fact]
  if (isFlight) {
    const rows = flightReading(fact)
    return rows && [{ ...fact, responseJson: rows }]
  }
  const sealed = sealedResponseJsonReadings(fact)
  if (sealed.kind === 'cut') return null
  if (
    isJsonMediaType(fact.responseHeaders) &&
    sealed.readings.every(r => r === undefined) &&
    (sealFactCustodyView([fact])?.responseText(fact)?.trim() ?? '') !== ''
  )
    return null
  return sealed.readings.map(responseJson => ({ ...fact, responseJson }))
}

/**
 * Whether an owner exchange opened the object to the public or to others. A redirected write's own response names no
 * audience, so each view in `owned` is also read whole, whichever record it names.
 */
export function ownerViewOpens(
  graph: EvidenceFactGraph,
  write: OwnerWriteAnchor,
  owned: readonly OwnerExchange[],
  object: {
    readonly victimIds: readonly string[]
    readonly victimTenant: string
    readonly canary: string
  },
): boolean {
  const { victimIds, victimTenant, canary } = object
  const isRedirected = write.kind === 'redirected'
  const scopes = [
    ...(victimIds.length > 0 ? victimIds : [null]).map(victimId => ({ victimId, canary })),
    ...(isRedirected ? [{ victimId: null, canary: '' }] : []),
  ]
  return owned.some(({ ex: { isShareOrGrantMutation }, fact }) => {
    const readings = audienceReadingsOf(fact, isRedirected)
    if (readings === null) return true
    return readings.some(anchor =>
      scopes.some(scope =>
        anchorPublicOrShared({ graph, victimTenant, ...scope, anchor, isShareOrGrantMutation }),
      ),
    )
  })
}

/** Decoded JSON / Flight readings of a served owner view for `fullerOwnerView`. */
function viewReadingsOf(fact: FactExchange): readonly unknown[] {
  if (isFlightMediaType(fact.responseHeaders)) {
    const rows = flightReading(fact)
    return rows ? rows.filter(r => r !== undefined) : []
  }
  const sealed = sealedResponseJsonReadings(fact)
  return sealed.kind === 'read' ? sealed.readings.filter(r => r !== undefined) : []
}

/**
 * The owner read of a redirected create that shows the anonymous view was cut, or `null`. The owner follows the write's
 * `Location` (a collection, `?created=1`), so its fullest view may answer another request than the anonymous one, which
 * `sanitizedSubsetVeto` never pairs. Each owner read is judged by that veto as if it answered the probe's request across
 * every decoded JSON / Flight reading. An owner read of the probe's exact request settles cross-request comparison only
 * when it decodes to a comparable record and is not itself a superset (a transient 503/304 beside a full exact read, an
 * undecoded HTML exact read, or a duplicate-key / multi-row Flight view never hides sanitization).
 */
export function fullerOwnerView(
  input: TenancyCanaryInput,
  probeFact: FactExchange,
  owned: readonly OwnerExchange[],
): string | null {
  const { victimCanary: canary, victimSetupExchange: anchor, probeExchange: probe } = input
  const reads = owned.filter(o => o.fact.isReadOperation)
  const compared = new Set(
    [...(input.transcript ?? []), ...(input.controlExchanges ?? [])].map(oracleFactId),
  )
  const probeBody = sealedRequestOf(probeFact)
  const sameBody = (f: FactExchange): boolean => {
    const b = sealedRequestOf(f)
    return b !== null && probeBody !== null && (b.text ?? null) === (probeBody.text ?? null)
  }
  const confirmed = { confirmed: true, mode: 'read', reason: '' }
  const neutral = {
    origin: probe.origin,
    method: 'GET',
    path: '/_kovo/view',
    query: {},
    requestHeaders: {},
    attestedAuthHeaders: null,
    requestBody: undefined,
    requestJson: undefined,
  }
  const probeView: Ex = { ...probe, ...neutral }
  const isCutView = (ownerView: Ex): boolean =>
    !sanitizedSubsetVeto(
      { ...input, probeExchange: probeView, transcript: [ownerView], controlExchanges: [] },
      confirmed,
    ).confirmed
  const isCut = ({ ex, fact }: OwnerExchange): boolean => {
    const base: Ex = {
      ...ex,
      ...neutral,
      actorPersona: anchor?.actorPersona ?? ex.actorPersona,
      actorTenant: anchor?.actorTenant ?? ex.actorTenant,
    }
    if (isCutView(base)) return true
    if (!isHttp2xx(fact.status)) return false
    return viewReadingsOf(fact).some(responseJson =>
      isCutView({
        ...base,
        responseHeaders: { 'content-type': 'application/json' },
        responseJson,
        responseBody: JSON.stringify(responseJson),
      }),
    )
  }
  const probeHasLeaf = responseLeaf(probeFact) !== undefined
  const isExact = ({ ex, fact }: OwnerExchange): boolean =>
    compared.has(oracleFactId(ex)) &&
    !isStale(ex) &&
    normStr(ex.actorPersona) === normStr(anchor?.actorPersona) &&
    ((fact.isSubstantive && !fact.hasTypedDenialError) || servedBesideRefusal(fact)) &&
    (!probeHasLeaf || viewReadingsOf(fact).length > 0) &&
    fact.method === probeFact.method &&
    fact.pathAndQuery === probeFact.pathAndQuery &&
    sameBody(fact) &&
    bindEvidence([
      operationRequirement(fact, probeFact),
      { dimension: 'requestPlane', claim: fact, citation: probeFact },
      { dimension: 'origin', claim: fact.origin, citation: probeFact.origin },
    ]).bound &&
    ownerAnchorCarriesCanary(ex, fact, canary)
  const exact = reads.filter(isExact)
  const exactCut = exact.find(isCut)
  if (exactCut) return exactCut.ex.exchangeId
  if (exact.length > 0) return null
  return reads.find(isCut)?.ex.exchangeId ?? null
}

/**
 * The write that may have changed the record between the anonymous `probe` and an owner read, or `null`. An owner read
 * speaks for probe-time state only while no write at all may have committed between the two (a `302` / `303` counts:
 * `mutationMayHaveCommitted`): a write can blank or fill a private field the anonymous view was cut to, and a delete can
 * empty the read. A write lies outside only when host order places it surely before both or surely after both, so one
 * beside an overlapping pair counts. Every read in `owned` counts, whatever it shows, and every principal's write counts,
 * whatever it addresses.
 */
export function writeBetweenProbeAndOwnerView(
  graph: EvidenceFactGraph,
  round: { readonly anchor: Ex; readonly probe: Ex; readonly pool: readonly Ex[] },
  owned: readonly OwnerExchange[],
): Ex | null {
  const { anchor, probe, pool } = round
  const arms = new Set([anchor, probe].map(oracleFactId))
  const views = owned.filter(({ ex, fact }) => !arms.has(oracleFactId(ex)) && fact.isReadOperation)
  const mayHaveWritten = (x: Ex): boolean => {
    const f = factOf(graph, x)
    if (!f || arms.has(oracleFactId(x)) || (f.isReadOperation && !isMethodOverridden(f)))
      return false
    return mutationMayHaveCommitted(f)
  }
  const isOutside = (x: Ex, view: Ex): boolean =>
    (surelyBefore(x, view) && surelyBefore(x, probe)) ||
    (surelyBefore(view, x) && surelyBefore(probe, x))
  const isBesideView = (x: Ex): boolean =>
    views.some(({ ex }) => oracleFactId(ex) !== oracleFactId(x) && !isOutside(x, ex))
  return pool.find(x => mayHaveWritten(x) && isBesideView(x)) ?? null
}
