/**
 * WRU-K3: the credential-free READ entitlement of a created object (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM,
 * zero-wordlist). It answers one question over the round's host-recorded exchanges: is an anonymous caller ENTITLED
 * to read the object another principal's served create minted?
 *
 * An anonymous caller is entitled when the round holds an RFC 9110 safe read (`GET` / `HEAD`) that is:
 *  a. credential-free by the caller's own structural rule (the same rule that judged the probe credential-free);
 *  b. served (wire `2xx`, the shared typed-outcome fold reads success, not a soft-denied wall);
 *  c. on the probe's own origin, whatever its path (the caller binds it through `bindEvidence`, so an unobserved origin
 *     never binds): a status page or a public board elsewhere shows visitors the object just the same;
 *  d. carrying the owner's minted handle as a whole token anywhere on its served response plane ({@link responsePlane}:
 *     the raw body, the pre-parsed `json` the credit paths read, and every response header value; format-agnostic:
 *     JSON, HTML or XML listings alike; the byte-level token match never decodes, so it cannot be fooled by a lossy
 *     codec; its decoded and HTML-unescaped spellings count as well, {@link showsName}). A JSON-only step (`body` unset) is
 *     read through its `json`, never skipped.
 *
 * The verdict is veto-only: an entitled read means anonymous callers already see the objects that operation creates,
 * so a credential-free create on it is open intake by design (a public comment thread, a guestbook), and no guard on a
 * different sibling operation can stand in for a denial on this one. A same-URL credentialed `403` beside the served
 * anonymous read never cancels the entitlement: authentication is monotone (more credentials never see less), so that
 * shape is a session-scoped refusal (anti-forgery, foreign workspace), not a private object.
 *
 * Post-Redirect-Get (PRG) persistence witness (formerly `support/missing-authentication-prg.ts`, moved verbatim) and
 * the 2xx canary readback (`anonCanaryReadback`) for the `causal/anon-create-entitlement.ts` (`CWE-306`) differential.
 *
 * A server-rendered create answers a form POST with a `302` / `303` instead of a 2xx carrying a minted id, so the
 * minted-id rule cannot see its persistence. A redirect alone never proves the write happened: a login bounce, a
 * failed-create bounce back to the form, or a flash-only error redirect answers the same way. The anonymous PRG is
 * therefore admitted ONLY when every condition below holds (host-recorded values only, never vocabulary):
 *   1. both arms are a PRG naming a created-object `Location` (the shared kernel
 *      {@link exchangeNamesCreatedLocation}: exactly one non-login-sink `Location` resolved onto the exchange's own
 *      http(s) origin), and the anonymous target equals the authenticated control's target (path and query), or both
 *      name one new object each of the collection they posted to (CL-16k, {@link PrgRedirectPair} `per_object`);
 *   2. the anonymous request carries a high-entropy host canary (`kovo.mint` grammar: a `kovo_tc_` / `kovo_canary_`
 *      seed, an `email` / `url` formatted mint on the reserved `kovo-mint.invalid` domain, see
 *      {@link formattedMints}, or a `slug` / `uuid` mint the host canary ledger attests, see {@link ledgerMints}) that no other recorded exchange ever sends in any decoded spelling or any random-body
 *      window (nobody else could have planted it, encoded, case-folded or split across fields) and that no exchange before the probe ever returned (fresh). A canary inside
 *      a binary / ZIP upload counts only through the host's `binaryUploadCanariesCarried` attestation
 *      (`missing-authentication-binary-upload.ts`): a `scanned` probe upload carries its attested seed canaries and
 *      those attested formatted / ledger mints the round's host ledger holds ({@link uploadedRoundMints}), and any
 *      other exchange's upload plants a canary when it is not `scanned` or holds an attested window of it;
 *   3. an authenticated, non-soft-denied 2xx `GET` before the probe (`beforeRead`) and a later one (`afterRead`)
 *      exist whose recorded `pathAndQuery` resolves to EXACTLY the PRG `Location` target (origin, path and query; a
 *      template `route` never counts), and only `afterRead` returns the canary as a whole token. A read of any other
 *      page (an audit / activity log recording the refused anonymous attempt) is never a persistence witness. The
 *      reader is a credentialed session distinct from the credential-free probe, so one-shot session flash of the
 *      anonymous submission can never reach it (mirrors `prove-redirect-create.ts`, whose flash rule guards
 *      same-session reads).
 *   4. the canary holds (c60-0a7e94ea7d): no later readable answer to `afterRead`'s own read, by the same reader, lacks
 *      it, unless an accepted write in between names the row (`confirmReadbackEffect`). An app may list a submission
 *      as pending once and then drop it. The write must name the row beside EVERY read of the target before the probe
 *      (c60-830600bebf). Only a JSON record that holds the canary names its row (`soleRowShowing`): a server-rendered page
 *      names none, so a delete of a record it links explains nothing.
 * Any failed condition fails closed (`mutation_not_persisted`).
 * CL-16k: a per-object pair (`302 /items/42` beside `302 /items/43`) keeps every condition on another page: rule 3's
 * baseline is the shared collection page, and the canary must show on that page or on the probe's own new object
 * ({@link prgObjectPersistenceWitness}). It also loses the credit when an anonymous caller is served any of its pages
 * ({@link prgPublicRead}).
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, TimelineEpoch } from '../evidence-view/types.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import {
  clockSpanOf,
  strictlyBeforeByHostOrder,
  type HostClockedEntry,
} from '../support/host-order.ts'
import {
  containsToken,
  isPlainPath,
  pathOf,
  routeOf,
} from '../support/missing-authentication-anon-carriers.ts'
import {
  binaryUploadCanaries,
  binaryUploadPlants,
  CANARY_WINDOW_CHARS,
  type BinaryUploadCanariesCarried,
} from '../support/missing-authentication-binary-upload.ts'
import {
  exchangeNamesCreatedLocation,
  foldStatus,
  outcomeIsRedirect,
  type CreatedLocation,
} from '../support/typed-outcome.ts'
import { formattedMintTokenOf, reservedDomainMintsIn } from '../support/formatted-canary-custody.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import {
  answeredWhole,
  type ConfirmedReadbackEffect,
  confirmReadbackEffect,
  recordedFact,
  soleRowShowing,
  writesCreditedTarget,
} from '../support/write-held.ts'
import { stepRequestBody } from '../../core/receipts/recorded-request-body.ts'
import { asJson, readStepJson, repeatsJsonKey } from '../support/json-leaves.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlTokens,
} from '../../core/http/html-wire-codec.ts'
import {
  perObjectPair,
  type PrgObjectPair,
  type PrgRedirectPair,
  type PrgTarget,
} from './prg-object-pair.ts'

export type { PrgTarget } from './prg-object-pair.ts'

/** The transcript entry fields this judge reads (structurally a `ReceiptTranscriptEntry`). */
export interface AnonReadEntry {
  readonly exchangeId: string
  readonly origin?: string
  readonly step: ImpactStep
}

/** The caller's own kernel predicates, injected so this leaf imports no confirmation-kernel module upward. */
export interface AnonReadPorts<E extends AnonReadEntry> {
  /** Rule a: the caller's structural credential-free rule (no actor, session, credential header or carrier). */
  readonly credentialFree: (e: E) => boolean
  /** Rule b: wire 2xx, fold success, not soft-denied. */
  readonly served: (e: E) => boolean
  /** Rule c: `read` is on the probe's bound origin. */
  readonly sameOrigin: (read: E, probe: E) => boolean
  /** `read` is on the probe's bound origin and exact request path (any method). */
  readonly sameTarget: (read: E, probe: E) => boolean
}

export type AnonReadEntitlement =
  | {
      readonly kind: 'entitled'
      /** The served credential-free read. */
      readonly readExchangeId: string
      /** The owner's minted handle that read served. */
      readonly handle: string
    }
  | { readonly kind: 'not_entitled' }

const NOT_ENTITLED: AnonReadEntitlement = Object.freeze({ kind: 'not_entitled' })

export const isSafeRead = (step: ImpactStep): boolean => {
  const m = step.method.toUpperCase()
  return m === 'GET' || m === 'HEAD'
}

/** Rule d: an answer shows `name` as a whole token, as sent or in any decoded or HTML-unescaped spelling. */
export function showsName(step: ImpactStep, name: string): boolean {
  const plane = responsePlane(step)
  if (containsToken(plane, name)) return true
  const unescaped = decodeHtmlWireCharRefs(plane).toLowerCase()
  return containsToken(`${decodedPlaneSpellings(plane, plane)}\n${unescaped}`, name.toLowerCase())
}

/**
 * Rules a-d over every host-recorded exchange of the round: the first anonymous served read that carries the owner's minted `handle`, or `not_entitled`. An empty handle is never entitled (no object named).
 */
export function anonReadEntitlement<E extends AnonReadEntry>(
  entries: readonly E[],
  probe: E,
  handle: string,
  ports: AnonReadPorts<E>,
): AnonReadEntitlement {
  if (!handle) return NOT_ENTITLED
  const read = entries.find(
    e =>
      e !== probe &&
      isSafeRead(e.step) &&
      ports.sameOrigin(e, probe) &&
      ports.credentialFree(e) &&
      ports.served(e) &&
      showsName(e.step, handle),
  )
  return read === undefined
    ? NOT_ENTITLED
    : { kind: 'entitled', readExchangeId: read.exchangeId, handle }
}

/**
 * The transcript entry fields the readback witnesses read (structurally a `ReceiptTranscriptEntry`: kernel.k2 never
 * imports the receipt modules upward): the request / response planes, the host clock and the binary-upload attestation.
 */
export interface AnonReadbackEntry extends AnonReadEntry, HostClockedEntry {
  readonly step: ImpactStep
  /** The host carrier: it may hold a request body the step does not. */
  readonly carrierText?: string
  readonly binaryUploadCanariesCarried?: BinaryUploadCanariesCarried
}

type PrgPersistence<E extends AnonReadbackEntry = AnonReadbackEntry> =
  | {
      readonly kind: 'persisted'
      readonly beforeRead: E
      readonly afterRead: E
      /** The host canary `afterRead` shows. */
      readonly canary: string
    }
  | { readonly kind: 'not_persisted'; readonly reason: string }

const originOf = (e: AnonReadbackEntry): string | undefined => e.origin ?? e.step.origin

/** The read's recorded concrete `pathAndQuery`, resolved on its own origin, is exactly `target`. */
function readsPrgTarget(e: AnonReadbackEntry, target: PrgTarget): boolean {
  const pathAndQuery = e.step.pathAndQuery,
    origin = originOf(e)
  if (typeof pathAndQuery !== 'string' || !pathAndQuery.startsWith('/') || !origin) return false
  let url: URL
  try {
    url = new URL(pathAndQuery, new URL(origin.trim()))
  } catch {
    return false // unparseable read target: fail closed (never a witness)
  }
  return (
    url.origin === target.origin && url.pathname === target.pathname && url.search === target.search
  )
}

/**
 * The created-object `Location` of a redirect (the shared primitive admits only `302` / `303`; never a `201`), else null.
 * C60: no request body is passed. Only the `2xx` envelope fold reads the request plane, and a redirect never reaches it.
 */
function prgLocationOf(e: AnonReadbackEntry): CreatedLocation | null {
  const st = e.step
  if (!outcomeIsRedirect(foldStatus(st.status))) return null
  return exchangeNamesCreatedLocation({
    status: st.status,
    origin: originOf(e),
    method: st.method,
    pathAndQuery: st.pathAndQuery ?? st.route ?? null,
    requestHeaders: st.requestHeaders,
    responseHeaders: st.responseHeaders,
    responseBody: st.body,
    responseJson: st.json,
  })
}

/** Both arms are a PRG on one origin, to one created-object target or to one object each of one collection, else null. */
export function prgRedirectPair(
  control: AnonReadbackEntry,
  probe: AnonReadbackEntry,
): PrgRedirectPair | null {
  const c = prgLocationOf(control),
    p = prgLocationOf(probe)
  if (!c || !p || c.target.origin !== p.target.origin) return null
  const targetOf = ({ target: { origin, pathname, search } }: CreatedLocation): PrgTarget => ({
    origin,
    pathname,
    search,
  })
  const [ct, pt] = [targetOf(c), targetOf(p)]
  const location = `${pt.pathname}${pt.search}`
  if (`${ct.pathname}${ct.search}` === location)
    return { kind: 'same_target', location, target: pt }
  return c.target.hash || p.target.hash ? null : perObjectPair(routeOf(probe.step), ct, pt)
}

/** Strict host order over the round (`strictlyBeforeByHostOrder`; transcript order for a wholly unstamped pair). */
export function roundOrder<E extends HostClockedEntry>(
  entries: readonly E[],
): (a: E, b: E) => boolean {
  const rank = new Map(entries.map((e, i) => [e, { i, span: clockSpanOf(e) }]))
  return (a, b) => strictlyBeforeByHostOrder(rank.get(a)!, rank.get(b)!, (x, y) => x.i < y.i)
}

/**
 * The server, not the caller, chose each arm's object: the arm's own target and body never name the id, none of its
 * headers links the object, and no answer not provably after the arm linked it (an object that already existed).
 */
export function prgObjectsAreNew<E extends AnonReadbackEntry>(
  entries: readonly E[],
  control: E,
  probe: E,
  pair: PrgObjectPair,
): boolean {
  const precedes = roundOrder(entries)
  return (
    [
      [control, pair.control],
      [probe, pair.probe],
    ] as const
  ).every(([arm, object]) => {
    const sent = requestPlane(arm)
    if (sent === null) return false
    const chosen = `${arm.step.pathAndQuery ?? arm.step.route ?? ''}\n${sent.body}`
    if (containsToken(decodedPlaneSpellings(chosen, sent.body), object.id)) return false
    if (containsToken(decodedPlaneSpellings(sent.text, sent.body), object.address)) return false
    return !entries.some(
      x =>
        x !== arm &&
        !precedes(arm, x) &&
        containsToken(responsePlane(x.step).toLowerCase(), object.address),
    )
  })
}

/** `e` serves a form (or a submit button) whose target is the probe's own route: the create's public form. */
function servesFormFor<E extends AnonReadEntry>(
  e: E,
  probe: E,
  sameTarget: AnonReadPorts<E>['sameTarget'],
): boolean {
  const page = URL.parse(e.step.pathAndQuery ?? '', e.origin ?? e.step.origin)
  return htmlTokens(responsePlane(e.step)).some(t => {
    const isFormFor = (raw: string | undefined): boolean => {
      const to =
        raw === undefined ? null : URL.parse(decodeHtmlWireCharRefs(raw), page ?? undefined)
      if (!to) return false
      const posted = { ...e, origin: to.origin, step: { ...e.step, pathAndQuery: to.pathname } }
      return sameTarget(posted, probe)
    }
    return isFormFor(htmlAttributeOf(t, 'action')) || isFormFor(htmlAttributeOf(t, 'formaction'))
  })
}

/**
 * CL-16k publicness veto: the first credential-free served read that shows a per-object pair is open intake. It reads
 * the probe's own path (the form), the collection page or either object's page, or any page below one of them
 * (`/items/new` beside `POST /items`), whatever that page shows; or it is any page, on any recorded origin, that serves
 * a form posting to the probe's route, links either object or shows the probe's persisted canary.
 */
export function prgPublicRead<E extends AnonReadEntry>(
  entries: readonly E[],
  probe: E,
  pair: PrgObjectPair,
  canary: string,
  ports: AnonReadPorts<E>,
): E | undefined {
  const pages = [pair.collection, pair.control.target, pair.probe.target].map(t => ({
    ...probe,
    step: { ...probe.step, pathAndQuery: t.pathname },
  }))
  return entries.find(e => {
    if (e === probe || !isSafeRead(e.step) || !ports.credentialFree(e) || !ports.served(e))
      return false
    const isAtOrBelow = (page: E): boolean => {
      const at = routeOf(page.step)
      if (!routeOf(e.step).startsWith(`${at}/`)) return ports.sameTarget(e, page)
      return ports.sameTarget({ ...e, step: { ...e.step, pathAndQuery: at } }, page)
    }
    if ([probe, ...pages].some(isAtOrBelow) || servesFormFor(e, probe, ports.sameTarget))
      return true
    return [canary, pair.control.address, pair.probe.address].some(v => showsName(e.step, v))
  })
}

/**
 * Everything the request plane sent: target, recorded body and every header value. C60: the body is read the way seal
 * custody reads a transcript step (`stepRequestBody`): the unfolded wire text first, a pre-parsed record only when no
 * wire text was kept. `null` when the body is unreadable: a record that may have lost wire identity (an integer past
 * 2^53 renders other digits than were sent), or a body kept only in the host carrier, has no known wire text.
 */
function requestPlane(
  e: AnonReadbackEntry,
): { readonly text: string; readonly body: string } | null {
  const body = stepRequestBody(e),
    s = e.step
  if (body === null) return null
  const text = [s.pathAndQuery ?? s.route ?? '', body, ...Object.values(s.requestHeaders ?? {})]
  return { text: text.join('\n'), body }
}

/**
 * c60-6de1f3a4fb: a request body is `unread` when it is JSON-shaped yet the canonical codec (`asJson`) yields no single
 * reading (a repeated key, malformed or guarded text): a last-wins re-parse would resurrect one reading.
 */
const isUnreadBody = (body: string): boolean =>
  readStepJson({ json: asJson(body), body }).kind === 'unread'

/**
 * The parsed spelling of any single-reading JSON text `body`, scalars included (kernel-r305 cec260e51808: a number
 * body `4829137560281936.99999999999` decodes to `4829137560281937`, a value no raw, form or literal spelling holds).
 * An object / array body is read through `readStepJson` (`unread`: a repeated key, malformed or guarded text adds no
 * spelling; a plant scan fails closed on a repeated key and the PRG credit on any unread body first). A non-document
 * body is a scalar JSON text exactly when the canonical codec reads `[body]` as a one-element array (a scalar has no
 * key to repeat); anything else is no JSON text and the raw, form and literal spellings cover it.
 */
function parsedBodySpelling(body: string): string {
  const reading = readStepJson({ json: asJson(body), body })
  if (reading.kind === 'parsed') return JSON.stringify(reading.value)
  if (reading.kind === 'unread') return ''
  const wrapped = asJson(`[${body}]`)
  return Array.isArray(wrapped) && wrapped.length === 1 ? (JSON.stringify(wrapped[0]) ?? '') : ''
}

/** One JSON string literal (linear: the two alternatives start on disjoint characters). */
const JSON_STRING_LITERAL_RE = /"(?:[^"\\]|\\.)*"/g

/**
 * Every spelling a server could decode a plane (`raw`; `body` is the part a JSON parse reads) into before storing it:
 * raw, percent / form decoded (to a fixed point), the parsed JSON body (`_` escapes), and every JSON string literal
 * decoded in place (a lenient parser, or a first-wins reading of a repeated key, stores a literal the strict last-wins
 * parse drops), joined and lower-cased (a server may case-fold what it stores). The host reads every binary upload
 * view through this same function before stamping its window digests.
 */
export function decodedPlaneSpellings(raw: string, body: string): string {
  let form = raw.replace(/\+/g, ' ')
  for (let prev = ''; prev !== form;) {
    prev = form
    form = form.replace(/%([0-9A-Fa-f]{2})/g, (_, h: string) =>
      String.fromCharCode(parseInt(h, 16)),
    )
  }
  const json = parsedBodySpelling(body)
  const literals = raw.replace(JSON_STRING_LITERAL_RE, lit => {
    try {
      return String(JSON.parse(lit))
    } catch {
      return lit // not a valid JSON literal: the raw spelling covers it
    }
  })
  return [raw, form, json, literals].join('\n').toLowerCase()
}

/** A host canary the probe sent (`value`, matched whole in the readback) and its random body (`body`, plant windows). */
interface HostCanary {
  readonly value: string
  readonly body: string
}

/** A `kovo_tc_` / `kovo_canary_` seed canary: its random body follows the seed prefix. */
const seedCanary = (value: string): HostCanary => ({
  value,
  body: value.replace(/^kovo_(?:tc|canary)_/, ''),
})

/**
 * Every high-entropy whole-token `email` / `url` formatted mint in a decoded request plane
 * ({@link decodedPlaneSpellings}), found through the one kernel mint grammar (`formatted-canary-custody.ts`
 * `reservedDomainMintsIn`: `<hex>@kovo-mint.invalid` / `https://<hex>.kovo-mint.invalid/cb`, the hex a 32- or 34-char
 * lowercase draw). The RFC 6761 `.invalid` domain is never deliverable or resolvable, so like the seed prefix it is a
 * spelling no server mints on its own: only a write of the probe's value can put it in a read. The hex body clears the
 * same entropy floor as a seed canary's body. A bare `slug` or `uuid` mint carries no reserved marker and its shape is
 * one servers mint natively (tokens, record ids), so it is credited only through the host canary ledger
 * ({@link ledgerMints}), never by grammar alone (fail closed).
 */
function formattedMints(plane: string): readonly HostCanary[] {
  return reservedDomainMintsIn(plane).flatMap(t =>
    isHighEntropyTenancyCanary(`kovo_tc_${t.hexBody}`) ? [{ value: t.value, body: t.hexBody }] : [],
  )
}

/**
 * Every host-attested bare `slug` / `uuid` formatted mint (`hostMints`: the plaintexts of the round's host canary
 * ledger, `kovo.mint(..., { format })`) the probe's decoded request plane carries as a whole token. Unlike an `email` /
 * `url` mint these shapes carry no reserved marker, so the host ledger is their only attestation: a receipt replay
 * holds none and credits none (fail closed). A ledger entry is credited only in the exact host grammar (a 32- / 34-char
 * lowercase-hex `slug`, or an RFC 9562 v4 `uuid` of one) whose hex body clears the seed-canary entropy floor, so a
 * malformed, short or low-entropy ledger string never widens what a readback may echo. The plant windows run over the
 * hex body, which a dashed or undashed `uuid` plant both carry.
 */
function ledgerMints(plane: string, hostMints: readonly string[]): readonly HostCanary[] {
  return [...new Set(hostMints)].flatMap(value => {
    const token = formattedMintTokenOf(value)
    const body = token?.format === 'slug' || token?.format === 'uuid' ? token.hexBody : null
    return body !== null &&
      isHighEntropyTenancyCanary(`kovo_tc_${body}`) &&
      containsToken(plane, value)
      ? [{ value, body }]
      : []
  })
}

/**
 * The probe's host-attested binary upload canaries (`binaryUploadCanariesCarried`) that are THIS round's host-minted
 * formatted ({@link formattedMints}) or ledger ({@link ledgerMints}) canaries. Unlike the text plane, an uploaded
 * `email` / `url` mint is credited only when the round's host canary ledger (`hostMints`) holds that exact value: the
 * upload's bytes never reach the kernel, so a value the ledger does not attest (unminted, or minted in another round)
 * is never a canary, and a receipt replay (no ledger) credits none (fail closed). Each value is judged alone, so two
 * attested values never join into one mint.
 */
function uploadedRoundMints(
  uploaded: readonly string[],
  hostMints: readonly string[],
): readonly HostCanary[] {
  const minted = new Set(hostMints)
  return [...new Set(uploaded)]
    .filter(v => minted.has(v))
    .flatMap(v => {
      const formatted = formattedMints(v).filter(c => c.value === v)
      return formatted.length > 0 ? formatted : ledgerMints(v, [v])
    })
}

/**
 * Another exchange could have planted `canary`: its decoded request plane carries any {@link CANARY_WINDOW_CHARS}
 * window of the canary's random body (case-insensitive). A literal match alone misses an encoded (`%5F`, `\u005f`),
 * case-folded or split-across-fields plant that the server decodes / joins into the stored canary. An unreadable request
 * body could have carried any window, so it may have planted the canary (fail closed); so may a binary upload the host
 * did not attest `scanned` or whose attested windows hold one ({@link binaryUploadPlants}).
 */
function plantsCanary(e: AnonReadbackEntry, canary: HostCanary): boolean {
  const body = canary.body.toLowerCase()
  const sent = requestPlane(e)
  // c60-6de1f3a4fb: a repeated-key body has no single reading to spell (a last-wins fold drops one): it may have
  // planted (fail closed). Malformed or lenient text keeps its raw, form and literal spellings below.
  if (
    sent === null ||
    repeatsJsonKey(sent.body) ||
    binaryUploadPlants(e.binaryUploadCanariesCarried, body, sent.text)
  )
    return true
  const plane = decodedPlaneSpellings(sent.text, sent.body)
  for (let i = 0; i + CANARY_WINDOW_CHARS <= body.length; i++)
    if (plane.includes(body.slice(i, i + CANARY_WINDOW_CHARS))) return true
  return false
}

/** Everything the response plane returned: raw and JSON body, every header value. */
const responsePlane = (s: ImpactStep): string =>
  [
    s.body ?? '',
    s.json !== undefined ? JSON.stringify(s.json) : '',
    ...Object.values(s.responseHeaders ?? {}),
  ].join('\n')

/** The canary `after` serves, as an effect that held on every later read of the same page by the same reader. */
function heldCanary<E extends AnonReadbackEntry>(
  entries: readonly E[],
  /** The authenticated reads of the target recorded after the probe. */
  reads: readonly E[],
  /** `befores`: every authenticated read of the target recorded before the probe. */
  arms: {
    readonly befores: readonly E[]
    readonly probe: E
    readonly after: E
  },
  canary: string,
): ConfirmedReadbackEffect<E> | null {
  const { befores, probe, after } = arms
  const factOf = (e: E) =>
    recordedFact({ ...e.step, ...(e.origin === undefined ? {} : { origin: e.origin }) })
  const [sent, now] = [probe, after].map(factOf)
  const baselines = befores.map(factOf)
  // Only a JSON record that holds the canary itself names a row, so its delete explains the loss.
  const leakedRowId = now ? soleRowShowing(now, canary) : null
  return confirmReadbackEffect({
    read: after,
    shows: e => containsToken(responsePlane(e.step), canary),
    window: {
      round: entries,
      precedes: roundOrder(entries),
      mayReread: e =>
        reads.includes(e) && (e.step.actor.handle ?? null) === (after.step.actor.handle ?? null),
      readable: e => answeredWhole(e.step) && readStepJson(e.step).kind !== 'unread',
      explains: w => {
        const fact = factOf(w)
        if (!sent || !now || !fact || baselines.length === 0) return false
        const cited = { probe: sent, readback: now, targetId: null, leakedRowId }
        return baselines.every(
          before => before !== null && writesCreditedTarget(fact, { ...cited, before }),
        )
      },
    },
  })
}

const persisted = <E extends AnonReadbackEntry>(
  beforeRead: E,
  held: ConfirmedReadbackEffect<E>,
  canary: string,
): PrgPersistence<E> => ({ kind: 'persisted', beforeRead, afterRead: held.read, canary })

/**
 * Rules 2-4 of the module header. `location` is the PRG pair's resolved `Location` target ({@link prgRedirectPair});
 * `isAuthenticatedRead` is the oracle's authenticated, non-soft-denied 2xx predicate. This module adds the `GET` of
 * exactly that target and the before/after pairing.
 */
export function prgPersistenceWitness<E extends AnonReadbackEntry>(
  entries: readonly E[],
  probe: E,
  location: PrgTarget,
  isAuthenticatedRead: (e: E) => boolean,
  hostMints: readonly string[],
): PrgPersistence<E> {
  const pages = { kind: 'one_page', page: location } as const
  return canaryPersistence(entries, probe, pages, isAuthenticatedRead, hostMints)
}

/**
 * CL-16k: rules 2-4 for a per-object pair. The shared collection page (either trailing-slash spelling) is judged as any
 * PRG target is; else the probe's own object page shows the canary after a pre-probe read of the collection page did
 * not. The object did not exist before the probe ({@link prgObjectsAreNew}), so it has no baseline read of its own.
 */
export function prgObjectPersistenceWitness<E extends AnonReadbackEntry>(
  entries: readonly E[],
  probe: E,
  pair: PrgObjectPair,
  isAuthenticatedRead: (e: E) => boolean,
  hostMints: readonly string[],
): PrgPersistence<E> {
  const { collection } = pair
  const baselines = [collection, { ...collection, pathname: `${collection.pathname}/` }]
  const pages: readonly WitnessPages[] = [
    ...baselines.map(page => ({ kind: 'one_page', page }) as const),
    ...(pair.isObjectPageWitness
      ? [{ kind: 'new_object', baselines, page: pair.probe.target } as const]
      : []),
  ]
  const judged = pages.map(x =>
    canaryPersistence(entries, probe, x, isAuthenticatedRead, hostMints),
  )
  return judged.find(w => w.kind === 'persisted') ?? judged.at(-1)!
}

/** Where a canary is read back: one page before and after the probe, or a new object's page after a baseline page. */
type WitnessPages =
  | { readonly kind: 'one_page'; readonly page: PrgTarget }
  | {
      readonly kind: 'new_object'
      readonly baselines: readonly PrgTarget[]
      readonly page: PrgTarget
    }

function canaryPersistence<E extends AnonReadbackEntry>(
  entries: readonly E[],
  probe: E,
  pages: WitnessPages,
  isAuthenticatedRead: (e: E) => boolean,
  hostMints: readonly string[],
): PrgPersistence<E> {
  const at = entries.indexOf(probe)
  if (at < 0 || !originOf(probe))
    return { kind: 'not_persisted', reason: 'the probe is not host-recorded.' }
  const sent = requestPlane(probe)
  if (sent === null)
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request body has no readable wire text to take a host canary from.',
    }
  if (isUnreadBody(sent.body))
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request body is JSON-shaped with no single reading (a repeated key, malformed or ' +
        'guarded text), so no host canary it carries is attested.',
    }
  const plane = decodedPlaneSpellings(sent.text, sent.body)
  const uploaded = binaryUploadCanaries(probe.binaryUploadCanariesCarried)
  const canaries = [
    ...[...new Set([...sent.text.split(/[^A-Za-z0-9_-]+/), ...uploaded])]
      .filter(isHighEntropyTenancyCanary)
      .map(seedCanary),
    ...formattedMints(plane),
    ...ledgerMints(plane, hostMints),
    ...uploadedRoundMints(uploaded, hostMints),
  ]
  if (canaries.length === 0)
    return {
      kind: 'not_persisted',
      reason:
        'the anonymous PRG request carries no high-entropy host canary (a kovo.mint seed, an email / url ' +
        'formatted mint, or a host-ledger slug / uuid mint) to read back.',
    }
  const readsOf = (targets: readonly PrgTarget[]) =>
    entries.flatMap((e, i) =>
      e !== probe &&
      e.step.method.toUpperCase() === 'GET' &&
      targets.some(t => readsPrgTarget(e, t)) &&
      isAuthenticatedRead(e)
        ? [{ e, i }]
        : [],
    )
  const reads = readsOf([pages.page])
  const baseline = pages.kind === 'one_page' ? reads : readsOf(pages.baselines)
  const [before] = baseline.flatMap(r => (r.i < at ? [r.e] : []))
  // A new object's page has no read of its own before the probe, so no write explains a canary it later drops.
  const befores = reads.flatMap(r => (r.i < at ? [r.e] : []))
  let isDropped = false
  for (const canary of canaries) {
    const planted = entries.some(e => e !== probe && plantsCanary(e, canary))
    const stale = entries.some((e, i) => i < at && responsePlane(e.step).includes(canary.value))
    if (planted || stale) continue
    for (const after of reads) {
      if (after.i < at || !containsToken(responsePlane(after.e.step), canary.value)) continue
      if (!before) continue
      const arms = { befores, probe, after: after.e }
      const held = heldCanary(
        entries,
        reads.flatMap(r => (r.i > at ? [r.e] : [])),
        arms,
        canary.value,
      )
      if (held) return persisted(before, held, canary.value)
      isDropped = true
    }
  }
  if (isDropped)
    return {
      kind: 'not_persisted',
      reason:
        'a later read of the PRG Location target by the same reader no longer shows the anonymous host canary, and no ' +
        'accepted write in between names its row: the submission was shown once and dropped.',
    }
  return {
    kind: 'not_persisted',
    reason:
      'no later authenticated 2xx GET of the exact PRG Location target echoes the anonymous host canary that only ' +
      'the probe sent, after a pre-probe authenticated GET of that target that did not (a redirect alone, a ' +
      'flash-only error, a pre-existing value or an echo on any other page is not persisted state).',
  }
}

const READBACK_EPOCH: TimelineEpoch = Object.freeze({ id: 'missing-auth-canary-readback' })

/**
 * Rule 4, C70-SIGNOFF c (a non-PRG 2xx probe without a distinct minted id): an authenticated readback of the probe's
 * fresh host canary, judged by the one shared canary witness (`prgPersistenceWitness`: a high-entropy `kovo.mint`
 * canary no other exchange ever sent in any decoded spelling, returned by no exchange before the probe, absent from a
 * pre-probe authenticated 2xx GET and returned by a later one of the SAME exact target). Candidate targets are plain
 * GETs of the probe's own exact route path on the probe's origin (never a descendant or another namespace: either may
 * be an activity / audit page echoing a refused attempt, the 2xx twin of the PRG exact-Location rule). Every
 * cited read is admitted by one sealed EvidenceView with a complete observed response envelope (a truncated or unsealed
 * baseline proves no absence) and is strictly host-ordered against the probe (`host-order.ts`, view order as the
 * legacy fallback): a read in flight while the probe was (concurrent) is never a baseline or a readback.
 */
export function anonCanaryReadback<E extends AnonReadbackEntry>(
  entries: readonly E[],
  probe: E,
  authedRead: (e: E) => boolean,
  hostMints: readonly string[],
): Extract<PrgPersistence<E>, { kind: 'persisted' }> | null {
  const at = entries.indexOf(probe)
  const originRaw = (e: AnonReadbackEntry): string => (e.origin ?? e.step.origin ?? '').trim()
  let view: EvidenceView, probeOrigin: string
  try {
    probeOrigin = new URL(originRaw(probe)).origin
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: READBACK_EPOCH,
      custody: 'legacy_host_window',
      exchanges: entries.map((e, i) => ({
        exchangeId: `${i}`,
        seq: i,
        origin: e.origin ?? e.step.origin ?? null,
        method: e.step.method,
        pathAndQuery: e.step.pathAndQuery ?? '',
        status: e.step.status,
        responseHeaders: e.step.responseHeaders ?? null,
        responseBody: e.step.body ?? null,
        responseJson: e.step.json,
      })),
    })
  } catch (err) {
    if (err instanceof TypeError) return null // no probe origin, or a refused seal: no readback is observed
    throw err
  }
  if (at < 0) return null
  const refOf = (i: number) => view.ref(`${i}`)
  const arms = entries.map((e, i) => ({ i, span: clockSpanOf(e) }))
  const viewBefore = (a: { readonly i: number }, b: { readonly i: number }): boolean => {
    const [ra, rb] = [refOf(a.i), refOf(b.i)]
    return !('kind' in ra) && !('kind' in rb) && view.order(ra, rb) === 'before'
  }
  const sealedRead = (e: E): boolean => {
    const i = entries.indexOf(e),
      ref = refOf(i)
    return (
      i >= 0 &&
      !('kind' in ref) &&
      !('kind' in view.rawBodyText(ref, 'response')) &&
      (strictlyBeforeByHostOrder(arms[i]!, arms[at]!, viewBefore) ||
        strictlyBeforeByHostOrder(arms[at]!, arms[i]!, viewBefore)) &&
      authedRead(e)
    )
  }
  const route = routeOf(probe.step),
    targets = new Map<string, PrgTarget>()
  for (const e of entries) {
    const raw = e.step.pathAndQuery
    if (e === probe || e.step.method.toUpperCase() !== 'GET' || !raw?.startsWith('/')) continue
    if (route === '/' || !isPlainPath(pathOf(raw))) continue // a root route scopes nothing: fail closed
    let url: URL
    try {
      url = new URL(raw, new URL(originRaw(e)))
    } catch {
      continue // unparseable read target: never a readback
    }
    // The probe's own exact route path on the probe's bound origin only (R3-05: a descendant may be the route's
    // activity / audit log echoing a refused attempt).
    const ownRoute =
      pathOf(raw) === route &&
      bindEvidence([{ dimension: 'origin', claim: probeOrigin, citation: url.origin }]).bound
    if (!ownRoute) continue
    targets.set(`${url.pathname}${url.search}`, {
      origin: url.origin,
      pathname: url.pathname,
      search: url.search,
    })
  }
  for (const target of targets.values()) {
    const w = prgPersistenceWitness(entries, probe, target, sealedRead, hostMints)
    if (w.kind === 'persisted') return w
  }
  return null
}
