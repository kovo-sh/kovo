/**
 * K1E / CL-16k: an authenticated Post-Redirect-Get create two ordered reads confirm (`layer: kernel` k2; pure, sync,
 * zero-I/O, zero-LLM). Both sibling-guard judges of a credential-free create share it: the `missing_authentication`
 * differential (`anon-create-entitlement.ts`) over receipt transcript entries, and the DB row-insert stage
 * (`db-row-insert-stage.ts`) over its sealed arms. Each passes its own custody predicates ({@link ConfirmedCreateRules}).
 */
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { stepBodyText } from '../invariants/impact-step-custody.ts'
import { isIdSegment } from '../support/id-segment.ts'
import { literalWireValues, readBodyJson, repeatsJsonKey } from '../support/json-leaves.ts'
import {
  containsToken,
  isPlainPath,
  pathOf,
  routeOf,
  segmentsOf,
} from '../support/missing-authentication-anon-carriers.ts'
import {
  binaryUploadMayCarry,
  binaryUploadPlants,
  CANARY_WINDOW_CHARS,
  carrierBodyOf,
} from '../support/missing-authentication-binary-upload.ts'
import {
  exchangeNamesCreatedLocation,
  foldTranscriptEntryOutcome,
  outcomeIsRedirect,
} from '../support/typed-outcome.ts'
import { isHighEntropyTenancyCanary } from '../support/value-provenance.ts'
import { decodedPlaneSpellings, type AnonReadbackEntry } from './anon-read-entitlement.ts'

type CreateEntry = AnonReadbackEntry

/** The caller's custody predicates over one round. */
export interface ConfirmedCreateRules<E extends CreateEntry> {
  /** Refused for want of a sign-in: a `401` or a login bounce, never a `403`. */
  readonly refusedUnauthenticated: (e: E) => boolean
  /** An attested signed-in sender. */
  readonly signedIn: (e: E) => boolean
  /** A served, non-denied `2xx`. */
  readonly served: (e: E) => boolean
  /** One named actor on one attested session (never two unnamed callers). */
  readonly sameActor: (a: E, b: E) => boolean
  /** `a` was done before `b` was sent, on host order. */
  readonly precedes: (a: E, b: E) => boolean
}

const originOfEntry = (e: CreateEntry): string | null => e.origin ?? e.step.origin ?? null

/**
 * c60-62375a63a5: a prior response's text planes (raw, the decoded reading: a `\/`-escaped id reads unescaped), or
 * `null` when the body has no single reading and its raw text is not whole literal text (a cut, an escape: it may list
 * any id). recall-ae3e5c1feb: an `unread` literal body (`literalWireValues`) spells every id verbatim in its raw text.
 */
export function stepText(step: ImpactStep): string | null {
  const reading = readBodyJson(step)
  if (reading.kind === 'unread' && literalWireValues(step) === null) return null
  const json = reading.kind === 'parsed' ? reading.value : undefined
  return [
    step.body ?? '',
    json !== undefined ? JSON.stringify(json) : '',
    Object.values(step.responseHeaders ?? {}).join('\n'),
  ].join('\n')
}

/**
 * Every decoded, lower-cased spelling of all `e` sent (target, header values, observed body text), or `null` when its
 * body has no single reading. A digest-only file part is read through the host attestation by the caller.
 */
function sentSpellings(e: CreateEntry): string | null {
  const body = carrierBodyOf(stepBodyText(e.step))
  if (body.kind === 'unobserved' || repeatsJsonKey(body.text)) return null
  const headers = Object.values(e.step.requestHeaders ?? {}).map(String)
  const plane = [e.step.pathAndQuery ?? e.step.route ?? '', body.text, ...headers].join('\n')
  return decodedPlaneSpellings(plane, body.text)
}

/** `e` may have sent `canary`: any window of its random body in any decoded spelling, or a body the host cannot read. */
function maySendCanary(e: CreateEntry, canary: string): boolean {
  // Both seed prefixes hold exactly two underscores (`kovo_tc_`, `kovo_canary_`): the random body follows them.
  const random = canary.split('_').slice(2).join('_').toLowerCase()
  const sent = sentSpellings(e),
    body = carrierBodyOf(stepBodyText(e.step)),
    upload = e.binaryUploadCanariesCarried
  if (sent === null || body.kind === 'unobserved') return true
  if (body.kind === 'hashed' && upload === undefined) return true
  if (binaryUploadPlants(upload, random, body.text)) return true
  for (let i = 0; i + CANARY_WINDOW_CHARS <= random.length; i++)
    if (sent.includes(random.slice(i, i + CANARY_WINDOW_CHARS))) return true
  return false
}

/** The case-kept path of `u` apart from one trailing slash. */
const pagePathOf = (u: URL): string =>
  u.pathname.endsWith('/') ? u.pathname.slice(0, -1) : u.pathname

/**
 * The new object a PRG answer `a` names: its resolved target and id, or `null`. The id is a plain digit-bearing last
 * segment, directly inside the collection `a` posted to (`POST .../items` -> `.../items/123`): a redirect into any other
 * collection (a workspace, an error-reference page) names no object this operation creates. An id spelled around one
 * bare 4xx / 5xx code names an error page.
 */
function createdObjectOf(a: CreateEntry): { readonly url: URL; readonly id: string } | null {
  if (!outcomeIsRedirect(foldTranscriptEntryOutcome(a))) return null
  const { status, method, pathAndQuery = null, responseHeaders } = a.step
  const origin = originOfEntry(a)
  const url = exchangeNamesCreatedLocation({
    status,
    method,
    pathAndQuery,
    responseHeaders,
    origin,
  })?.target
  if (!url || url.search || url.hash || !isPlainPath(url.pathname)) return null
  const id = pagePathOf(url).split('/').at(-1)!
  // @syntactic-regex: rfc RFC 9110 15.5 / 15.6 one 4xx / 5xx status code as the only digits of the segment
  if (!isIdSegment(id) || /^\D*[45]\d\d\D*$/.test(id)) return null
  const collection = segmentsOf(pathOf(url.pathname)).at(-2)
  return collection === segmentsOf(routeOf(a.step)).at(-1) ? { url, id: id.toLowerCase() } : null
}

/**
 * K1E: the authenticated twin `a` of the denied requests `denied` was accepted by a Post-Redirect-Get create. A redirect alone may be
 * a refusal, so every condition holds, on host order (`x` is after `a` only when `a` was done before `x` was sent):
 *   0. every denied twin was refused for want of a sign-in (401 or a login bounce). A 403 never says so: a form open to everyone
 *      answers 403 to a cookieless post that fails its CSRF check, and accepts the same post beside any session;
 *   1. `a` redirects to a new object of the collection it posted to (`createdObjectOf`);
 *   2. the caller never chose that id: no request plane of `a` (target, headers such as `Referer`, decoded body) names
 *      it, and neither does a denied twin's answer nor either plane of any exchange not provably after `a` (one in flight counts);
 *   3. `a` sent a host canary that only `a` and its denied twins ever sent in the whole round, and that no answer not
 *      provably after `a` held;
 *   4. it persisted: at least two reads of the object by the same wire-authenticated actor, the second sent after the
 *      first was done, and every such read is a served 2xx showing that canary. One-shot session flash reaches one read.
 */
export function isConfirmedCreate<E extends CreateEntry>(
  a: E,
  denied: readonly E[],
  entries: readonly E[],
  rules: ConfirmedCreateRules<E>,
): boolean {
  if (denied.length === 0 || !denied.every(rules.refusedUnauthenticated)) return false
  const created = createdObjectOf(a)
  const body = carrierBodyOf(stepBodyText(a.step))
  if (!created || body.kind !== 'observed') return false
  const { url, id } = created
  const { precedes } = rules
  const namesId = (text: string | null): boolean => text === null || containsToken(text, id)
  const answerOf = (x: E): string | null => stepText(x.step)?.toLowerCase() ?? null
  const mayUploadId = (x: E): boolean =>
    carrierBodyOf(stepBodyText(x.step)).kind === 'hashed' &&
    binaryUploadMayCarry(x.binaryUploadCanariesCarried, id)
  if (namesId(sentSpellings(a)) || denied.some(e => namesId(answerOf(e)))) return false
  const earlier = entries.filter(x => x !== a && !precedes(a, x))
  if (earlier.some(x => namesId(sentSpellings(x)) || namesId(answerOf(x)) || mayUploadId(x)))
    return false
  const reads = entries.filter(x => {
    if (x.step.method.toUpperCase() !== 'GET' || !rules.sameActor(a, x)) return false
    const read = URL.parse(x.step.pathAndQuery ?? '', originOfEntry(x) ?? undefined)
    return read?.origin === url.origin && pagePathOf(read) === pagePathOf(url)
  })
  if (!reads.every(x => precedes(a, x) && rules.signedIn(x) && rules.served(x))) return false
  if (!reads.some(x => reads.some(y => precedes(x, y)))) return false
  // @syntactic-regex: canary `isHighEntropyTenancyCanary` token alphabet
  const sent = new Set(body.text.split(/[^A-Za-z0-9_-]+/).filter(isHighEntropyTenancyCanary))
  return [...sent].some(
    c =>
      !entries.some(x => x !== a && !denied.includes(x) && maySendCanary(x, c)) &&
      !earlier.some(x => answerOf(x)?.includes(c.toLowerCase())) &&
      reads.every(x => containsToken(stepText(x.step) ?? '', c)),
  )
}
