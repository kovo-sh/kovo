/**
 * PRG (`POST -> 302 / 303 + Location`) owner setups for host-brokered tenancy choreography (`layer: verify`).
 *
 * Prove-mode `kovo.http` never follows redirects, so a server-rendered create answers its owner setup with a 302 / 303
 * instead of a 2xx. A 3xx alone never proves the object exists: a login redirect, or a failed-create redirect back to
 * the form, answers the same way. The owner setup carrying a seed `victimCanary` therefore binds ONLY when a later
 * readback attests the created state, with every condition below met (attested host values only, never vocabulary):
 *   - the setup is a 302 / 303 answer to a non-read operation, sent by an authenticated tenant persona outside the
 *     probe tag, and its request carries the mint;
 *   - the proving readback is a later 2xx read operation by the SAME persona + tenant on the setup's credential
 *     lineage ({@link credentialLineagesOf}), outside the probe tag, whose response returns the canary while its own
 *     request never carries it (no reflection);
 *   - it is not the first exchange on that lineage after the setup: a failed create that redirects back to the form
 *     can replay its submitted input from one-shot session flash for exactly one follow-up request. The one exception
 *     is the kernel's own slot-0 rule ({@link createdIdCoLocated}): a read addressing the custodied `Location`'s
 *     server-minted id whose JSON holds the canary beside that id in ONE object (flash never supplies that id);
 *   - no other persona or credential lineage sent the canary before that readback (nobody else could have planted it);
 *   - the broker never attested a duplicated or clipped `Location` on the setup ({@link locationCustodyBroken}): the kernel
 *     binds a server-rendered PRG's created id from that header and cannot see a repeat Node's parser folded away.
 * The setup stays the mint exchange (the host never forges one); the untouched kernel judges every anchor and probe.
 * PRG is the kernel's own {@link exchangeIsPostRedirectGet} (a same-origin, non-login-sink 302 / 303): a `301`, a
 * method-preserving `307` / `308`, a login-sink or a cross-origin bounce never binds, and each gets its own recipe.
 * A `202 Accepted` owner write ({@link deferredCreateProven}) is the deferred-commit variant: RFC 9110 §15.3.3 says
 * processing has not completed, so it binds only on the same proving readback (no flash hop to skip: it never
 * redirects). `createdLocationDocument` is the ONE `adoptRecordedValue` view of a created-object `Location` (`201` or PRG).
 * When every owner echo of a read-mode PRG setup still sits in a kernel flash slot ({@link inFlashSlot}),
 * {@link prgFlashDrainOf} plans the host's ONE bare owner re-read of its URL (`prove-prg-flash-drain.ts`): stored state
 * echoes again and anchors; a drained flash never does. Write and delete rounds never get it (no post-probe intrusion).
 */
import { HEADER_VALUE_CEILING_CHARS } from '../../boundary/transport/broker-response-custody.ts'
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import type { AttestedSentCookieSource } from '../../core/ports/kernel-host-ports.ts'
import {
  exchangeIsCanonicalPathRedirect,
  exchangeIsPostRedirectGet,
  exchangeNamesCreatedLocation,
  type CreatedLocation,
} from '../../kernel/support/typed-outcome.ts'
import type { TenancyCanaryInput } from '../../kernel/support/tenancy-types.ts'
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { requestJsonOf } from './prove-csrf-token-carrier.ts'
import { queryPairsOfPathAndQuery } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import {
  decodedRequestOf,
  isHttp2xx,
  isTenantAttributedActor,
  pathSegmentsOf,
  requestTargetsOf,
  stepOf,
} from './prove-request-targets.ts'

/** The host mint fields the PRG binding reads: the opaque handle the script sent and its substituted plaintext. */
interface SeedMint {
  readonly handle: string
  readonly plaintext: string
}

/** RFC 9110 §15.4.3 / §15.4.4: the redirects a user agent follows with a GET after a form POST (the PRG pattern). */
const isPrgRedirect = (status: number): boolean => status === 302 || status === 303

/** RFC 9110 §15.3.3 `202 Accepted`: the request was accepted, but its processing (the commit) has not completed. */
const isDeferredAccept = (status: number): boolean => status === 202

/** The request carries the mint: its handle was substituted into it, or its plaintext appears verbatim on the wire. */
function requestCarries(ex: RecordedProveExchange, mint: SeedMint): boolean {
  return ex.usedHandles.includes(mint.handle) || wireCarries(ex, mint.plaintext)
}

/** `text` appears verbatim in the request line, body, or any request header value. */
const wireCarries = (ex: RecordedProveExchange, text: string): boolean =>
  [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders)].some(w =>
    w.includes(text),
  )

/**
 * The setup request submitted `value` as one whole value a flashed failed-create form could replay: a decoded path
 * segment, query value, body scalar leaf (JSON / url-encoded / multipart field), decoded protocol arg, or header value.
 * Exact equality, never byte containment: a short server-minted id (`7`) inside a longer submitted token or header is
 * not that id. A body the host cannot decode into fields, or one whose walk hit the registered ceiling, keeps the
 * byte-containment test (fail closed: an unseen field may hold the id).
 */
function setupSubmitted(setup: RecordedProveExchange, value: string): boolean {
  const body = setup.requestBody ?? ''
  const fields = body.length > 0 ? requestJsonOf(setup) : undefined
  if (body.length > 0 && fields === undefined) return wireCarries(setup, value)
  let leafHit = false
  const walk = walkJsonBounded(
    fields,
    leafVisitor(leaf => {
      leafHit ||= String(leaf) === value
    }),
  )
  if (walk.kind !== 'complete') return wireCarries(setup, value)
  return (
    leafHit ||
    requestTargetsOf(setup).includes(value) ||
    Object.values(setup.requestHeaders).some(h => h.trim() === value)
  )
}

/**
 * The kernel's slot-0 anchor rule (`object-binding-audience.ts` `causalAnchor`) for a PRG's first follow-up read. The
 * setup's custodied created `Location` names a server-minted id: a path segment the setup request never sent. The read
 * must address that id (an exact decoded path segment or query value of its own request), and its unique-key JSON must
 * hold in ONE object a scalar carrying the canary beside a scalar equal to that id. A flashed failed-create form
 * replays only submitted input, so it can never supply the minted id. Anything else -> `false` (fail closed).
 */
function createdIdCoLocated(
  setup: RecordedProveExchange,
  readback: RecordedProveExchange,
  mint: SeedMint,
): boolean {
  const named = custodiedCreatedLocation(setup)
  if (named === null || readback.origin !== named.target.origin) return false
  const sent = new Set(pathSegmentsOf(named.request.pathname))
  const addressed = new Set([
    ...pathSegmentsOf(readback.path),
    ...queryPairsOfPathAndQuery(readback.pathAndQuery).map(([, v]) => v),
  ])
  const minted = new Set(
    pathSegmentsOf(named.target.pathname).filter(
      s => s.length > 0 && !sent.has(s) && !setupSubmitted(setup, s) && addressed.has(s),
    ),
  )
  if (minted.size === 0) return false
  const wire = parseWireJsonText(readback.responseBody)
  if (wire.kind !== 'unique') return false
  let hit = false
  // A seen co-location is conclusive; a walk past its ceiling before one is seen stays unbound (fail closed).
  walkJsonBounded(wire.value, {
    onLeaf: () => undefined,
    onEntry: () => (hit ? 'halt' : 'descend'),
    skipObject: () => hit,
    onObjectEnd: obj => {
      const leaves = Object.values(obj).filter(v => typeof v === 'string' || typeof v === 'number')
      const canary = leaves.filter(v => String(v).includes(mint.plaintext))
      hit ||= canary.length > 0 && leaves.some(v => !canary.includes(v) && minted.has(String(v)))
    },
  })
  return hit
}

/** The script itself put a credential on the wire (a raw `Cookie` / `Authorization` swap), not the persona's custody. */
const carriesCallerCredential = (ex: RecordedProveExchange): boolean =>
  Object.keys(ex.requestHeaders).some(k => CREDENTIAL_HEADERS.has(k.trim().toLowerCase()))

const setsCookie = (ex: RecordedProveExchange): boolean =>
  Object.keys(ex.responseHeaders).some(k => k.trim().toLowerCase() === 'set-cookie')

/** Exchange -> its persona session-jar lineage id; two exchanges share a credential when their lineage ids match. */
type CredentialLineages = ReadonlyMap<RecordedProveExchange, number>

/**
 * One hop's sent cookie entries contain the other's (never empty). Cookies differing only by `Path` reach leave one
 * side short; two hops that each sent an entry the other did not may ride two sessions of one jar (fail closed).
 */
function nestedCookieSources(
  a: readonly AttestedSentCookieSource[],
  b: readonly AttestedSentCookieSource[],
): boolean {
  const [few, many] = a.length <= b.length ? [a, b] : [b, a]
  return (
    few.length > 0 &&
    few.every(s =>
      many.some(
        m => m.name === s.name && m.source === s.source && m.entryKeyHmac === s.entryKeyHmac,
      ),
    )
  )
}

/**
 * The broker attests that `next` rode the credential state `prev` left behind: one origin, persona and jar, the same
 * non-cookie selector context (a vault `Authorization` included), nested sent cookie entries, and a jar incarnation and
 * principal epoch unmoved between `prev`'s settle and `next`'s send (so every shared entry kept its value). The wire
 * fingerprint can still differ: it hashes the whole `Cookie` header, and a CSRF cookie scoped to the form's `Path` rides
 * the write but not the bare `GET` of the created object. An absent or unattested lineage, or a redirect the broker
 * followed, never bridges (fail closed).
 */
function sameAttestedJar(prev: RecordedProveExchange, next: RecordedProveExchange): boolean {
  const a = prev.jarLineage
  const b = next.jarLineage
  if (a?.kind !== 'attested' || b?.kind !== 'attested') return false
  return (
    prev.origin === next.origin &&
    a.personaHandle === b.personaHandle &&
    a.jarId === b.jarId &&
    a.redirectHopCount === 0 &&
    b.redirectHopCount === 0 &&
    a.incarnationAtSettle === b.incarnationAtSend &&
    a.principalEpochAtSettle === b.principalEpochAtSend &&
    a.nonCookieContextHeaderDigest === b.nonCookieContextHeaderDigest &&
    nestedCookieSources(a.sentCookieSources, b.sentCookieSources)
  )
}

/**
 * Session-jar credential lineages over one round. A cookie-store app re-encrypts its session cookie on every response,
 * so the broker's wire fingerprint of ONE persona jar changes between consecutive exchanges. Walking each persona +
 * tenant in `seq` order, the next exchange stays on the current lineage when its fingerprint is unchanged, or when it
 * changed after a host-observed `Set-Cookie` on that lineage or on one broker-attested jar state
 * ({@link sameAttestedJar}), and neither it nor the previous exchange carries a script-supplied credential header (a
 * swap could plant a foreign session in the jar; the broker attests such a hop too, so its lineage never excuses it).
 * Anything else starts a new lineage: a fingerprint change with neither
 * is a different credential (fail closed).
 */
export function credentialLineagesOf(
  exchanges: readonly RecordedProveExchange[],
): CredentialLineages {
  const out = new Map<RecordedProveExchange, number>()
  const open = new Map<string, { id: number; rotated: boolean; last: RecordedProveExchange }>()
  for (const ex of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    const key = JSON.stringify([ex.actorPersona, ex.actorTenant])
    const prev = open.get(key)
    const continues =
      prev !== undefined &&
      (prev.last.credentialFingerprint === ex.credentialFingerprint ||
        ((prev.rotated || sameAttestedJar(prev.last, ex)) &&
          !carriesCallerCredential(prev.last) &&
          !carriesCallerCredential(ex)))
    const id = continues ? prev.id : out.size
    const rotated = (continues && prev.rotated) || (setsCookie(ex) && !carriesCallerCredential(ex))
    open.set(key, { id, rotated, last: ex })
    out.set(ex, id)
  }
  return out
}

/** Same persona + tenant, and the same wire fingerprint or the same session-jar lineage. */
export const sameCredential = (
  lineages: CredentialLineages,
  a: RecordedProveExchange,
  b: RecordedProveExchange,
): boolean =>
  a.actorPersona === b.actorPersona &&
  a.actorTenant === b.actorTenant &&
  (a.credentialFingerprint === b.credentialFingerprint || lineages.get(a) === lineages.get(b))

/**
 * The owner readback proving a PRG (or `202`-deferred) setup created the canary-bearing object, or `undefined` (fail
 * closed). Only a redirect can flash its submitted form input into the next request, so only a PRG skips that hop.
 */
function provingReadbackOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
  lineages: CredentialLineages,
): E | undefined {
  const later = exchanges
    .filter(e => e.seq > setup.seq && sameCredential(lineages, e, setup))
    .sort((a, b) => a.seq - b.seq)
  const deferred = isDeferredAccept(setup.status)
  // The kernel's `causalAnchor` rule: a PRG's first follow-up (a flash replay's one slot) needs JSON co-location.
  const proof = later.find(
    (e, i) =>
      (deferred || i > 0 || createdIdCoLocated(setup, e, mint)) &&
      e.roleTag !== 'probe' &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      !requestCarries(e, mint) &&
      e.responseBody.includes(mint.plaintext),
  )
  if (!proof) return undefined
  const foreign = exchanges.some(
    e => e.seq < proof.seq && requestCarries(e, mint) && !sameCredential(lineages, e, setup),
  )
  return foreign ? undefined : proof
}

/**
 * The latest owner PRG setup (302 / 303) that carried `mint` and that a later owner readback proves created it; the
 * caller binds the mint to that setup exchange. `undefined` when no readback attests the created canary.
 */
export function redirectCreatedSetupOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  mint: SeedMint,
): E | undefined {
  const lineages = credentialLineagesOf(exchanges)
  return prgSetupsOf(exchanges, mint).findLast(
    setup => provingReadbackOf(exchanges, setup, mint, lineages) !== undefined,
  )
}

/** The tenant-owner PRG (302 / 303) non-read setups carrying `mint` whose `Location` custody holds, in `seq` order. */
function prgSetupsOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  mint: SeedMint,
): E[] {
  return exchanges.filter(
    e =>
      exchangeIsPostRedirectGet(e) &&
      isTenantAttributedActor(e) &&
      e.roleTag !== 'probe' &&
      e.usedHandles.includes(mint.handle) &&
      !decodedRequestOf(e).isReadOperation &&
      !locationCustodyBroken(e),
  )
}

/** The ONE bare owner `GET` the host replays to drain a one-shot flash (the persona's own jar, no body, no headers). */
export interface PrgFlashDrain {
  readonly persona: string
  readonly url: string
}

/**
 * The bare owner `GET` that settles whether a read-mode PRG setup's canary echo is stored state or one-shot flash, else
 * `undefined`. It exists only when no PRG setup carrying a seed is anchored yet and an HTML owner echo of the latest such
 * setup still sits in the kernel's flash slot ({@link inFlashSlot}), with no other persona or lineage ever sending the
 * canary. The replay re-reads that exact URL as the setup's persona, so it lands on the same lineage after the echo:
 * persisted state echoes again and leaves the slot; a drained flash does not (fail closed). Bounded structurally to ONE
 * replay: a recorded same-lineage re-read of that URL after the echo has already decided the question.
 * `write` / `delete` never plan one: a post-probe owner read would intrude on the DB bracket, and those kernels only
 * accept readbacks sent before the probe.
 */
export function prgFlashDrainOf(
  exchanges: readonly RecordedProveExchange[],
  mints: readonly SeedMint[],
  mode: TenancyCanaryInput['mode'],
): PrgFlashDrain | undefined {
  if (mode !== 'read') return undefined
  const lineages = credentialLineagesOf(exchanges)
  const plans = mints.flatMap(mint =>
    prgSetupsOf(exchanges, mint).map(setup => flashStateOf(exchanges, setup, mint, lineages)),
  )
  if (plans.some(p => p.kind === 'anchored')) return undefined
  return plans.findLast(p => p.kind === 'drain')?.drain
}

type FlashState =
  | { readonly kind: 'anchored' }
  | { readonly kind: 'undecidable' }
  | { readonly kind: 'drain'; readonly drain: PrgFlashDrain }

function flashStateOf(
  exchanges: readonly RecordedProveExchange[],
  setup: RecordedProveExchange,
  mint: SeedMint,
  lineages: CredentialLineages,
): FlashState {
  const later = exchanges
    .filter(e => e.seq > setup.seq && sameCredential(lineages, e, setup))
    .sort((a, b) => a.seq - b.seq)
  const line = [setup, ...later]
  const echoes = later.filter(e => echoesMint(e, mint) && !requestCarries(e, mint))
  const proof = provingReadbackOf(exchanges, setup, mint, lineages)
  // The flash slot is the kernel's page rule: a proving non-HTML (JSON) readback is anchored on its own.
  if (proof !== undefined && !isHtmlPage(proof)) return { kind: 'anchored' }
  if (echoes.some(e => isHtmlPage(e) && !inFlashSlot(line, line.indexOf(e), mint)))
    return { kind: 'anchored' }
  const echo = echoes.findLast(e => e.method.toUpperCase() === 'GET')
  if (echo === undefined) return { kind: 'undecidable' }
  if (later.some(e => e.seq > echo.seq && sameTarget(e, echo))) return { kind: 'undecidable' }
  if (exchanges.some(e => requestCarries(e, mint) && !sameCredential(lineages, e, setup)))
    return { kind: 'undecidable' }
  const url = `${echo.origin}${echo.pathAndQuery}`
  return { kind: 'drain', drain: { persona: setup.actorPersona, url } }
}

const isHtmlPage = (e: RecordedProveExchange): boolean =>
  hasMediaType(e.responseHeaders, 'text/html') ||
  hasMediaType(e.responseHeaders, 'application/xhtml+xml')

/**
 * The kernel's `flashSlot` (`tenancy-created-id-html-read.ts`) over the setup-headed owner lineage `line`: `line[i]` may
 * show one-shot session data unless, since the last owner mutation, an HTML page that is that mutation's own PRG landing
 * or an earlier render of the same URL already rendered the canary.
 */
function inFlashSlot(line: readonly RecordedProveExchange[], i: number, mint: SeedMint): boolean {
  const read = line[i]!
  const m = line.findLastIndex((e, k) => k < i && (k === 0 || !decodedRequestOf(e).isReadOperation))
  const mutation = line[m]!
  const landing = exchangeIsPostRedirectGet(mutation)
    ? exchangeNamesCreatedLocation(mutation)
    : null
  const landsOn = (e: RecordedProveExchange): boolean =>
    landing !== null &&
    landing.target.hash === '' &&
    e.origin === mutation.origin &&
    e.pathAndQuery === landing.target.pathname + landing.target.search
  return !line
    .slice(m + 1, i)
    .some(
      e =>
        e.origin === read.origin &&
        isHtmlPage(e) &&
        echoesMint(e, mint) &&
        !requestCarries(e, mint) &&
        (landsOn(e) || e.pathAndQuery === read.pathAndQuery),
    )
}

/** A read of exactly `echo`'s origin + request target (path and query). */
const sameTarget = (e: RecordedProveExchange, echo: RecordedProveExchange): boolean =>
  decodedRequestOf(e).isReadOperation &&
  e.origin === echo.origin &&
  e.pathAndQuery === echo.pathAndQuery

/**
 * A tenant owner's `202 Accepted` write carrying `mint` binds only when a later same-credential owner readback serves
 * the canary it never sent (the deferred commit materialized), with no foreign sender of the canary before it. Any
 * other exchange is not deferred: `true` (the caller's own 2xx rules apply).
 */
export function deferredCreateProven(
  exchanges: readonly RecordedProveExchange[],
  setup: RecordedProveExchange,
  mint: SeedMint,
): boolean {
  if (!isDeferredAccept(setup.status) || decodedRequestOf(setup).isReadOperation) return true
  return provingReadbackOf(exchanges, setup, mint, credentialLineagesOf(exchanges)) !== undefined
}

/**
 * The deferred-create line of an unbound seed: an owner `202 Accepted` write carried it but no later owner readback
 * served it yet (`undefined` when no such setup exists).
 */
export function deferredSetupLine(
  exchanges: readonly RecordedProveExchange[],
  seeds: readonly SeedMint[],
): string | undefined {
  const setup = exchanges.findLast(
    e =>
      isDeferredAccept(e.status) &&
      isTenantAttributedActor(e) &&
      e.roleTag !== 'probe' &&
      seeds.some(m => e.usedHandles.includes(m.handle)) &&
      !decodedRequestOf(e).isReadOperation,
  )
  if (!setup) return undefined
  return (
    `${setup.actorPersona} setup ${stepOf(exchanges, setup)} answered 202 Accepted (the commit is deferred, so it ` +
    `never proves the object exists): before the probe, poll a ${setup.actorPersona} read of the created object ` +
    'until its response serves the seeded victimCanary; that readback binds the setup.\n'
  )
}

/** The `adoptRecordedValue` view of a created-object `Location`: its decoded path segments and query values. */
export interface CreatedLocationDocument {
  readonly location: {
    readonly path: readonly string[]
    readonly query: Readonly<Record<string, string>>
  }
}

/**
 * The kernel's {@link exchangeNamesCreatedLocation} (`201` folding `ok`, or a `302` / `303`; exactly one comma-free,
 * non-login-sink `Location` resolved against the effective request URI onto the exchange's own origin) under broker
 * custody: only a reader-attested single raw `Location` line names a target. An unattested header block (Node's parser
 * keeps ONE value of a repeated `Location`, so the parsed map cannot show a duplicate), a duplicated
 * (`locationCount !== 1`) or a clipped (`headerTruncated`, or a value at the broker header ceiling) `Location` never
 * names a target. `null` = fail closed.
 */
export function custodiedCreatedLocation(ex: RecordedProveExchange): CreatedLocation | null {
  if (ex.headerCustody === undefined || ex.headerCustody.locationCount !== 1) return null
  return locationCustodyBroken(ex) ? null : exchangeNamesCreatedLocation(ex)
}

/**
 * The broker attested a broken `Location`: a repeated raw line (`locationCount > 1`), a clipped header block
 * (`headerTruncated`), or a value at the broker header ceiling. An unattested header block is not "broken" here
 * ({@link custodiedCreatedLocation} still refuses to adopt it).
 */
function locationCustodyBroken(ex: RecordedProveExchange): boolean {
  const custody = ex.headerCustody
  if (custody !== undefined && (custody.locationCount > 1 || custody.headerTruncated)) return true
  return Object.entries(ex.responseHeaders).some(
    ([k, v]) => k.trim().toLowerCase() === 'location' && v.length >= HEADER_VALUE_CEILING_CHARS,
  )
}

/**
 * The adoptable document of a created-object `Location` (`201 Created`, empty body included, or a PRG `302` / `303`),
 * else null. A server-rendered or header-only create names its new object only here.
 */
export function createdLocationDocument(ex: RecordedProveExchange): CreatedLocationDocument | null {
  const named = custodiedCreatedLocation(ex)
  if (named === null) return null
  return {
    location: {
      path: pathSegmentsOf(named.target.pathname).filter(s => s.length > 0),
      query: Object.fromEntries(named.target.searchParams),
    },
  }
}

/** One path segment of a created `Location`: its slot in {@link CreatedLocationDocument}'s path and its decoded value. */
export interface MintedLocationSegment {
  readonly slot: number
  readonly value: string
}

/**
 * The created `Location`'s path segments the create request's own path did not already carry, in path order; `[]` when
 * no custodied `Location` names a target. Only these can name a newly minted object: a numeric mount or parent id the
 * request addressed (`POST /lang/123/items` -> `/lang/123/items/42`) was there before the create. Each request segment
 * accounts for ONE equal `Location` segment, leftmost first, so an object whose id equals its parent's
 * (`POST /orgs/1/items` -> `/orgs/1/items/1`) keeps its own slot.
 */
export function mintedLocationSegmentsOf(
  ex: RecordedProveExchange,
): readonly MintedLocationSegment[] {
  const path = createdLocationDocument(ex)?.location.path ?? []
  const sent = pathSegmentsOf(ex.path.split('?')[0] ?? '')
  return path.flatMap((value, slot) => {
    const at = sent.indexOf(value)
    if (at === -1) return [{ slot, value }]
    sent.splice(at, 1)
    return []
  })
}

/**
 * The owner `GET` readback of the object a write's created `Location` names: the latest same persona + tenant +
 * credential lineage 2xx read operation of exactly that resolved path, after `source` and before `probe`, outside the probe tag,
 * whose response echoes `value` verbatim. Re-anchors an empty-body `201 Created` (or PRG) create on stored state.
 */
export function createdLocationReadbackOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  source: E,
  probe: E,
  value: string,
): E | undefined {
  const named = custodiedCreatedLocation(source)
  if (named === null) return undefined
  const lineages = credentialLineagesOf(exchanges)
  return exchanges.findLast(
    e =>
      e.seq > source.seq &&
      e.seq < probe.seq &&
      e.roleTag !== 'probe' &&
      sameCredential(lineages, e, source) &&
      isHttp2xx(e.status) &&
      decodedRequestOf(e).isReadOperation &&
      e.origin === named.target.origin &&
      e.path === named.target.pathname &&
      e.responseBody.includes(value),
  )
}

/** Why a 302 / 303 setup is not the kernel's PRG ({@link exchangeIsPostRedirectGet}). */
const OFF_PRG_LOCATION_GAP =
  'its Location is a login / SSO sink, another origin, or missing, which never names a created object'

/**
 * P25-1: why a 302 / 303 setup that only canonicalized its own path ({@link exchangeIsCanonicalPathRedirect}: a prefix /
 * trailing-slash move, query unchanged) is not a PRG, naming the raw request target and `Location` the host recorded.
 */
const canonicalMoveGap = (setup: RecordedProveExchange): string =>
  `its Location ${headerCI(setup.responseHeaders, 'location')} only canonicalizes the request path ` +
  `${setup.pathAndQuery} (answered before routing: the write never ran and its body was dropped)`

/** A non-probe 2xx read operation whose response echoes `mint` (stored state, or a flash / reflection replay). */
const echoesMint = (e: RecordedProveExchange, mint: SeedMint): boolean =>
  e.roleTag !== 'probe' &&
  isHttp2xx(e.status) &&
  decodedRequestOf(e).isReadOperation &&
  e.responseBody.includes(mint.plaintext)

/**
 * Why the latest read echoing the canary after a PRG setup did not prove it (none echoes => undefined). An echo off the
 * setup's credential lineage names the credential mismatch itself (another persona, or a credential the host never saw
 * the setup's session jar rotate into), never the generic redirect advice.
 */
function echoGapOf<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setup: E,
  mint: SeedMint,
  lineages: CredentialLineages,
): { readonly echo: E; readonly gap: string } | undefined {
  const after = exchanges.filter(e => e.seq > setup.seq).sort((a, b) => a.seq - b.seq)
  const later = after.filter(e => sameCredential(lineages, e, setup))
  const echo = later.findLast(e => echoesMint(e, mint))
  if (!echo) return credentialMismatchGapOf(after, setup, mint)
  if (exchangeIsCanonicalPathRedirect(setup)) return { echo, gap: canonicalMoveGap(setup) }
  if (!exchangeIsPostRedirectGet(setup)) return { echo, gap: OFF_PRG_LOCATION_GAP }
  if (locationCustodyBroken(setup))
    return {
      echo,
      gap: 'the broker saw a duplicated or clipped Location on the setup, which never names the created object',
    }
  if (requestCarries(echo, mint))
    return { echo, gap: 'its own request carries the canary (a reflection, not stored state)' }
  const reread = later.find(e => e.seq > echo.seq && sameTarget(e, echo))
  if (later.indexOf(echo) === 0 && reread !== undefined)
    return {
      echo,
      gap:
        `the owner re-read of the same URL ${stepOf(exchanges, reread)} no longer serves it (one-shot flash of the ` +
        'submitted form, not stored state: the create did not persist) — fix the setup request until it persists',
    }
  if (later.indexOf(echo) === 0)
    return {
      echo,
      gap:
        'it is the first request on that credential after the redirect (a failed create can replay its form ' +
        'input from one-shot flash there) — send one more owner read of the created object after it',
    }
  return { echo, gap: 'another persona or credential sent the canary before it' }
}

/** The latest canary echo after `setup` on another persona or credential lineage, named as a credential mismatch. */
function credentialMismatchGapOf<E extends RecordedProveExchange>(
  after: readonly E[],
  setup: E,
  mint: SeedMint,
): { readonly echo: E; readonly gap: string } | undefined {
  const echo = after.findLast(e => echoesMint(e, mint) && !requestCarries(e, mint))
  if (!echo) return undefined
  if (echo.actorPersona !== setup.actorPersona || echo.actorTenant !== setup.actorTenant)
    return {
      echo,
      gap:
        `credential mismatch: it was sent by persona ${echo.actorPersona}, not the setup owner ` +
        `${setup.actorPersona} — read the created object back as ${setup.actorPersona}`,
    }
  return {
    echo,
    gap:
      'credential mismatch: it rode a different credential than the setup (its fingerprint changed without a ' +
      `host-observed Set-Cookie rotation of ${setup.actorPersona}'s session jar, or a request carried a ` +
      'script-supplied Cookie / Authorization header) — let the persona session jar carry the owner credential',
  }
}

/**
 * Owner setup answered only 3xx: prove-mode `kovo.http` never follows redirects. When a read after a PRG setup
 * already echoes the seed canary, names that readback and why it did not bind (a credential mismatch included); else
 * the redirect line.
 */
export function redirectedSetupLine<E extends RecordedProveExchange>(
  exchanges: readonly E[],
  setups: readonly E[],
  seeds: readonly SeedMint[],
): string | undefined {
  const first = setups[0]
  if (!first || !setups.every(e => e.status >= 300 && e.status < 400)) return undefined
  const lineages = credentialLineagesOf(exchanges)
  for (const setup of [...setups].reverse()) {
    if (!isPrgRedirect(setup.status)) continue
    for (const mint of seeds) {
      const hit = setup.usedHandles.includes(mint.handle)
        ? echoGapOf(exchanges, setup, mint, lineages)
        : undefined
      const reader = hit?.echo.actorPersona === setup.actorPersona ? 'owner readback' : 'readback'
      if (hit)
        return (
          `${setup.actorPersona} setup ${stepOf(exchanges, setup)} (PRG) has an echoing ${reader} ` +
          `${stepOf(exchanges, hit.echo)} that did not bind the victimCanary: ${hit.gap}.`
        )
    }
  }
  return redirectFallbackLine(setups.find(e => isPrgRedirect(e.status)) ?? first)
}

/**
 * No read after the redirect echoes the canary yet. A 302 / 303 gets the PRG recipe {@link redirectCreatedSetupOf}
 * binds (follow `Location`, then a later 2xx owner read echoing the canary; the first read after the redirect never
 * binds); a 301 / 307 / 308 is not PRG, so the write goes to its `Location` or a 2xx write endpoint instead.
 */
function redirectFallbackLine(setup: RecordedProveExchange): string {
  const owner = setup.actorPersona
  const head = `${owner} setup returned HTTP ${setup.status} (PRG/redirect; followRedirects is disabled in prove mode) — `
  if (setup.status === 307 || setup.status === 308)
    return (
      `${head}a ${setup.status} is not PRG and never binds via a readback: it preserves the method and body, so ` +
      `re-send the same write as ${owner} to its Location (a login Location means the session lapsed).`
    )
  if (!isPrgRedirect(setup.status))
    return (
      `${head}a ${setup.status} is not PRG and never binds via a readback: re-send the write to its Location ` +
      'or seed via a 2xx write endpoint (or check Location for login redirect).'
    )
  if (exchangeIsCanonicalPathRedirect(setup))
    return (
      `${head}${canonicalMoveGap(setup)}: re-send the same ${setup.method} write as ${owner} directly to ` +
      `${headerCI(setup.responseHeaders, 'location')} (never follow it with a GET).`
    )
  if (!exchangeIsPostRedirectGet(setup))
    return `${head}${OFF_PRG_LOCATION_GAP}: re-authenticate ${owner} or seed via a same-origin write endpoint.`
  return (
    `${head}complete the PRG as ${owner}: send a follow-up GET to the Location target (a login Location means the ` +
    `session lapsed), then one more ${owner} 2xx read of the created object whose response echoes the seeded ` +
    'victimCanary (the first read after the redirect can replay one-shot flash input and never binds alone).'
  )
}
