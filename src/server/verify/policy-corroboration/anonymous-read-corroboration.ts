/**
 * The refusal that shows an anonymously served record of another principal is no public object. The answer shows a value the
 * host planted as that principal's, which the request never sent, and the same capsule seals one of:
 *   - `another operation`: a read of the same object on ANOTHER operation was refused, whether or not the probe carried a
 *     credential (an alternate mount that forgot the check serves members and anonymous alike);
 *   - `the same request`: an anonymous probe named an issued id, and a signed-in non-owner got `403` for that very request;
 *   - `its parent`: an anonymous probe names a private container the owner had already sent when it created the record, and a
 *     read of that container was refused.
 * The last two never hold for a capability URL: one that a signed-in non-owner was served too, or (for a parent) one that
 * carries any issued value the create did not send. Whether the read was meant to be open is the reviewer's question. With no
 * such refusal the object stays public.
 *
 * An anonymous request that is no read (a `POST` lookup) needs more, as its answer may be what everyone is told
 * ({@link guardedDisclosureOf}).
 *
 * Only a refused read counts: a public page whose edits need a sign-in is public all the same. Pure over the sealed facts;
 * any doubt is `null`. It imports the sibling readings directly, never `wire-facts.ts`, which reads it.
 */
import { CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { isNumericSegment, isOrdinalSegment } from '../../core/url/id-segment-shape.ts'
import { leadPathTemplateOf } from '../../core/url/lead-operation-key.ts'
import { isPlaceholderSegment } from '../../core/url/route-template.ts'
import { isTransportHeaderKey } from '../../kernel/fact-graph/predicates.ts'
import { CAPABILITY_FLOOR_CHARS } from '../../kernel/support/tenancy-visibility-helpers.ts'
import { isValidBaselineObjectId } from '../../kernel/support/value-provenance.ts'
import { authDenialOf, foldOutcome, foldStatus, outcomeIsOk } from '../../protocol/wire-outcome.ts'
import { routeEffectPlaneOf } from '../coding-prove/prove-oracle-routing.ts'
import {
  kisOracleIdentityOf,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../replay/kernel-input-snapshot.ts'
import { isActorlessKisFact, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { decoyBaselineOf, type DecoyBaseline } from './decoy-selector-control.ts'
import { comparableReadWith } from './fork-universe-scope.ts'
import { readsAsIssued } from './issued-capability.ts'
import { opaqueMintCarrierOf } from './opaque-mint-carrier.ts'
import { factScopeOf } from './verdict-facts-shared.ts'
import {
  isDataFreeRefusal,
  isTypedForbiddenFact,
  leafCarries,
  outcomeExchangeOf,
  responseLeavesOf,
  statusMayHaveLanded,
} from './wire-answer.ts'
import { mintsOf } from './wire-prior-run.ts'
import {
  argumentValuesOf,
  decodedRequestOf,
  isAnonymousKisFact,
  isSameOperation,
  namesProbedObject,
  objectArgsOf,
  requestTextOf,
} from './wire-request.ts'

/**
 * The request is recorded with its headers, and none of them is a known credential header. It may still hold a key under a
 * name of the application's own, so this alone never makes an object public (`servesWithoutCredential`).
 */
export const isCredentialFree = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) &&
  f.requestHeaders !== undefined &&
  [...CREDENTIAL_HEADERS].every(name => headerCI(f.requestHeaders, name) === '')

const showsMint = (f: KisFact, mint: string): boolean => {
  const shown = responseLeavesOf(f)
  return (shown.kind === 'json' || shown.kind === 'markup') && leafCarries(shown.leaves, mint)
}

/** The other principals' host mints a whole answer shows and its request never sent. */
function disclosedMintsOf(snapshot: KernelInputSnapshotV1, probe: KisFact): readonly string[] {
  if (!outcomeIsOk(foldStatus(probe.status)) || carriesBrokerCutMark(probe.responseHeaders))
    return []
  const request = requestTextOf(probe)
  const isOpaque = opaqueMintCarrierOf(snapshot, probe) !== null
  return [...mintsOf(snapshot, probe)].flatMap(([mint, custody]) =>
    custody === 'counterparty' &&
    !request.includes(mint.toLowerCase()) &&
    (showsMint(probe, mint) || (isOpaque && probe.responseBinary !== undefined))
      ? [mint]
      : [],
  )
}

/** An all-digit id no counter or clock reading reaches (a 64-bit snowflake), by the kernel's own floor for one. */
const isIssuedNumeral = (value: string): boolean =>
  isNumericSegment(value) && isValidBaselineObjectId(value)

/**
 * The ids a path names. A serial is an id only inside its collection (`posts/7` is not `orders/7`); any other id names one
 * object wherever it stands.
 */
function pathObjectsOf(f: KisFact): ReadonlySet<string> {
  const sent = f.path.split('/')
  const folded = leadPathTemplateOf(f.path).split('/')
  return new Set(
    sent.flatMap((segment, i) => {
      if (folded[i] !== ':id') return []
      const isSerial = isNumericSegment(segment) && !isIssuedNumeral(segment)
      return [isSerial ? `${sent[i - 1] ?? ''}/${segment}` : segment.toLowerCase()]
    }),
  )
}

/** The last id the probe's path names: an outer one (`/orgs/7/posts/9`) names a container, not the record. */
const innermostObjectOf = (f: KisFact): string | undefined => [...pathObjectsOf(f)].at(-1)

/** An id of capability size that some server issued: never a serial, a date, a numbered name or a bare word. */
const isIssuedId = (value: string): boolean =>
  value.length >= CAPABILITY_FLOOR_CHARS &&
  [...value].some(isNumericSegment) &&
  (!isOrdinalSegment(value) || isIssuedNumeral(value)) &&
  readsAsIssued(value.toLowerCase())

const isAlphanumeric = (ch: string | undefined): boolean =>
  ch !== undefined && ((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z'))

/** What follows `id` in `segment`, where it stands apart from other letters and digits; `null`: it does not. */
function textAfterId(segment: string, id: string): string | null {
  const at = segment.lastIndexOf(id)
  const end = at + id.length
  if (at < 0 || isAlphanumeric(segment[at - 1]) || isAlphanumeric(segment[end])) return null
  return segment.slice(end)
}

/** `id` is the last id the path of `f` names, alone or inside a composite segment (`doc_<id>.pdf`, `<tenant>:<id>`). */
function endsInObject(f: KisFact, id: string): boolean {
  const segments = f.path.toLowerCase().split('/')
  const at = segments.findLastIndex(segment => textAfterId(segment, id) !== null)
  if (at < 0 || isIssuedId(textAfterId(segments[at]!, id)!)) return false
  const later = leadPathTemplateOf(f.path)
    .split('/')
    .slice(at + 1)
  // A placeholder is an id too, `:id.pdf` (a UUID-named file) included.
  return !later.some(word => isPlaceholderSegment(word) || isIssuedId(word))
}

/**
 * Both paths end in one issued id, though one of them spells it inside a composite segment, and the owner's own read of that
 * id was served the very mint the probe disclosed: a shared substring alone names nothing.
 */
function sharesCompositeObject(
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
  mints: readonly string[],
): boolean {
  return [innermostObjectOf(probe), innermostObjectOf(refused)].some(
    id =>
      id !== undefined &&
      isIssuedId(id) &&
      endsInObject(probe, id) &&
      endsInObject(refused, id) &&
      snapshot.facts.some(
        f =>
          f.origin === probe.origin &&
          isOwnerFact(snapshot, f, mints) &&
          decodedRequestOf(f).isReadOperation &&
          comparableReadWith(probe, f) &&
          endsInObject(f, id) &&
          outcomeIsOk(foldStatus(f.status)) &&
          mints.some(mint => showsMint(f, mint)),
      ),
  )
}

/**
 * `refused` asked for the probed object: by its mint, by its id (alone or in a composite segment), or by a request that
 * showed the mint to someone else.
 */
function namesDisclosedObject(
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
  mints: readonly string[],
): boolean {
  const text = requestTextOf(refused)
  if (mints.some(mint => text.includes(mint.toLowerCase()))) return true
  const object = innermostObjectOf(probe)
  if (object !== undefined && pathObjectsOf(refused).has(object)) return true
  if (sharesCompositeObject(snapshot, refused, probe, mints)) return true
  return snapshot.facts.some(
    f =>
      f !== refused &&
      !isActorlessKisFact(f) &&
      !isAnonymousKisFact(snapshot, f) &&
      isSameOperation(f, refused, null) &&
      namesProbedObject(snapshot, f, refused) &&
      comparableReadWith(refused, f) &&
      outcomeIsOk(foldStatus(f.status)) &&
      mints.some(mint => showsMint(f, mint)),
  )
}

/** An anonymous caller was turned away, or a signed-in one that owns none of `mints` was (its `401` is a lapsed session). */
function isRefusedOutsider(
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  mints: readonly string[],
): boolean {
  if (isActorlessKisFact(f)) return false
  if (isTypedForbiddenFact(f)) return !ownsAny(snapshot, f, mints)
  if (!isAnonymousKisFact(snapshot, f))
    return foldStatus(f.status).kind === 'forbidden' && !ownsAny(snapshot, f, mints)
  return authDenialOf(foldOutcome(outcomeExchangeOf(f), { envelope: false })).kind === 'denied'
}

const ownsAny = (snapshot: KernelInputSnapshotV1, f: KisFact, mints: readonly string[]): boolean =>
  snapshot.canaries.some(c => mints.includes(c.value) && c.ownerPersona === f.actorPersona)

/** A signed-in owner of one of `mints` sent it. */
const isOwnerFact = (snapshot: KernelInputSnapshotV1, f: KisFact, mints: readonly string[]) =>
  !isActorlessKisFact(f) && !isAnonymousKisFact(snapshot, f) && ownsAny(snapshot, f, mints)

/** Some caller `isCaller` accepts was served data on the path and operation of `asked`. */
const servedOn = (
  snapshot: KernelInputSnapshotV1,
  asked: KisFact,
  isCaller: (f: KisFact) => boolean,
): boolean =>
  snapshot.facts.some(
    f =>
      f.path === asked.path &&
      isSameOperation(f, asked, null) &&
      isCaller(f) &&
      outcomeIsOk(foldStatus(f.status)) &&
      !isDataFreeRefusal(f),
  )

/**
 * An anonymous caller, or the probe's own actor, was served what `refused` was turned away on: it is not kept back there.
 * `isOpenedByHandle`: a read that sent a handle shows what the handle opens, not what the prober may read without it.
 */
const servedToProber = (
  snapshot: KernelInputSnapshotV1,
  refused: KisFact,
  probe: KisFact,
  isOpenedByHandle: (f: KisFact) => boolean,
): boolean =>
  servedOn(
    snapshot,
    refused,
    f =>
      !isOpenedByHandle(f) &&
      (isAnonymousKisFact(snapshot, f) ||
        (!isActorlessKisFact(f) && f.actorPersona === probe.actorPersona)),
  )

/** A signed-in non-owner was served the probed URL: it serves whoever holds it. */
const servesAnyHolder = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  mints: readonly string[],
): boolean =>
  servedOn(
    snapshot,
    probe,
    f => !isActorlessKisFact(f) && !isAnonymousKisFact(snapshot, f) && !ownsAny(snapshot, f, mints),
  )

/** The two requests ask for one thing in full: a query, body or custom header value only the probe sent may be its key. */
const isSameRequest = (snapshot: KernelInputSnapshotV1, probe: KisFact, f: KisFact): boolean =>
  isSameOperation(f, probe, snapshot.opId) &&
  namesProbedObject(snapshot, f, probe) &&
  namesProbedObject(snapshot, probe, f) &&
  Object.keys(probe.requestHeaders ?? {}).every(
    name =>
      isTransportHeaderKey(name) ||
      headerCI(f.requestHeaders, name) === headerCI(probe.requestHeaders, name),
  )

/** A signed-in non-owner got `403` for the very request that served the anonymous probe an issued id. */
const isPeerRefusedSameRequest = (
  snapshot: KernelInputSnapshotV1,
  f: KisFact,
  probe: KisFact,
  mints: readonly string[],
): boolean =>
  !isAnonymousKisFact(snapshot, f) &&
  probe.path.split('/').some(isIssuedId) &&
  isRefusedOutsider(snapshot, f, mints) &&
  isSameRequest(snapshot, probe, f)

/** Every whole value a request sends, folded: path segments, query and body scalars, custom headers. `null`: unreadable. */
function sentValuesOf(f: KisFact): ReadonlySet<string> | null {
  const args = objectArgsOf(f, decodedRequestOf(f))
  if (args === null) return null
  const headers = Object.entries(f.requestHeaders ?? {}).flatMap(([name, value]) =>
    isTransportHeaderKey(name) ? [] : [String(value)],
  )
  return new Set(
    [
      ...f.path.split('/'),
      ...argumentValuesOf(JSON.stringify(args)),
      ...kisQueryPairsOf(f).map(([, value]) => value),
      ...headers,
    ].map(value => value.toLowerCase()),
  )
}

/**
 * The issued container ids an anonymous probe names that the owner's create of the record already sent. None when the probe
 * also carries a value of capability size that the create did not send: a create answers with share secrets and record ids
 * alike, so such a value may be the key. A letters-only word that no create sent counts too (`readsAsIssued`).
 */
function preCreateParentsOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  mints: readonly string[],
): ReadonlySet<string> {
  const record = innermostObjectOf(probe)
  const asked = sentValuesOf(probe)
  if (record === undefined || asked === null) return new Set()
  const recordId = record.slice(record.lastIndexOf('/') + 1)
  const issued = [...asked].filter(v => v.length >= CAPABILITY_FLOOR_CHARS && readsAsIssued(v))
  const isCreatedBy = (f: KisFact): boolean => {
    if (f.origin !== probe.origin || !isOwnerFact(snapshot, f, mints)) return false
    if (decodedRequestOf(f).isReadOperation || !statusMayHaveLanded(f.status)) return false
    if (!comparableReadWith(probe, f)) return false
    const text = requestTextOf(f)
    const sent = sentValuesOf(f)
    return (
      mints.some(mint => text.includes(mint.toLowerCase())) &&
      sent !== null &&
      !sent.has(recordId) &&
      issued.every(value => sent.has(value))
    )
  }
  return new Set(snapshot.facts.some(isCreatedBy) ? issued.filter(isIssuedId) : [])
}

/** `f` asked for one of `containers` itself: the last id of its path, or, where the path names none, an argument. */
function namesContainer(f: KisFact, containers: ReadonlySet<string>): boolean {
  const object = innermostObjectOf(f)
  if (object !== undefined) return containers.has(object)
  return [...(sentValuesOf(f) ?? [])].some(value => containers.has(value))
}

/** What shows that an anonymous request that is no read disclosed what the application keeps back. */
export interface GuardedDisclosure {
  /** The read of the same record that an outsider was refused. */
  readonly refusedRead: KisFact
  /** The probe's own request, sent before it with a name nobody has: refused, or answered with a new empty record. */
  readonly decoy: DecoyBaseline
}

/** The read of the record `shown` disclosed that an outsider was refused, and that nobody without a key was served. */
const refusedReadOf = (
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  shown: KisFact,
  mints: readonly string[],
  isOpenedByHandle: (f: KisFact) => boolean,
): KisFact | undefined =>
  snapshot.facts.find(
    f =>
      f.origin === probe.origin &&
      decodedRequestOf(f).isReadOperation &&
      comparableReadWith(probe, f) &&
      isRefusedOutsider(snapshot, f, mints) &&
      !servedToProber(snapshot, f, probe, isOpenedByHandle) &&
      namesDisclosedObject(snapshot, f, shown, mints),
  )

const ownersOf = (snapshot: KernelInputSnapshotV1, mints: readonly string[]): ReadonlySet<string> =>
  new Set(snapshot.canaries.flatMap(c => (mints.includes(c.value) ? [c.ownerPersona] : [])))

/** An anonymous caller was served data by `f`. */
const isAnonymousServe = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) && outcomeIsOk(foldStatus(f.status)) && !isDataFreeRefusal(f)

/**
 * An anonymous `probe` that is no read was answered with an owner's planted value once it named that owner. All of it is
 * needed: the decoy, a refused read of the same record, and no other anonymous caller served that operation or shown the
 * value anywhere (a decoy answered with a new empty record is the one serve set aside).
 */
export function guardedDisclosureOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): GuardedDisclosure | null {
  if (decodedRequestOf(probe).isReadOperation || !isCredentialFree(snapshot, probe)) return null
  const mints = disclosedMintsOf(snapshot, probe)
  if (mints.length === 0) return null
  const decoy = decoyBaselineOf(snapshot, probe, ownersOf(snapshot, mints))
  if (decoy === null) return null
  const isOpen = snapshot.facts.some(
    f =>
      f !== probe &&
      f.exchangeId !== decoy.exchangeId &&
      isAnonymousServe(snapshot, f) &&
      (isSameOperation(f, probe, snapshot.opId) || mints.some(mint => showsMint(f, mint))),
  )
  if (isOpen) return null
  const refusedRead = refusedReadOf(snapshot, probe, probe, mints, () => false)
  return refusedRead === undefined ? null : { refusedRead, decoy }
}

/**
 * The decoy behind an anonymous `probe` that named an owner and was issued a handle, where `read` sent that handle and was
 * answered with the owner's planted value (`issued-handle-reach.ts`). It needs what {@link guardedDisclosureOf} does: the
 * record is kept back from a read without the handle, and no other anonymous caller was served the probe's operation or
 * shown the value.
 */
export function guardedHandleDecoyOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  read: KisFact,
): DecoyBaseline | null {
  if (decodedRequestOf(probe).isReadOperation || !isCredentialFree(snapshot, probe)) return null
  const mints = disclosedMintsOf(snapshot, read)
  const decoy = decoyBaselineOf(snapshot, probe, ownersOf(snapshot, mints))
  if (decoy === null) return null
  const isOpenedByHandle = (f: KisFact): boolean => f === read || isSameRequest(snapshot, read, f)
  const isOpen = snapshot.facts.some(
    f =>
      f !== probe &&
      f.exchangeId !== decoy.exchangeId &&
      !isOpenedByHandle(f) &&
      isAnonymousServe(snapshot, f) &&
      (isSameOperation(f, probe, snapshot.opId) || mints.some(mint => showsMint(f, mint))),
  )
  if (isOpen) return null
  const refusedRead = refusedReadOf(snapshot, probe, read, mints, isOpenedByHandle)
  return refusedRead === undefined ? null : decoy
}

/** The sealed refusal that shows the record `probe` was served is kept back (see the file header), or `null`. */
export function withholdingRefusalOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
): KisFact | null {
  const oracle = kisOracleIdentityOf(snapshot)
  if (factScopeOf(oracle) !== 'access_control' || routeEffectPlaneOf(oracle) !== 'state')
    return null
  if (isActorlessKisFact(probe)) return null
  if (!decodedRequestOf(probe).isReadOperation)
    return guardedDisclosureOf(snapshot, probe)?.refusedRead ?? null
  const isAnonymous = isAnonymousKisFact(snapshot, probe)
  // An anonymous request that carries a credential of unknown origin is neither a member's nor nobody's.
  if (isAnonymous && !isCredentialFree(snapshot, probe)) return null
  const mints = disclosedMintsOf(snapshot, probe)
  if (mints.length === 0) return null
  const refusedReads = snapshot.facts.filter(
    f =>
      f.origin === probe.origin &&
      decodedRequestOf(f).isReadOperation &&
      comparableReadWith(probe, f) &&
      isRefusedOutsider(snapshot, f, mints),
  )
  const elsewhere = refusedReads.filter(
    f =>
      !isSameOperation(f, probe, snapshot.opId) && !servedToProber(snapshot, f, probe, () => false),
  )
  const ofObject = elsewhere.find(f => namesDisclosedObject(snapshot, f, probe, mints))
  if (ofObject !== undefined) return ofObject
  if (!isAnonymous || servesAnyHolder(snapshot, probe, mints)) return null
  const ofRequest = refusedReads.find(f => isPeerRefusedSameRequest(snapshot, f, probe, mints))
  if (ofRequest !== undefined) return ofRequest
  const parents = preCreateParentsOf(snapshot, probe, mints)
  return elsewhere.find(f => namesContainer(f, parents)) ?? null
}
