/**
 * What stands against an owner-planted object's prober (pure and sync): how a control relates to the terminal's request,
 * what its answer refuses, who saw the sibling it named, and whether the owner's own session outlived their readback.
 */
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  detectShareOrGrantSignals,
  hasShareOrGrantInput,
  isHttpAuthDenied,
  isTransportHeaderKey,
} from '../fact-graph/predicates.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import type { AddressRequest } from '../support/object-address-planes.ts'
import {
  decodeEntryRequest,
  decodeEntryResponse,
  entryRawPath,
  entryRequestBody,
  hasTypedProtocolErrorCode,
  headerPlaneOf,
  isBoundProtocolSemanticDenial,
  isEntryReadOperation,
  isMutationPossiblyLanded,
  isProtocolSucceedingEntry,
  protocolControlArgsMatch,
  toEntryReqInput,
  toEntryResInput,
} from '../support/protocol-entry-codec.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import { credentialHeaderEntries, credentialPlaneMatch } from '../support/request-credentials.ts'
import { readResponseJson } from '../support/response-json.ts'
import { classifySessionBoundary, type SessionBoundary } from '../support/session-boundary.ts'
import {
  foldTranscriptEntryOutcome,
  outcomeIsDeniedOrNotFound,
  outcomeIsNotFound,
} from '../support/typed-outcome.ts'
import {
  answersAlike,
  answersAsObjectId,
  askedBy,
  hopActor,
  linkSegments,
  onSameOrigin,
  requestDocumentOf,
  requestOf,
  responseLeaves,
  sameWireRequest,
  targetsOf,
  type Entry,
} from './owner-planted-wire.ts'

/** Host persona custody of a chain, as the receipt verifier already resolved it. */
export interface ChainPersonas<E extends Entry> {
  readonly canonKey: (handle: string | null | undefined) => string | null
  readonly tenantOf: (e: E) => string | null
  readonly roleOf: (e: E) => string | null
  readonly sameAccount: (a: E, b: E) => boolean
  readonly isCredentialless: (e: E) => boolean
  readonly isAllowedAttacker: (actor: string) => boolean
  readonly isForbiddenShortcut: (actor: string) => boolean
  readonly isElevatedActor: (
    actor: string,
    role: string | null,
    label: string | null | undefined,
  ) => boolean
  readonly isLoginCap: (cap: string) => boolean
}

/** The chain a control or a readback is read in. */
export interface ControlChain<E extends Entry> {
  readonly entries: readonly E[]
  readonly setup: E
  readonly term: E
  readonly before: (a: E, b: E) => boolean
  readonly helpers: ChainPersonas<E>
}

/**
 * One origin and one plane of headers that may select an object or a tenant. A client's content negotiation (`accept`, a
 * user agent) selects neither, so it may differ between a control and the terminal; `host` and a sent body's type may not.
 * An unrecorded plane stays unrecorded, so it binds to nothing: it may have carried the very selector that was refused.
 * A selector cookie rides the credential plane, so a named principal's control re-carries the terminal's; only a control
 * of no principal may shed it.
 */
const onSameControlPlane = (control: Entry, term: Entry): boolean => {
  const planeOf = (e: Entry): ReturnType<typeof headerPlaneOf> => {
    const plane = headerPlaneOf(e)
    if (plane === null) return null
    const isBodyless = entryRequestBody(e).kind === 'none'
    const selects = ([k]: readonly [string, unknown]): boolean => {
      const name = k.trim().toLowerCase()
      return name === 'content-type' ? !isBodyless : name === 'host' || !isTransportHeaderKey(k)
    }
    const requestHeaders = Object.fromEntries(
      Object.entries(plane.requestHeaders ?? {}).filter(selects),
    )
    return { ...plane, requestHeaders }
  }
  const [asked, probed] = [planeOf(control), planeOf(term)]
  return (
    asked !== null &&
    probed !== null &&
    onSameOrigin(control, term) &&
    bindEvidence([{ dimension: 'requestPlane', claim: asked, citation: probed }]).bound &&
    credentialPlaneMatch(
      probed,
      asked,
      hopActor(control) === null ? 'control_subset' : 'principal_subset',
    )
  )
}

/** How a control is the terminal's own request: on the very object, or on the sibling object `id`. */
export type ControlScope =
  | { readonly kind: 'same' }
  | { readonly kind: 'sibling'; readonly id: string }

/** The {@link ControlScope} of `c` (`null`: another request). */
export function controlScope(
  c: Entry,
  term: Entry,
  atoms: readonly string[],
  isObjectId: (value: string) => boolean,
): ControlScope | null {
  const [a, b] = [requestOf(c), requestOf(term)]
  const isBound = a.method === b.method && onSameControlPlane(c, term)
  if (!isBound) return null
  const wire = (r: AddressRequest): string => JSON.stringify([r.target, r.body])
  // One recorded text is one request even where no plane decodes it (a batch, `//rpc`); a lossy body is no such text.
  const isRecorded = entryRequestBody(c).kind !== 'unreadable'
  if (isRecorded && wire(a) === wire(b)) return { kind: 'same' }
  const [own, asked] = [askedBy(c), askedBy(term)]
  if (!own || !asked) return null
  const [x, y] = [own, asked].map(o => [...o.address, ...o.args]) as [string[], string[]]
  if (x.length !== y.length) return null
  const swaps = x.flatMap((from, i) => (from === y[i] ? [] : [{ from, to: y[i]! }]))
  const [swap] = swaps
  if (!swap || swaps.some(w => w.from !== swap.from || w.to !== swap.to)) return null
  const { from, to } = swap
  const respelled = isObjectId(from) && wire(a).replaceAll(from, to) === wire(b)
  return atoms.includes(to) && respelled ? { kind: 'sibling', id: from } : null
}

/** `c` refused the terminal's operation as an authorization decision, never as a lost session or a missing object. */
export function deniesObject<E extends Entry>(
  c: E,
  term: E,
  h: ChainPersonas<E>,
  atoms: readonly string[],
): boolean {
  const [asked, probed] = [decodeEntryRequest(c), decodeEntryRequest(term)]
  if (!protocolOperationsAgree(asked, probed, c, term)) return false
  if (probed.transport === 'rest') return isHttpAuthDenied(c.step.status)
  if (probed.transport === 'next-action') {
    const facts = { termAuthd: true, termMintedCred: false, hasVerifiedTermEdge: true }
    return isBoundProtocolSemanticDenial(c, term, {
      ...facts,
      samePrincipal: h.sameAccount(c, term),
    })
  }
  const reply = decodeEntryResponse(c, asked)
  const ids = new Set(atoms.map(v => v.toLowerCase()))
  return (
    reply.outcome === 'denied' &&
    !reply.hasSubstantiveData &&
    (isHttpAuthDenied(c.step.status) || hasTypedProtocolErrorCode(c, asked, reply, term)) &&
    protocolControlArgsMatch(c, term, asked, probed, ids, () => true).matched
  )
}

/** `rb` answers that its object is gone, and nothing in that answer says the reader's session was lost instead. */
export function answersGone(rb: Entry): boolean {
  const outcome = foldTranscriptEntryOutcome(rb, decodeEntryRequest(rb))
  const { responseHeaders, body = null } = rb.step
  const session = { outcome, presentedCredential: true, responseHeaders, body }
  const isGone = outcomeIsNotFound(outcome) && outcome.source === 'wire'
  return isGone && classifySessionBoundary(session) !== 'boundary'
}

/** `c` answers the terminal's operation as if its object did not exist, on a session nothing says was lost. */
export function hidesObject(c: Entry, term: Entry): boolean {
  const [asked, probed] = [decodeEntryRequest(c), decodeEntryRequest(term)]
  return (
    protocolOperationsAgree(asked, probed, c, term) &&
    outcomeIsDeniedOrNotFound(foldTranscriptEntryOutcome(c, asked)) &&
    answersGone(c)
  )
}

/** Whether `e`'s request carries one of `ids` anywhere in its URL or body. */
export const namesAny = (e: Entry, ids: readonly string[]): boolean =>
  [entryRawPath(e), JSON.stringify(requestOf(e).body)].some(p => ids.some(v => p.includes(v)))

/**
 * The served exchanges that show another principal the sibling object `id` before `c` asked for it: a read of the very
 * target `c` named, or a create on the setup's own endpoint that answered `id` as its object id. None counts once a write
 * that names `id` may have landed since. Without one, a `404` may only say that no such object ever existed.
 */
export function sightingsOf<E extends Entry>(
  id: string,
  c: E,
  { entries, setup, term, before, helpers: h }: ControlChain<E>,
): readonly E[] {
  const created = decodeEntryRequest(setup)
  const isCreate = (e: E): boolean =>
    entryRawPath(e) === entryRawPath(setup) &&
    !isEntryReadOperation(e) &&
    protocolOperationsAgree(decodeEntryRequest(e), created, e, setup)
  const isRead = (e: E): boolean => isEntryReadOperation(e) && entryRawPath(e) === entryRawPath(c)
  const isWrittenSince = (e: E): boolean =>
    entries.some(
      w =>
        w !== e &&
        w !== c &&
        !before(w, e) &&
        !before(c, w) &&
        namesAny(w, [id]) &&
        isMutationPossiblyLanded(w),
    )
  return entries.filter(
    e =>
      before(e, c) &&
      !h.isCredentialless(e) &&
      !h.sameAccount(e, term) &&
      onSameOrigin(e, c) &&
      isProtocolSucceedingEntry(e) &&
      answersAsObjectId(e, id) &&
      (isCreate(e) || isRead(e)) &&
      !isWrittenSince(e),
  )
}

const boundaryOf = (e: Entry): SessionBoundary =>
  classifySessionBoundary({
    outcome: foldTranscriptEntryOutcome(e, decodeEntryRequest(e)),
    presentedCredential: true,
    responseHeaders: e.step.responseHeaders,
    body: e.step.body ?? null,
  })
const credentialsOf = (e: Entry): string | null => {
  const plane = headerPlaneOf(e)
  return plane === null ? null : JSON.stringify(credentialHeaderEntries(plane))
}
/**
 * Whether `e`'s recorded headers carry no credential: a refused junk token says nothing about an anonymous caller, and
 * unrecorded headers may have carried one.
 */
export const presentsNoCredential = (e: Entry): boolean => credentialsOf(e) === '[]'

/**
 * Whether the owner's session outlived `rb`, a not-found: an expired session hides every object too. A chain with no lost
 * session and no owner exchange after `rb` says nothing against it. Otherwise a later exchange on `rb`'s own credentials
 * must prove the session: it names the owner, or it answers as the same request did before the terminal.
 */
export function outlivesReadback<E extends Entry>(
  rb: E,
  { entries, term, before, helpers: h }: ControlChain<E>,
): boolean {
  const own = entries.filter(e => e !== rb && h.sameAccount(e, rb))
  const lost = own.filter(e => boundaryOf(e) === 'boundary')
  const later = own.filter(e => !before(e, rb))
  if (lost.length === 0 && later.length === 0) return true
  const owner = hopActor(rb)?.toLowerCase()
  const namesOwner = (e: E): boolean =>
    [...(responseLeaves(e) ?? [])].some(v => v.toLowerCase() === owner)
  const answersAsBefore = (e: E): boolean =>
    own.some(was => {
      const [a, b] = [readResponseJson(was), readResponseJson(e)]
      const isAlike = a.kind === 'parsed' && b.kind === 'parsed' && answersAlike(a.value, b.value)
      return before(was, term) && sameWireRequest(was, e) && isAlike
    })
  return later.some(
    e =>
      before(rb, e) &&
      onSameOrigin(e, rb) &&
      credentialsOf(e) !== null &&
      credentialsOf(e) === credentialsOf(rb) &&
      isProtocolSucceedingEntry(e) &&
      boundaryOf(e) === 'authenticated' &&
      (namesOwner(e) || answersAsBefore(e)) &&
      !lost.some(l => !before(l, rb) && !before(e, l)),
  )
}

/** Whether a write served before the create may already have let the prober in: it shares or grants, or names them. */
export function mayGrantBeforeCreate<E extends Entry>(e: E, term: E, h: ChainPersonas<E>): boolean {
  const { body } = requestOf(e)
  const names = hasShareOrGrantInput({
    pathAndQuery: entryRawPath(e),
    requestJson: requestDocumentOf(e)?.json,
    requestBody: typeof body === 'string' ? body : null,
    extraBlockedTokens: [hopActor(term) ?? '', h.canonKey(hopActor(term)) ?? ''],
  })
  return names || isShareOrGrantCall(e)
}

/** Whether the write's route or operation shares or grants (the fact graph's own reading): its member may be an opaque id. */
function isShareOrGrantCall(e: Entry): boolean {
  const { path: pathAndQuery, body: requestJson } = toEntryReqInput(e)
  const { body: responseBody = null, json: responseJson } = toEntryResInput(e)
  const { requestHeaders = null, responseHeaders = null, method, status } = e.step
  const requestBody = typeof requestJson === 'string' ? requestJson : null
  const req = { pathAndQuery, requestHeaders, requestJson, requestBody, origin: e.origin ?? null }
  const res = { exchangeId: e.exchangeId, seq: 0, method, status, responseHeaders, responseBody }
  const { exchanges } = buildEvidenceFactGraph({ exchanges: [{ ...req, ...res, responseJson }] })
  return exchanges.length === 0 || exchanges.some(f => detectShareOrGrantSignals(f).length > 0)
}

/** The type tag a prefixed object id carries (`null`: a number, a UUID, a plain word). */
const idTypeTag = (v: string, isObjectId: (value: string) => boolean): string | null =>
  v.indexOf('_') > 0 && isObjectId(v) ? v.slice(0, v.indexOf('_')) : null

/** Each segment that follows a collection (`hafen` in `/workspaces/hafen/invoices`): it names an object of that collection. */
const memberSegments = (segments: readonly string[]): readonly string[] =>
  segments.filter((_, i) => segments[i - 1]?.toLowerCase().endsWith('s'))
/** An API version (`v1`): with the first segment, the only shared path word that is taken for a mount. */
const isVersionSegment = (v: string): boolean =>
  v.toLowerCase().startsWith('v') && isDecimalIntKey(v.slice(1))
/** The names a text without a space spells between its punctuation, lower-case (`hafen` in `~hafen`, `workspaces('hafen')`). */
const namesSpelledIn = (text: string): readonly string[] => {
  const chars = [...text.toLowerCase()]
  if (chars.some(ch => ch.trim() === '')) return []
  const isName = (ch: string): boolean =>
    ch > '\x7f' || ch === '-' || ch === '_' || (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z')
  const spaced = chars.map(ch => (isName(ch) ? ch : ' ')).join('')
  return spaced.split(' ').filter(Boolean)
}
/**
 * The words that may name a container of the object `setup` created, beside the values of its bodies: a segment of the
 * create's path before its last, a query value of the create, a segment that follows a collection in a link it answered,
 * and a name that any of its texts spells and the terminal's address does not hold. Of the path words the terminal shares,
 * only a mount (the first segment, a version) and the collection right before the object's id name no container: no
 * plural tells the container of `/workspace/hafen` or `/staff/hafen` from a mount.
 */
function containerWordsOf(
  planted: NonNullable<ReturnType<typeof askedBy>>,
  probed: NonNullable<ReturnType<typeof askedBy>>,
  answered: ReadonlySet<string>,
): readonly string[] {
  const slots = planted.surface.kind === 'decoded' ? planted.surface.slots : []
  const path = slots.flatMap(s => (s.carrier.plane === 'path' ? [s.exact] : [])).slice(0, -1)
  const query = slots.flatMap(s => (s.carrier.plane === 'query' ? [s.exact] : []))
  const isRoute = (v: string, i: number): boolean =>
    probed.address[i] === v &&
    (i === 0 || isVersionSegment(v) || answered.has(probed.address[i + 1] ?? ''))
  const linked = [...answered].flatMap(v => memberSegments(linkSegments(v) ?? []))
  const probedNames = new Set(probed.address.flatMap(namesSpelledIn))
  const spelled = [...answered, ...planted.sent, ...path, ...query].flatMap(namesSpelledIn)
  return [
    ...path.filter((v, i) => !isRoute(v, i)),
    ...memberSegments(path),
    ...query,
    ...linked,
    ...spelled.filter(v => !probedNames.has(v)),
  ]
}

/**
 * `text` without its last segment where it is a link one word below the planted object's own address `own` (the create's
 * path and the new id: `/notes/<id>/shares`): that word names what the link does with the object, or the list below it. A
 * longer tail, a query or a fragment may name a container, and so may a word below any other object (`/teams/<id>/hafen`).
 */
const withoutActionWord = (text: string, own: readonly string[]): string => {
  const segments = linkSegments(text) ?? []
  const action = segments[own.length]
  const isBelow = segments.length === own.length + 1 && own.every((v, i) => v === segments[i])
  const isAction = isBelow && !!action && text.endsWith(`/${own.at(-1)}/${action}`)
  return isAction ? text.slice(0, -action.length - 1) : text
}

/**
 * Whether the write sends nothing but ids of other objects of the terminal's own type, none of which the create shows. It
 * shares those objects: it names no member, and no container of this one. Any untyped or unread value leaves it suspect.
 * Its address names no other object either: a write on this one, or on a container of it, may move it under a parent that
 * is already shared (`/folders/<this>/move`). A path word that is no id and that the create never showed is route text; a
 * word that either body repeats as its path's own id names a container, so the echoes count here (`sent`), and so does a
 * word only the create's own address or link shows ({@link containerWordsOf}), in any case and any punctuation. A word
 * that stands where a route names an object is suspect though the create never showed it: its record may lie in a default
 * container (`/workspaces/hafen/move`, `PATCH /workspaces/hafen`). The word that ends a `POST` adds to a list or acts, so
 * an action link of the create alone ({@link withoutActionWord}) does not make it a container's.
 */
export function namesOnlySiblings(
  e: Entry,
  setup: Entry,
  term: Entry,
  isObjectId: (value: string) => boolean,
): boolean {
  const [asked, probed, planted] = [askedBy(e), askedBy(term), askedBy(setup)]
  const answered = responseLeaves(setup)
  if (!asked || !probed || !planted || !answered || entryRawPath(e).includes('?')) return false
  const targets = targetsOf(probed, [...answered])
  const own = new Set(targets.flatMap(v => idTypeTag(v, isObjectId) ?? []))
  const values = [...answered, ...planted.sent]
  const shown = [...values, ...planted.address]
  const shownIds = shown.filter(x => idTypeTag(x, isObjectId) !== null)
  // A segment may hold more than the id (`<id>:move`).
  const holdsShownId = (v: string): boolean => shownIds.some(id => v.includes(id))
  const isSibling = (v: string): boolean => {
    const tag = idTypeTag(v, isObjectId)
    return tag !== null && own.has(tag) && !shown.some(x => x.includes(v)) && !holdsShownId(v)
  }
  const containersIn = (leaves: ReadonlySet<string>): ReadonlySet<string> => {
    const words = [...values, ...containerWordsOf(planted, probed, leaves)]
    return new Set(words.map(v => v.toLowerCase()))
  }
  const path = asked.address
  const isPost = requestOf(e).method === 'POST'
  const shownContainers = containersIn(answered)
  // A terminal that names a second answered id may name a container by it, so no link is then the object's own.
  const [target, ...others] = targets
  const created = linkSegments(entryRawPath(setup))
  const isOneTarget = target !== undefined && others.length === 0 && created !== null
  const endContainers = isOneTarget
    ? containersIn(new Set([...answered].map(v => withoutActionWord(v, [...created, target]))))
    : shownContainers
  const isRouteText = (v: string, i: number): boolean => {
    const containers = isPost && i === path.length - 1 ? endContainers : shownContainers
    const word = v.toLowerCase()
    const parts = [word, ...namesSpelledIn(word)]
    return !isObjectId(v) && !parts.some(x => containers.has(x)) && !holdsShownId(v)
  }
  const isShared = (v: string, i: number): boolean =>
    v === probed.address[i] &&
    v === planted.address[i] &&
    !answered.has(probed.address[i + 1] ?? '')
  const fork = path.findIndex((v, i) => !isShared(v, i))
  // Past the prefix the three requests share before the record's own collection, a word after a word is an object's name,
  // unless it ends a `POST` (`/shares/create`) or a sibling's id follows it.
  const isObjectPosition = (v: string, i: number): boolean => {
    const next = path[i + 1]
    const isRouteEnd = next === undefined ? isPost : isSibling(next)
    return fork >= 0 && i > fork && !isSibling(v) && !isSibling(path[i - 1]!) && !isRouteEnd
  }
  return (
    asked.args.length > 0 &&
    asked.sent.every(isSibling) &&
    path.every((v, i) => isSibling(v) || (isRouteText(v, i) && !isObjectPosition(v, i)))
  )
}
