/**
 * The one adapter between the AuthZ cores and their callers (pure, sync). It adds no rule and lifts no refusal:
 *  - a proof round (`settleAuthzEffect`, `settleWireRbac`): the core's verdict as one closed, unwitnessed outcome; the
 *    kernel facade (`kernel/index.ts`) witnesses its confirmation. An effect whose policy stays open is no refutation and no confirmation (Tier 2 argues it);
 *  - a composite receipt (`evaluateCompositeAuthzTerminal`): the prober's effect on an object its owner planted, as one
 *    closed terminal, proven by wire provenance alone.
 * A receipt carries no attested fork, so its chain is closed instead: beside the arms the proof names, no credentialed
 * exchange was served. Residual: a create that files the object under a container both personas already share, named by an
 * opaque id, is not told from content; nor is an object that vanishes on its own before the owner's last read (a lifetime
 * that ran out, a read limit no answer counts down). A read is proven only by prose or a minted value its owner planted: one
 * word may be an enum a locked stub still shows, so it proves no read, wherever it sits. Flags and sightings are read by where
 * they sit on the wire, never by a list of names: a flag the create set may open the object until the prober is refused it (or
 * a sibling created alike), and a `404` denies only an object known to exist. A sibling any exchange shows in another state,
 * audience or level clears nothing, whatever type that member has; nor does one of another creator, endpoint, origin or container.
 * Residual: a state spelled as prose (`Members only`) reads as content, as does a container's minted id under a name that
 * says no id; a number only the answers of two alike creates show reads as a count; and a sibling refused with a `403` that
 * no exchange shows, or whose state no answer of the planted object shows too, may differ in any member but a flag.
 */
import { protocolOperationsOverlapForPublicVeto } from '../../protocol/operation-ir.ts'
import {
  hasShareOrGrantInput,
  isHttp2xx,
  isHttpAuthDenied,
  isTransportHeaderKey,
} from '../fact-graph/predicates.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { firstCreateMint } from '../support/first-sight.ts'
import { clockArmOf, legacyClockBefore, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { entriesView, refIn } from '../support/hydrated-entry-primitives.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import { namesIdempotency } from '../support/request-idempotency-keys.ts'
import { readResponseJson, walkJson } from '../support/response-json.ts'
import { foldStatus, outcomeIsNotFound } from '../support/typed-outcome.ts'
import { isBrowserAmbientHeader } from '../support/viewer-planes.ts'
import { recordedFact, writeHeld, writesCreditedTarget } from '../support/write-held.ts'
import {
  isTimeDescriptorKey,
  isVolatileStateKey,
  snakeKey,
} from '../support/volatile-state-keys.ts'
import {
  decodeEntryRequest,
  effectiveProtocolControlStatus,
  entryRawPath,
  entryRequestBody,
  headerPlaneOf,
  isEntryReadOperation,
  isMutationPossiblyLanded,
  isProtocolSucceedingEntry,
  toEntryReqInput,
  toEntryResInput,
} from '../support/protocol-entry-codec.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzEffectInput } from './authz-effect-witness.ts'
import { verifyScopeProof, type ScopeProofResult } from './scope-proof-core.ts'
import {
  answersGone,
  controlScope,
  deniesObject,
  hidesObject,
  mayGrantBeforeCreate,
  namesAny,
  namesOnlySiblings,
  outlivesReadback,
  sightingsOf,
  type ChainPersonas,
} from './owner-planted-control.ts'
import {
  addressedRequestOf,
  answeredProseOf,
  answersAsObjectId,
  askedBy,
  askedVerbatim,
  contentOf,
  echoesOwnLink,
  hopActor,
  isOwnLink,
  isWhollyRead,
  onSameOrigin,
  openingFlagsOf,
  plainTextOf,
  plantedContentOf,
  recordsNaming,
  requestDocumentOf,
  requestOf,
  responseLeaves,
  sameMember,
  sameWireRequest,
  sentAuthoredWord,
  sentMembers,
  showsAny,
  survivesReading,
  targetsOf,
  type Entry,
} from './owner-planted-wire.ts'
import type { AuthzVerdict } from './types.ts'
import { evaluateWireRbac, type WireRbacInput, type WireRbacVerdict } from './wire-rbac-core.ts'

export type PolicyOpenReason = Extract<
  AuthzVerdict,
  { readonly kind: 'effect_policy_open' }
>['reason']

/** A core's own confirmation or refusal, not yet witnessed. */
export type AuthzCoreJudgment =
  | { readonly confirmed: true; readonly reason: string; readonly rejectedBy: null }
  | { readonly confirmed: false; readonly reason: string; readonly rejectedBy: string }

/** A core's verdict as one closed outcome: `V` is the bare judgment here, its witnessed verdict at the kernel facade. */
export type AuthzCoreOutcome<V = AuthzCoreJudgment> =
  | { readonly kind: 'judged'; readonly verdict: V }
  | { readonly kind: 'effect_policy_open'; readonly reason: PolicyOpenReason }

function outcomeOf(v: ScopeProofResult | WireRbacVerdict, via: string): AuthzCoreOutcome {
  switch (v.kind) {
    case 'confirmed':
      return { kind: 'judged', verdict: { confirmed: true, reason: via, rejectedBy: null } }
    case 'effect_policy_open':
      return { kind: 'effect_policy_open', reason: v.reason }
    case 'refused':
      return { kind: 'judged', verdict: { confirmed: false, reason: v.code, rejectedBy: v.code } }
    default:
      return assertNever(v)
  }
}

/** The effect and scope cores over one attested round. */
export const settleAuthzEffect = (input: AuthzEffectInput): AuthzCoreOutcome =>
  outcomeOf(verifyScopeProof(input), input.round.scope.kind)

/** The wire RBAC core over one attested round. */
export const settleWireRbac = (input: WireRbacInput): AuthzCoreOutcome =>
  outcomeOf(evaluateWireRbac(input), input.claim.kind)

interface ChainHop {
  readonly hopId: string
  readonly exchangeIds: readonly string[]
}
/** The composite receipt, as far as this terminal reads it. */
interface ChainReceipt {
  readonly hops: readonly ChainHop[]
  readonly terminalImpact: {
    readonly terminalHopId: string
    readonly preChainControlExchangeIds?: readonly string[]
    readonly postChainReadbackExchangeIds?: readonly string[]
  }
}
/** One causal edge the receipt verifier settled, with the evidence it recorded. */
interface ChainEdge {
  readonly kind: string
  readonly verified: boolean
  readonly fromHopId: string
  readonly toHopId: string
  readonly evidence?: unknown
}

export interface OwnerPlantedChain<E extends Entry> {
  readonly receipt: ChainReceipt
  readonly entriesById: ReadonlyMap<string, E>
  readonly verifiedEdges: readonly ChainEdge[]
  readonly termEx: E | undefined
  readonly contract: string | null
  readonly isPrivEscCls: boolean
  readonly explicitOracleFamily?: string
  readonly helpers: ChainPersonas<E>
  /** Whether a value names one object, never a static route or a named setting. */
  readonly isObjectId: (value: string) => boolean
  /** `rb` differs from its own bracketing baseline in more than volatile members. */
  readonly movedSinceBaseline: (rb: E, term: E) => boolean
}

/** The owner's object a chain's terminal addresses by the id its own create minted. */
interface OwnerPlantedObject<E extends Entry> {
  readonly setupHopId: string
  readonly setupEx: E
  readonly boundCap: string | null
  /** The ids the create minted that the terminal names as its exact leaf target. */
  readonly atoms: readonly string[]
  /** The wire shows the id only weakly, so nothing but the prober's own refusal of this very request binds it. */
  readonly needsOwnRefusal: boolean
  /** Flags the create set that may open the object to the prober: no credential-free refusal rules that out. */
  readonly openingFlags: readonly string[]
}

/** A chain sealed once: its exchanges in host order, and each as the sighting ledger reads it. */
function sealChain<E extends Entry>({ entriesById, helpers }: OwnerPlantedChain<E>) {
  const view = entriesView(entriesById.values())
  if (view === null) return null
  const rows = [...entriesById.values()].flatMap(e => {
    const ref = refIn(view, e.exchangeId)
    const principal = helpers.isCredentialless(e) ? null : helpers.canonKey(hopActor(e))
    return ref === null ? [] : [{ e, at: { ref, principal, request: addressedRequestOf(e) } }]
  })
  const before = (a: E, b: E): boolean => {
    const [x, y] = [refIn(view, a.exchangeId), refIn(view, b.exchangeId)]
    const clocks = strictlyBeforeByHostOrder(clockArmOf(a), clockArmOf(b), legacyClockBefore)
    return x !== null && y !== null && clocks && view.order(x, y) === 'before'
  }
  const ordered = rows.sort((a, b) => (before(a.e, b.e) ? -1 : before(b.e, a.e) ? 1 : 0))
  return rows.length === entriesById.size ? { view, rows: ordered, before } : null
}

type SealedChain<E extends Entry> = NonNullable<ReturnType<typeof sealChain<E>>>

/** A plain member of the chain: a named principal host custody ranks no higher than a member. */
function isPlainMember<E extends Entry>(h: ChainPersonas<E>, e: E): boolean {
  const names = [hopActor(e), e.wireCredentialProvenance?.personaHandle ?? hopActor(e)]
  return (
    !h.isCredentialless(e) &&
    e.cleanSession !== false &&
    names.every(
      n =>
        n !== null &&
        !n.startsWith('cap:') &&
        h.canonKey(n) === h.canonKey(names[0]) &&
        !h.isForbiddenShortcut(n) &&
        !h.isElevatedActor(n, h.roleOf(e), e.actorRoleLabel),
    )
  )
}

const sentPlanesOf = (e: Entry): readonly string[] => [
  entryRawPath(e),
  JSON.stringify(requestOf(e).body),
  ...Object.values(e.step.requestHeaders ?? {}),
]
const answeredHeadersOf = (e: Entry): readonly string[] =>
  Object.values(e.step.responseHeaders ?? {})
const carriedBy = (planes: readonly string[], v: string): boolean =>
  planes.some(plane => plane.toLowerCase().includes(v.toLowerCase()))

/** Whether an exchange not after the create sent or showed `v`, on any plane. */
const isShownBefore = <E extends Entry>(setup: E, v: string, s: SealedChain<E>): boolean =>
  s.rows.some(
    ({ e }) =>
      e !== setup &&
      !s.before(setup, e) &&
      (carriedBy([...sentPlanesOf(e), ...answeredHeadersOf(e)], v) || showsAny(e, [v])),
  )

/** Whether a response header carried `v` before the create: a published literal, which the sighting ledger does not read. */
const isHeaderLiteral = <E extends Entry>(setup: E, v: string, s: SealedChain<E>): boolean =>
  // A bare number (a length, a date, a quota) names nothing in a header.
  Number.isNaN(Number(v)) &&
  s.rows.some(({ e }) => e !== setup && !s.before(setup, e) && carriedBy(answeredHeadersOf(e), v))

/**
 * Whether the create is the first exchange to show the object id `v`, though its body mints none: only a response header
 * carries it, or the owner chose it (`isBound`: under a capability the create emitted) and the create answered it back.
 */
function isFirstShownBy<E extends Entry>(
  setup: E,
  v: string,
  isBound: boolean,
  sealed: SealedChain<E>,
): boolean {
  if (isShownBefore(setup, v, sealed)) return false
  return carriedBy(sentPlanesOf(setup), v)
    ? isBound && answersAsObjectId(setup, v)
    : carriedBy(answeredHeadersOf(setup), v)
}

/**
 * The owner's object the chain's terminal addresses, by provenance alone (`null`: the chain plants none): a verified
 * value edge leads from the owner's one create into the terminal, the create minted an id no earlier exchange showed,
 * and the terminal names that id as its exact leaf target. A create that sends a share field or the prober's handle, or whose
 * answer the prober's headers carry, may be a grant, and plants none. So does a terminal that presents a minted value the
 * create answered as anything but an object id: it may be an unlisted-link token.
 */
function findOwnerPlantedObject<E extends Entry>(
  chain: OwnerPlantedChain<E>,
  sealed: SealedChain<E>,
): OwnerPlantedObject<E> | null {
  const { receipt, entriesById, verifiedEdges, termEx: term, helpers: h } = chain
  const termHop = receipt.hops.find(x => x.hopId === receipt.terminalImpact.terminalHopId)
  if (!term || !termHop?.exchangeIds.includes(term.exchangeId) || term.step.arm !== 'probe')
    return null
  const attacker = hopActor(term)
  if (attacker === null || !isPlainMember(h, term) || !h.isAllowedAttacker(attacker)) return null
  const probed = askedBy(term) ?? askedVerbatim(term)
  if (probed === null || !isProtocolSucceedingEntry(term)) return null
  const ledger = sealed.rows.map(r => r.at)
  const { principal: prober, ref: probeRef } = ledger[sealed.rows.findIndex(r => r.e === term)]!
  if (prober === null) return null
  const earlier = ledger.slice(
    0,
    ledger.findIndex(x => x.ref === probeRef),
  )
  for (const edge of verifiedEdges) {
    const setupHop = receipt.hops.find(x => x.hopId === edge.fromHopId)
    if (!edge.verified || edge.kind !== 'value_binding' || edge.toHopId !== termHop.hopId) continue
    const { digestPair, handlePair, capabilityHandle } = (edge.evidence ?? {}) as EdgePair
    const pair = digestPair ?? handlePair
    const setup = entriesById.get(pair?.from ?? '')
    const alone = setupHop?.exchangeIds.filter(
      id => entriesById.get(id)?.step.arm !== 'control' && id !== setup?.exchangeId,
    )
    if (!setup || pair?.to !== term.exchangeId || !setupHop || setupHop === termHop) continue
    if (!setupHop.exchangeIds.includes(setup.exchangeId) || alone?.length !== 0) continue
    if (setup.step.arm !== 'setup' || !isPlainMember(h, setup) || !sealed.before(setup, term))
      continue
    if (h.sameAccount(setup, term) || h.canonKey(hopActor(setup)) === prober) continue
    if (isEntryReadOperation(setup) || !isProtocolSucceedingEntry(setup)) continue
    const target = entryRawPath(setup)
    if (target.includes('?')) continue
    const boundCap = capabilityHandle ?? null
    const handsCap = boundCap !== null && !setup.emittedCapabilities?.includes(boundCap)
    if (handsCap || (boundCap !== null && h.isLoginCap(boundCap))) continue
    // The prober's headers never carry what the create answered: no credential or token was handed over.
    const answered = responseLeaves(setup)
    const sentHeaders = Object.values(term.step.requestHeaders ?? {})
    if (
      !answered ||
      [...answered].some(v => v !== '' && sentHeaders.some(x => carriesCanaryBytes(x, v)))
    )
      continue
    const openingFlags = openingFlagsOf(setup)
    if (!isWhollyRead(setup) || openingFlags === null) continue
    const body = requestDocumentOf(setup)
    const { body: raw } = requestOf(setup)
    const shares = hasShareOrGrantInput({
      pathAndQuery: target,
      requestJson: body?.json,
      requestBody: body?.json === undefined && typeof raw === 'string' ? raw : null,
      extraBlockedTokens: [attacker, prober],
    })
    if (shares) continue
    const at = refIn(sealed.view, setup.exchangeId)
    const isOwnId = (v: string): boolean =>
      answersAsObjectId(setup, v, leaf => isOwnLink(leaf, v, setup, term))
    // The ledger reads neither a batch of frames nor a text no codec decodes. An id they never sent is then the create's
    // own answer, unless some text there keeps an escape: that may spell the id for a server that decodes it once more.
    const leaves = askedBy(setup) === null ? askedVerbatim(setup)?.args : undefined
    const texts = leaves?.length === 0 ? [String(raw)] : (leaves ?? null)
    const isEscaped = texts?.some(x => x.includes('\\') || x.includes('%')) === true
    const unframed = earlier.map(x =>
      x.ref === at ? { ...x, request: { ...x.request, body: null } } : x,
    )
    const isMinted = (v: string): boolean => {
      const isUnsent = texts !== null && !isEscaped && !carriedBy(texts, v)
      const ledgerRead = isUnsent ? unframed : earlier
      const mint = firstCreateMint(sealed.view, v, ledgerRead, prober, 'credited')
      if (mint.kind === 'server_minted') return mint.at === at && !isHeaderLiteral(setup, v, sealed)
      // Shown twice at first sight: still one mint when the other leaves are the object's own link.
      const isTwice = mint.kind === 'value_collision' && mint.reason === 'multi_slot'
      return isTwice && isOwnId(v) && !isShownBefore(setup, v, sealed)
    }
    const born = [...new Set([...probed.address, ...probed.args])].filter(isMinted)
    if (!born.every(isOwnId)) continue
    const minted = targetsOf(probed, born)
    const isWeak = (v: string): boolean =>
      chain.isObjectId(v) && isFirstShownBy(setup, v, boundCap !== null, sealed)
    const atoms = minted.length > 0 ? minted : targetsOf(probed, probed.address.filter(isWeak))
    if (atoms.length === 0) continue
    const needsOwnRefusal = probed.isVerbatim || minted.length === 0
    const setupHopId = setupHop.hopId
    return { setupHopId, setupEx: setup, boundCap, atoms, needsOwnRefusal, openingFlags }
  }
  return null
}
type EdgePair = {
  readonly digestPair?: { readonly from?: string; readonly to?: string }
  readonly handlePair?: { readonly from?: string; readonly to?: string }
  readonly capabilityHandle?: string
}

/** One member of a record: its name, its text, or `null` for content, and whether the share reading knows it as a flag that closes. */
interface RecordLevel {
  readonly key: string
  readonly value: string | null
  readonly closes: boolean
  readonly isNumber: boolean
}
type RecordLevels = ReadonlyMap<string, RecordLevel>

/**
 * Each scalar of `record` that may set a state, an audience or a level, by where it sits (`null`: it does not walk whole).
 * An id of another object (`workspace_id`, `owner.id`) sets the audience too. In an answer (`own`: the record's own ids) a
 * clock says only whether it is set (`published_at`), the record's own id says nothing, and an object or a list says
 * whether it holds anything (`team: null`) and how many entries that are no content.
 */
function levelsOf(record: unknown, own: readonly string[] | null): RecordLevels | null {
  if (record === null || walkJson(record, () => {}) !== 'complete') return null
  const levels = new Map<string, RecordLevel>()
  const visit = (v: unknown, path: readonly string[], key: string): void => {
    if (v === undefined || (v === null && own === null)) return
    if (v !== null && typeof v === 'object') {
      const members = Object.entries(v)
      const isEntry = (x: unknown): boolean => typeof x !== 'string' || contentOf([x]).size === 0
      const size = Array.isArray(v) ? String(v.filter(isEntry).length) : 'set'
      const value = members.length === 0 ? 'null' : size
      if (own !== null)
        levels.set(JSON.stringify(path), { key, value, closes: false, isNumber: false })
      return members.forEach(([k, x]) => visit(x, [...path, k], Array.isArray(v) ? key : k))
    }
    const name = snakeKey(key)
    if (own !== null && (own.includes(String(v)) || (path.length === 1 && name === 'id'))) return
    const isSet = v === true || v === 'true' || v === 'on'
    const isFlag = isSet || v === false || v === 'false'
    const closes = isFlag && hasShareOrGrantInput({ requestJson: { [key]: !isSet } })
    const isClock =
      own !== null &&
      !isFlag &&
      // A word is no clock: `version` may say `draft`.
      [...String(v)].some(ch => ch >= '0' && ch <= '9') &&
      (isVolatileStateKey(key) || isTimeDescriptorKey(name))
    const isReference = name.endsWith('_id') || (name === 'id' && path.length > 1)
    const isContent = typeof v === 'string' && !isReference && contentOf([v]).size > 0
    const value = isClock ? 'set' : isContent ? null : String(v)
    levels.set(JSON.stringify(path), { key, value, closes, isNumber: typeof v === 'number' })
  }
  visit(record, [], '')
  return levels
}

/** The levels `e`'s request sent (`null`: it does not decode whole, as a form that sends one name twice). */
const sentLevelsOf = (e: Entry): RecordLevels | null =>
  levelsOf(entryRequestBody(e).kind === 'none' ? {} : sentMembers(e), null)

/** Whether a member both hold differs. A member that holds content in either is free text and sets no state. */
const differsIn = (a: RecordLevels, b: RecordLevels, isCounted: (x: RecordLevel) => boolean) =>
  [...a].some(([at, x]) => {
    const y = b.get(at)
    return y && x.value !== null && y.value !== null && x.value !== y.value && isCounted(x)
  })

/**
 * Whether `a` and `b` went to one origin under the same headers that may select a container (`X-Workspace`). Transport, a
 * browser's own headers, credentials and an idempotency key select none; an unrecorded plane binds to nothing.
 */
function selectsAlike(a: Entry, b: Entry): boolean {
  const planeOf = (e: Entry): ReturnType<typeof headerPlaneOf> => {
    const plane = headerPlaneOf(e)
    if (plane === null) return null
    const selects = ([k]: readonly [string, unknown]): boolean => {
      const name = k.trim().toLowerCase()
      const isAmbient = isTransportHeaderKey(name) || isBrowserAmbientHeader(name)
      return name === 'host' || (!isAmbient && !namesIdempotency(name))
    }
    const requestHeaders = Object.fromEntries(Object.entries(plane.requestHeaders).filter(selects))
    return { ...plane, requestHeaders }
  }
  const planes = { dimension: 'requestPlane', claim: planeOf(a), citation: planeOf(b) } as const
  return onSameOrigin(a, b) && bindEvidence([planes]).bound
}

/**
 * Whether the chain shows the refused sibling `id` in another state than the planted object: a draft's refusal says nothing
 * about a published page.
 *  - A write that names or answers `id`, unless it follows the refusal `c`, is the owner's own create on the endpoint of
 *    `setup`, and sends the levels `setup` sent and no other; it may only lack one that closes.
 *  - An answer that shows the sibling, at any time, is the owner's, and shows no other level than `setup` sent or answered,
 *    or than any other answer served of the planted object where `setup` answered none (once the terminal wrote it, beside
 *    what that sent). The refusal's own body shows none either. A number neither create sent may be a mere count, so it
 *    tells two objects apart only where no create of the sibling is recorded.
 *  - Each of them went where `setup` went: one origin, and the same selecting headers ({@link selectsAlike}).
 */
function isCreatedUnlike<E extends Entry>(
  id: string,
  c: E,
  { setupEx: setup, atoms }: OwnerPlantedObject<E>,
  term: E,
  s: SealedChain<E>,
  h: ChainPersonas<E>,
): boolean {
  const planted = sentLevelsOf(setup)
  if (planted === null) return true
  const shownBy = (e: E, ids: readonly string[]): readonly RecordLevels[] =>
    recordsNaming(e, ids).flatMap(r => levelsOf(r, ids) ?? [])
  const answered = shownBy(setup, atoms)
  const rows = s.rows.map(r => r.e)
  const written: RecordLevels | null = isEntryReadOperation(term) ? new Map() : sentLevelsOf(term)
  const rewritten = written && new Set([...written.values()].map(x => x.key))
  const unanswered = rows
    .filter(e => e !== setup && isProtocolSucceedingEntry(e))
    .flatMap(e =>
      shownBy(e, atoms).map(r => {
        const isOwnState = ({ key }: RecordLevel): boolean =>
          s.before(e, term) || rewritten?.has(key) === false
        return new Map(
          [...r].filter(([at, x]) => isOwnState(x) && !answered.some(was => was.has(at))),
        )
      }),
    )
  const operation = decodeEntryRequest(setup)
  const isAlikeCreate = (e: E): boolean => {
    const sent = sentLevelsOf(e)
    return (
      sent !== null &&
      h.sameAccount(e, setup) &&
      selectsAlike(e, setup) &&
      entryRawPath(e) === entryRawPath(setup) &&
      protocolOperationsAgree(decodeEntryRequest(e), operation, e, setup) &&
      answersAsObjectId(e, id) &&
      !differsIn(planted, sent, () => true) &&
      [...planted].every(([at, x]) => sent.has(at) || x.value === null || x.closes) &&
      [...sent].every(([at, x]) => planted.has(at) || x.value === null)
    )
  }
  const others = rows.filter(e => e !== setup && e !== c && e !== term)
  const writes = others.filter(
    e =>
      isMutationPossiblyLanded(e) &&
      !s.before(c, e) &&
      (namesAny(e, [id]) || recordsNaming(e, [id]).length > 0),
  )
  const isCounted = (x: RecordLevel): boolean => writes.length === 0 || !x.isNumber
  const isApart = (now: RecordLevels): boolean =>
    differsIn(planted, now, () => true) ||
    [...answered, ...unanswered].some(was => differsIn(was, now, isCounted))
  const isShownUnlike = (e: E): boolean => {
    const shown = isProtocolSucceedingEntry(e) ? shownBy(e, [id]) : []
    const isOwners = h.sameAccount(e, setup) && selectsAlike(e, setup)
    return shown.length > 0 && (!isOwners || shown.some(isApart))
  }
  return (
    !writes.every(isAlikeCreate) || others.some(isShownUnlike) || shownBy(c, [id]).some(isApart)
  )
}

/** Whether a credential-free exchange was served the terminal's operation or a secret (`null`: `echoesOwnLink`). */
function isPublicSighting(e: Entry, term: Entry, secrets: readonly string[] | null): boolean {
  const [asked, probed] = [decodeEntryRequest(e), decodeEntryRequest(term)]
  if (!isHttp2xx(e.step.status)) return false
  const whole = responseLeaves(e) !== null
  const served = isProtocolSucceedingEntry(e, asked)
  if (served && secrets && (!whole || namesAny(e, secrets) || showsAny(e, secrets))) return true
  if (asked.transport !== probed.transport) return false
  if (probed.transport === 'rest') {
    const depth = (x: Entry): number => entryRawPath(x).split('?')[0]!.split('/').length
    return served && requestOf(e).method === requestOf(term).method && depth(e) === depth(term)
  }
  return protocolOperationsOverlapForPublicVeto(
    toEntryReqInput(e),
    toEntryResInput(e),
    toEntryReqInput(term),
    toEntryResInput(term),
  )
}

/**
 * The effect a composite receipt's terminal proves on an owner-planted object. `refused` names evidence against the
 * claim and is final for the receipt: no other arm may qualify the chain. `not_claimed` is a chain this core does not
 * read as planting an object, or whose effect it lacks the evidence to judge.
 */
export type CompositeAuthzTerminal<E extends Entry> =
  | {
      readonly kind: 'not_claimed' | 'refused'
      /** The object the chain plants, though its effect is unproven (`null`: it plants none). */
      readonly planted: OwnerPlantedObject<E> | null
      readonly reason: string
    }
  | (OwnerPlantedObject<E> & {
      readonly kind: 'qualified'
      readonly deniedControl: E
      /** The owner's read that shows a write (`undefined`: the terminal is a read). */
      readonly postMutationReadback: E | undefined
    })

interface PlantedClaim<E extends Entry> {
  /** Every exchange of the chain, the claim's own arms too: a deletion is judged by the owner's reads around it. */
  readonly entries: readonly E[]
  readonly setup: E
  readonly term: E
  /** The claim's denied control. The prober's own, on this very object: a write served before both arms granted nothing. */
  readonly control: E | undefined
  /** Whether a value names one object, never a static route or a named setting. */
  readonly isObjectId: (value: string) => boolean
  /** The object's ids. */
  readonly atoms: readonly string[]
  readonly secrets: readonly string[]
  readonly before: (a: E, b: E) => boolean
  readonly isCredentialless: (e: E) => boolean
}

/**
 * Whether what a read shows after a `DELETE` (not-found, or a changed record) may be the work of a read instead: the
 * owner's own reads do not show that the object survives being read, or a read they do not vouch for came between. That is
 * one of the object under another request (a reveal, a download) with no alike owner read after it, or one the object was
 * still served to after the `DELETE`. The prober's not-found proves no removal, so it asks for nothing here.
 */
function mayBeUsedUp<E extends Entry>({ entries, setup, term, before }: PlantedClaim<E>): boolean {
  if (requestOf(term).method !== 'DELETE') return false
  const reads = entries.filter(e => isEntryReadOperation(e))
  const isTarget = (e: E): boolean => entryRawPath(e) === entryRawPath(term)
  const isNotFound = (e: E): boolean => outcomeIsNotFound(foldStatus(e.step.status))
  const later = reads.filter(e => !before(e, term))
  const gone = later.filter(e => isNotFound(e) && hopActor(e) !== hopActor(term))
  const shown = later.filter(e => isTarget(e) && isProtocolSucceedingEntry(e))
  const effects = gone.length > 0 ? gone : shown
  if (effects.length === 0) return false
  const ownReads = reads.filter(
    e =>
      hopActor(e) === hopActor(setup) &&
      (e.origin ?? null) === (term.origin ?? null) &&
      isTarget(e) &&
      !before(e, setup) &&
      !before(term, e),
  )
  const address = askedBy(term)?.address ?? []
  const minted = address.filter(v => recordsNaming(setup, [v]).length > 0)
  const ids = minted.length > 0 ? minted : address
  const namesObject = (e: E): boolean => {
    const asked = askedBy(e)
    return asked === null || [...asked.address, ...asked.args].some(v => ids.includes(v))
  }
  const isUnvouched = (e: E): boolean =>
    !isTarget(e) &&
    !isNotFound(e) &&
    !isHttpAuthDenied(e.step.status) &&
    namesObject(e) &&
    !before(e, setup) &&
    !effects.every(x => before(x, e)) &&
    !ownReads.some(own => before(e, own))
  const isStillServed = gone.length > 0 && shown.some(e => !gone.every(x => before(x, e)))
  return (
    isStillServed ||
    reads.some(isUnvouched) ||
    !survivesReading(ownReads, ids, { setup, to: term, before })
  )
}

/** Why no arm may qualify an owner-planted claim. */
type PlantedClaimRefusal =
  | 'owner_planted_chain_unlisted_hop'
  | 'owner_planted_object_public'
  | 'owner_planted_delete_needs_two_alike_owner_reads'

/**
 * The evidence against an owner-planted claim, for every arm that may qualify one: a write served between the create and
 * the terminal may be the grant, and a credential-free answer that shows a secret makes the object public. Once the prober
 * was refused this very object, any write between its two answers may be what changed them. A refusal that follows the
 * success clears no earlier write (it may be the grant) and no later one (it may be the revocation). Nor is a `DELETE`
 * credited with an object its owner's own reads may have used up.
 */
export function evidenceAgainstPlantedClaim<E extends Entry>(
  claim: PlantedClaim<E>,
): PlantedClaimRefusal | null {
  const { setup, term, control, atoms, secrets, before, isCredentialless } = claim
  const others = claim.entries.filter(e => e !== setup && e !== term && e !== control)
  const isOwnRefusal =
    control !== undefined &&
    !isCredentialless(control) &&
    controlScope(control, term, [], () => false)?.kind === 'same'
  const isRefusedFirst = isOwnRefusal && before(control, term)
  const last = control !== undefined && before(term, control) ? control : term
  const isSuspect = (e: E): boolean =>
    isOwnRefusal || !namesOnlySiblings(e, setup, term, claim.isObjectId)
  const mayGrant = (e: E): boolean =>
    isMutationPossiblyLanded(e) &&
    isSuspect(e) &&
    !before(e, setup) &&
    !before(last, e) &&
    !(isRefusedFirst && before(e, control))
  if (others.some(mayGrant)) return 'owner_planted_chain_unlisted_hop'
  const isShown = (e: E): boolean =>
    isHttp2xx(e.step.status) && showsAny(e, secrets) && !echoesOwnLink(e, atoms, setup)
  if (others.some(e => isCredentialless(e) && isShown(e))) return 'owner_planted_object_public'
  return mayBeUsedUp(claim) ? 'owner_planted_delete_needs_two_alike_owner_reads' : null
}

interface CitedWrite<E extends Entry> {
  readonly term: E
  /** The reader's same read before the terminal (else the readback: the create already showed the object there). */
  readonly before: E
  readonly readback: E
  readonly control: E
  readonly helpers: ChainPersonas<E>
}

/**
 * Whether the write `readback` shows holds over the whole ledger ({@link writeHeld}): no later read of the same reader, nor
 * of the owner where the prober's own read showed it, shows it rolled back with no write between that explains it. An app
 * may serve a write once and then roll it back. A later answer that shows none of it (a `304`, a not-found after a clean-up,
 * another GraphQL query) is unobserved state, never a rollback.
 */
function holdsOverLedger<E extends Entry>(
  sealed: SealedChain<E>,
  { setupEx: setup, atoms }: OwnerPlantedObject<E>,
  isRolledBack: (read: E) => boolean,
  { term, before, readback, control, helpers: h }: CitedWrite<E>,
): boolean {
  const factOf = (e: E) =>
    recordedFact({ ...e.step, ...(e.origin == null ? {} : { origin: e.origin }) })
  const [probe, was, now] = [factOf(term), factOf(before), factOf(readback)]
  if (!probe || !was || !now) return false
  const round = { probe, before: was, readback: now, targetId: atoms[0]!, leakedRowId: null }
  const arms = sealed.rows.map(({ e, at }) => ({
    e,
    ref: at.ref,
    exchange: {
      origin: e.origin ?? null,
      method: requestOf(e).method,
      pathAndQuery: entryRawPath(e),
    },
  }))
  const armOf = (e: E) => arms.find(a => a.e === e)!
  const isEnd = (e: E): boolean => {
    const fact = factOf(e)
    return fact !== null && writesCreditedTarget(fact, round)
  }
  const isRewrittenSince = (read: E): boolean =>
    sealed.rows.some(({ e }) => sealed.before(readback, e) && sealed.before(e, read) && isEnd(e))
  const isOwnerRollback = (e: E): boolean =>
    sealed.before(readback, e) &&
    h.sameAccount(e, setup) &&
    isEntryReadOperation(e) &&
    entryRawPath(e) === entryRawPath(readback) &&
    isRolledBack(e) &&
    !isRewrittenSince(e)
  if (!h.sameAccount(readback, setup) && sealed.rows.some(({ e }) => isOwnerRollback(e)))
    return false
  return writeHeld({
    view: sealed.view,
    window: arms,
    probe: armOf(term),
    before: armOf(before),
    readback: armOf(readback),
    controls: [armOf(control).ref],
    neverOwnerRead: x =>
      !isEntryReadOperation(x.e) ||
      h.isCredentialless(x.e) ||
      (hopActor(x.e) !== null && !h.sameAccount(x.e, readback)) ||
      !isRolledBack(x.e),
    stillShown: x => !isRolledBack(x.e),
    writesTarget: x => isEnd(x.e),
  })
}

/**
 * Whether the chain proves the prober's effect on an object its owner planted (module doc). The chain is closed: beside
 * the create, the terminal, the refused control and the owner's readback with its baseline, no credentialed exchange was
 * served, so no share, invite or earlier read explains the effect, and the object is never shown without a credential.
 *  - a read serves content the owner wrote in the create, as a whole leaf the prober never sent;
 *  - a write shows in the owner's later read of the object: the member that held what the owner wrote holds what the
 *    terminal sent, or the record moved since the same read before the terminal, to a state its create did not answer.
 *    An answer that does not show the object is unobserved state, never a change. The write holds over the whole ledger:
 *    a later read that shows it rolled back, with no write in between that explains it, refuses the claim;
 *  - a `DELETE` shows in the owner's own read of the very target it named: served with the object before the terminal, and
 *    the same wire request answered not-found after it. One served read may itself use the object up (a credential shown
 *    once), so the owner reads it at least twice before the terminal, one after the other, and every answer holds one state
 *    (`survivesReading`). Without that the claim is refused for every arm (`evidenceAgainstPlantedClaim`).
 *    No sign of a lost session may explain the not-found: no refusal of the owner, and no earlier not-found to a
 *    credential-free caller of the same target.
 */
export function evaluateCompositeAuthzTerminal<E extends Entry>(
  chain: OwnerPlantedChain<E>,
): CompositeAuthzTerminal<E> {
  const { termEx: term, helpers: h, receipt, entriesById, contract } = chain
  const none = { kind: 'not_claimed', planted: null, reason: 'owner_planted_none' } as const
  const claimed =
    (contract === 'access_control' && !chain.isPrivEscCls) || contract === 'v8_dual_tenant'
  if (!claimed || (chain.explicitOracleFamily ?? 'dual_tenant_abac') !== 'dual_tenant_abac')
    return none
  const sealed = sealChain(chain)
  if (sealed === null) return none
  const planted = findOwnerPlantedObject(chain, sealed)
  if (planted === null || !term) return none
  const { setupEx: setup, atoms } = planted
  const { before } = sealed
  const unproven = (reason: string) => ({ kind: 'not_claimed', planted, reason }) as const
  const refused = (reason: string) => ({ kind: 'refused', planted, reason }) as const
  const rows = sealed.rows.map(r => r.e)
  const cited = (ids: readonly string[]): readonly E[] => ids.flatMap(i => entriesById.get(i) ?? [])
  const termHop = receipt.hops.find(x => x.hopId === receipt.terminalImpact.terminalHopId)!
  const { preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post } =
    receipt.terminalImpact
  const controlChain = { entries: rows, setup, term, before, helpers: h }
  // Only a refusal of the prober's own account denies them: a feed every signed-in member reads refuses an anonymous caller.
  const isControl = (c: E): boolean => {
    if (c.step.arm !== 'control' || c.cleanSession === false || !before(setup, c)) return false
    if (h.isCredentialless(c) || !h.sameAccount(c, term)) return false
    const scope = controlScope(c, term, atoms, chain.isObjectId)
    if (scope === null) return false
    const sightings = scope.kind === 'sibling' ? sightingsOf(scope.id, c, controlChain) : []
    const isRefused =
      deniesObject(c, term, h, atoms) ||
      (hidesObject(c, term) && (scope.kind === 'same' || sightings.length > 0))
    if (!isRefused) return false
    // What the create sent may be the grant, unless the prober was refused this very object or a sibling created alike.
    const isBound =
      scope.kind === 'same' ||
      (!planted.needsOwnRefusal &&
        (planted.openingFlags.length === 0 || sightings.some(e => !isEntryReadOperation(e))) &&
        !isCreatedUnlike(scope.id, c, planted, term, sealed, h))
    // A lost session refuses every object. A Server Action's denial already proved the session live.
    const isAction = decodeEntryRequest(term).transport === 'next-action'
    const isLive = isAction || effectiveProtocolControlStatus(c) !== 401
    return isBound && isLive
  }
  const controls = cited([...(pre ?? []), ...termHop.exchangeIds]).filter(isControl)
  // A refusal after a read binds too: the evidence below then runs up to it, so no write lies between the two answers.
  const control =
    controls.find(c => before(c, term)) ??
    controls.find(c => isEntryReadOperation(term) && before(term, c))
  const isOwnRefusal =
    control !== undefined && controlScope(control, term, atoms, chain.isObjectId)?.kind === 'same'

  const authored = plantedContentOf(setup)
  const secrets = [...atoms, ...authored]
  const namesObject = (e: E): boolean => {
    const asked = askedBy(e)
    return asked !== null && targetsOf(asked, atoms).length > 0
  }
  const isDelete =
    decodeEntryRequest(term).transport === 'rest' && requestOf(term).method === 'DELETE'
  // Only a `DELETE` is judged by reads that serve the object as a page or a file: it needs no member of a record.
  const isOwnerRead = (e: E): boolean =>
    isPlainMember(h, e) &&
    h.sameAccount(e, setup) &&
    isEntryReadOperation(e) &&
    isProtocolSucceedingEntry(e) &&
    (responseLeaves(e) !== null || (isDelete && plainTextOf(e) !== null)) &&
    namesObject(e)
  const showsObject = (e: E): boolean => recordsNaming(e, atoms).length > 0
  // The prober's own read shows a write too, once they were refused it: the object's record beside what its owner wrote.
  const isProberRead = (e: E): boolean =>
    isOwnRefusal &&
    h.sameAccount(e, term) &&
    isEntryReadOperation(e) &&
    isProtocolSucceedingEntry(e) &&
    namesObject(e) &&
    recordsNaming(e, atoms).some(r =>
      Object.values(r).some(v => typeof v === 'string' && authored.has(v.trim().toLowerCase())),
    )
  const readbacks = isEntryReadOperation(term)
    ? []
    : cited(post ?? []).filter(rb => before(term, rb))
  const ownerReadbacks = readbacks.filter(isOwnerRead)
  const shown = ownerReadbacks.find(showsObject)
  // An owner read that still shows the object, or leaves it unobserved, outranks any that answers not-found.
  const gone =
    isDelete && ownerReadbacks.length === 0
      ? cited(post ?? []).find(
          rb =>
            isPlainMember(h, rb) &&
            h.sameAccount(rb, setup) &&
            isEntryReadOperation(rb) &&
            entryRawPath(rb) === entryRawPath(term) &&
            answersGone(rb) &&
            before(term, rb),
        )
      : undefined
  const probed = isDelete || ownerReadbacks.length > 0 ? undefined : readbacks.find(isProberRead)
  const readback = shown ?? gone ?? probed
  const baselines = rows.filter(e => {
    const isBetween = readback !== undefined && before(setup, e) && before(e, term)
    return isBetween && isOwnerRead(e) && sameWireRequest(e, readback)
  })
  const [baseline] = baselines
  const isReread = isDelete && survivesReading(baselines, atoms, { setup, to: term, before })
  const listed = [setup, term, control, readback, ...(isReread ? baselines : [baseline])]
  const strays = rows.filter(e => !listed.includes(e))
  // Evidence against the claim comes first, so no missing arm below hands such a chain to another prover.
  const against = evidenceAgainstPlantedClaim({
    entries: rows,
    setup,
    term,
    control,
    isObjectId: chain.isObjectId,
    atoms,
    secrets,
    before,
    isCredentialless: h.isCredentialless,
  })
  if (against !== null) return refused(against)
  const anonymous = strays.filter(e => h.isCredentialless(e))
  // The owner's own reads leave the object unobserved: none after the write shows it, or the one before it does not decode.
  const isUnreadBaseline = (e: E): boolean =>
    shown !== undefined &&
    h.sameAccount(e, setup) &&
    isHttp2xx(e.step.status) &&
    responseLeaves(e) === null &&
    before(setup, e) &&
    before(e, term) &&
    sameWireRequest(e, shown)
  const isUnshown = shown === undefined && ownerReadbacks.length > 0
  if (isUnshown || strays.some(isUnreadBaseline)) return refused('owner_planted_object_unobserved')
  if (control === undefined) return unproven('owner_planted_missing_denied_control')
  // A write the evidence above does not cover: before the create, before the prober's own refusal, or after the terminal.
  const mayExplainAsWrite = (e: E): boolean => {
    if (before(readback ?? term, e)) return false
    if (!before(e, control)) return !namesOnlySiblings(e, setup, term, chain.isObjectId)
    if (baseline !== undefined && !before(e, baseline)) return true
    return isOwnRefusal ? !before(e, setup) && namesAny(e, atoms) : mayGrantBeforeCreate(e, term, h)
  }
  // A read explains the effect when it showed the object to anyone but its owner, or left it unread.
  const mayExplainAsRead = (e: E): boolean => {
    if (!isDelete && before(term, e)) return false
    // The owner's own not-found after the terminal is the effect itself, once more.
    const isGoneAgain = (): boolean => before(term, e) && answersGone(e)
    if (h.sameAccount(e, setup))
      return namesAny(e, atoms) && !isProtocolSucceedingEntry(e) && !isGoneAgain()
    return namesAny(e, atoms) || readResponseJson(e).kind === 'unread' || showsAny(e, secrets)
  }
  const isEcho = (e: E): boolean => echoesOwnLink(e, atoms, setup)
  const isStray = (e: E): boolean => {
    if (isMutationPossiblyLanded(e))
      return h.isCredentialless(e)
        ? !(isEcho(e) && before(readback ?? term, e))
        : mayExplainAsWrite(e)
    return !h.isCredentialless(e) && !isHttpAuthDenied(e.step.status) && mayExplainAsRead(e)
  }
  if (strays.some(isStray)) return unproven('owner_planted_unexplained_hop')
  if (anonymous.some(e => isPublicSighting(e, term, isEcho(e) ? null : secrets)))
    return unproven('owner_planted_public_route')

  const qualified: CompositeAuthzTerminal<E> = {
    kind: 'qualified',
    ...planted,
    ...{ deniedControl: control, postMutationReadback: readback },
  }
  const { target } = requestOf(term)
  // The prober's own requests, this one and every other: a value one of them sent may only be echoed.
  const sentPlanes = rows
    .filter(e => h.sameAccount(e, term))
    .flatMap(e => {
      const { target: path, body } = requestOf(e)
      const text = typeof body === 'string' ? body : JSON.stringify(body ?? '')
      return [path, text, ...Object.values(e.step.requestHeaders ?? {})]
    })
  const isSent = (v: string): boolean => sentPlanes.some(plane => carriesCanaryBytes(plane, v))
  if (isEntryReadOperation(term)) {
    const earlier = rows.filter(
      e => (h.sameAccount(e, term) && before(e, term)) || before(e, setup),
    )
    const isAllRead = rows.every(e => !h.sameAccount(e, term) || isWhollyRead(e))
    const isFresh = (v: string): boolean =>
      isAllRead && !earlier.some(e => isHttp2xx(e.step.status) && showsAny(e, [v])) && !isSent(v)
    // With no request body recorded, the prose only the create answered is what the owner planted.
    const answered = entryRequestBody(setup).kind === 'none' ? answeredProseOf(setup) : authored
    const leaksContent = [...(responseLeaves(term) ?? [])].some(
      v => answered.has(v.trim().toLowerCase()) && isFresh(v),
    )
    return leaksContent ? qualified : unproven('owner_planted_content_not_served')
  }
  if (gone !== undefined) {
    const isHiddenBefore = (e: E): boolean =>
      entryRawPath(e) === target && before(e, term) && answersGone(e)
    return isReread && !anonymous.some(isHiddenBefore) && outlivesReadback(gone, controlChain)
      ? qualified
      : unproven('owner_planted_delete_unproven')
  }
  if (readback === undefined) return unproven('owner_planted_missing_readback')
  const wrote = ((askedBy(term) ?? askedVerbatim(term))?.args ?? []).filter(
    v => contentOf([v]).size > 0,
  )
  const planned = sentMembers(setup)
  const sent = sentMembers(term)
  // A word is no content on its own, but it is the terminal's when it sits in the very member the terminal sent it as.
  const isWrittenAs = (k: string, v: unknown): boolean =>
    typeof v === 'string' &&
    v.trim() !== '' &&
    (wrote.includes(v) || (sent !== null && Object.hasOwn(sent, k) && sent[k] === v))
  const plantedProse = new Set([
    ...authored,
    ...(entryRequestBody(setup).kind === 'none' ? answeredProseOf(setup) : []),
  ])
  const isAuthored = (v: unknown): boolean =>
    typeof v === 'string' && plantedProse.has(v.trim().toLowerCase())
  const isOwners = (k: string, v: unknown): boolean =>
    isAuthored(v) || (typeof v === 'string' && sentAuthoredWord(planned, k, v))
  // The create may answer no record of its own; what it sent is then all it says of the object.
  const created = recordsNaming(setup, atoms)
  const rewrittenIn = (read: E): readonly string[] =>
    (created.length > 0 ? created : [{}]).flatMap(was =>
      recordsNaming(read, atoms).flatMap(now =>
        Object.entries({ ...planned, ...was }).flatMap(([k, v]) =>
          isOwners(k, v) && now[k] !== v && !isAuthored(now[k]) && isWrittenAs(k, now[k])
            ? [k]
            : [],
        ),
      ),
    )
  const showsAuthored = (e: E): ReadonlySet<string> =>
    new Set([...(responseLeaves(e) ?? [])].filter(isAuthored).map(v => v.trim().toLowerCase()))
  const movedIn = (read: E): readonly string[] => {
    if (baseline === undefined || !chain.movedSinceBaseline(read, term)) return []
    const was = recordsNaming(baseline, atoms)
    const earlier = [...created, ...was]
    // A baseline without what the owner wrote came before the record was ready: its later content is the create's own.
    const ready = showsAuthored(baseline)
    if (![...showsAuthored(read)].every(v => ready.has(v))) return []
    return recordsNaming(read, atoms)
      .filter(now => was.some(x => Object.keys(x).every(k => Object.hasOwn(now, k))))
      .flatMap(now => Object.keys(now).filter(k => earlier.every(x => !sameMember(x, now, k))))
  }
  const [rewritten, moved] = [rewrittenIn(readback), movedIn(readback)]
  // A member written back to what the owner planted is no effect, though a clock beside it moved on.
  const isStillShown = (read: E): boolean => {
    const [written, changed] = [rewrittenIn(read), movedIn(read)]
    return (
      rewritten.some(k => written.includes(k)) ||
      (moved.length > 0 && moved.every(k => changed.includes(k)))
    )
  }
  // Only a credited member that reads as it did before the write shows a rollback.
  const credited = [...rewritten, ...moved]
  const past = [planned ?? {}, ...created, ...(baseline ? recordsNaming(baseline, atoms) : [])]
  const isRolledBack = (read: E): boolean =>
    !isStillShown(read) &&
    recordsNaming(read, atoms).some(now =>
      credited.some(k => Object.hasOwn(now, k) && past.some(was => sameMember(was, now, k))),
    )
  const isHeld =
    credited.length > 0 &&
    holdsOverLedger(sealed, planted, isRolledBack, {
      term,
      before: baseline ?? readback,
      readback,
      control,
      helpers: h,
    })
  return isHeld ? qualified : refused('owner_planted_object_unchanged')
}
