/**
 * The one adapter between the AuthZ cores and their callers (pure, sync). It adds no rule and lifts no refusal:
 *  - a proof round (`settleAuthzEffect`, `settleWireRbac`): the core's verdict as one closed, unwitnessed outcome; the
 *    kernel facade (`kernel/index.ts`) witnesses its confirmation. An effect whose policy stays open is no refutation and no confirmation (Tier 2 argues it);
 *  - a composite receipt (`evaluateCompositeAuthzTerminal`): the prober's effect on an object its owner planted, as one
 *    closed terminal, proven by wire provenance alone.
 * A receipt carries no attested fork, so its chain is closed instead: beside the arms the proof names, no credentialed
 * exchange was served. Residual: a create that files the object under a container both personas already share, named by an
 * opaque id, is not told from content; nor is an object that vanishes on its own before the owner's last read (a lifetime
 * that ran out, a read limit no answer counts down). A chain with other reads and a `404` control are not claimed here.
 */
import {
  isBatchOperation,
  protocolOperationsOverlapForPublicVeto,
  type DecodedOperation,
} from '../../protocol/operation-ir.ts'
import { isDeepestSmallIntPathSlot } from '../causal/db-row-ownership.ts'
import { buildEvidenceFactGraph } from '../fact-graph/builder.ts'
import {
  detectShareOrGrantSignals,
  hasShareOrGrantInput,
  isHttp2xx,
  isHttpAuthDenied,
  isObjectIdKey,
} from '../fact-graph/predicates.ts'
import { readResponseJson, walkJson } from '../invariants/victim-setup-idor-response.ts'
import { carriesCanaryBytes } from '../support/canary-bytes.ts'
import type { ReceiptTranscriptEntry } from '../ir/proof-receipt-types.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { hostTenantHandle, sameAttestedTenant } from '../support/entity-handle.ts'
import { bindEvidence } from '../support/evidence-binding.ts'
import { firstCreateMint } from '../support/first-sight.ts'
import { clockArmOf, legacyClockBefore, strictlyBeforeByHostOrder } from '../support/host-order.ts'
import { entriesView, refIn } from '../support/hydrated-entry-primitives.ts'
import { readbackStateFingerprint } from '../support/json-leaves.ts'
import { classifySessionBoundary } from '../support/session-boundary.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsNotFound,
} from '../support/typed-outcome.ts'
import {
  extractRequestAddressSurface,
  type RequestAddressSurface,
} from '../support/object-address.ts'
import { foldRequestHeaders, type AddressRequest } from '../support/object-address-planes.ts'
import {
  decodeEntryCallArgs,
  decodeEntryRequest,
  decodeEntryResponse,
  effectiveProtocolControlStatus,
  entryRawPath,
  entryRequestBody,
  entryRequestJson,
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
import { freshLeaves } from '../support/value-provenance.ts'
import { assertNever } from '../wire-body-dispatch.ts'
import type { AuthzEffectInput } from './authz-effect-witness.ts'
import { verifyScopeProof, type ScopeProofResult } from './scope-proof-core.ts'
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

/** One host transcript entry, on the k0 types (a composite receipt's entry is assignable). */
type Entry = ReceiptTranscriptEntry &
  HydratableEntry & { readonly cleanSession?: boolean; readonly actorRoleLabel?: string | null }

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
}

const hopActor = ({ step, actorPersona = step.actor.handle ?? null }: Entry): string | null =>
  actorPersona
const requestOf = (e: Entry): AddressRequest => {
  const body = entryRequestBody(e)
  const text =
    body.kind === 'wire'
      ? body.text
      : body.kind === 'none'
        ? null
        : body.kind === 'pre_parsed'
          ? JSON.stringify(body.record)
          : ({ kind: 'pre_parsed_lossy' } as const)
  return {
    method: e.step.method.toUpperCase(),
    target: entryRawPath(e),
    headers: foldRequestHeaders(e.step.requestHeaders),
    attestedAuthHeaders: e.wireCredentialProvenance?.vaultHeaderNames ?? [],
    body: text,
  }
}
/** Every string leaf of a whole JSON response (`null`: absent, cut, repeated keys, or past the walk budget). */
function responseLeaves(e: Entry): ReadonlySet<string> | null {
  const reading = readResponseJson(e)
  const leaves = new Set<string>()
  const add = (v: unknown): void => void (typeof v === 'string' && leaves.add(v))
  return reading.kind === 'parsed' && walkJson(reading.value, add) === 'complete' ? leaves : null
}
/** Every object of `e`'s whole JSON response that names one of `ids` as its own member. */
function recordsNaming(e: Entry, ids: readonly string[]): readonly Record<string, unknown>[] {
  const reading = readResponseJson(e)
  const found: Record<string, unknown>[] = []
  if (reading.kind !== 'parsed') return found
  const skipObj = (o: Record<string, unknown>): boolean => {
    if (Object.values(o).some(v => ids.includes(String(v)))) found.push(o)
    return false
  }
  return walkJson(reading.value, () => {}, { skipObj }) === 'complete' ? found : []
}
/** Whether member `k` holds one persisted state in both records (volatile members always do). */
const sameMember = (a: Record<string, unknown>, b: Record<string, unknown>, k: string): boolean =>
  readbackStateFingerprint({ json: { [k]: a[k] } }) ===
  readbackStateFingerprint({ json: { [k]: b[k] } })
/**
 * Whether `e` answers `id` as an object's own id: every leaf that carries it is that id whole, under an id member. A bare
 * `key` names an access key as often as an object, so it is no id here.
 */
function answersAsObjectId(e: Entry, id: string): boolean {
  const reading = readResponseJson(e)
  const readings: boolean[] = []
  const isId = (key: string): boolean => isObjectIdKey(key) && key.toLowerCase() !== 'key'
  const add = (v: unknown, key: string): void => {
    if (String(v).includes(id)) readings.push(String(v) === id && isId(key))
  }
  const whole = reading.kind === 'parsed' && walkJson(reading.value, add) === 'complete'
  return whole && readings.length > 0 && readings.every(Boolean)
}
/** An ISO 8601 date or date-time. */
const isIsoInstant = (v: string): boolean => {
  const at = new Date(v)
  return (
    v.length >= 10 && !Number.isNaN(at.getTime()) && at.toISOString().startsWith(v.slice(0, 10))
  )
}
/**
 * Whether two successive answers are one, member by member: only an instant may move, and only forward. No key name excuses
 * a change: a read counter, a used flag or a shortened lifetime shows that reading uses the object up.
 */
function answersAlike(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (typeof a === 'string' && typeof b === 'string')
    return isIsoInstant(a) && isIsoInstant(b) && Date.parse(a) < Date.parse(b)
  if (a === null || b === null || typeof a !== 'object' || typeof b !== 'object') return false
  const members = new Map<string, unknown>(Object.entries(b))
  const was = Object.entries(a)
  return (
    Array.isArray(a) === Array.isArray(b) &&
    was.length === members.size &&
    was.every(([k, v]) => members.has(k) && answersAlike(v, members.get(k)))
  )
}
/** The members of `values` that can only be content or an id: prose, or a minted-id shape, never a flag or an enum. */
const contentOf = (values: readonly string[]): ReadonlySet<string> =>
  freshLeaves({
    authorship: { kind: 'unobserved', suffix: 'request_absent' },
    setupResponseLeaves: new Set(values),
    proberObserved: () => false,
  })

/** A request as its server reads it: where it names an object, and every argument value it sent. */
interface AskedOperation {
  readonly transport: DecodedOperation['transport']
  readonly surface: RequestAddressSurface
  /** Path segments and query values (`address`), body or call arguments (`args`), each as its exact text. */
  readonly address: readonly string[]
  readonly args: readonly string[]
}

/** `e`'s one reading (`null`: a batch, a repeated key, or a plane that does not decode whole). */
function askedBy(e: Entry): AskedOperation | null {
  const operation = decodeEntryRequest(e)
  const { transport } = operation
  const surface = extractRequestAddressSurface(requestOf(e))
  const body = entryRequestJson(e)
  if (body === null || surface.kind === 'undecidable' || isBatchOperation(operation)) return null
  const on = (...planes: readonly string[]): readonly string[] =>
    surface.slots.filter(s => planes.includes(s.carrier.plane)).map(s => s.exact)
  const address = on('path', 'query')
  if (transport === 'rest') return { transport, surface, address, args: on('body_json', 'form') }
  const call = decodeEntryCallArgs(e, operation)
  const args: string[] = []
  const walk = walkJson(call.args, v => void args.push(String(v)))
  const whole = call.decodeSucceeded && walk === 'complete'
  return whole ? { transport, surface, address, args } : null
}
/** The `ids` the request names as its exact leaf target; a REST body only references an object. */
function targetsOf(asked: AskedOperation, ids: readonly string[]): readonly string[] {
  const { transport, surface, address, args } = asked
  const isQuery = (v: string): boolean =>
    surface.kind === 'decoded' &&
    surface.slots.some(s => s.exact === v && s.carrier.plane === 'query')
  return ids.filter(v => {
    if (transport !== 'rest') return args.includes(v)
    const once = address.filter(x => x === v).length === 1
    return once && (isQuery(v) || isDeepestSmallIntPathSlot(surface, v))
  })
}

/** A chain sealed once: its exchanges in host order, and each as the sighting ledger reads it. */
function sealChain<E extends Entry>({ entriesById, helpers }: OwnerPlantedChain<E>) {
  const view = entriesView(entriesById.values())
  if (view === null) return null
  const rows = [...entriesById.values()].flatMap(e => {
    const ref = refIn(view, e.exchangeId)
    const principal = helpers.isCredentialless(e) ? null : helpers.canonKey(hopActor(e))
    return ref === null ? [] : [{ e, at: { ref, principal, request: requestOf(e) } }]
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

/**
 * The owner's object the chain's terminal addresses, by provenance alone (`null`: the chain plants none): a verified
 * value edge leads from the owner's one create into the terminal, the create minted an id no earlier exchange showed,
 * and the terminal names that id as its exact leaf target. A create that sends anything but content (a flag, an enum, a
 * share field, the prober's handle) or whose answer the prober's headers carry may be a grant, and plants none. So does a
 * terminal that presents a minted value the create answered as anything but an object id: it may be an unlisted-link token.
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
  const probed = askedBy(term)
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
    const authored = askedBy(setup)?.args ?? []
    if (authored.length === 0 || authored.some(v => contentOf([v]).size === 0)) continue
    const body = entryRequestJson(setup)
    const { body: raw } = requestOf(setup)
    const shares = hasShareOrGrantInput({
      pathAndQuery: target,
      requestJson: body?.json,
      requestBody: body?.json === undefined && typeof raw === 'string' ? raw : null,
      extraBlockedTokens: [attacker, prober],
    })
    if (body === null || shares) continue
    const at = refIn(sealed.view, setup.exchangeId)
    const born = [...new Set([...probed.address, ...probed.args])].filter(v => {
      const mint = firstCreateMint(sealed.view, v, earlier, prober, 'credited')
      return mint.kind === 'server_minted' && mint.at === at
    })
    const atoms = targetsOf(probed, born)
    if (atoms.length === 0 || !born.every(v => answersAsObjectId(setup, v))) continue
    return { setupHopId: setupHop.hopId, setupEx: setup, boundCap, atoms }
  }
  return null
}
type EdgePair = {
  readonly digestPair?: { readonly from?: string; readonly to?: string }
  readonly handlePair?: { readonly from?: string; readonly to?: string }
  readonly capabilityHandle?: string
}

/** One origin and one non-credential header plane (either side unrecorded: unbound). */
const onSamePlane = (a: Entry, b: Entry): boolean =>
  bindEvidence([
    { dimension: 'origin', claim: a.origin ?? null, citation: b.origin ?? null },
    { dimension: 'requestPlane', claim: headerPlaneOf(a), citation: headerPlaneOf(b) },
  ]).bound
const sameWireRequest = (a: Entry, b: Entry): boolean => {
  const [x, y] = [requestOf(a), requestOf(b)]
  const headers = ({ headers: p }: AddressRequest): string | null =>
    p.kind === 'folded' ? JSON.stringify([...p.entries].sort()) : null
  return (
    onSamePlane(a, b) &&
    x.method === y.method &&
    x.target === y.target &&
    JSON.stringify(x.body) === JSON.stringify(y.body) &&
    headers(x) !== null &&
    headers(x) === headers(y)
  )
}

/** How `c` is the terminal's own request: on the `same` object, on a `sibling` of it, or not at all (`null`). */
function controlScope(
  c: Entry,
  term: Entry,
  atoms: readonly string[],
  isObjectId: (value: string) => boolean,
): 'same' | 'sibling' | null {
  const [a, b] = [requestOf(c), requestOf(term)]
  const isBound = a.method === b.method && onSamePlane(c, term)
  if (!isBound) return null
  const wire = (r: AddressRequest): string => JSON.stringify([r.target, r.body])
  // One recorded text is one request even where no plane decodes it (a batch, `//rpc`); a lossy body is no such text.
  const isRecorded = entryRequestBody(c).kind !== 'unreadable'
  if (isRecorded && wire(a) === wire(b)) return 'same'
  const [own, asked] = [askedBy(c), askedBy(term)]
  if (!own || !asked) return null
  const [x, y] = [own, asked].map(o => [...o.address, ...o.args]) as [string[], string[]]
  if (x.length !== y.length) return null
  const swaps = x.flatMap((from, i) => (from === y[i] ? [] : [{ from, to: y[i]! }]))
  const [swap] = swaps
  if (!swap || swaps.some(w => w.from !== swap.from || w.to !== swap.to)) return null
  const { from, to } = swap
  const respelled = isObjectId(from) && wire(a).replaceAll(from, to) === wire(b)
  return atoms.includes(to) && respelled ? 'sibling' : null
}

/** `c` refused the terminal's operation as an authorization decision, never as a lost session or a missing object. */
function refusesObject<E extends Entry>(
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
    hasTypedProtocolErrorCode(c, asked, reply, term) &&
    protocolControlArgsMatch(c, term, asked, probed, ids, () => true).matched
  )
}

/** Whether a credential-free exchange was served the terminal's operation, the object's id or what its owner wrote. */
function isPublicSighting(e: Entry, term: Entry, secrets: readonly string[]): boolean {
  const [asked, probed] = [decodeEntryRequest(e), decodeEntryRequest(term)]
  if (!isHttp2xx(e.step.status)) return false
  const shown = [entryRawPath(e), JSON.stringify(requestOf(e).body), e.step.body ?? '']
  const whole = responseLeaves(e) !== null
  const served = isProtocolSucceedingEntry(e, asked)
  if (served && (!whole || shown.some(p => secrets.some(v => p.includes(v))))) return true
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

/** `rb` answers that its object is gone, and nothing in that answer says the reader's session was lost instead. */
function answersGone(rb: Entry): boolean {
  const outcome = foldTranscriptEntryOutcome(rb, decodeEntryRequest(rb))
  const { responseHeaders, body = null } = rb.step
  const session = { outcome, presentedCredential: true, responseHeaders, body }
  const isGone = outcomeIsNotFound(outcome) && outcome.source === 'wire'
  return isGone && classifySessionBoundary(session) !== 'boundary'
}

/**
 * The effect a composite receipt's terminal proves on an owner-planted object. `refused` names evidence against the
 * claim and is final for the receipt: no other arm may qualify the chain. `not_claimed` is a chain this core does not
 * read as planting an object, or whose effect it lacks the evidence to judge.
 */
export type CompositeAuthzTerminal<E extends Entry> =
  | { readonly kind: 'not_claimed' }
  | { readonly kind: 'refused'; readonly reason: string }
  | (OwnerPlantedObject<E> & {
      readonly kind: 'qualified'
      readonly deniedControl: E
      /** The owner's read that shows a write (`undefined`: the terminal is a read). */
      readonly postMutationReadback: E | undefined
    })

const refused = (reason: string) => ({ kind: 'refused', reason }) as const

/** Which served writes may be the grant when the prober was never refused this very object. */
type UnrefusedWrites =
  | { readonly kind: 'any' }
  | {
      readonly kind: 'naming_prober'
      readonly handles: readonly string[]
      /** Whether a value names one object, never a static route or a named setting. */
      readonly isObjectId: (value: string) => boolean
    }

interface PlantedClaim<E extends Entry> {
  /** Every exchange of the chain, the claim's own arms too: a deletion is judged by the owner's reads around it. */
  readonly entries: readonly E[]
  readonly setup: E
  readonly term: E
  /** The claim's denied control. The prober's own, on this very object: a write served before both arms granted nothing. */
  readonly control: E | undefined
  readonly unrefusedWrites: UnrefusedWrites
  readonly secrets: readonly string[]
  readonly before: (a: E, b: E) => boolean
  readonly isCredentialless: (e: E) => boolean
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

/**
 * Whether the write sends nothing but ids of other objects of the terminal's own type, none of which the create shows. It
 * shares those objects: it names no member, and no container of this one. Any untyped or unread value leaves it suspect.
 */
function namesOnlySiblings(
  e: Entry,
  setup: Entry,
  term: Entry,
  isObjectId: (value: string) => boolean,
): boolean {
  const [asked, probed, planted] = [askedBy(e), askedBy(term), askedBy(setup)]
  const answered = responseLeaves(setup)
  if (!asked || !probed || !planted || !answered || entryRawPath(e).includes('?')) return false
  const own = new Set(targetsOf(probed, [...answered]).flatMap(v => idTypeTag(v, isObjectId) ?? []))
  const shown = [...answered, ...planted.args, ...planted.address]
  const isSibling = (v: string): boolean => {
    const tag = idTypeTag(v, isObjectId)
    return tag !== null && own.has(tag) && !shown.some(x => x.includes(v))
  }
  return asked.args.length > 0 && asked.args.every(isSibling)
}

/**
 * Whether reading the object neither removes nor changes it: `reads` (at least two) follow each other strictly between
 * `from` and `to`, and each serves a record that names one of `ids`, in one state. One served read may use the object up.
 */
function survivesReading<E extends Entry>(
  reads: readonly E[],
  ids: readonly string[],
  { from, to, before }: { from: E; to: E; before: (a: E, b: E) => boolean },
): boolean {
  const inTurn = [...reads].sort((a, b) => (before(a, b) ? -1 : before(b, a) ? 1 : 0))
  const chain = [from, ...inTurn, to]
  return (
    inTurn.length >= 2 &&
    chain.every((e, i) => i === 0 || before(chain[i - 1]!, e)) &&
    inTurn.every(e => isProtocolSucceedingEntry(e) && recordsNaming(e, ids).length > 0) &&
    new Set(inTurn.map(e => readbackStateFingerprint(e.step))).size === 1 &&
    inTurn.every((e, i) => {
      const [was, now] = [readResponseJson(inTurn[i - 1] ?? e), readResponseJson(e)]
      return was.kind === 'parsed' && now.kind === 'parsed' && answersAlike(was.value, now.value)
    })
  )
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
    !survivesReading(ownReads, address, { from: setup, to: term, before })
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
  const { setup, term, control, secrets, before, isCredentialless } = claim
  const others = claim.entries.filter(e => e !== setup && e !== term && e !== control)
  const isOwnRefusal =
    control !== undefined &&
    !isCredentialless(control) &&
    controlScope(control, term, [], () => false) === 'same'
  const isRefusedFirst = isOwnRefusal && before(control, term)
  const last = isOwnRefusal && before(term, control) ? control : term
  const isSuspect = (e: E): boolean => {
    const { unrefusedWrites: writes } = claim
    if (isOwnRefusal || writes.kind === 'any') return true
    const { body } = requestOf(e)
    const names = hasShareOrGrantInput({
      pathAndQuery: entryRawPath(e),
      requestJson: entryRequestJson(e)?.json,
      requestBody: typeof body === 'string' ? body : null,
      extraBlockedTokens: writes.handles,
    })
    return names || (isShareOrGrantCall(e) && !namesOnlySiblings(e, setup, term, writes.isObjectId))
  }
  const mayGrant = (e: E): boolean =>
    isMutationPossiblyLanded(e) &&
    isSuspect(e) &&
    !before(e, setup) &&
    !before(last, e) &&
    !(isRefusedFirst && before(e, control))
  if (others.some(mayGrant)) return 'owner_planted_chain_unlisted_hop'
  const sought = secrets.map(v => v.toLowerCase())
  // The decoded leaves too: a JSON encoder may escape what the owner wrote.
  const isShown = (e: E): boolean =>
    isHttp2xx(e.step.status) &&
    [e.step.body ?? '', ...(responseLeaves(e) ?? [])].some(shown =>
      sought.some(v => shown.toLowerCase().includes(v)),
    )
  if (others.some(e => isCredentialless(e) && isShown(e))) return 'owner_planted_object_public'
  return mayBeUsedUp(claim) ? 'owner_planted_delete_needs_two_alike_owner_reads' : null
}

/** The prose and minted-id values the owner's create sent (never a flag, an enum or a short name). */
export const plantedContentOf = (setup: Entry): readonly string[] => [
  ...contentOf(askedBy(setup)?.args ?? []),
]

/**
 * Whether the chain proves the prober's effect on an object its owner planted (module doc). The chain is closed: beside
 * the create, the terminal, the refused control and the owner's readback with its baseline, no credentialed exchange was
 * served, so no share, invite or earlier read explains the effect, and the object is never shown without a credential.
 *  - a read serves content the owner wrote in the create, as a whole leaf the prober never sent;
 *  - a write shows in the owner's later read of the object: the member that held what the owner wrote holds what the
 *    terminal sent, or the record moved since the same read before the terminal, to a state its create did not answer.
 *    An answer that does not show the object is unobserved state, never a change;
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
  const claimed =
    (contract === 'access_control' && !chain.isPrivEscCls) || contract === 'v8_dual_tenant'
  if (!claimed || (chain.explicitOracleFamily ?? 'dual_tenant_abac') !== 'dual_tenant_abac')
    return { kind: 'not_claimed' }
  const sealed = sealChain(chain)
  if (sealed === null) return { kind: 'not_claimed' }
  const planted = findOwnerPlantedObject(chain, sealed)
  if (planted === null || !term) return { kind: 'not_claimed' }
  const { setupEx: setup, atoms } = planted
  const { before } = sealed
  const cited = (ids: readonly string[]): readonly E[] => ids.flatMap(i => entriesById.get(i) ?? [])
  const termHop = receipt.hops.find(x => x.hopId === receipt.terminalImpact.terminalHopId)!
  const { preChainControlExchangeIds: pre, postChainReadbackExchangeIds: post } =
    receipt.terminalImpact
  const distinct = sameAttestedTenant(
    hostTenantHandle(h.tenantOf(setup)),
    hostTenantHandle(h.tenantOf(term)),
  )
  const control = cited([...(pre ?? []), ...termHop.exchangeIds]).find(c => {
    const isControl = c.step.arm === 'control' && c.cleanSession !== false
    if (!isControl || !before(setup, c) || !before(c, term)) return false
    const scope = controlScope(c, term, atoms, chain.isObjectId)
    if (scope === null || !refusesObject(c, term, h, atoms)) return false
    if (h.isCredentialless(c)) return scope === 'same' && distinct === 'distinct'
    // A lost session refuses every object. A Server Action's denial already proved the session live.
    const isAction = decodeEntryRequest(term).transport === 'next-action'
    return h.sameAccount(c, term) && (isAction || effectiveProtocolControlStatus(c) !== 401)
  })

  const planned = askedBy(setup)?.args ?? []
  const authored = contentOf(planned)
  const secrets = [...atoms, ...planned]
  const namesObject = (e: E): boolean => {
    const asked = askedBy(e)
    return asked !== null && targetsOf(asked, atoms).length > 0
  }
  const isOwnerRead = (e: E): boolean =>
    isPlainMember(h, e) &&
    h.sameAccount(e, setup) &&
    isEntryReadOperation(e) &&
    isProtocolSucceedingEntry(e) &&
    responseLeaves(e) !== null &&
    namesObject(e)
  const showsObject = (e: E): boolean => recordsNaming(e, atoms).length > 0
  const ownerReadbacks = isEntryReadOperation(term)
    ? []
    : cited(post ?? []).filter(rb => isOwnerRead(rb) && before(term, rb))
  const shown = ownerReadbacks.find(showsObject)
  // An owner read that still shows the object, or leaves it unobserved, outranks any that answers not-found.
  const isDelete =
    decodeEntryRequest(term).transport === 'rest' && requestOf(term).method === 'DELETE'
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
  const readback = shown ?? gone
  const baselines = sealed.rows.flatMap(({ e }) => {
    const isBetween = readback !== undefined && before(setup, e) && before(e, term)
    return isBetween && isOwnerRead(e) && sameWireRequest(e, readback) ? [e] : []
  })
  const [baseline] = baselines
  const isReread = isDelete && survivesReading(baselines, atoms, { from: setup, to: term, before })
  const listed = [setup, term, control, readback, ...(isReread ? baselines : [baseline])]
  const strays = sealed.rows.map(r => r.e).filter(e => !listed.includes(e))
  const isStray = (e: E): boolean =>
    h.isCredentialless(e)
      ? isMutationPossiblyLanded(e)
      : !isHttpAuthDenied(e.step.status) || isMutationPossiblyLanded(e)
  // Evidence against the claim comes first, so no missing arm below hands such a chain to another prover.
  const against = evidenceAgainstPlantedClaim({
    entries: sealed.rows.map(r => r.e),
    setup,
    term,
    control,
    unrefusedWrites: { kind: 'any' },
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
  if (control === undefined || strays.some(isStray)) return { kind: 'not_claimed' }
  if (anonymous.some(e => isPublicSighting(e, term, secrets))) return { kind: 'not_claimed' }

  const qualified: CompositeAuthzTerminal<E> = {
    kind: 'qualified',
    ...planted,
    ...{ deniedControl: control, postMutationReadback: readback },
  }
  const { target, body } = requestOf(term)
  const isSent = (v: string): boolean =>
    [target, typeof body === 'string' ? body : ''].some(plane => carriesCanaryBytes(plane, v))
  if (isEntryReadOperation(term)) {
    const leaks = [...(responseLeaves(term) ?? [])].some(
      v => authored.has(v.trim().toLowerCase()) && !isSent(v),
    )
    return leaks ? qualified : { kind: 'not_claimed' }
  }
  if (gone !== undefined) {
    const isLostSession = (e: E): boolean =>
      h.isCredentialless(e)
        ? entryRawPath(e) === target && before(e, term) && answersGone(e)
        : h.sameAccount(e, setup)
    return isReread && !strays.some(isLostSession) ? qualified : { kind: 'not_claimed' }
  }
  if (readback === undefined) return { kind: 'not_claimed' }
  const wrote = (askedBy(term)?.args ?? []).filter(v => contentOf([v]).size > 0)
  const record = entryRequestJson(term)?.json
  const sent = typeof record === 'object' ? (record as Record<string, unknown> | null) : null
  // A word is no content on its own, but it is the terminal's when it sits in the very member the terminal sent it as.
  const isWrittenAs = (k: string, v: unknown): boolean =>
    typeof v === 'string' &&
    v.trim() !== '' &&
    (wrote.includes(v) || (sent !== null && Object.hasOwn(sent, k) && sent[k] === v))
  const isAuthored = (v: unknown): boolean =>
    typeof v === 'string' && authored.has(v.trim().toLowerCase())
  const rewritten = recordsNaming(setup, atoms).some(was =>
    recordsNaming(readback, atoms).some(now =>
      Object.entries(was).some(
        ([k, v]) => isAuthored(v) && !isAuthored(now[k]) && isWrittenAs(k, now[k]),
      ),
    ),
  )
  const showsAuthored = (e: E): ReadonlySet<string> =>
    new Set([...(responseLeaves(e) ?? [])].filter(isAuthored).map(v => v.trim().toLowerCase()))
  const movedFrom = (pre: E): boolean => {
    const was = recordsNaming(pre, atoms)
    const earlier = [...recordsNaming(setup, atoms), ...was]
    // A baseline without what the owner wrote came before the record was ready: its later content is the create's own.
    const ready = showsAuthored(pre)
    return (
      [...showsAuthored(readback)].every(v => ready.has(v)) &&
      recordsNaming(readback, atoms).some(
        now =>
          was.some(x => Object.keys(x).every(k => Object.hasOwn(now, k))) &&
          Object.keys(now).some(k => earlier.every(x => !sameMember(x, now, k))),
      )
    )
  }
  const moved =
    baseline !== undefined && chain.movedSinceBaseline(readback, term) && movedFrom(baseline)
  return rewritten || moved ? qualified : refused('owner_planted_object_unchanged')
}
