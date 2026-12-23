/**
 * C105 W0 RBAC pre-probe witness armer (`layer: verify`; selection + two host-brokered reads, the untouched kernel
 * re-derives every invariant from the transcript it is later handed).
 *
 * {@link ensurePreProbeRoleWitness} brokers the pre-probe denial witness `W` of the ONE kernel-bindable read shape,
 * `same_handler_read_framing` (`intra-tenant-rbac-read-premise.ts`): an outranking same-tenant owner's 2xx and the probe
 * principal's denial on the probe's own handler + object in a framing the probe strictly extends. `W` is the probe's
 * exact base path with its query dropped (one structural candidate, never a wordlist or a search over owner 2xx
 * routes), sent owner first, then member, on the brokered alive-read seam (no redirects, no auto re-auth, inside the
 * held `EXCLUSIVE_PROVE` window, one registered budget per read).
 *
 * The C68-W2-K2 `parent_entity_read_gate` shape (strict parent entity `E`) is RETIRED in the kernel (R3-05 clean-twin
 * FP_P0: its validator always ends `parent_read_gate_unproven_child_guard`), so it is never brokered here.
 *
 * {@link brokerPreProbeParentWitness} sends that same parent-collection pair strictly BEFORE a write probe, so the
 * round's own probe (never re-sent) is judged with it. F2: {@link ensureParentCollectionWitness} brokers the one other
 * structural candidate, the probe's parent collection (one segment up from a concrete id leaf, query dropped), as a
 * safe `GET` pair (owner first, then member) when the resolver names no dominance pair (`no_denial_witnesses` /
 * `no_witness_for_probe_persona`) or none on an ancestor-prefix read (`sibling_path_not_prefix`); the resolver's
 * `collection_read_gate` then re-checks the listing names the probe's id.
 *
 * Fail-closed scope: the framing witness serves GET probes only; a cookie-mutating GET (the probe's or the owner arm's response sets a cookie) is
 * never armed further; a target already witnessed in the ledger, or already attempted this run (keyed on the run's
 * bound send port), sends nothing. The brokered pair arms the agent's NEXT proof round only: this never re-resolves or
 * re-runs a proof (zero automatic re-proof loops).
 */
import { headerCI } from '../../../../core/http/header-read.ts'
import type {
  DynamicPremiseUnresolvedReason,
  LiveDynamicDenialWitness,
} from '../../../inline/live-dynamic-role-premises.ts'
import { isConcreteIdValue } from '../../../inline/role-premise-coverage.ts'
import type { RbacMemberAlivePort } from '../../prove-rbac-cutover-wiring.ts'
import { dominancePairScopeOf } from '../../prove-rbac-dominance-pair.ts'
import { sendWithinBudget } from '../../prove-rbac-witness-plumbing.ts'
import type { RecordedProveExchange } from '../../prove-rejection-diagnostics.ts'

const BROKERED = 'coding_prove.auto_armer.rbac_witness_brokered'
const NOT_ARMED = 'coding_prove.auto_armer.rbac_witness'

type NotArmedReason =
  | 'premise_resolved'
  | 'not_read_framing_gap'
  | 'probe_not_get'
  | 'cookie_mutating_read'
  | 'no_framing_extension'
  | 'already_witnessed'
  | 'already_attempted'
  | 'no_outranking_owner'
  | 'seam_unavailable'
  | 'invalid_budget'

type RbacWitnessArmOutcome =
  | {
      readonly kind: 'brokered'
      readonly shape: 'same_handler_read_framing'
      readonly ownerExchangeId: string
      readonly memberExchangeId: string
      readonly memberStatus: number
    }
  | { readonly kind: 'not_armed'; readonly reason: NotArmedReason }
  | { readonly kind: 'owner_not_served'; readonly status: number }
  | { readonly kind: 'owner_cookie_mutating'; readonly ownerExchangeId: string }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * The resolver gaps a brokered same-handler denial can close: no witness at all, or none on the probe's handler, and
 * (F2) for a probe whose framing carries a query pair, any dominance-pair miss (`dominancePairScopeOf`: no pair for the
 * probe persona, or none on an ancestor-prefix read), which the probe's own handler at its base framing can close.
 */
function isReadFramingGap(reason: DynamicPremiseUnresolvedReason, pathAndQuery: string): boolean {
  if (reason === 'no_denial_witnesses' || reason === 'read_premise_no_same_handler_denial')
    return true
  return framingWitnessTarget(pathAndQuery) !== null && dominancePairScopeOf(reason) !== null
}

/** Run-scoped attempt keys, owned by the run's bound send port (released with it). */
const attemptsByPort = new WeakMap<object, Set<string>>()

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
function normOrigin(s: string): string {
  const n = norm(s)
  let end = n.length
  while (end > 0 && n.charCodeAt(end - 1) === 0x2f) end--
  return n.slice(0, end)
}

function setsCookie(ex: {
  readonly responseHeaders?: Readonly<Record<string, string>> | undefined
  readonly setCookies?: readonly string[] | undefined
}): boolean {
  return headerCI(ex.responseHeaders, 'set-cookie') !== '' || (ex.setCookies?.length ?? 0) > 0
}

/** `W`: the probe's base path when its framing carries >= 1 query pair, else `null` (nothing to strictly extend). */
function framingWitnessTarget(pathAndQuery: string): string | null {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  if (at < 0 || [...new URLSearchParams(wire.slice(at + 1))].length === 0) return null
  const base = wire.slice(0, at)
  return base.startsWith('/') ? base : null
}

function outcomeCounter(o: RbacWitnessArmOutcome): string {
  switch (o.kind) {
    case 'brokered':
      return BROKERED
    case 'not_armed':
      return `${NOT_ARMED}.${o.reason}`
    default:
      return `${NOT_ARMED}.${o.kind}`
  }
}

/**
 * Broker the probe's `same_handler_read_framing` denial witness (owner read, then member read of `W`) when the resolver
 * names that witness missing; every outcome is counted (`coding_prove.auto_armer.rbac_witness_brokered` when sent).
 */
export async function ensurePreProbeRoleWitness(input: {
  readonly probe: Pick<
    RecordedProveExchange,
    'origin' | 'method' | 'pathAndQuery' | 'actorPersona' | 'responseHeaders'
  >
  readonly unresolved: DynamicPremiseUnresolvedReason | null
  /** The ledger witnesses of the probe's origin + tenant. */
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  /** An outranking same-tenant persona of the probe principal, else `null`. */
  readonly ownerCredKey: string | null
  readonly port: RbacMemberAlivePort
  readonly onCounter: (name: string) => void
}): Promise<RbacWitnessArmOutcome> {
  const out = await arm(input)
  input.onCounter(outcomeCounter(out))
  return out
}

async function arm(
  input: Parameters<typeof ensurePreProbeRoleWitness>[0],
): Promise<RbacWitnessArmOutcome> {
  const { probe, port } = input
  const notArmed = (reason: NotArmedReason) => ({ kind: 'not_armed', reason }) as const
  if (input.unresolved === null) return notArmed('premise_resolved')
  if (!isReadFramingGap(input.unresolved, probe.pathAndQuery))
    return notArmed('not_read_framing_gap')
  if (probe.method.trim().toUpperCase() !== 'GET') return notArmed('probe_not_get')
  if (setsCookie(probe)) return notArmed('cookie_mutating_read')
  const target = framingWitnessTarget(probe.pathAndQuery)
  if (target === null) return notArmed('no_framing_extension')
  const member = probe.actorPersona
  const origin = normOrigin(probe.origin)
  const witnessed = input.witnesses.some(
    w =>
      w.kind === 'operation_denial' &&
      normOrigin(w.origin) === origin &&
      w.method.trim().toUpperCase() === 'GET' &&
      w.pathAndQuery === target &&
      norm(w.memberExchange.persona) === norm(member),
  )
  if (witnessed) return notArmed('already_witnessed')
  const owner = input.ownerCredKey
  if (owner === null || norm(owner) === norm(member)) return notArmed('no_outranking_owner')
  if (port.kind !== 'bound') return notArmed('seam_unavailable')
  const timeoutMs = port.budgetMs()
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return notArmed('invalid_budget')
  const attempts = attemptsByPort.get(port) ?? new Set<string>()
  attemptsByPort.set(port, attempts)
  const key = JSON.stringify([origin, target, norm(member), norm(owner)])
  if (attempts.has(key)) return notArmed('already_attempted')
  attempts.add(key)
  const read = (credKey: string) =>
    sendWithinBudget(port.send, {
      origin: probe.origin,
      method: 'GET',
      pathAndQuery: target,
      credKey,
      disableAutoReauth: true,
      followRedirects: false,
      quiesceMode: 'EXCLUSIVE_PROVE',
      timeoutMs,
      completion: [],
    })
  const ownerRead = await read(owner)
  if (ownerRead.kind === 'budget_exhausted') return ownerRead
  const o = ownerRead.exchange
  if (o.status < 200 || o.status >= 300) return { kind: 'owner_not_served', status: o.status }
  if (setsCookie(o)) return { kind: 'owner_cookie_mutating', ownerExchangeId: o.exchangeId }
  const memberRead = await read(member)
  if (memberRead.kind === 'budget_exhausted') return memberRead
  return {
    kind: 'brokered',
    shape: 'same_handler_read_framing',
    ownerExchangeId: o.exchangeId,
    memberExchangeId: memberRead.exchange.exchangeId,
    memberStatus: memberRead.exchange.status,
  }
}

const PARENT_BROKERED = 'coding_prove.auto_armer.rbac_parent_witness_brokered'
const PARENT_NOT_ARMED = 'coding_prove.auto_armer.rbac_parent_witness'

/** The resolver gaps a parent-collection witness pair can close (no pair at all, none for the persona, none on-prefix). */
const isParentCollectionGap = (reason: DynamicPremiseUnresolvedReason): boolean =>
  reason === 'sibling_path_not_prefix' ||
  reason === 'no_denial_witnesses' ||
  reason === 'no_witness_for_probe_persona'

type ParentNotArmedReason =
  | 'premise_resolved'
  | 'not_parent_collection_gap'
  | 'cookie_mutating_read'
  | 'no_concrete_id_leaf'
  | 'already_witnessed'
  | 'already_attempted'
  | 'no_outranking_owner'
  | 'seam_unavailable'
  | 'invalid_budget'

/** What the pair's sends read (a write probe not yet on the wire has no response). */
export interface ParentPairInput {
  readonly probe: Pick<RecordedProveExchange, 'origin' | 'pathAndQuery' | 'actorPersona'>
  readonly ownerCredKey: string | null
  readonly port: RbacMemberAlivePort
  readonly onCounter: (name: string) => void
}

type ParentWitnessOutcome =
  | {
      readonly kind: 'brokered'
      readonly shape: 'parent_collection_read'
      readonly ownerExchangeId: string
      readonly memberExchangeId: string
      readonly memberStatus: number
    }
  | { readonly kind: 'not_armed'; readonly reason: ParentNotArmedReason }
  | { readonly kind: 'owner_not_served'; readonly status: number }
  | { readonly kind: 'owner_cookie_mutating'; readonly ownerExchangeId: string }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

/**
 * The probe's parent collection: its path one segment up from a concrete id leaf (`/api/items/it_7` -> `/api/items`),
 * the query dropped, else `null` (no concrete id leaf, or no segment left above it). Structural only: the resolver's
 * `collection_read_gate` re-checks that the owner's listing names the probe's id.
 */
function parentCollectionOf(pathAndQuery: string): string | null {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  const path = (at < 0 ? wire : wire.slice(0, at)).split('/').filter(seg => seg !== '')
  const leaf = path.at(-1)
  if (leaf === undefined || path.length < 2) return null
  let decoded = leaf
  try {
    decoded = decodeURIComponent(leaf)
  } catch {
    return null
  }
  return isConcreteIdValue(decoded) ? `/${path.slice(0, -1).join('/')}` : null
}

function parentOutcomeCounter(o: ParentWitnessOutcome): string {
  switch (o.kind) {
    case 'brokered':
      return PARENT_BROKERED
    case 'not_armed':
      return `${PARENT_NOT_ARMED}.${o.reason}`
    default:
      return `${PARENT_NOT_ARMED}.${o.kind}`
  }
}

/**
 * F2: broker ONE safe `GET <parentCollection>` witness pair (the outranking owner's read first, then the probe
 * persona's) when the resolver names no dominance pair on an ancestor-prefix read; at most once per
 * `(origin, parentPath, member, owner)` per run (keyed on the run's bound send port). The pair only arms the NEXT
 * round's `collection_read_gate` premise (a post-probe witness never re-resolves this round); every outcome is counted.
 */
export async function ensureParentCollectionWitness(
  input: Parameters<typeof ensurePreProbeRoleWitness>[0],
): Promise<ParentWitnessOutcome> {
  const out = await armParent(input)
  input.onCounter(parentOutcomeCounter(out))
  return out
}

async function armParent(
  input: Parameters<typeof ensurePreProbeRoleWitness>[0],
): Promise<ParentWitnessOutcome> {
  const { probe } = input
  const notArmed = (reason: ParentNotArmedReason) => ({ kind: 'not_armed', reason }) as const
  if (input.unresolved === null) return notArmed('premise_resolved')
  if (!isParentCollectionGap(input.unresolved)) return notArmed('not_parent_collection_gap')
  if (setsCookie(probe)) return notArmed('cookie_mutating_read')
  const target = parentCollectionOf(probe.pathAndQuery)
  if (target === null) return notArmed('no_concrete_id_leaf')
  const member = probe.actorPersona
  const origin = normOrigin(probe.origin)
  const witnessed = input.witnesses.some(
    w =>
      normOrigin(w.origin) === origin &&
      w.method.trim().toUpperCase() === 'GET' &&
      w.pathAndQuery === target &&
      norm(w.memberExchange.persona) === norm(member),
  )
  if (witnessed) return notArmed('already_witnessed')
  return sendParentPair(input, target)
}

/**
 * Broker a write probe's parent-collection witness pair before the probe reaches the wire. No resolver gap gates it: an
 * earlier round's pair may predate this round's object or sit behind its privileged control, so only a pair adjacent to
 * the probe is free of an intervening write. The owner (a role-denial ledger read) is resolved only for a probe that has
 * a parent collection: a probe with nothing to witness reads no ledger.
 */
export async function brokerPreProbeParentWitness(
  input: Omit<ParentPairInput, 'ownerCredKey'> & { readonly ownerCredKeyOf: () => string | null },
): Promise<ParentWitnessOutcome> {
  const target = parentCollectionOf(input.probe.pathAndQuery)
  const out: ParentWitnessOutcome =
    target === null
      ? { kind: 'not_armed', reason: 'no_concrete_id_leaf' }
      : await sendParentPair({ ...input, ownerCredKey: input.ownerCredKeyOf() }, target)
  input.onCounter(parentOutcomeCounter(out))
  return out
}

/** The pair's sends: the outranking owner's read, then (only once it was served) the probe persona's. */
async function sendParentPair(
  input: ParentPairInput,
  target: string,
): Promise<ParentWitnessOutcome> {
  const { probe, port } = input
  const notArmed = (reason: ParentNotArmedReason) => ({ kind: 'not_armed', reason }) as const
  const member = probe.actorPersona
  const origin = normOrigin(probe.origin)
  const owner = input.ownerCredKey
  if (owner === null || norm(owner) === norm(member)) return notArmed('no_outranking_owner')
  if (port.kind !== 'bound') return notArmed('seam_unavailable')
  const timeoutMs = port.budgetMs()
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) return notArmed('invalid_budget')
  const attempts = attemptsByPort.get(port) ?? new Set<string>()
  attemptsByPort.set(port, attempts)
  const key = JSON.stringify(['parent_collection', origin, target, norm(member), norm(owner)])
  if (attempts.has(key)) return notArmed('already_attempted')
  attempts.add(key)
  const read = (credKey: string) =>
    sendWithinBudget(port.send, {
      origin: probe.origin,
      method: 'GET',
      pathAndQuery: target,
      credKey,
      disableAutoReauth: true,
      followRedirects: false,
      quiesceMode: 'EXCLUSIVE_PROVE',
      timeoutMs,
      completion: [],
    })
  const ownerRead = await read(owner)
  if (ownerRead.kind === 'budget_exhausted') return ownerRead
  const o = ownerRead.exchange
  if (o.status < 200 || o.status >= 300) return { kind: 'owner_not_served', status: o.status }
  if (setsCookie(o)) return { kind: 'owner_cookie_mutating', ownerExchangeId: o.exchangeId }
  const memberRead = await read(member)
  if (memberRead.kind === 'budget_exhausted') return memberRead
  return {
    kind: 'brokered',
    shape: 'parent_collection_read',
    ownerExchangeId: o.exchangeId,
    memberExchangeId: memberRead.exchange.exchangeId,
    memberStatus: memberRead.exchange.status,
  }
}
