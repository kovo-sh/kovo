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
 * structural candidate, the probe's parent collection (the segments above its concrete id, whether that id is the leaf or
 * sits right before one trailing action segment, scoping query kept), as a safe `GET` pair (owner first, then member) when the resolver names no dominance pair (`no_denial_witnesses` /
 * `no_witness_for_probe_persona`) or none on an ancestor-prefix read (`sibling_path_not_prefix`); the resolver's
 * `collection_read_gate` then re-checks the listing names the probe's id.
 *
 * Fail-closed scope: the framing witness serves GET probes only; a session-mutating read (the probe's or the owner arm's
 * response clears a cookie, or sets one outside a 2xx: `mutatesSession`) is never armed further, while a 2xx that only
 * stores cookies (a rolling session refresh, an anti-forgery cookie) is; a target already witnessed in the ledger, or
 * already attempted this run (keyed on the caller's `runScope`, never the per-round send port), sends nothing. The brokered pair arms the agent's NEXT proof round only: this never re-resolves or
 * re-runs a proof (zero automatic re-proof loops).
 */
import { NO_FRAMING_HEADERS } from '../../../../core/http/framing-headers.ts'
import { headerCI } from '../../../../core/http/header-read.ts'
import {
  foldSetCookieEntry,
  setCookieAttributes,
  setCookieEntries,
  setCookieExpiresAt,
  type SetCookieIssue,
} from '../../../../core/http/html-wire-codec.ts'
import { clearSiteDataCookieDirective } from '../../../../core/http/session-end-wire.ts'
import type {
  DynamicPremiseUnresolvedReason,
  LiveDynamicDenialWitness,
} from '../../../inline/live-dynamic-role-premises.ts'
import { isConcreteIdValue } from '../../../inline/role-premise-coverage.ts'
import { withParentCollectionQuery } from '../../parent-collection-query.ts'
import type { RbacMemberAlivePort } from '../../prove-rbac-cutover-wiring.ts'
import { dominancePairScopeOf } from '../../prove-rbac-dominance-pair.ts'
import { brokeredReadRequest, sendWithinBudget } from '../../prove-rbac-witness-plumbing.ts'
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

/**
 * Attempt keys by owning scope object (released with it). The arms for a LATER round are claimed on the caller's
 * run-scoped object, so they span rounds; the pre-probe pair is claimed on its round's send port.
 */
const attemptsByScope = new WeakMap<object, Set<string>>()

function attemptsOf(scope: object): Set<string> {
  const held = attemptsByScope.get(scope) ?? new Set<string>()
  attemptsByScope.set(scope, held)
  return held
}

/** Claim `key` on `scope`; `false` when that scope already attempted it. */
function claimAttempt(scope: object, key: string): boolean {
  const held = attemptsOf(scope)
  if (held.has(key)) return false
  held.add(key)
  return true
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
function normOrigin(s: string): string {
  const n = norm(s)
  let end = n.length
  while (end > 0 && n.charCodeAt(end - 1) === 0x2f) end--
  return n.slice(0, end)
}

/** What one `Set-Cookie` line does: names no cookie, clears it (RFC 6265 deletion) or stores a live value. */
function cookieIssueOf(line: string, nowMs: number): SetCookieIssue<boolean> {
  const cookie = setCookieAttributes(line)
  if (cookie === null) return { kind: 'nameless' }
  const expiresAt = setCookieExpiresAt(cookie, nowMs)
  return cookie.value === '' || (expiresAt !== undefined && expiresAt <= nowMs)
    ? { kind: 'dropped', name: cookie.name }
    : { kind: 'stored', name: cookie.name, value: true }
}

/**
 * The response may have ended or replaced the session it was read under: `Clear-Site-Data` clears cookies, a
 * `Set-Cookie` arrived outside a 2xx (a re-auth / sign-out hop), or some reading of one clears a cookie or names none.
 * A 2xx whose every line stores a live value is a rotation the sending principal's own session jar adopts, never a
 * mutation (names are never read); the kernel judges the recorded reads' credential custody either way.
 */
function mutatesSession(ex: {
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>> | undefined
  readonly setCookies?: readonly string[] | undefined
}): boolean {
  if (clearSiteDataCookieDirective(ex.responseHeaders) !== null) return true
  const headers = [headerCI(ex.responseHeaders, 'set-cookie'), ...(ex.setCookies ?? [])]
  const entries = headers.flatMap(setCookieEntries)
  if (entries.length === 0) return false
  if (ex.status < 200 || ex.status >= 300) return true
  const nowMs = Date.now()
  return entries.some(segments => {
    const stored = foldSetCookieEntry(
      segments,
      l => cookieIssueOf(l, nowMs),
      (a, b) => a && b,
      false,
    )
    return stored.size === 0 || [...stored.values()].includes(false)
  })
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
    'origin' | 'method' | 'pathAndQuery' | 'actorPersona' | 'status' | 'responseHeaders'
  >
  readonly unresolved: DynamicPremiseUnresolvedReason | null
  /** The ledger witnesses of the probe's origin + tenant. */
  readonly witnesses: readonly LiveDynamicDenialWitness[]
  /** An outranking same-tenant persona of the probe principal, else `null`. */
  readonly ownerCredKey: string | null
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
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
  if (mutatesSession(probe)) return notArmed('cookie_mutating_read')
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
  const key = JSON.stringify([origin, target, norm(member), norm(owner)])
  if (!claimAttempt(input.runScope, key)) return notArmed('already_attempted')
  const read = (credKey: string) =>
    sendWithinBudget(
      port.send,
      brokeredReadRequest({
        origin: probe.origin,
        pathAndQuery: target,
        framingHeaders: NO_FRAMING_HEADERS,
        credKey,
        timeoutMs,
      }),
    )
  const ownerRead = await read(owner)
  if (ownerRead.kind === 'budget_exhausted') return ownerRead
  const o = ownerRead.exchange
  if (o.status < 200 || o.status >= 300) return { kind: 'owner_not_served', status: o.status }
  if (mutatesSession(o)) return { kind: 'owner_cookie_mutating', ownerExchangeId: o.exchangeId }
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
  /** An object that lives exactly as long as the run (identity is the once-per-run key). */
  readonly runScope: object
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

/** One path segment decodes to a concrete id (a malformed escape is none). */
function isIdSegment(segment: string | undefined): boolean {
  if (segment === undefined) return false
  try {
    return isConcreteIdValue(decodeURIComponent(segment))
  } catch {
    return false
  }
}

/**
 * The probe's parent collection: the path above its concrete id, where that id is the leaf (`/api/items/it_7` ->
 * `/api/items`) or sits right before one trailing non-id segment (`/api/items/it_7/<tail>` -> `/api/items`, whatever
 * the tail spells), with the probe's scoping query kept (`withParentCollectionQuery`); else `null` (no such id, or no segment left above it). Structural only: the
 * resolver re-checks what the pair proves about the probe.
 */
function parentCollectionOf(pathAndQuery: string): string | null {
  const wire = pathAndQuery.split('#', 1)[0] ?? ''
  const at = wire.indexOf('?')
  const path = (at < 0 ? wire : wire.slice(0, at)).split('/').filter(seg => seg !== '')
  const idAt = isIdSegment(path.at(-1)) ? path.length - 1 : path.length - 2
  const item = path[idAt]
  if (idAt <= 0 || item === undefined || !isIdSegment(item)) return null
  const query = at < 0 ? '' : wire.slice(at + 1)
  return withParentCollectionQuery(`/${path.slice(0, idAt).join('/')}`, query, item)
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
 * `(origin, parentPath, member, owner)` per run (keyed on `runScope`). The pair only arms the NEXT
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
  if (mutatesSession(probe)) return notArmed('cookie_mutating_read')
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
  return sendParentPair(input, target, 'per_run')
}

/**
 * Broker a write probe's parent-collection witness pair before the probe reaches the wire. No resolver gap gates it: an
 * earlier round's pair may predate this round's object or sit behind its privileged control, so only a pair adjacent to
 * the probe is free of an intervening write, and it is sent once per round (keyed on the round's port). The owner (a role-denial ledger read) is resolved only for a probe that has
 * a parent collection: a probe with nothing to witness reads no ledger.
 */
export async function brokerPreProbeParentWitness(
  input: Omit<ParentPairInput, 'ownerCredKey'> & { readonly ownerCredKeyOf: () => string | null },
): Promise<ParentWitnessOutcome> {
  const target = parentCollectionOf(input.probe.pathAndQuery)
  const out: ParentWitnessOutcome =
    target === null
      ? { kind: 'not_armed', reason: 'no_concrete_id_leaf' }
      : await sendParentPair(
          { ...input, ownerCredKey: input.ownerCredKeyOf() },
          target,
          'per_round',
        )
  input.onCounter(parentOutcomeCounter(out))
  return out
}

/** The pair's sends: the outranking owner's read, then (only once it was served) the probe persona's. */
async function sendParentPair(
  input: ParentPairInput,
  target: string,
  once: 'per_run' | 'per_round',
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
  const key = JSON.stringify(['parent_collection', origin, target, norm(member), norm(owner)])
  if (!claimAttempt(once === 'per_run' ? input.runScope : port, key))
    return notArmed('already_attempted')
  // A pre-probe pair also spends the run's one next-round arm: the same round's settlement never re-sends it.
  attemptsOf(input.runScope).add(key)
  const read = (credKey: string) =>
    sendWithinBudget(
      port.send,
      brokeredReadRequest({
        origin: probe.origin,
        pathAndQuery: target,
        framingHeaders: NO_FRAMING_HEADERS,
        credKey,
        timeoutMs,
      }),
    )
  const ownerRead = await read(owner)
  if (ownerRead.kind === 'budget_exhausted') return ownerRead
  const o = ownerRead.exchange
  if (o.status < 200 || o.status >= 300) return { kind: 'owner_not_served', status: o.status }
  if (mutatesSession(o)) return { kind: 'owner_cookie_mutating', ownerExchangeId: o.exchangeId }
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
