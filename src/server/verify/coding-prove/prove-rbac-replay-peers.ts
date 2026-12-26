/**
 * RBAC witness replays (`layer: verify`; planning plus one injected send, never a verdict input): who may replay a
 * recorded read, which recorded reads are replayable and in what framing, and the one budgeted send every brokered read
 * takes. The arms that spend them are `choreography/families/rbac-witnesses.choreography.ts`; a round's bound send is
 * `memberAliveProbeOf` (`choreography/families/rbac.choreography.ts`).
 *
 * F2 ordered read-only replay-peer nomination:
 * Elevated personas never explore, so a witness-only persona order nominates nobody on an empty ledger, and the declared
 * ladder alone misses two real shapes: a FLAT elevated tier (`ROLE_SUPER_ADMIN` vs `ROLE_ADMIN`, both vaulted `admin`)
 * and an OPAQUE role off the closed ladder. {@link dominanceReplayPeersOf} returns every persona the host may ask to
 * replay a recorded read-only `GET`, in try order:
 *   1. same-tenant personas the witnessed order already ranks above the probe persona;
 *   2. same-tenant personas whose declared rank is strictly above the probe persona's, highest first;
 *   3. same-tenant personas whose role is opaque (no declared rank), or elevated (`>= admin`) on the probe persona's own
 *      tier (or beside an opaque probe persona) under a distinct configured role label (the ladder cannot order them;
 *      only the wire can);
 *   4. ancestor-tenant personas (a host-attested `parentTenant` ancestor of the probe's tenant, never a sibling branch,
 *      a descendant, or a cyclic hierarchy) the witnessed order or a strictly higher declared rank puts above the probe
 *      persona, highest first (an equal, lower or opaque rank is never nominated across tenants);
 *   5. platform-scope personas (any tenant) when the probe persona holds no platform scope.
 * The anonymous alias and the probe persona itself are never nominated. A nominated peer's `2xx` only becomes a
 * witness once the host broker seals it into the role-denial ledger; the persona order (wire Rules 1, 2, 4) and the
 * untouched kernel then judge it, so an extra nomination can only cost a read, never mint a dominance pair.
 */
import { canonicalMethod, isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { isAttestedAuthDigest } from '../../core/http/attested-auth-digest.ts'
import {
  ANTI_FORGERY_HEADER_NAMES,
  BROKER_OWNED_HEADERS,
  isNonCredentialShapingHeader,
} from '../../core/http/credential-headers.ts'
import {
  framingHeadersOf,
  NO_FRAMING_HEADERS,
  type FramingHeaderSet,
} from '../../core/http/framing-headers.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import {
  exchangeAuthHeaderPredicate,
  repeatsHeaderName,
} from '../../kernel/support/request-credentials.ts'
import { operationIsBatch } from '../../protocol/operation-calls.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../../protocol/operation-ir.ts'
import { isConcreteIdValue } from '../inline/role-premise-coverage.ts'
import type { ProveRoleWitnessPort } from './prove-host-ports.ts'
import { ADMIN_RANK } from '../../core/auth/declared-role-rank.ts'
import {
  buildTenantHierarchyAttestation,
  isAncestorTenant,
} from '../../kernel/support/tenant-boundary-relation.ts'
import {
  holdsDeclaredPlatformScope,
  type TypedPersonaPrivilege,
} from '../../core/auth/persona-rank.ts'
import { ANONYMOUS_PERSONA, canonicalPersonaId } from './persona-aliases.ts'
import { declaredPersonaRank } from './prove-persona-privilege.ts'

/** A configured persona the nomination reads (id, tenant, declared role facts; never a credential). */
export interface ReplayPeerPersona extends TypedPersonaPrivilege {
  readonly id: string
  readonly tenant: string | null
  /** Vault-attested parent tenant (`CodingProvePersonaInfo.parentTenant`); absent / `null` => none declared. */
  readonly parentTenant?: string | null
}

const norm = (s: string | null | undefined): string => (s ?? '').trim().toLowerCase()
const isAnonymous = (id: string): boolean => canonicalPersonaId(id) === ANONYMOUS_PERSONA
const rankOf = (p: ReplayPeerPersona): number | null =>
  declaredPersonaRank({ ...p, authenticated: !isAnonymous(p.id) })

/** The ordered read-only replay peers of the probe persona `actor` in `tenant` (module doc). */
export function dominanceReplayPeersOf<P extends ReplayPeerPersona>(input: {
  readonly personas: readonly P[]
  readonly actor: P
  readonly tenant: string
  /** The witnessed persona order against the probe persona. */
  readonly outranksProbe: (persona: string) => boolean
}): readonly P[] {
  const { actor } = input
  const actorId = norm(actor.id)
  const actorRank = rankOf(actor)
  const actorLabel = norm(actor.role)
  const candidates = input.personas.filter(p => norm(p.id) !== actorId && !isAnonymous(p.id))
  const sameTenant = candidates.filter(
    p => p.tenant !== null && norm(p.tenant) === norm(input.tenant),
  )
  const witnessed = sameTenant.filter(p => input.outranksProbe(p.id))
  const above = sameTenant
    .filter(p => {
      const rank = rankOf(p)
      return actorRank !== null && rank !== null && rank > actorRank
    })
    .sort((a, b) => (rankOf(b) ?? 0) - (rankOf(a) ?? 0))
  const unordered = sameTenant.filter(p => {
    const rank = rankOf(p)
    if (rank === null) return true
    const label = norm(p.role)
    const flat = actorRank === null || rank === actorRank
    return flat && rank >= ADMIN_RANK && label !== '' && label !== actorLabel
  })
  // The host-sealed hierarchy of the configured personas' declared parents (never the wire).
  const hierarchy = buildTenantHierarchyAttestation(
    input.personas.flatMap(p =>
      p.tenant === null ? [] : [{ tenant: p.tenant, parentTenant: p.parentTenant }],
    ),
  )
  const outranksAcross = (p: P): boolean => {
    const rank = rankOf(p)
    const declaredAbove = actorRank !== null && rank !== null && rank > actorRank
    return declaredAbove || (rank !== null && input.outranksProbe(p.id))
  }
  const ancestor = candidates
    .filter(p => {
      if (p.tenant === null) return false
      const rel = isAncestorTenant(p.tenant, input.tenant, hierarchy)
      return rel.ancestor && !rel.cycle && outranksAcross(p)
    })
    .sort((a, b) => (rankOf(b) ?? 0) - (rankOf(a) ?? 0))
  const platform = holdsDeclaredPlatformScope(actor)
    ? []
    : candidates.filter(p => holdsDeclaredPlatformScope(p))
  const out: P[] = []
  const seen = new Set<string>()
  for (const p of [...witnessed, ...above, ...unordered, ...ancestor, ...platform]) {
    const id = norm(p.id)
    if (seen.has(id)) continue
    seen.add(id)
    out.push(p)
  }
  return out
}

/** One replayable read hop: the exact request the broker re-sends under a custody credential. */
export interface ReplayHop {
  readonly method: string
  readonly pathAndQuery: string
  /** The request framing (names unique case-folded). */
  readonly framingHeaders: FramingHeaderSet
  /** The verbatim recorded request body (`null`: body-less). */
  readonly body: string | null
}

/**
 * One read-only witness-completion hop: a replay of the probe principal's own prior ledger denial (a wire 403, or a 2xx
 * structured protocol denial; never a served exchange) of a replayable read. Credentials come from the broker's
 * custody, never from the recorded request.
 */
export interface DenialReplay extends ReplayHop {
  readonly deniedExchangeId: string
  readonly denial: 'wire_403' | 'structured_2xx'
  /**
   * The ledger holder served this exact request (method, target and body) in the same witness: the `RoleOrderWitness`
   * separating pair's superior. `null`: the owner hop was no 2xx of the same request (no mirror is ever planned).
   */
  readonly separatingSuperior: string | null
}

/** A recorded request the replay planner reads (ledger hops and round exchanges alike). */
export interface ReplayableRequest {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly requestHeaders?: RecordedRequestExchange['requestHeaders'] | undefined
  readonly requestBody?: RecordedRequestExchange['requestBody'] | undefined
  readonly requestJson?: unknown
}

export type ReplayableRead =
  | { readonly kind: 'replayable'; readonly body: string | null }
  | { readonly kind: 'not_replayable'; readonly reason: 'body_unrecorded' | 'not_read' }

/**
 * Whether `m` may be re-sent without a side effect: a body-less GET / HEAD, or a request whose protocol codec decodes a
 * non-batch READ operation from its verbatim body (a GraphQL `query`, never a `mutation`). A body recorded only as
 * parsed JSON is unrecorded (re-serializing it is lossy): fail closed. A REST body-bearing request is never a read.
 */
export function replayableReadOf(m: ReplayableRequest): ReplayableRead {
  // Wire bytes first; a body recorded only as its parsed (last-wins) fold is never replayed.
  const raw = m.requestBody ?? m.requestJson
  if (m.requestBody === undefined && raw !== undefined)
    return { kind: 'not_replayable', reason: 'body_unrecorded' }
  const body = m.requestBody === undefined || m.requestBody === '' ? null : m.requestBody
  const method = canonicalMethod(m.method)
  if (body === null && isBodilessReadMethod(method)) return { kind: 'replayable', body }
  if (body === null) return { kind: 'not_replayable', reason: 'not_read' }
  const decoded = decodeProtocolRequest({
    origin: m.origin,
    method,
    path: m.pathAndQuery,
    headers: m.requestHeaders,
    body,
  })
  return decoded.transport !== 'rest' && decoded.isReadOperation && !operationIsBatch(decoded)
    ? { kind: 'replayable', body }
    : { kind: 'not_replayable', reason: 'not_read' }
}

/** A recorded response's denial kind: a wire 403, a 2xx whose protocol envelope is a forbidden denial, else none. */
function denialOf(
  m: ReplayableRequest &
    Pick<RecordedRequestExchange, 'status' | 'responseHeaders' | 'responseBody' | 'responseJson'>,
  body: string | null,
): DenialReplay['denial'] | null {
  if (m.status === 403) return 'wire_403'
  if (!isOk2xx(m.status)) return null
  const res = decodeProtocolResponse(
    { origin: m.origin, method: m.method, path: m.pathAndQuery, headers: m.requestHeaders, body },
    { status: m.status, headers: m.responseHeaders, body: m.responseBody, json: m.responseJson },
  )
  // A REST 2xx is a served page whatever its prose; an unauthenticated envelope is no capability verdict.
  return res.transport !== 'rest' &&
    res.outcome === 'denied' &&
    res.denial.kind !== 'unauthenticated'
    ? 'structured_2xx'
    : null
}

/**
 * The framing a recorded read is re-sent with, possibly under ANOTHER principal: {@link framingHeadersOf} minus every
 * header that belongs to the recorded sender's session. `ledger`: a ledger snapshot, whose vault-attested header values
 * are digests. `round`: a round hop outside the ledger names no attested header, so only known shaping headers are kept.
 * `null`: a header name repeats case-folded, so the framing is ambiguous and the read is never re-sent.
 */
export function replayFramingOf(
  headers: ReplayableRequest['requestHeaders'],
  source: 'ledger' | 'round',
): FramingHeaderSet | null {
  if (repeatsHeaderName({ requestHeaders: headers ?? {} })) return null
  const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
  return framingHeadersOf(
    headers,
    (lower, value) =>
      isAuth(lower) ||
      isAttestedAuthDigest(value) ||
      BROKER_OWNED_HEADERS.has(lower) ||
      ANTI_FORGERY_HEADER_NAMES.includes(lower) ||
      (source === 'round' && !isNonCredentialShapingHeader(lower)),
  )
}

/** One host-minted `RoleOrderWitness` arm: `superiorCredKey`'s send of the actor arm `mirrorOf`'s exact request. */
export interface RoleOrderMirror {
  readonly mirrorOf: string
  readonly superiorCredKey: string
  readonly hop: ReplayHop
}

/**
 * The `RoleOrderWitness` arms the host mints after a completion: every distinct separating superior of `replays`
 * (sorted, never the actor itself) sends every replayable actor arm's exact request. Planning only proposes arms; the
 * kernel judges dominance (separating pair, coverage, window quiet) from the recorded wire alone.
 */
export function planRoleOrderMirrors(
  actorCredKey: string,
  replays: readonly DenialReplay[],
  actorArms: readonly { readonly exchangeId: string; readonly hop: ReplayHop }[],
): readonly RoleOrderMirror[] {
  const actor = actorCredKey.trim().toLowerCase()
  const superiors = [
    ...new Set(replays.flatMap(r => (r.separatingSuperior === null ? [] : [r.separatingSuperior]))),
  ]
    .filter(s => s.trim().toLowerCase() !== actor)
    .sort()
  return superiors.flatMap(superiorCredKey =>
    actorArms.map(arm => ({ mirrorOf: arm.exchangeId, superiorCredKey, hop: arm.hop })),
  )
}

/** The exact request shape the broker sends for a host-brokered read (`ReplayHop`: method, target, framing, body). */
export interface AliveProbeRequest extends ReplayHop {
  readonly origin: string
  /** The sending principal's credential key (the ledger's `memberCredKey`; an outranking owner for an owner read). */
  readonly credKey: string
  readonly disableAutoReauth: true
  readonly followRedirects: false
  /** Re-enters the caller's held origin quiesce lease (the probe never opens a second window). */
  readonly quiesceMode: 'EXCLUSIVE_PROVE'
  readonly timeoutMs: number
  /** What the hop itself is: a read whose 2xx gates `completion`, or the plan's own first denial replay (no gate). */
  readonly lead:
    | { readonly kind: 'read' }
    | { readonly kind: 'denial_replay'; readonly replay: DenialReplay }
  /** Planned denial replays, sent after `lead` only when the round's probe is a read by this principal. */
  readonly completion: readonly DenialReplay[]
}

/** The one body-less brokered `GET`: no redirects, no re-auth, inside the held exclusive window, no completion. */
export const brokeredReadRequest = (
  read: Pick<
    AliveProbeRequest,
    'origin' | 'pathAndQuery' | 'framingHeaders' | 'credKey' | 'timeoutMs'
  >,
): AliveProbeRequest => ({
  origin: read.origin,
  method: 'GET',
  pathAndQuery: read.pathAndQuery,
  framingHeaders: read.framingHeaders,
  body: null,
  credKey: read.credKey,
  disableAutoReauth: true,
  followRedirects: false,
  quiesceMode: 'EXCLUSIVE_PROVE',
  timeoutMs: read.timeoutMs,
  lead: { kind: 'read' },
  completion: [],
})

/** Broker send seam: resolves with the host-recorded exchange; rejects on transport failure (surfaced, never erased). */
export type AliveProbeSend = (
  req: AliveProbeRequest,
  signal: AbortSignal,
) => Promise<RecordedRequestExchange>

/**
 * Why no alive read was sent. `no_alive_probe_target`: the complete run transcript holds no self read of the principal;
 * `alive_transcript_truncated`: the transcript was cut, so whether the principal has one is unknown.
 */
export type AliveProbeUnavailableReason =
  | 'no_live_role_denial_ledger'
  | 'no_alive_probe_target'
  | 'alive_transcript_truncated'
  | 'invalid_budget'

export type MemberAliveOutcome =
  | { readonly kind: 'alive'; readonly exchange: RecordedRequestExchange }
  | {
      readonly kind: 'unavailable'
      readonly reason: AliveProbeUnavailableReason
    }
  | { readonly kind: 'not_alive'; readonly status: number; readonly exchangeId: string }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }

const isOk2xx = (status: number): boolean => status >= 200 && status < 300

class AliveProbeBudgetExhausted extends Error {}

/**
 * The read-only completion plan of `credKey` on `origin`: every distinct ledger `operation_denial` whose member hop is
 * this principal's denial (wire 403 or 2xx structured protocol denial) of a replayable read with an unambiguous header
 * plane. Ledger custody plus the protocol codec only (no path shape, id or error-prose heuristics); a served exchange
 * is never planned.
 */
export function planDenialReplays(
  port: Extract<ProveRoleWitnessPort, { kind: 'bound' }>,
  credKey: string,
  origin: string,
): readonly DenialReplay[] {
  const out = new Map<string, DenialReplay>()
  const self = credKey.trim().toLowerCase()
  for (const w of port.witnesses({ origin, memberCredKey: credKey })) {
    const m = w.memberExchange
    if (w.kind !== 'operation_denial') continue
    if ((m.persona ?? '').trim().toLowerCase() !== self) continue
    // A write, a lossy body or a repeated header name (case-folded) is never replayed: its framing is ambiguous.
    const read = replayableReadOf(m)
    if (read.kind !== 'replayable' || repeatsHeaderName(m)) continue
    const denial = denialOf(m, read.body)
    if (denial === null) continue
    const method = canonicalMethod(m.method)
    const isAuth = exchangeAuthHeaderPredicate({ attestedAuthHeaders: w.attestedAuthHeaders })
    const framingHeaders = framingHeadersOf(m.requestHeaders, isAuth)
    const key = JSON.stringify([method, m.pathAndQuery, framingHeaders, read.body])
    if (!out.has(key))
      out.set(key, {
        deniedExchangeId: m.exchangeId,
        method,
        pathAndQuery: m.pathAndQuery,
        framingHeaders,
        body: read.body,
        denial,
        separatingSuperior: separatingSuperiorOf(w.ownerExchange, m, read.body, self),
      })
  }
  return [...out.values()]
}

/** The owner hop's persona when it was served (a 2xx, no structured denial) the member's exact request as another persona. */
function separatingSuperiorOf(
  owner: RecordedRequestExchange,
  member: RecordedRequestExchange,
  body: string | null,
  self: string,
): string | null {
  const persona = owner.persona?.trim() ?? ''
  const ownerRead = replayableReadOf(owner)
  const same =
    canonicalMethod(owner.method) === canonicalMethod(member.method) &&
    owner.origin === member.origin &&
    owner.pathAndQuery === member.pathAndQuery &&
    ownerRead.kind === 'replayable' &&
    ownerRead.body === body
  const served = isOk2xx(owner.status) && denialOf(owner, body) === null
  return same && served && persona !== '' && persona.toLowerCase() !== self ? persona : null
}

/** The self read the broker re-sends: its target and the framing it was served with. */
type SelfRead = Pick<ReplayHop, 'pathAndQuery' | 'framingHeaders'>

/** A principal's self read, or why none is named (a cut transcript never reads as "this principal has none"). */
export type SelfReadOutcome =
  | { readonly kind: 'found'; readonly read: SelfRead }
  | { readonly kind: 'none_recorded' }
  | { readonly kind: 'transcript_truncated' }

/**
 * The self read of `credKey` on `origin`: the ledger's custody-anchored target, else the principal's own latest served
 * id-free `GET` in the run's same-origin transcript. The ledger names only reads it
 * could anchor alone; a rendered page anchors through the markup triad, which starts from one alive read. The latter
 * re-sends a request this principal already made, never one that set a cookie; whether the answer attests the principal
 * stays the kernel's `differentialSelfIdentity`. Either goes out in the framing the principal was last served it with
 * (none recorded unambiguously: a bare read).
 */
export function selfReadOf(
  port: Extract<ProveRoleWitnessPort, { kind: 'bound' }>,
  credKey: string,
  origin: string,
): SelfReadOutcome {
  const target = port.aliveProbeTarget(credKey, origin)
  const transcript = port.sameOriginExchanges(origin)
  const self = credKey.trim().toLowerCase()
  const idFree = (pathAndQuery: string): boolean => {
    const url = new URL(pathAndQuery, origin)
    return ![...url.pathname.split('/'), ...url.searchParams.values()].some(isConcreteIdValue)
  }
  const served = (transcript.kind === 'complete' ? transcript.exchanges : []).filter(
    e =>
      (e.persona ?? '').trim().toLowerCase() === self &&
      canonicalMethod(e.method) === 'GET' &&
      isOk2xx(e.status) &&
      (e.requestBody === undefined || e.requestBody === ''),
  )
  const read = target
    ? served.findLast(e => e.pathAndQuery === target)
    : served.findLast(
        e =>
          (e.setCookies ?? []).length === 0 &&
          headerCI(e.responseHeaders, 'set-cookie') === '' &&
          idFree(e.pathAndQuery),
      )
  const pathAndQuery = target || read?.pathAndQuery
  if (!pathAndQuery)
    return { kind: transcript.kind === 'truncated' ? 'transcript_truncated' : 'none_recorded' }
  const framingHeaders = replayFramingOf(read?.requestHeaders, 'ledger') ?? NO_FRAMING_HEADERS
  return { kind: 'found', read: { pathAndQuery, framingHeaders } }
}

/** One brokered send under `req.timeoutMs` (the caller's registered budget): a lapse aborts it `budget_exhausted`. */
export async function sendWithinBudget(
  send: AliveProbeSend,
  req: AliveProbeRequest,
): Promise<
  | { readonly kind: 'sent'; readonly exchange: RecordedRequestExchange }
  | { readonly kind: 'budget_exhausted'; readonly timeoutMs: number }
> {
  const ctl = new AbortController()
  let timer: ReturnType<typeof setTimeout> | undefined
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      ctl.abort()
      reject(new AliveProbeBudgetExhausted())
    }, req.timeoutMs)
  })
  try {
    return { kind: 'sent', exchange: await Promise.race([send(req, ctl.signal), deadline]) }
  } catch (err) {
    if (err instanceof AliveProbeBudgetExhausted || ctl.signal.aborted)
      return { kind: 'budget_exhausted', timeoutMs: req.timeoutMs }
    throw err
  } finally {
    clearTimeout(timer)
  }
}

/** Host-brokered `memberAlive` seam (`budgetMs`: the round's remaining operator deadline at send time). */
export type RbacMemberAlivePort =
  | { readonly kind: 'bound'; readonly send: AliveProbeSend; readonly budgetMs: () => number }
  | { readonly kind: 'unavailable'; readonly reason: string }
