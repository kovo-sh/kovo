/**
 * OB-W0-C: the host object-binding ledger (`layer: verify`). It records host-sealed object-binding observations in
 * deterministic host order; this is the evidence stream the W1-C graph cutover (`resolveObjectBindingGraph`) reads.
 *
 * Every observation is a typed claim the ledger re-checks against host custody before it is recorded. No script role
 * tag or script assertion is ever trusted:
 *   - `owner_create`: a credentialed, non-replay-safe 2xx / 3xx send by an authenticated host persona (principal =
 *     host persona + tenant custody, never a role tag);
 *   - `owner_readback`: the same principal's replay-safe 2xx read, strictly after a recorded create in host order;
 *   - `bracket_span`: two owner reads `L0 < create < L1` of one origin + raw target on one recorded credential
 *     (live producer: `bracketSpanClaims`);
 *   - `id_lineage`: a fresh value first shown by a recorded create's response and later carried by a request plane
 *     (no exchange not strictly after the create carries it on any plane);
 *   - `containment_edge`: a child create whose request target carries its container's lineage-recorded id;
 *   - `planted_row_custody`: a planted marker whose every holder vaults the identical sealed `DbPlant` row (legacy
 *     `{ table, pk }` handles never close custody), read back by a holder and never sent by a non-holder.
 * Host order is the round's monotonic send / completion stamps (`prove-host-order.ts`): `a` precedes `b` only when
 * `a.doneOrder < b.sentOrder`. An unstamped, duplicated, unknown or stale-generation (broker `evidenceInvalid`) exchange
 * never enters an observation (fail closed); it keeps its veto weight in the lineage / planted-marker scans.
 *
 * The ledger is an immutable value (no per-run state to dispose); it never decides a binding: the kernel re-checks
 * every leg on the sealed view.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { sealedPlantedRowOf, type SealedPlantedRow } from '../../../domain.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { carriesCanaryBytes } from '../../kernel/support/canary-bytes.ts'
import { leafVisitor, walkJsonBounded } from '../../kernel/support/bounded-json-walk.ts'
import { foldIdentityText } from '../../kernel/support/entity-handle.ts'
import type { PrincipalCustodyKey } from '../../kernel/support/first-sight.ts'
import { exchangeAuthHeaderPredicate } from '../../kernel/support/request-credentials.ts'
import { exchangeIsPostRedirectGet } from '../../kernel/support/typed-outcome.ts'
import { plantedRowSlotOf } from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { mintedLocationSegmentsOf } from './prove-redirect-create.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { pathSegmentsOf } from './prove-request-targets.ts'
import { credentialStamp } from './prove-round-credential-custody.ts'

export type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  BindingLedgerRefusalCode,
  BindingObservation,
  BindingObservationClaim,
  HostOrderSpan,
  LineagePlane,
  SealedBindingLedger,
  SealedBindingPrincipal,
  SealedHostBindingLedger,
  WireHeaderLine,
} from '../../kernel/support/binding-ledger-types.ts'
import type {
  BindingLedgerEntry,
  BindingLedgerRefusal,
  BindingObservation,
  BindingObservationClaim,
  BindingLedgerRefusalCode,
  HostOrderSpan,
  LineagePlane,
  SealedBindingLedger,
  SealedBindingPrincipal,
  SealedHostBindingLedger,
  WireHeaderLine,
} from '../../kernel/support/binding-ledger-types.ts'

type ExchangeSlot =
  | {
      readonly kind: 'stamped'
      readonly exchange: RecordedProveExchange
      readonly span: HostOrderSpan
    }
  | { readonly kind: 'unstamped' }
  | { readonly kind: 'ambiguous' }

export interface BindingLedger {
  readonly slots: ReadonlyMap<string, ExchangeSlot>
  readonly exchanges: readonly RecordedProveExchange[]
  readonly personas: readonly CodingProvePersonaInfo[]
  readonly entries: readonly BindingLedgerEntry[]
  readonly refusals: readonly BindingLedgerRefusal[]
}

/** The host custody a ledger is opened over: the round's recorded exchanges, their host stamps, and the personas. */
export interface BindingLedgerSource {
  readonly exchanges: readonly RecordedProveExchange[]
  readonly hostOrder: (exchangeId: string) => HostOrderFields
  readonly personas: readonly CodingProvePersonaInfo[]
}

export type BindingLedgerStep =
  | {
      readonly kind: 'recorded'
      readonly ledger: BindingLedger
      readonly entry: BindingLedgerEntry
    }
  | {
      readonly kind: 'refused'
      readonly ledger: BindingLedger
      readonly refusal: BindingLedgerRefusal
    }

function slotOf(e: RecordedProveExchange, o: HostOrderFields): ExchangeSlot {
  const { sentOrder, doneOrder } = o
  if (sentOrder === null || doneOrder === null || !(sentOrder < doneOrder))
    return { kind: 'unstamped' }
  return { kind: 'stamped', exchange: e, span: { exchangeId: e.exchangeId, sentOrder, doneOrder } }
}

/** Open an empty ledger over host custody. A repeated exchange id is ambiguous custody and never resolves. */
export function openBindingLedger(source: BindingLedgerSource): BindingLedger {
  const slots = new Map<string, ExchangeSlot>()
  for (const e of source.exchanges)
    slots.set(
      e.exchangeId,
      slots.has(e.exchangeId) ? { kind: 'ambiguous' } : slotOf(e, source.hostOrder(e.exchangeId)),
    )
  return {
    slots,
    exchanges: source.exchanges,
    personas: source.personas,
    entries: [],
    refusals: [],
  }
}

type Stamped = Extract<ExchangeSlot, { readonly kind: 'stamped' }>
type Check<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly code: BindingLedgerRefusalCode; readonly detail: string }

const ok = <T>(value: T): Check<T> => ({ ok: true, value })
const no = <T>(code: BindingLedgerRefusalCode, detail: string): Check<T> => ({
  ok: false,
  code,
  detail,
})

const precedes = (a: Stamped, b: Stamped): boolean => a.span.doneOrder < b.span.sentOrder

function stampedOf(l: BindingLedger, id: string): Check<Stamped> {
  const slot = l.slots.get(id)
  if (slot === undefined) return no('exchange_unknown', `exchange ${id} is not host-recorded`)
  if (slot.kind === 'ambiguous')
    return no('exchange_id_ambiguous', `exchange id ${id} is recorded twice`)
  if (slot.kind === 'unstamped')
    return no('unstamped_host_order', `exchange ${id} has no host order span`)
  // Any broker generation tag (an unknown value from untyped JSON included) voids credit: a superseded credential
  // generation's exchange never stands as an owner create, readback, bracket read, lineage carrier or containment hop.
  const tag: unknown = slot.exchange.evidenceInvalid
  if (tag !== undefined && tag !== null)
    return no('stale_generation', `exchange ${id} rode a superseded credential generation`)
  return ok(slot)
}

/** Host custody key: the authenticated host persona + tenant that sent `e` with a recorded credential. */
function principalOf(l: BindingLedger, e: RecordedProveExchange): PrincipalCustodyKey | null {
  if (e.credentialFingerprint === null) return null
  const persona = l.personas.find(p => p.id === e.actorPersona)
  if (persona === undefined || !persona.authenticated) return null
  if (foldIdentityText(persona.tenant) !== foldIdentityText(e.actorTenant)) return null
  return personaKey(persona)
}

const personaKey = (p: CodingProvePersonaInfo): PrincipalCustodyKey =>
  `${p.id}\u0000${foldIdentityText(p.tenant) ?? ''}`

function ownedSend(
  l: BindingLedger,
  id: string,
  read: boolean,
): Check<{ s: Stamped; owner: PrincipalCustodyKey }> {
  const s = stampedOf(l, id)
  if (!s.ok) return s
  const e = s.value.exchange
  const owner = principalOf(l, e)
  if (owner === null)
    return no('principal_not_host_attested', `exchange ${id} has no host-attested principal`)
  if (isReplaySafeReadMethod(e.method) !== read)
    return no(
      'method_mismatch',
      `exchange ${id} ${e.method} is ${read ? 'not ' : ''}a replay-safe read`,
    )
  const fits = read ? e.status >= 200 && e.status < 300 : e.status >= 200 && e.status < 400
  if (!fits) return no('status_mismatch', `exchange ${id} answered ${e.status}`)
  return ok({ s: s.value, owner })
}

const sameObservation = (a: BindingObservation, b: BindingObservation): boolean =>
  JSON.stringify(a) === JSON.stringify(b)

function recordedCreate(l: BindingLedger, create: string, owner: PrincipalCustodyKey): Check<null> {
  const known = l.entries.some(
    x =>
      x.observation.kind === 'owner_create' &&
      x.observation.create === create &&
      x.observation.owner === owner,
  )
  return known
    ? ok(null)
    : no('create_unrecorded', `exchange ${create} is no recorded owner_create of this owner`)
}

/** The request planes of `e` that carry `value` in any recognised encoding. */
function requestPlanes(e: RecordedProveExchange, value: string): LineagePlane[] {
  const planes: LineagePlane[] = []
  if (carriesCanaryBytes(e.pathAndQuery, value)) planes.push('target')
  if (carriesCanaryBytes(e.rawRequestBody ?? e.requestBody ?? '', value)) planes.push('body')
  if (Object.values(e.rawRequestHeaders).some(v => carriesCanaryBytes(v, value)))
    planes.push('header')
  return planes
}

const responseCarries = (e: RecordedProveExchange, value: string): boolean =>
  carriesCanaryBytes(e.responseBody, value) ||
  Object.values(e.responseHeaders).some(v => carriesCanaryBytes(v, value))

const carriesAnywhere = (e: RecordedProveExchange, value: string): boolean =>
  requestPlanes(e, value).length > 0 || responseCarries(e, value)

type Derived = Check<{
  readonly observation: BindingObservation
  readonly cites: readonly Stamped[]
}>

function deriveCreate(l: BindingLedger, c: { readonly create: string }): Derived {
  const m = ownedSend(l, c.create, false)
  if (!m.ok) return m
  return ok({
    observation: { kind: 'owner_create', owner: m.value.owner, create: c.create },
    cites: [m.value.s],
  })
}

function deriveReadback(
  l: BindingLedger,
  c: { readonly create: string; readonly readback: string },
): Derived {
  const m = ownedSend(l, c.create, false)
  if (!m.ok) return m
  const r = ownedSend(l, c.readback, true)
  if (!r.ok) return r
  const { owner } = m.value
  if (r.value.owner !== owner)
    return no('principal_mismatch', `readback ${c.readback} is another principal's`)
  const known = recordedCreate(l, c.create, owner)
  if (!known.ok) return known
  if (!precedes(m.value.s, r.value.s))
    return no(
      'not_host_ordered',
      `readback ${c.readback} was not sent after create ${c.create} completed`,
    )
  const observation = {
    kind: 'owner_readback' as const,
    owner,
    create: c.create,
    readback: c.readback,
  }
  return ok({ observation, cites: [m.value.s, r.value.s] })
}

function deriveBracket(
  l: BindingLedger,
  c: Extract<BindingObservationClaim, { readonly kind: 'bracket_span' }>,
): Derived {
  const m = ownedSend(l, c.create, false)
  if (!m.ok) return m
  const before = ownedSend(l, c.listBefore, true)
  if (!before.ok) return before
  const after = ownedSend(l, c.listAfter, true)
  if (!after.ok) return after
  const { owner } = m.value
  if (before.value.owner !== owner || after.value.owner !== owner)
    return no('principal_mismatch', 'a bracket list read is another principal’s')
  const known = recordedCreate(l, c.create, owner)
  if (!known.ok) return known
  const l0 = before.value.s.exchange
  const l1 = after.value.s.exchange
  if (
    l0.origin !== l1.origin ||
    l0.pathAndQuery !== l1.pathAndQuery ||
    l0.credentialFingerprint !== l1.credentialFingerprint
  )
    return no(
      'bracket_plane_mismatch',
      'L0 and L1 differ in origin, raw target or recorded credential',
    )
  if (!precedes(before.value.s, m.value.s) || !precedes(m.value.s, after.value.s))
    return no('not_host_ordered', 'the bracket is not L0 < create < L1 in host order')
  const observation = { ...c, owner }
  return ok({ observation, cites: [before.value.s, m.value.s, after.value.s] })
}

function deriveLineage(
  l: BindingLedger,
  c: Extract<BindingObservationClaim, { readonly kind: 'id_lineage' }>,
): Derived {
  const m = ownedSend(l, c.mintedIn, false)
  if (!m.ok) return m
  const { owner } = m.value
  const known = recordedCreate(l, c.mintedIn, owner)
  if (!known.ok) return known
  const to = stampedOf(l, c.carriedBy)
  if (!to.ok) return to
  const mint = m.value.s
  if (
    c.value.trim() === '' ||
    !responseCarries(mint.exchange, c.value) ||
    requestPlanes(mint.exchange, c.value).length > 0
  )
    return no(
      'lineage_value_unseen',
      `create ${c.mintedIn} response does not mint the value unsent`,
    )
  const planes = requestPlanes(to.value.exchange, c.value)
  if (planes.length === 0)
    return no('lineage_value_unseen', `exchange ${c.carriedBy} request does not carry the value`)
  if (!precedes(mint, to.value))
    return no(
      'not_host_ordered',
      `exchange ${c.carriedBy} was not sent after create ${c.mintedIn} completed`,
    )
  // Veto polarity: any other host-recorded exchange carrying the value on any plane that is not strictly after the
  // mint (unstamped, ambiguous, concurrent or earlier) means the value was not first shown by this create.
  const stale = l.exchanges.find(e => {
    if (e.exchangeId === c.mintedIn || !carriesAnywhere(e, c.value)) return false
    const slot = l.slots.get(e.exchangeId)
    return slot?.kind !== 'stamped' || !precedes(mint, slot)
  })
  if (stale !== undefined)
    return no(
      'lineage_value_not_fresh',
      `exchange ${stale.exchangeId} carries the value outside the create's future`,
    )
  const observation = {
    kind: 'id_lineage' as const,
    owner,
    value: c.value,
    mintedIn: c.mintedIn,
    carriedBy: c.carriedBy,
    planes,
  }
  return ok({ observation, cites: [mint, to.value] })
}

function deriveContainment(
  l: BindingLedger,
  c: Extract<BindingObservationClaim, { readonly kind: 'containment_edge' }>,
): Derived {
  const container = ownedSend(l, c.container, false)
  if (!container.ok) return container
  const child = ownedSend(l, c.child, false)
  if (!child.ok) return child
  const { owner } = container.value
  if (child.value.owner !== owner)
    return no('principal_mismatch', `child create ${c.child} is another principal's`)
  const known = recordedCreate(l, c.child, owner)
  if (!known.ok) return known
  const lineage = l.entries.some(
    ({ observation: o }) =>
      o.kind === 'id_lineage' &&
      o.mintedIn === c.container &&
      o.carriedBy === c.child &&
      o.value === c.containerId &&
      o.planes.includes('target'),
  )
  if (!lineage)
    return no(
      'lineage_unrecorded',
      `no recorded id_lineage of ${c.container}'s id into ${c.child}'s request target`,
    )
  const observation = { ...c, owner }
  return ok({ observation, cites: [container.value.s, child.value.s] })
}

function derivePlanted(
  l: BindingLedger,
  c: Extract<BindingObservationClaim, { readonly kind: 'planted_row_custody' }>,
): Derived {
  const held = l.personas.filter(
    p => p.authenticated && (p.seedRows ?? []).some(r => r.plaintext === c.plaintext),
  )
  const handle = held[0]?.seedRows?.find(r => r.plaintext === c.plaintext)
  if (handle === undefined)
    return no('planted_row_unknown', 'no authenticated persona vaults a row for the marker')
  // The one planted-row custody closure (`plantedRowSlotOf` over `sealedPlantedRowOf` / `sameSealedCustody`).
  const slot = plantedRowSlotOf(held, c.plaintext)
  const row = sealedPlantedRowOf(handle)
  if (slot.kind === 'legacy_pk_only')
    return no(
      'planted_row_unsealed',
      'a holder vaults only a legacy { table, pk } handle (no column custody)',
    )
  if (slot.kind === 'none' || row === null)
    return no('planted_custody_disagreement', 'holders vault different rows for one marker')
  const holders = [...new Set(held.map(personaKey))].sort()
  const r = ownedSend(l, c.readback, true)
  if (!r.ok) return r
  if (!holders.includes(r.value.owner))
    return no('principal_mismatch', `readback ${c.readback} is a non-holder's`)
  const rb = r.value.s.exchange
  if (
    !responseCarries(rb, c.plaintext) ||
    !responseCarries(rb, row.pk) ||
    requestPlanes(rb, c.plaintext).length > 0
  )
    return no(
      'lineage_value_unseen',
      `readback ${c.readback} does not return the marker and pk unsent`,
    )
  const foreign = l.exchanges.find(e => {
    if (requestPlanes(e, c.plaintext).length === 0) return false
    const slot = l.slots.get(e.exchangeId)
    const who = slot?.kind === 'stamped' ? principalOf(l, e) : null
    return who === null || !holders.includes(who)
  })
  if (foreign !== undefined)
    return no(
      'planted_marker_sent_by_non_holder',
      `exchange ${foreign.exchangeId} sent the marker outside custody`,
    )
  const observation = { kind: 'planted_row_custody' as const, holders, row, readback: c.readback }
  return ok({ observation, cites: [r.value.s] })
}

/**
 * DB-BINDING S1: the host's DB span of an owner create `create` and a probe: the create is a recorded owner create, the
 * probe a host-stamped exchange sent after it completed. The kernel re-judges every DB read (`attestDbOwnerCreate`).
 */
function deriveDbCreate(
  l: BindingLedger,
  c: Extract<BindingObservationClaim, { readonly kind: 'db_create_span' }>,
): Derived {
  const { createExchangeId: create, probeExchangeId: probe } = c.span
  const m = ownedSend(l, create, false)
  if (!m.ok) return m
  const known = recordedCreate(l, create, m.value.owner)
  if (!known.ok) return known
  const p = stampedOf(l, probe)
  if (!p.ok) return p
  if (!precedes(m.value.s, p.value))
    return no('not_host_ordered', `probe ${probe} was not sent after create ${create} completed`)
  const observation = {
    kind: 'db_create_span' as const,
    owner: m.value.owner,
    create,
    probe,
    span: c.span,
  }
  return ok({ observation, cites: [m.value.s, p.value] })
}

function derive(l: BindingLedger, c: BindingObservationClaim): Derived {
  switch (c.kind) {
    case 'owner_create':
      return deriveCreate(l, c)
    case 'owner_readback':
      return deriveReadback(l, c)
    case 'bracket_span':
      return deriveBracket(l, c)
    case 'id_lineage':
      return deriveLineage(l, c)
    case 'containment_edge':
      return deriveContainment(l, c)
    case 'planted_row_custody':
      return derivePlanted(l, c)
    case 'db_create_span':
      return deriveDbCreate(l, c)
    default:
      return assertNever(c, 'BindingObservationClaim')
  }
}

/** Record one claim: re-checked against host custody, recorded on success, logged as a typed refusal otherwise. */
export function recordBindingObservation(
  l: BindingLedger,
  claim: BindingObservationClaim,
): BindingLedgerStep {
  const d = derive(l, claim)
  const refuse = (code: BindingLedgerRefusalCode, detail: string): BindingLedgerStep => {
    const refusal = { claim, code, detail }
    return { kind: 'refused', ledger: { ...l, refusals: [...l.refusals, refusal] }, refusal }
  }
  if (!d.ok) return refuse(d.code, d.detail)
  const { observation, cites } = d.value
  if (l.entries.some(x => sameObservation(x.observation, observation)))
    return refuse('duplicate_observation', `${observation.kind} is already recorded`)
  const anchor = cites.reduce((a, b) => (b.span.doneOrder > a.span.doneOrder ? b : a)).span
  const entry = { observation, anchor }
  return { kind: 'recorded', ledger: { ...l, entries: [...l.entries, entry] }, entry }
}

/** Rank of an observation at one anchor: causes (creates, lineage) before what they justify. */
const KIND_RANK: Readonly<Record<BindingObservation['kind'], number>> = {
  owner_create: 0,
  id_lineage: 1,
  owner_readback: 2,
  bracket_span: 3,
  containment_edge: 4,
  planted_row_custody: 5,
  db_create_span: 6,
}

const compareEntries = (a: BindingLedgerEntry, b: BindingLedgerEntry): number => {
  const order =
    a.anchor.doneOrder - b.anchor.doneOrder ||
    a.anchor.sentOrder - b.anchor.sentOrder ||
    KIND_RANK[a.observation.kind] - KIND_RANK[b.observation.kind]
  if (order !== 0) return order
  const ka = JSON.stringify(a.observation)
  const kb = JSON.stringify(b.observation)
  return ka < kb ? -1 : ka > kb ? 1 : 0
}

function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object' && !Object.isFrozen(value)) {
    Object.freeze(value)
    for (const v of Object.values(value)) deepFreeze(v)
  }
  return value
}

/** Seal the ledger: entries in deterministic host order (independent of record order), deep-frozen copies. */
export function sealBindingLedger(l: BindingLedger): SealedBindingLedger {
  const entries = structuredClone([...l.entries]).sort(compareEntries)
  return deepFreeze({ entries, refusals: structuredClone([...l.refusals]) })
}

/**
 * What a seal is taken over: `live` = the round's host custody + the settlement's claims (each re-checked); `replay` =
 * a recorded sealed ledger (KIS capsule), re-sealed into the identical canonical host order, deep-frozen.
 */
export type HostBindingLedgerSeal =
  | {
      readonly kind: 'live'
      readonly source: BindingLedgerSource
      readonly claims: readonly BindingObservationClaim[]
    }
  | { readonly kind: 'replay'; readonly recorded: SealedHostBindingLedger }

/** Every exchange id one observation cites. */
function citedIds(o: BindingObservation): readonly string[] {
  switch (o.kind) {
    case 'owner_create':
      return [o.create]
    case 'owner_readback':
      return [o.create, o.readback]
    case 'bracket_span':
      return [o.listBefore, o.create, o.listAfter]
    case 'id_lineage':
      return [o.mintedIn, o.carriedBy]
    case 'containment_edge':
      return [o.container, o.child]
    case 'planted_row_custody':
      return [o.readback]
    case 'db_create_span':
      return [o.create, o.probe]
    default:
      return assertNever(o, 'BindingObservation')
  }
}

/**
 * OB R6: the broker-attested credential carriers of one exchange (`wireHeaders`), never the script-authored
 * `rawRequestHeaders`: each header name the broker attested it added to the wire (`wireRequest.hostAddedHeaders`) that
 * the kernel's credential predicate accepts, valued with the host credential stamp of the exchange's attested
 * fingerprint (`credentialStamp`: a digest, never a secret). An unattested or credential-free exchange carries none.
 */
function brokerCredentialLines(e: RecordedProveExchange): WireHeaderLine[] {
  const added = e.wireRequest?.hostAddedHeaders ?? []
  const fp = e.credentialFingerprint?.trim() ?? ''
  if (fp === '') return []
  const isCredential = exchangeAuthHeaderPredicate({ attestedAuthHeaders: added })
  const value = credentialStamp('wire', fp)
  return added.filter(isCredential).map(name => ({ name, value }))
}

function principalsOf(l: BindingLedger): SealedBindingPrincipal[] {
  const ids = new Set(l.entries.flatMap(x => citedIds(x.observation)))
  return [...ids].flatMap(id => {
    const slot = l.slots.get(id)
    if (slot?.kind !== 'stamped') return []
    const e = slot.exchange
    return [
      {
        span: slot.span,
        principal: principalOf(l, e),
        roleTier: e.actorRole,
        wireHeaders: brokerCredentialLines(e),
        credentialFingerprint: e.credentialFingerprint,
      },
    ]
  })
}

const comparePrincipals = (a: SealedBindingPrincipal, b: SealedBindingPrincipal): number =>
  a.span.sentOrder - b.span.sentOrder ||
  a.span.doneOrder - b.span.doneOrder ||
  (a.span.exchangeId < b.span.exchangeId ? -1 : a.span.exchangeId > b.span.exchangeId ? 1 : 0)

/**
 * Seal the host binding ledger (OB-W1C): live, every claim is re-checked against host custody in order (refusals kept),
 * and each cited exchange's role tier, broker-attested credential carriers (`brokerCredentialLines`) and credential
 * fingerprint are sealed beside the stream; on replay the recorded ledger is re-sealed into the same canonical order,
 * so live and replay carry the identical value.
 */
export function sealHostBindingLedger(seal: HostBindingLedgerSeal): SealedHostBindingLedger {
  switch (seal.kind) {
    case 'live': {
      let l = openBindingLedger(seal.source)
      for (const claim of seal.claims) l = recordBindingObservation(l, claim).ledger
      const principals = structuredClone(principalsOf(l)).sort(comparePrincipals)
      return deepFreeze({ ...sealBindingLedger(l), principals })
    }
    case 'replay': {
      const { entries, refusals, principals } = structuredClone(seal.recorded)
      return deepFreeze({
        entries: [...entries].sort(compareEntries),
        refusals: [...refusals],
        principals: [...principals].sort(comparePrincipals),
      })
    }
    default:
      return assertNever(seal, 'HostBindingLedgerSeal')
  }
}

/**
 * Scalars `e`'s response names: the last path segment a created `Location` (`201` or PRG) minted, and every JSON body
 * leaf spelled as its JSON text reads (none when not JSON, a duplicate key, or a walk past the registered ceilings:
 * never a partial leaf set).
 */
function responseScalars(e: RecordedProveExchange): readonly string[] {
  const creates = e.status === 201 || exchangeIsPostRedirectGet(e)
  const minted = creates ? mintedLocationSegmentsOf(e).at(-1) : undefined
  const named = minted === undefined ? [] : [minted.value]
  const doc = parseWireJsonText(e.responseBody)
  if (doc.kind !== 'unique') return named
  const out: string[] = []
  const walk = walkJsonBounded(
    doc.value,
    leafVisitor(v => {
      if (typeof v !== 'boolean') out.push(String(v))
    }),
  )
  return walk.kind === 'complete' ? [...named, ...out] : named
}

/**
 * OB R4 live containment producer: the `owner_create` / `id_lineage` / `containment_edge` claims of the container chain
 * of child create `child`. A container candidate of a create is an earlier-recorded non-replay-safe exchange by the
 * same sender whose response ({@link responseScalars}) names a scalar spelled exactly as one URI-decoded path segment of
 * the create's request target. Only IMMEDIATE containers are claimed (a candidate that is itself a transitive container of another candidate
 * of the same create sits further out the chain), each container is walked outward the same way, and every exchange is
 * walked at most once. These are candidates only: the ledger re-checks each claim against host custody (principal, host
 * order, a fresh unsent mint, the target lineage plane) and keeps an unprovable one as a typed refusal, and the kernel's
 * containment leg fails closed on two containers of one child, so a candidate never decides a binding.
 */
export function containmentChainClaims(
  exchanges: readonly RecordedProveExchange[],
  child: RecordedProveExchange,
): BindingObservationClaim[] {
  const rank = new Map<string, number>()
  exchanges.forEach((e, i) => rank.set(e.exchangeId, rank.get(e.exchangeId) ?? i))
  const scalars = new Map<string, readonly string[]>()
  const scalarsOf = (e: RecordedProveExchange) => {
    const had = scalars.get(e.exchangeId)
    if (had !== undefined) return had
    const out = [...new Set(responseScalars(e))]
    scalars.set(e.exchangeId, out)
    return out
  }
  const direct = new Map<string, readonly { e: RecordedProveExchange; ids: string[] }[]>()
  const candidatesOf = (x: RecordedProveExchange) => {
    const had = direct.get(x.exchangeId)
    if (had !== undefined) return had
    const segments = new Set(pathSegmentsOf(x.path).filter(s => s !== ''))
    const before = rank.get(x.exchangeId) ?? -1
    const out = exchanges.flatMap(e => {
      if (
        e.exchangeId === x.exchangeId ||
        (rank.get(e.exchangeId) ?? before) >= before ||
        e.actorPersona !== x.actorPersona ||
        isReplaySafeReadMethod(e.method)
      )
        return []
      const ids = scalarsOf(e).filter(v => segments.has(v))
      return ids.length === 0 ? [] : [{ e, ids }]
    })
    direct.set(x.exchangeId, out)
    return out
  }
  // Transitive containers of `x` (record order strictly decreases along every hop, so the walk terminates).
  const outer = (x: RecordedProveExchange): ReadonlySet<string> => {
    const seen = new Set<string>()
    const stack = [x]
    for (let at = stack.pop(); at !== undefined; at = stack.pop())
      for (const { e } of candidatesOf(at))
        if (!seen.has(e.exchangeId)) {
          seen.add(e.exchangeId)
          stack.push(e)
        }
    return seen
  }
  const claims: BindingObservationClaim[] = []
  const walked = new Set<string>([child.exchangeId])
  const queue: RecordedProveExchange[] = [child]
  for (let at = queue.shift(); at !== undefined; at = queue.shift()) {
    const carrier = at
    const found = candidatesOf(carrier)
    const further = new Set(found.flatMap(({ e }) => [...outer(e)]))
    for (const { e, ids } of found) {
      if (further.has(e.exchangeId)) continue
      if (!walked.has(e.exchangeId)) {
        walked.add(e.exchangeId)
        queue.push(e)
        claims.push({ kind: 'owner_create', create: e.exchangeId })
      }
      for (const value of ids) {
        claims.push({
          kind: 'id_lineage',
          value,
          mintedIn: e.exchangeId,
          carriedBy: carrier.exchangeId,
        })
        claims.push({
          kind: 'containment_edge',
          container: e.exchangeId,
          containerId: value,
          child: carrier.exchangeId,
        })
      }
    }
  }
  return claims
}

/**
 * OB R6 live bracket producer: the `bracket_span` claims of owner create `create` for canary `canary`. Per recorded read
 * plane (origin + raw target + credential fingerprint) of the create's own sender, the TIGHTEST bracket is claimed: the
 * last replay-safe 2xx read recorded before the create (`L0`, its response not carrying the canary) and the first one
 * recorded after it (`L1`, its response carrying the canary). Candidates only: the ledger re-checks principal, host
 * order and the plane, the kernel admits the bracket only on one broker-attested credential (`wireHeaders`), and its
 * creation bracket re-proves every wire leg (`bindCreationBracket`).
 */
export function bracketSpanClaims(
  exchanges: readonly RecordedProveExchange[],
  create: RecordedProveExchange,
  canary: string,
): BindingObservationClaim[] {
  const at = exchanges.indexOf(create)
  if (at < 0 || canary.trim() === '' || create.credentialFingerprint === null) return []
  const planeOf = (e: RecordedProveExchange) =>
    JSON.stringify([e.origin, e.pathAndQuery, e.credentialFingerprint])
  const reads = exchanges.flatMap((e, i) =>
    e.actorPersona === create.actorPersona &&
    e.credentialFingerprint !== null &&
    isReplaySafeReadMethod(e.method) &&
    e.status >= 200 &&
    e.status < 300
      ? [{ e, i, plane: planeOf(e), shows: carriesCanaryBytes(e.responseBody, canary) }]
      : [],
  )
  const claims: BindingObservationClaim[] = []
  for (const plane of new Set(reads.map(r => r.plane))) {
    const on = reads.filter(r => r.plane === plane)
    const before = on.filter(r => r.i < at).at(-1)
    const after = on.find(r => r.i > at)
    if (before === undefined || after === undefined || before.shows || !after.shows) continue
    claims.push({
      kind: 'bracket_span',
      listBefore: before.e.exchangeId,
      create: create.exchangeId,
      listAfter: after.e.exchangeId,
    })
  }
  return claims
}
