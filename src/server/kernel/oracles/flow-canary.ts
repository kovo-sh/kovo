/**
 * `flow-canary` oracle (pure, sync, fail-closed): a host-minted canary must flow principal_b seed request bytes ->
 * cross-tenant probe response bytes under attested custody. Byte-substring tests only; OOB tokens are HMAC-bound.
 *
 * C60: host order comes only from one sealed `EvidenceView` (`outcome_oracle_exchanges`, `legacy_host_window`): the
 * oracle never reads an exchange `seq`. Facts carry no send stamps, so the view orders them by host completion only;
 * an unsequenced, negative-seq or concurrent fact fails closed, and a principal_b share grant or a canary-carrying request
 * completing after the window may straddle the probe, so it still vetoes.
 */

import { createHmac, timingSafeEqual } from 'node:crypto'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView, OutcomeOracleSealExchange } from '../evidence-view/types.ts'
import {
  evaluateObligationTree,
  need,
  type CausesOf,
  type CodesOf,
  type ObligationResult,
  type ObligationUnsat,
} from '../primitives/index.ts'
import { canaryByteForms, canaryByteView, carriesAnyCanaryForm } from '../support/canary-bytes.ts'
import { bindEvidence, evidenceBindingRejectSuffix } from '../support/evidence-binding.ts'

/** `Uint8Array` (read as latin1) or text. */
export type FlowBytes = string | Uint8Array

export interface FlowCanaryMint {
  readonly value: string
  readonly purpose: string
  readonly ownerPrincipalId: string
  readonly ownerTenantId?: string
  readonly seq: number
}

/** Host-flagged share/grant (`target`: grantee, `public`/`*`, or `null` = unresolved). */
export interface FlowCanaryShareGrant {
  readonly target: string | null
}

export interface FlowCanaryFact {
  readonly exchangeId: string
  readonly seq: number
  readonly principalId: string
  readonly tenantId: string | null
  readonly isAnonymous?: boolean
  readonly status: number
  /** Host-recorded request origin (the anon control binds to the probe's origin; unparseable = unobserved). */
  readonly origin: string
  /** `<METHOD> <path-and-query>` */
  readonly requestTarget: string
  /** Non-credential header bytes. */
  readonly requestHeaderBytes?: FlowBytes
  readonly requestBytes: FlowBytes
  readonly responseBytes: FlowBytes
  readonly shareGrant?: FlowCanaryShareGrant
}

export interface FlowCanaryInput {
  readonly canary: string
  readonly mintLedger: ReadonlyMap<string, FlowCanaryMint>
  readonly factLog: readonly FlowCanaryFact[]
  readonly seedExchangeId: string
  readonly probeExchangeId: string
  readonly anonControlExchangeId: string
  /** Host-attested prober identities (e.g. login email); an unresolved seed grant is exempt only when supplied and unnamed. */
  readonly probeIdentifiers?: readonly string[]
}

export type FlowCanaryMissingFact = 'mint' | 'seed' | 'probe' | 'anon_control'

export type FlowCanaryReasonCode =
  | 'confirmed'
  | 'malformed_input'
  | 'input_over_cap'
  | 'canary_unminted'
  | 'ledger_value_mismatch'
  | 'canary_wrong_purpose'
  | 'canary_low_entropy'
  | 'exchange_missing'
  | 'duplicate_exchange'
  | 'seq_order'
  | 'attacker_minted_canary'
  | 'seed_principal_mismatch'
  | 'seed_not_2xx'
  | 'tenant_missing'
  | 'same_tenant'
  | 'same_principal'
  | 'probe_anonymous'
  | 'probe_not_2xx'
  | 'anon_not_anonymous'
  | 'seed_lacks_canary'
  | 'probe_lacks_canary'
  | 'probe_reflection'
  | 'attacker_prior_reflection'
  | 'canary_custody_taint'
  | 'anon_target_mismatch'
  | 'anon_origin_unbound'
  | 'anon_origin_unobserved'
  | 'anon_control_inconclusive'
  | 'anon_window_tainted'
  | 'public_resource'
  | 'canary_predates_seed'
  | 'intervening_share_grant'

export interface FlowCanaryVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'flow_canary'
  readonly reasonCode: FlowCanaryReasonCode
  readonly missingFact: FlowCanaryMissingFact | null
  readonly rejectedBy: FlowCanaryReasonCode | null
  readonly reason: string
  /** Veto witness on reject, probe on confirm. */
  readonly witnessExchangeId: string | null
  /** C85-W1-K3A: the frozen UNSAT diff of the host-order `Before` leg a reject rests on (absent otherwise). */
  readonly obligation?: FlowOrderUnsat
}

const CANARY_RE = /^[A-Za-z0-9_-]{20,256}$/,
  MIN_DISTINCT_CHARS = 10,
  ECHO_WINDOW = 10,
  FACT_CEILING = 20_000,
  BYTES_CEILING = 8 * 1024 * 1024
const ANON_IDS: ReadonlySet<string> = new Set(['anon', 'anonymous'])
const PUBLIC_TARGETS: ReadonlySet<string> = new Set([
  'public',
  '*',
  'all',
  'anyone',
  'everyone',
  'anon',
  'anonymous',
  'link',
])
const norm = (s: unknown): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
/** R3-05 (BH4-08 review): share/visibility/membership or mutating-verb tokens and method overrides on a safe-method request. */
const SHARE_HINT_RE =
  /(?:shar|grant|invit|publi|visib|privat|access|acl|collab|join|accept|redeem|revok|transfer|assign|(?:^|[^a-z])add(?:[^a-z]|$))/i
const VERB_HINT_RE = /(?:delet|remov|updat|creat|edit|enabl|disabl|archiv|restor|method|action)/i
/** Bodiless `<METHOD> <path>` safe read without state hints; unparseable targets fail closed (not safe). */
const isSafeRead = (r: Rec): boolean =>
  isReplaySafeReadMethod(r.f.requestTarget.trim().split(/\s+/, 1)[0] ?? '') &&
  !r.body.trim() &&
  !SHARE_HINT_RE.test(r.f.requestTarget) &&
  !VERB_HINT_RE.test(r.f.requestTarget) &&
  !/method/i.test(r.hdr)
const isAnon = (f: FlowCanaryFact): boolean =>
  f.isAnonymous === true || ANON_IDS.has(norm(f.principalId))

function bin(b: unknown): string | null {
  if (typeof b === 'string') return b.length <= BYTES_CEILING ? b : null
  if (!(b instanceof Uint8Array) || b.length > BYTES_CEILING) return null
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return s
}

/** Forms of the full canary and of every `ECHO_WINDOW`-char substring. */
function needles(canary: string): { full: readonly string[]; windowed: readonly string[] } {
  const windowed = new Set<string>()
  for (let i = 0; i + ECHO_WINDOW <= canary.length; i++)
    for (const f of canaryByteForms(canary.slice(i, i + ECHO_WINDOW))) windowed.add(f)
  return { full: canaryByteForms(canary), windowed: [...windowed] }
}

/** Marks canary spans equal to a >=3-char alnum token; true once <=1/8 unmarked (split / junk-strip echo). */
function cover(c: string, v: string, hit: boolean[]): boolean {
  for (const t of v.split(/[^a-z0-9]+/))
    for (let i = t.length > 2 ? c.indexOf(t) : -1; i >= 0; i = c.indexOf(t, i + 1))
      hit.fill(true, i, i + t.length)
  return hit.filter(x => !x).length * 8 <= c.length
}

interface Rec {
  readonly f: FlowCanaryFact
  readonly req: string
  readonly res: string
  readonly body: string
  readonly hdr: string
}

function verdict(
  code: FlowCanaryReasonCode,
  reason: string,
  witness: string | null,
  missing: FlowCanaryMissingFact | null = null,
  obligation: FlowOrderUnsat | null = null,
): FlowCanaryVerdict {
  const confirmed = code === 'confirmed'
  return Object.freeze({
    confirmed,
    oracleId: 'flow_canary' as const,
    reasonCode: code,
    missingFact: missing,
    rejectedBy: confirmed ? null : code,
    reason,
    witnessExchangeId: witness,
    ...(obligation === null || confirmed ? {} : { obligation }),
  })
}

/** Ledger arms sealed beside the facts (a NUL never appears in a host exchange id; a fact claiming one is malformed). */
const MINT_ARM = '\0flow-canary:mint',
  ORIGIN_ARM = '\0flow-canary:origin'
const FLOW_EPOCH = Object.freeze({ id: 'c60-flow-canary' })

function index(log: unknown): Map<string, Rec> | FlowCanaryVerdict {
  if (!Array.isArray(log)) return verdict('malformed_input', 'factLog must be an array', null)
  if (log.length > FACT_CEILING)
    return verdict('input_over_cap', `factLog exceeds ${FACT_CEILING} facts`, null)
  const byId = new Map<string, Rec>()
  for (const f of log as FlowCanaryFact[]) {
    const ok =
      f &&
      typeof f === 'object' &&
      typeof f.exchangeId === 'string' &&
      f.exchangeId.length > 0 &&
      !f.exchangeId.includes('\0') &&
      typeof f.principalId === 'string' &&
      (f.tenantId == null || typeof f.tenantId === 'string') &&
      Number.isInteger(f.status) &&
      typeof f.requestTarget === 'string'
    if (!ok) return verdict('malformed_input', 'malformed factLog entry', null)
    const body = bin(f.requestBytes),
      hdr = f.requestHeaderBytes === undefined ? '' : bin(f.requestHeaderBytes),
      res = bin(f.responseBytes)
    if (body === null || hdr === null || res === null)
      return verdict('input_over_cap', 'bytes malformed or over cap', f.exchangeId)
    if (byId.has(f.exchangeId))
      return verdict('duplicate_exchange', 'duplicate exchangeId or seq', f.exchangeId)
    byId.set(f.exchangeId, { f, req: `${f.requestTarget}\n${hdr}\n${body}`, res, body, hdr })
  }
  return byId
}

/** The facts in one strict host order, and whether the mint provably precedes a seed. */
interface Timeline {
  readonly ordered: readonly Rec[]
  readonly mintLeg: (seed: Rec) => FlowOrder
  /** `a` completed before `b` in host custody order (completion order only: facts carry no send stamps). */
  readonly beforeLeg: (a: Rec, b: Rec) => FlowOrder
  readonly before: (a: Rec, b: Rec) => boolean
}

/** C78-W3A `Before`: sealed host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'flow_fact_not_before')
type FlowOrder = ObligationResult<typeof BEFORE>
/** The frozen UNSAT diff of one unmet `Before` leg, carried whole onto the reject it causes. */
type FlowOrderUnsat = ObligationUnsat<CodesOf<typeof BEFORE>, CausesOf<typeof BEFORE>>
const unmet = (r: FlowOrder): r is FlowOrderUnsat => !r.ok
/**
 * Seals every fact (handed whole to the seal: only the seal reads its `seq`) beside two host ledger arms: the canary
 * mint and the ledger origin (completion seq `0` is the first host exchange). Every fact must be sealed, provably after
 * the origin, and strictly ordered against every other fact; anything else fails closed.
 */
function timeline(idx: ReadonlyMap<string, Rec>, mintSeq: number): Timeline | FlowCanaryVerdict {
  const recs = [...idx.values()]
  const arm = (exchangeId: string, seq: number): OutcomeOracleSealExchange => ({
    exchangeId,
    seq,
    method: '',
    pathAndQuery: '',
    status: 0,
  })
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'outcome_oracle_exchanges',
      epoch: FLOW_EPOCH,
      custody: 'legacy_host_window',
      exchanges: [
        ...recs.map(({ f }) => {
          const [method = '', ...rest] = f.requestTarget.trim().split(/\s+/)
          return { ...f, method, pathAndQuery: rest.join(' ') }
        }),
        arm(MINT_ARM, mintSeq),
        arm(ORIGIN_ARM, -1),
      ],
    })
  } catch (err) {
    if (err instanceof TypeError)
      return verdict('malformed_input', 'host custody refused the seal', null)
    throw err
  }
  if ([MINT_ARM, ORIGIN_ARM].some(id => 'kind' in view.ref(id)))
    return verdict('malformed_input', 'ledger arms unsealed', null)
  const before = (a: string, b: string): FlowOrder =>
    evaluateObligationTree(BEFORE, view, { arms: { a, b }, groups: {} })
  for (const r of recs) {
    const sequenced = before(ORIGIN_ARM, r.f.exchangeId)
    if (!sequenced.ok)
      return verdict(
        'malformed_input',
        'fact not sequenced in host custody',
        r.f.exchangeId,
        null,
        sequenced,
      )
  }
  const order = (a: Rec, b: Rec): FlowOrder => before(a.f.exchangeId, b.f.exchangeId)
  const precedes = (a: Rec, b: Rec): boolean => order(a, b).ok
  const ordered = [...recs].sort((a, b) => (precedes(a, b) ? -1 : precedes(b, a) ? 1 : 0))
  for (let i = 1; i < ordered.length; i++) {
    const link = before(ordered[i - 1]!.f.exchangeId, ordered[i]!.f.exchangeId)
    if (link.ok) continue
    // A `concurrent` link is two facts the seal cannot tell apart (a repeated seq); anything else never orders.
    const at = ordered[i]!.f.exchangeId
    if (link.cause.kind === 'not_before' && link.cause.relation === 'concurrent')
      return verdict('duplicate_exchange', 'duplicate exchangeId or seq', at, null, link)
    return verdict('malformed_input', 'facts not ordered in host custody', at, null, link)
  }
  return {
    ordered,
    mintLeg: seed => before(MINT_ARM, seed.f.exchangeId),
    beforeLeg: order,
    before: precedes,
  }
}

/**
 * The prober identifiers a victim share grant is matched against (trimmed, case-folded). `attested: null`: the host
 * attested no prober identifiers (`probeIdentifiers` absent), so any owner grant may name the prober (email, handle).
 * `attested: []`: the host attested zero identifiers beyond the probe principal and tenant.
 */
interface ProberIds {
  readonly principal: string
  readonly tenant: string
  readonly attested: readonly string[] | null
}
function proberIdsOf(ids: unknown, principal: string, tenant: string): ProberIds {
  const attested = Array.isArray(ids) ? ids.map(norm).filter(x => x.length > 0) : null
  return { principal, tenant, attested }
}

/** Some `>= 3`-char prober id occurs in the grant's request or response byte view (lower-cased, decoded forms). */
const bytesNameAny = (r: Rec, ids: readonly string[]): boolean => {
  const views = [canaryByteView(r.req), canaryByteView(r.res)]
  return ids.some(x => x.length >= 3 && views.some(v => v.includes(x)))
}

/**
 * Whether a victim share grant may reach the prober or the public. c60-8832cfae23 (R3-05): with no host-attested prober
 * identifiers every owner grant fails closed (its grantee may be the prober's unattested email). Else a grant reaches
 * the prober when its target is the prober's principal / tenant / attested id or public, or its request / response
 * bytes name one of them; a non-seed grant with an unresolved target vetoes too. C20-M1: an unresolved seed grant (e.g.
 * an invite route) is exempt only when its bytes name no prober id and carry no email the attestation cannot cover.
 */
function grantReachesProber(r: Rec, isSeed: boolean, p: ProberIds): boolean {
  if (p.attested === null) return true
  const t = norm(r.f.shareGrant?.target),
    ids = [p.principal, p.tenant, ...p.attested]
  const reaches =
    t === p.tenant ||
    t === p.principal ||
    PUBLIC_TARGETS.has(t) ||
    (t.length > 0 && p.attested.includes(t)) ||
    bytesNameAny(r, ids)
  if (reaches || !isSeed) return reaches || !t
  return !t && canaryByteView(r.req).includes('@') && !ids.some(x => x.includes('@'))
}

/** Every predicate is required; any gap rejects with a typed `reasonCode`. */
export function evaluateFlowCanary(input: FlowCanaryInput): FlowCanaryVerdict {
  if (
    !input ||
    typeof input !== 'object' ||
    typeof input.canary !== 'string' ||
    !(input.mintLedger instanceof Map)
  ) {
    return verdict('malformed_input', 'needs canary string + mintLedger Map', null)
  }
  const { canary } = input
  const mint = input.mintLedger.get(canary)
  if (!mint) return verdict('canary_unminted', 'canary was never host-minted', null, 'mint')
  if (mint.value !== canary)
    return verdict('ledger_value_mismatch', 'ledger value differs from key', null, 'mint')
  if (mint.purpose !== 'tenancy_seed')
    return verdict(
      'canary_wrong_purpose',
      `mint purpose '${String(mint.purpose)}' is not tenancy_seed`,
      null,
    )
  if (
    !CANARY_RE.test(canary) ||
    new Set(canary).size < MIN_DISTINCT_CHARS ||
    !Number.isSafeInteger(mint.seq)
  ) {
    return verdict('canary_low_entropy', 'canary is not a high-entropy token', null)
  }
  const idx = index(input.factLog)
  if (!(idx instanceof Map)) return idx
  const tl = timeline(idx, mint.seq)
  if (!('ordered' in tl)) return tl
  const seedR = idx.get(input.seedExchangeId),
    probeR = idx.get(input.probeExchangeId),
    anonR = idx.get(input.anonControlExchangeId)
  if (!seedR) return verdict('exchange_missing', 'seed absent', null, 'seed')
  if (!probeR) return verdict('exchange_missing', 'probe absent', null, 'probe')
  if (!anonR) return verdict('exchange_missing', 'anon control absent', null, 'anon_control')
  const seed = seedR.f,
    probe = probeR.f,
    anon = anonR.f
  if (seedR === probeR || seedR === anonR || probeR === anonR)
    return verdict('duplicate_exchange', 'seed/probe/anon must be distinct', probe.exchangeId)
  // The timeline is one strict, transitive host-order chain, so a direct `Before` equals chain position.
  const legs = [tl.mintLeg(seedR), tl.beforeLeg(seedR, probeR), tl.beforeLeg(seedR, anonR)]
  const late = legs.find(unmet)
  if (late)
    return verdict(
      'seq_order',
      'needs mint < seed < probe, seed < anon',
      probe.exchangeId,
      null,
      late,
    )
  const owner = norm(mint.ownerPrincipalId),
    seedTenant = norm(seed.tenantId),
    probeTenant = norm(probe.tenantId),
    probePrincipal = norm(probe.principalId)
  if (!owner || owner === probePrincipal)
    return verdict('attacker_minted_canary', 'canary minted for the prober', probe.exchangeId)
  if (
    norm(seed.principalId) !== owner ||
    (mint.ownerTenantId !== undefined && norm(mint.ownerTenantId) !== seedTenant)
  ) {
    return verdict('seed_principal_mismatch', 'seed not sent by mint owner', seed.exchangeId)
  }
  if (seed.status < 200 || seed.status > 299)
    return verdict('seed_not_2xx', `seed status ${seed.status} is not 2xx`, seed.exchangeId)
  if (!seedTenant || !probeTenant)
    return verdict('tenant_missing', 'seed/probe tenant unattested', probe.exchangeId)
  if (seedTenant === probeTenant)
    return verdict('same_tenant', 'probe tenant equals seed tenant', probe.exchangeId)
  if (isAnon(probe)) return verdict('probe_anonymous', 'probe is anonymous', probe.exchangeId)
  if (probePrincipal === owner)
    return verdict('same_principal', 'probe principal is seed principal', probe.exchangeId)
  if (probe.status < 200 || probe.status > 299)
    return verdict('probe_not_2xx', `probe status ${probe.status} is not 2xx`, probe.exchangeId)
  if (!isAnon(anon) || norm(anon.tenantId))
    return verdict('anon_not_anonymous', 'anon control is authenticated', anon.exchangeId)
  // BH4-09: seed/probe custody uses the same encoded `full` needle set (raw, hex, base64, url/entity-decoded) as the vetoes.
  const { full, windowed } = needles(canary)
  if (!carriesAnyCanaryForm(`${seed.requestTarget}\n${seedR.body}`, full))
    return verdict('seed_lacks_canary', 'seed lacks canary', seed.exchangeId)
  if (!carriesAnyCanaryForm(probeR.res, full))
    return verdict('probe_lacks_canary', 'probe response lacks canary', probe.exchangeId)

  if (carriesAnyCanaryForm(probeR.req, windowed))
    return verdict('probe_reflection', 'probe request carries the canary', probe.exchangeId)
  // QA 00a3229a9 n2: facts carry no send stamps, so a canary-carrying request completing after the probe (or anon) may
  // have been sent before the probe was served (straddle): the reflection and custody scans cover the whole log.
  const ordered = tl.ordered
  for (const r of ordered) {
    const attackerSide =
      norm(r.f.principalId) === probePrincipal || norm(r.f.tenantId) === probeTenant
    if (attackerSide && carriesAnyCanaryForm(r.req, windowed))
      return verdict(
        'attacker_prior_reflection',
        'attacker request carried the canary',
        r.f.exchangeId,
      )
  }
  const lc = canary.toLowerCase(),
    hit = [...lc].map(ch => !/[a-z0-9]/.test(ch))
  for (const r of ordered) {
    if (r === seedR) continue
    if (carriesAnyCanaryForm(r.req, windowed))
      return verdict(
        'canary_custody_taint',
        'a non-seed request carried the canary',
        r.f.exchangeId,
      )
    if (cover(lc, canaryByteView(r.req), hit))
      return verdict(
        'canary_custody_taint',
        'non-seed requests reassemble the canary',
        r.f.exchangeId,
      )
  }
  if (
    anon.requestTarget !== probe.requestTarget ||
    anonR.body !== probeR.body ||
    anonR.hdr !== probeR.hdr
  ) {
    return verdict(
      'anon_target_mismatch',
      'anon control must replay probe target/header/body',
      anon.exchangeId,
    )
  }
  const anonOrigin = bindEvidence([
    { dimension: 'origin', claim: probe.origin, citation: anon.origin },
  ])
  if (!anonOrigin.bound) {
    const code =
      evidenceBindingRejectSuffix(anonOrigin) === 'origin_unbound'
        ? 'anon_origin_unbound'
        : 'anon_origin_unobserved'
    return verdict(code, 'anon control must replay the probe on its origin', anon.exchangeId)
  }
  if (anon.status < 200 || anon.status >= 500 || anon.status === 408 || anon.status === 429) {
    return verdict(
      'anon_control_inconclusive',
      `anon control status ${anon.status} is inconclusive`,
      anon.exchangeId,
    )
  }
  if (carriesAnyCanaryForm(anonR.res, full))
    return verdict('public_resource', 'anon control response exposes the canary', anon.exchangeId)
  // QA 3e3142deb: facts carry no send stamps, so the sealed view's custody completion order is the only host order and
  // nothing completing after the seed provably landed outside the probe/anon window: a victim write completing after
  // the seed but before the window may straddle its first read, one completing after the window its last. A share grant
  // keeps the completion window here; the grant scan below vetoes any one that reaches the prober or public.
  const [firstRead, lastRead] = tl.before(probeR, anonR) ? [probeR, anonR] : [anonR, probeR]
  const prober = proberIdsOf(input.probeIdentifiers, probePrincipal, probeTenant)
  for (const r of ordered) {
    const f = r.f
    if (tl.before(r, seedR) && carriesAnyCanaryForm(r.res, full))
      return verdict('canary_predates_seed', 'canary in a pre-seed response', f.exchangeId)
    const victimSide = norm(f.tenantId) === seedTenant || norm(f.principalId) === owner
    // BH4-08: only victim state changes (non-safe method or share/grant) taint the window; parallel safe reads do not.
    const tainting =
      f.shareGrant !== undefined
        ? tl.before(firstRead, r) && tl.before(r, lastRead)
        : tl.before(seedR, r) && !isSafeRead(r)
    if (victimSide && tainting) {
      return verdict(
        'anon_window_tainted',
        'victim acted after the seed, possibly in the window',
        f.exchangeId,
      )
    }
    // C60: completion order cannot show a later-completing grant was sent after the probe: it may straddle, so it vetoes.
    if (victimSide && f.shareGrant !== undefined && grantReachesProber(r, r === seedR, prober)) {
      return verdict(
        'intervening_share_grant',
        'victim share reaches prober or public',
        f.exchangeId,
      )
    }
  }
  return verdict(
    'confirmed',
    'canary flowed seed -> cross-tenant probe under clean custody',
    probe.exchangeId,
  )
}

export type OobCustodyCode =
  | 'ok'
  | 'oob_malformed'
  | 'oob_weak_key'
  | 'oob_bad_signature'
  | 'oob_out_of_window'
  | 'oob_replayed'

/** Type-only: the reject codes `leads/reject-codes/tenancy.ts` must classify (it fails `tsc` on a gap). */
export type FlowCanaryRejectCode =
  | Exclude<FlowCanaryReasonCode, 'confirmed'>
  | Exclude<OobCustodyCode, 'ok'>
export interface OobCustodyBinding {
  readonly runNonce: string
  readonly probeExchangeId: string
  readonly targetOrigin: string
  readonly hmacKey: string | Uint8Array
  /** Host collector receipt time; `windowMs` is capped at 10 min. Replay Set required. */
  readonly receivedAtMs: number
  readonly windowMs?: number
  readonly consumedTokens: ReadonlySet<string>
}
const OOB_RE = /^kovo-oob1\.(\d{13})\.([\w-]{43})$/
const okId = (s: unknown): boolean => typeof s === 'string' && s.length >= 8 && !/[\0\s]/.test(s)
/** `kovo-oob1.<issuedAtMs>.<b64url HMAC-SHA256(run, probe, origin, issuedAtMs)>`; cross-run/probe, stale, replayed fail. */
export function verifySignedOobCustodyToken(
  token: unknown,
  b: OobCustodyBinding,
): { readonly ok: boolean; readonly reasonCode: OobCustodyCode } {
  const r = (reasonCode: OobCustodyCode) => Object.freeze({ ok: reasonCode === 'ok', reasonCode })
  const m = typeof token === 'string' ? OOB_RE.exec(token) : null
  let origin = ''
  try {
    origin = new URL(b.targetOrigin).origin
  } catch {
    origin = ''
  }
  if (
    !m ||
    !/^https?:\/\//.test(origin) ||
    !okId(b.runNonce) ||
    !okId(b.probeExchangeId) ||
    !Number.isSafeInteger(b.receivedAtMs) ||
    !(b.consumedTokens instanceof Set)
  )
    return r('oob_malformed')
  const key =
    typeof b.hmacKey === 'string'
      ? Buffer.from(b.hmacKey)
      : b.hmacKey instanceof Uint8Array
        ? b.hmacKey
        : null
  if (!key || key.length < 32 || new Set(key).size < 8) return r('oob_weak_key')
  const sig = createHmac('sha256', key)
    .update(['kovo-oob1', b.runNonce, b.probeExchangeId, origin, m[1]].join('\0'))
    .digest('base64url')
  if (!timingSafeEqual(Buffer.from(sig), Buffer.from(m[2]!))) return r('oob_bad_signature')
  const age = b.receivedAtMs - Number(m[1])
  if (!(age >= 0 && age <= Math.min(b.windowMs ?? 6e5, 6e5))) return r('oob_out_of_window')
  return r(b.consumedTokens.has(m[0]) ? 'oob_replayed' : 'ok')
}
