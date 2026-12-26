/**
 * V11-M6a K4 Identity Binding Witness (`identity_binding` / `selector_free_self_read`). Pure, sync, fail-closed. Confirms
 * only if: principal_a-owned C (never outside principal_a, never issued naming principal_b, no unseen cross-principal
 * artifact); F under C after a same-shape pre-F control lacking c (nobody else acts after it, and no principal_a write
 * but F lands between it and R), before selector-free self-read R on one origin; R returns principal_b-minted c; no echo /
 * anon / third-party view; zero consent. C55-K2, no wordlists: F mints C' or submits an untraced binding artifact, and
 * after it R's root identity is displaced from principal_a's to principal_b's host-attested one (`identityDisplaced`), and
 * every non-principal_a act is a host-ledger canary mint, an inert read (`isInertRead`) or a self-scoped write
 * (`untracedArtifact`), and none may follow an principal_a write / argument-carrying read (`answersAttacker`). BH94 / C60-S6E:
 * every window, chronology step and body read goes through one sealed EvidenceView (`Custody`); a graph whose bodies the
 * view cannot show whole fails closed.
 */
import { attestPrincipalValue } from '../../core/http/auth-custody-facts.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { evaluateObligationTree, need, quiet } from '../primitives/index.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import {
  CRED_HDRS,
  credentialPlaneOf,
  credentialRelation,
  credentialSeenOn,
  holdsStrongCredential,
  mayIssueCredential,
  readableCredAtoms,
  sealedRotationAttested,
  STRONG_ATOM_LEN,
} from '../support/identity-binding-cred-plane.ts'
import {
  readIdpBinding,
  type IdpIssuanceEvidence,
} from '../support/identity-binding-idp-issuance.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { repeatsJsonKey } from '../support/json-leaves.ts'
import { requestHeaderIdentity } from '../support/resource-identity.ts'
import {
  exchangeIsPostRedirectGet,
  foldSealedOutcome,
  foldStatus,
  outcomeAdmits,
  outcomeIsRedirect,
  readRequestWireBody,
  requestWireJson,
  type SealedOutcome,
} from '../support/typed-outcome.ts'
import { MAX_WIRE_BODY_CHARS, sealedBodyText } from '../wire-leaves.ts'
import type { IdpBindingRejectCode } from '../support/identity-binding-idp-issuance.ts'

/** Type-only: the reject codes `leads/reject-codes/identity-binding.ts` must classify (it fails `tsc` on a gap). */
export type IdentityBindingRejectCode =
  | 'actor_not_attacker'
  | 'anon_public_veto'
  | 'attacker_write_in_control_window'
  | 'binding_credential_mismatch'
  | 'binding_missing'
  | 'binding_not_before_self_read'
  | 'binding_not_identity_flow'
  | 'binding_not_successful'
  | 'canary_ambiguous_mint'
  | 'canary_echo'
  | 'canary_mint_unbound'
  | 'canary_minted_after_read'
  | 'canary_not_victim_attributed'
  | 'canary_shared_visibility'
  | 'canary_unminted'
  | 'canary_visible_before_binding'
  | 'canary_weak'
  | 'credential_not_attacker_owned'
  | 'credential_not_attacker_provenanced'
  | 'credential_provenance_missing'
  | 'credential_victim_derived'
  | 'credential_victim_owned'
  | 'credential_weak'
  | 'cross_principal_handoff'
  | 'foreign_activity_after_control'
  | 'graph_integrity'
  | 'input_malformed'
  | 'json_walk_budget_exhausted'
  | 'origin_mismatch'
  | 'pre_binding_control_missing'
  | 'principal_not_distinct'
  | 'selector_args'
  | 'selector_body'
  | 'selector_header'
  | 'selector_path_param'
  | 'selector_query'
  | 'selector_undecodable'
  | 'selector_victim_identifier'
  | 'self_read_missing'
  | 'self_read_no_canary'
  | 'self_read_not_ok'
  | 'self_read_not_read'
  | 'third_party_consent_present'
  | 'victim_consent_present'
  | IdpBindingRejectCode

export interface IdentityBindingClaim {
  readonly canary: string
  readonly attackerPrincipal: string
  readonly victimPrincipal: string
  readonly credentialOwner: string
  readonly bindingExchangeId: string
  readonly selfReadExchangeId: string
  /** Host custody of the principal_b (vault login identifier, JWT `sub`; never wire-walked). */
  readonly victimIdentifiers?: readonly string[]
  /** Host auth-custody principal digests (`attestPrincipalValue` of vault login identifiers / observed JWT `sub`). */
  readonly attestedPrincipalDigests?: readonly string[]
  /** OPUS56 E1b: the host-verified capture of the run's signed mock IdP issuance ledger (`unbound`: no lab IdP). */
  readonly idpIssuance: IdpIssuanceEvidence
}
export interface IdentityBindingInput {
  readonly graph: EvidenceFactGraph
  readonly claim: IdentityBindingClaim
}
export interface IdentityBindingVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'identity_binding'
  readonly mechanism: 'selector_free_self_read'
  readonly transport: ProtocolTransport | 'unknown'
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: {
    readonly attacker: string | null
    readonly victim: string | null
    readonly bindingExchangeId: string | null
    readonly selfReadExchangeId: string | null
    readonly bindingOperationKey: string | null
  }
}

const MIN_CANARY_LEN = 12,
  MIN_IDENT_LEN = 4,
  MAX_IDENT_LEN = 128
const TOKEN_HDRS: readonly string[] = [...CRED_HDRS, 'origin', 'referer']
const SELF_READ_HDRS: ReadonlySet<string> = new Set(
  (
    'host content-length content-type accept accept-encoding accept-language connection user-agent date cache-control pragma ' +
    'authorization cookie x-api-key x-auth-token origin referer x-requested-with x-csrf-token x-xsrf-token if-none-match if-modified-since'
  ).split(' '),
)
const IDENT_KEYS: ReadonlySet<string> = new Set(
  'id uid sub email username login handle slug userid accountid memberid'.split(' '),
)
const READ_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'POST'])

type Ctx = { attacker?: string | null; victim?: string | null; f?: FactExchange; r?: FactExchange }

const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  v !== null && typeof v === 'object' && !Array.isArray(v)
const keyNorm = (k: string): string => k.trim().toLowerCase().replace(/[_-]+/g, '')
/** Veto polarity: a wire `3xx`, or an unbanded (non-integer / out-of-range) status, may be a consent redirect (R3-05). */
const is3xx = (s: number | null, o = foldStatus(s)): boolean =>
  outcomeIsRedirect(o) || (o.kind === 'ambiguous' && o.band === 'unknown')
/**
 * C84-W2 (M3): a sealed `2xx` read whole: its envelope is no denial, error or partial result (the errored field may be
 * exactly the binding, or the canary the control must lack). An empty result is whole; an unsealed exchange never is.
 */
const servedWhole = (o: SealedOutcome): boolean => o.kind === 'ok' && o.payload !== 'partial'
/** F answered the binding: {@link servedWhole}, or any wire `3xx` (an OAuth / SSO hop). */
const bindingAnswered = (o: SealedOutcome): boolean =>
  servedWhole(o) || outcomeAdmits(o, 'redirect', 'credit')
const isIdSegment = (s: string): boolean => {
  const digits = s.replace(/\D+/g, '').length
  return digits >= 2 || (digits === 1 && /[_-]/.test(s)) || s.length >= 20
}
export const pathOnly = (ex: FactExchange): string =>
  (ex.pathAndQuery.split(/[?#]/, 1)[0] ?? '').toLowerCase()
export function serialize(v: unknown): string {
  if (v === undefined) return ''
  try {
    return JSON.stringify(v) ?? ''
  } catch {
    return ''
  }
}

/** One exchange's bodies as the sealed view shows them. `null` text: the view cannot show it whole (a body kept only
 * pre-parsed, a cut response, an exchange the seal does not admit); it never reads as an empty body. */
interface Wire {
  /** Request body wire text (`''` = none sent). */
  readonly req: string | null
  /** `req`'s JSON decode (`undefined` = not JSON). `unwalkable`: the decode folds or hides a reading (a repeated key, or a
   * JSON-shaped body that does not decode whole: malformed, trailing bytes, over the ceiling), so a leaf walk of
   * `reqJson` never proves a value absent (R3-05: a lenient server may still read the undecoded body). */
  readonly reqJson: unknown
  readonly unwalkable: boolean
  /** Whole response wire text (`''` = no body). */
  readonly res: string | null
  /** The response's raw-wire JSON decode (`undefined` = not JSON, or unobserved). */
  readonly resJson: unknown
  /** R3-05: `resJson` folds or hides a reading (a repeated key, or a JSON-shaped body that does not decode whole: a BOM,
   * trailing bytes), so an identifier walk of it never proves a value absent (a lenient client still reads it). */
  readonly resUnwalkable: boolean
}
/** C60-S6E: one graph's custody through a single EvidenceView seal (`legacy_host_window`: wholly unstamped arms keep the
 * completion-seq order, wholly stamped arms compare host stamps, a mixed pair is unordered). Raw bodies and `seq` never
 * leave the seal. */
interface Custody {
  readonly wire: (ex: FactExchange) => Wire
  /** `a` surely completed before `b` was sent (an unsealed or unordered pair never is). */
  readonly before: (a: FactExchange, b: FactExchange) => boolean
  /** `x` may have taken effect inside `open`..`close` (`null` = unbounded): only a provable outside placement clears it. */
  readonly mayLieIn: (x: FactExchange, open: FactExchange, close: FactExchange | null) => boolean
  /** C84-W2 (M3): the exchange's outcome folded only from the seal (`unsealed`: an exchange the seal never admitted). */
  readonly outcome: (ex: FactExchange) => SealedOutcome
}
const UNSEEN: Wire = Object.freeze({
  req: null,
  reqJson: undefined,
  unwalkable: false,
  res: null,
  resJson: undefined,
  resUnwalkable: false,
})
const NOT_IN_VIEW: SealedOutcome = Object.freeze({
  kind: 'unsealed',
  ref: null,
  gap: 'exchange_not_in_view',
})
const NO_CUSTODY: Custody = Object.freeze({
  wire: () => UNSEEN,
  before: () => false,
  mayLieIn: () => true,
  outcome: () => NOT_IN_VIEW,
})
const CUSTODY_EPOCH = Object.freeze({ id: 'identity-binding-graph' })
/** C78-W3C `Before`: host order places arm `a` strictly before arm `b` (unsealed / concurrent / unordered: never). */
const BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'identity_binding_arm_not_before')
/** C78-W3C `Quiet`: member `x` lies provably outside `open`..`close` (straddling / unplaced / unsealed: an intruder). */
const OUTSIDE = quiet('open', 'close', 'x', 'identity_binding_window_intruder')
const ordered = (v: EvidenceView, a: FactExchange, b: FactExchange): boolean =>
  evaluateObligationTree(BEFORE, v, { arms: { a: a.exchangeId, b: b.exchangeId }, groups: {} }).ok
const outside = (v: EvidenceView, x: FactExchange, open: FactExchange, close: FactExchange) => {
  const arms = { open: open.exchangeId, close: close.exchangeId }
  return evaluateObligationTree(OUTSIDE, v, { arms, groups: { x: [x.exchangeId] } }).ok
}
/** A body that opens a JSON container (BOM / whitespace first): `wireJson` either decodes it whole or it is unwalkable. */
const JSON_SHAPED_RE = /^\s*[[{]/
/** The fact graph's own raw-wire request decode (same ceiling), so a sealed body reads as the builder decoded it. */
const wireJson = (text: string): unknown =>
  requestWireJson(readRequestWireBody(text, undefined), MAX_WIRE_BODY_CHARS)
const repeatsWireJsonKey = (text: string): boolean => {
  const wire = readRequestWireBody(text, undefined)
  return (
    wire.kind === 'raw_wire' && !wire.decoded.ok && wire.decoded.reason === 'json_duplicate_key'
  )
}
/** Seals `exchanges` (`null` when the seal refuses them: an empty, duplicate or unsequenced exchange id). */
function custodyView(exchanges: readonly FactExchange[]): Custody | null {
  let view: EvidenceView
  try {
    view = sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
  const refs = new Map<FactExchange, AttestedExchangeRef>()
  const wires = new Map<FactExchange, Wire>()
  for (const ex of exchanges) {
    const ref = view.ref(ex.exchangeId)
    if ('kind' in ref) continue
    refs.set(ex, ref)
    // A body repeating a JSON key (two readings) is unobserved: its decoded plane can never be read, so the text scans
    // (credential / canary vetoes) would see only one spelling; `unobservableIn` rejects the graph instead.
    const json = view.responseJson(ref),
      reqRaw = sealedBodyText(view, ref, 'request'),
      resRaw = sealedBodyText(view, ref, 'response')
    const req = reqRaw !== null && repeatsWireJsonKey(reqRaw) ? null : reqRaw,
      res = 'kind' in json && json.kind === 'contradicted' ? null : resRaw
    const reqJson = req ? wireJson(req) : undefined
    const resJson = res !== null && !('kind' in json) ? view.read(json) : undefined
    wires.set(
      ex,
      Object.freeze({
        req,
        reqJson,
        unwalkable:
          req !== null &&
          (repeatsJsonKey(req) || (JSON_SHAPED_RE.test(req) && reqJson === undefined)),
        res,
        resJson,
        resUnwalkable:
          res !== null &&
          (repeatsJsonKey(res) || (JSON_SHAPED_RE.test(res) && resJson === undefined)),
      }),
    )
  }
  // Only exchanges this seal admitted resolve (the seal refuses duplicate ids, so each id names its own ref).
  const has = (...xs: readonly (FactExchange | null)[]) => xs.every(x => x === null || refs.has(x))
  const before = (a: FactExchange, b: FactExchange): boolean => has(a, b) && ordered(view, a, b)
  const mayLieIn = (x: FactExchange, open: FactExchange, close: FactExchange | null): boolean =>
    !has(x, open, close) ||
    (close === null ? !ordered(view, x, open) : !outside(view, x, open, close))
  const wire = (ex: FactExchange) => wires.get(ex) ?? UNSEEN
  const outcome = (ex: FactExchange): SealedOutcome => {
    const ref = refs.get(ex)
    return ref === undefined ? NOT_IN_VIEW : foldSealedOutcome(view, ref)
  }
  return Object.freeze({ wire, before, mayLieIn, outcome })
}
/** Standalone helper custody (shared helpers called outside an evaluation): an unsealable set shows nothing. */
const custodyOf = (exchanges: readonly FactExchange[]): Custody =>
  custodyView(exchanges) ?? NO_CUSTODY
const unobservableIn = (k: Custody, graph: EvidenceFactGraph): boolean =>
  graph.exchanges.some(ex => k.wire(ex).req === null || k.wire(ex).res === null)
/** C60-S6E: the seal refuses `graph`, or some body it cannot show whole (kept only pre-parsed, a declared-length
 * mismatch, cut, an exchange the seal does not admit). Every exported body-reading helper below renders such a body as
 * empty, which flips polarity per use (an unseen prior issuer clears `rotationAttested`), so every caller rejects such a
 * graph first: a host gap, never a silent empty reading. */
export function bodiesUnobservable(graph: EvidenceFactGraph): boolean {
  const k = custodyView(graph.exchanges)
  return k === null || unobservableIn(k, graph)
}
const resText = (k: Custody, ex: FactExchange): string => {
  const w = k.wire(ex)
  return `${w.res ?? ''}\n${serialize(w.resJson)}\n${serialize(ex.responseHeaders)}`
}
export const responseText = (ex: FactExchange): string => resText(custodyOf([ex]), ex)
const sawCanary = (k: Custody, ex: FactExchange, c: string): boolean => {
  const w = k.wire(ex)
  return `${w.res ?? ''}\n${serialize(w.resJson)}`.includes(c)
}
const bodyText = (k: Custody, ex: FactExchange): string => {
  const w = k.wire(ex)
  return `${w.req ?? ''} ${serialize(w.reqJson)}`
}
export const reqBody = (ex: FactExchange): string => bodyText(custodyOf([ex]), ex)

const credSurface = (k: Custody, ex: FactExchange): string =>
  `${serialize(ex.requestHeaders)}\n${resText(k, ex)}`
/** QA-5F6F7F95E n7: the control pairs with R on every request header (`requestHeaderIdentity`), so an account / tenant
 * selector header outside `CRED_HDRS` never lets a control read another object; the credential pairs on its own plane
 * (`credentialRelation`). A repeated header name keys to the exchange itself (never pairs). */
const shape = (k: Custody, ex: FactExchange): string =>
  [
    ex.method,
    ex.pathAndQuery,
    bodyText(k, ex),
    requestHeaderIdentity(ex, CRED_HDRS) ?? JSON.stringify(['unbound', ex.exchangeId]),
  ].join('\u0000')
/** Rotated C': every strong R atom F did not present is minted verbatim in F's response (Set-Cookie / JSON token), never
 * supplied on F's or any earlier request (echoed attacker token) and never seen in a response before F. With broker
 * custody on either side the sealed atoms decide (`sealedRotationAttested`). */
export const rotationAttested = (
  graph: EvidenceFactGraph,
  f: FactExchange,
  r: FactExchange,
): boolean => rotationIn(custodyOf(graph.exchanges), graph, f, r)
/** "Before F" is every exchange F does not surely precede (an unordered one may have issued the atom first). */
function rotationIn(
  k: Custody,
  graph: EvidenceFactGraph,
  f: FactExchange,
  r: FactExchange,
): boolean {
  if (f.wireAuthCustody !== null || r.wireAuthCustody !== null)
    return sealedRotationAttested(graph.exchanges, f, r, k.before, {
      request: x => k.wire(x).req,
      response: x => resText(k, x),
    })
  const held = new Set(readableCredAtoms(f)),
    fresh = readableCredAtoms(r).filter(a => !held.has(a))
  const prior = (x: FactExchange, a: string): boolean =>
    (x === f || !k.before(f, x)) &&
    (hasReflectionInRequest(x, a) ||
      serialize(x.requestHeaders).includes(a) ||
      (x !== f && resText(k, x).includes(a)))
  return (
    held.size > 0 &&
    fresh.length > 0 &&
    fresh.every(
      a =>
        a.length >= STRONG_ATOM_LEN &&
        resText(k, f).includes(a) &&
        !graph.exchanges.some(x => prior(x, a)),
    )
  )
}
/** recall-ee9d729d9c: F and R share a cookie value (an ambient or CSRF cookie), so parity alone proves no rotation. The
 * persona vault says which of F's cookies is the principal's: R must drop every vault value F sent and carry a value F
 * never sent in each of those slots (`rotationIn` still holds each fresh value to F's own mint). A CSRF cookie re-minted beside a
 * kept session, or a jar-only session no vault atom names, stays unproven. */
function vaultSessionReplaced(f: FactExchange, r: FactExchange): boolean {
  const sent = f.wireAuthCustody,
    carried = r.wireAuthCustody?.wireCredentialAtoms ?? []
  if (sent === null || sent.hostPersonaBinding.kind !== 'persona') return false
  const vault = new Set<string>(sent.hostPersonaBinding.atomHmacs),
    held = new Set<string>(sent.wireCredentialAtoms.map(a => a.valueHmac)),
    slots = sent.wireCredentialAtoms.filter(a => vault.has(a.valueHmac))
  return (
    slots.length > 0 &&
    !carried.some(a => vault.has(a.valueHmac)) &&
    slots.every(s =>
      carried.some(a => a.carrier === s.carrier && a.name === s.name && !held.has(a.valueHmac)),
    )
  )
}
/** C55-K2 structural replacement of the consent / recon wordlists: an argument-free (`argumentViolation` null),
 * non-redirecting read names no target, so it can neither approve, accept nor grant anything. A correlation header
 * (`correlationHeader`) is no argument. */
export const isInertRead = (graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  inertIn(custodyOf(graph.exchanges), graph, ex)
const inertIn = (k: Custody, graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  ex.isReadOperation &&
  !is3xx(ex.status) &&
  argumentViolation(k, ex, h => !SELF_READ_HDRS.has(h) && !correlationHeader(k, graph, ex, h)) ===
    null
/** R3-05 c55-k2 review #4: a non-attacker act is self-scoped only if it surely completed before every attacker act that is
 * not an inert read. Once the attacker wrote or sent an argument (opened a link / join / device request), an
 * argument-free accept of the pending request carries no target on the wire, whatever its wording, so it may consent. */
export const answersAttacker = (
  graph: EvidenceFactGraph,
  ex: FactExchange,
  attacker: string,
): boolean => answersIn(custodyOf(graph.exchanges), graph, ex, attacker)
const answersIn = (
  k: Custody,
  graph: EvidenceFactGraph,
  ex: FactExchange,
  attacker: string,
): boolean =>
  graph.exchanges.some(
    y => y !== ex && y.canonicalActor === attacker && !k.before(ex, y) && !inertIn(k, graph, y),
  )
/** QA-55351BC6B n8 / n9: two exchanges share an actor only when both are attributed to the same named principal. Two
 * unattributed (`canonicalActor === null`) exchanges never alias: a value one was issued is no custody of the other's. */
const sameNamedActor = (a: FactExchange, b: FactExchange): boolean =>
  a.canonicalActor !== null && a.canonicalActor === b.canonicalActor
/** Correlation header (request / trace id, client tag): its actor sends `h` on every one of its >= 2 exchanges, and the
 * value is never returned by an exchange that did not send it nor sent by another actor, so it names no target. A
 * one-off header (approval code) or a value issued on the wire (tenant / object id) never is. */
function correlationHeader(
  k: Custody,
  graph: EvidenceFactGraph,
  ex: FactExchange,
  h: string,
): boolean {
  const own = graph.exchanges.filter(y => sameNamedActor(y, ex))
  const v = (ex.requestHeaders[h] ?? '').trim()
  if (v === '' || own.length < 2 || own.some(y => (y.requestHeaders[h] ?? '').trim() === ''))
    return false
  return graph.exchanges.every(y =>
    sameNamedActor(y, ex)
      ? (y.requestHeaders[h] ?? '').trim() === v || !resText(k, y).includes(v)
      : !`${y.pathAndQuery}\n${bodyText(k, y)}\n${serialize(y.requestHeaders)}\n${resText(k, y)}`.includes(
          v,
        ),
  )
}
/** String / number leaves of a JSON value with their nearest object key, over the registered kernel walk budget
 * (`walkJsonBounded`); `null` when the budget ran out, so callers fail closed (the unseen rest is never proven absent). */
function jsonLeaves(node: unknown): Array<readonly [key: string, value: string]> | null {
  const out: Array<readonly [string, string]> = []
  const walk = walkJsonBounded(
    node,
    leafVisitor((v, k) => {
      if (typeof v !== 'boolean') out.push([k, String(v).trim()])
    }),
  )
  return walk.kind === 'complete' ? out : null
}
/** Identifier-keyed (IDENT_KEYS / `*id`) string or number leaves of a JSON value; `false` when the walk budget ran out. */
function walkIdents(node: unknown, out: Set<string>): boolean {
  const leaves = jsonLeaves(node)
  for (const [key, v] of leaves ?? []) {
    const k = keyNorm(key)
    if (IDENT_KEYS.has(k) || k.endsWith('id')) out.add(v)
  }
  return leaves !== null
}
/** Consent exchanges on F's target: name the attacker or victim object, hit F's operation, or hand F an artifact. Fails
 * closed (every exchange is on target) when an attacker response exceeds the kernel walk budget. */
/** Attacker exchanges F does not surely precede are "before F" (an unordered one may hold a target). `k`: the caller's
 * sealed graph custody (a standalone call seals the graph). */
export function bindingTargets(
  graph: EvidenceFactGraph,
  attacker: string,
  f: FactExchange,
  objectId: string | null,
  c: string,
  k: Custody = custodyOf(graph.exchanges),
) {
  const idents = new Set<string>([attacker, c, ...(objectId ? [objectId] : [])])
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== attacker || ex === f || k.before(f, ex)) continue
    for (const oid of ex.objectIds) idents.add(oid)
    // Nested too: an attacker email / id under {data:{user:{email}}} is as much a binding target as a top-level one.
    if (k.wire(ex).resUnwalkable || !walkIdents(k.wire(ex).resJson, idents))
      return (): boolean => true
  }
  const ids = new Set([...idents].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
  return (ex: FactExchange): boolean =>
    namesVictim(k, ex, ids) ||
    ex.operationKey === f.operationKey ||
    pathOnly(ex) === pathOnly(f) ||
    [...artifactsIn(k, ex)].some(t => hasReflectionInRequest(f, t))
}
const isArtifact = (t: string): boolean => /\d\D*\d/.test(t) && /[a-z][^a-z]*[a-z]/i.test(t)
/** DNS-name principal address (`label.label`, alphabetic top label): a claimed / verified domain names a tenant. */
const DNS_NAME_RE = /(?<![\w.@-])(?:[a-z\d](?:[\w-]*[a-z\d])?\.)+[a-z]{2,}(?![\w.@-])/gi
/** A token-shaped or principal-address (`local@domain`, DNS name) query / body value (never a path selector or header credential)
 * its actor was never issued on the wire before sending it and that is no host-minted canary: an out-of-band grant
 * (device user code, invite / approval token, an invited address). */
export const untracedArtifact = (graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  untracedIn(custodyOf(graph.exchanges), graph, ex)
/** A body the view cannot show may carry an untraced grant (veto); it never credits F (the evaluation rejects first). */
function untracedIn(k: Custody, graph: EvidenceFactGraph, ex: FactExchange): boolean {
  const body = k.wire(ex).req
  if (body === null) return true
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const qs = qi < 0 ? '' : q.slice(qi + 1)
  // Raw plus URL / form-decoded values, so a percent-encoded address or code cannot hide from the scan.
  const decoded = [qs, body].flatMap(v => [...new URLSearchParams(v)].flat())
  const raw = `${qs} ${bodyText(k, ex)} ${decoded.join(' ')}`
  const sent = raw.match(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[\w-]{8,}/g) ?? []
  const issued = (t: string): boolean =>
    graph.mintedCanaries.some(m => m.value === t) ||
    graph.exchanges.some(y => sameNamedActor(y, ex) && k.before(y, ex) && resText(k, y).includes(t))
  return (
    sent.some(t => (t.includes('@') || isArtifact(t)) && !issued(t)) ||
    (raw.match(DNS_NAME_RE) ?? []).some(d => !issued(d))
  )
}
/** Code-shaped (`[\w-]{6,128}`) scalar leaves an exchange submits in its JSON body, query or form body, read from the
 * sealed wire text; `null` when the request JSON exceeds the registered kernel walk budget (pmr-0824aeea0bf1: never a
 * silent prefix), repeats a key or opens JSON it does not decode whole (C60-S6E: the decode folds or hides a reading,
 * so a code in it is never proven absent), or
 * the view cannot show the body (kept only pre-parsed, or unsealed). */
function submittedCodes(k: Custody, ex: FactExchange): string[] | null {
  const w = k.wire(ex)
  if (w.req === null || w.unwalkable) return null
  const leaves = jsonLeaves(w.reqJson)
  if (leaves === null) return null
  const out = leaves.map(([, v]) => v)
  const q = ex.pathAndQuery.split('#', 1)[0] ?? ''
  const qs = q.includes('?') ? q.slice(q.indexOf('?') + 1) : ''
  for (const v of [qs, w.req]) for (const [, x] of new URLSearchParams(v)) out.push(x.trim())
  return out.filter(v => /^[\w-]{6,128}$/.test(v))
}
/** `handedCode` cannot judge `ex`'s request (walk budget, repeated JSON key, body the view cannot show): callers reject
 * `json_walk_budget_exhausted`, a host gap, before the `cross_principal_handoff` refutation. */
export const codesUnwalkable = (ex: FactExchange): boolean =>
  submittedCodes(custodyOf([ex]), ex) === null
const responseTokens = (k: Custody, ex: FactExchange): Set<string> =>
  new Set(resText(k, ex).split(/[^\w-]+/))
/** R3-05 c55-k2 review #3: hand-off of a code too short or digit-free to be one of `artifacts` (an RFC 8628 device user
 * code is letters only; a pairing / join code may be 6 characters). `ex` submits a code-shaped leaf that an exchange on
 * the other side of `attacker` was issued (not after `ex`) and that `ex`'s own actor never was. */
export const handedCode = (graph: EvidenceFactGraph, ex: FactExchange, attacker: string): boolean =>
  handedIn(custodyOf(graph.exchanges), graph, ex, attacker)
function handedIn(
  k: Custody,
  graph: EvidenceFactGraph,
  ex: FactExchange,
  attacker: string,
): boolean {
  const side = (y: FactExchange): boolean => y.canonicalActor === attacker
  const codes = submittedCodes(k, ex)
  // Fail closed: a request too large to walk whole may hand over a code the walk never reached.
  if (codes === null) return true
  return codes.some(
    t =>
      !graph.mintedCanaries.some(m => m.value === t) &&
      !graph.exchanges.some(
        y => sameNamedActor(y, ex) && k.before(y, ex) && responseTokens(k, y).has(t),
      ) &&
      graph.exchanges.some(
        y => side(y) !== side(ex) && !k.before(ex, y) && y !== ex && responseTokens(k, y).has(t),
      ),
  )
}
/** Token-shaped artifacts (>= 2 digits and letters) an exchange holds or was issued. */
export const artifacts = (ex: FactExchange): Set<string> => artifactsIn(custodyOf([ex]), ex)
const artifactsIn = (k: Custody, ex: FactExchange): Set<string> =>
  new Set(
    [...readableCredAtoms(ex), ...(resText(k, ex).match(/[\w-]{8,}/g) ?? [])].filter(isArtifact),
  )

/** Victim identifiers (claim custody, host-ledger ids, identifier-keyed victim JSON leaves); `null` when a victim JSON
 * body exceeds the kernel walk budget (the caller fails closed). */
function victimIdentifiers(
  k: Custody,
  graph: EvidenceFactGraph,
  victim: string,
  c: string,
  extra: readonly string[],
  objectId: string | null,
): Set<string> | null {
  const out = new Set<string>([c, victim, ...(objectId ? [objectId] : [])])
  for (const x of extra) if (typeof x === 'string') out.add(x.trim())
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== victim) continue
    for (const oid of ex.objectIds) out.add(oid)
    // C60-S6E: a repeated key or an undecodable JSON body (either plane) hides a victim identifier (fail closed).
    const w = k.wire(ex)
    if (
      w.unwalkable ||
      w.resUnwalkable ||
      !walkIdents(w.resJson, out) ||
      !walkIdents(w.reqJson, out)
    )
      return null
  }
  return new Set([...out].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
}
/** Decoded reflection (>= 4 chars) or exact alnum token match (short ids). */
function namesVictim(k: Custody, ex: FactExchange, idents: ReadonlySet<string>): boolean {
  const hdrs = TOKEN_HDRS.map(h => ex.requestHeaders[h] ?? '').join(' ')
  const tk = new Set(
    `${ex.pathAndQuery} ${bodyText(k, ex)} ${hdrs}`.toLowerCase().split(/[^a-z0-9]+/),
  )
  for (const t of idents)
    if (t.length < MIN_IDENT_LEN ? tk.has(t.toLowerCase()) : hasReflectionInRequest(ex, t))
      return true
  return false
}

/** Identity displacement (R3-05 c55-k2 review #2): an untraced F argument alone cannot tell an out-of-band grant from a
 * client nonce, tag or out-of-band-known address of a followed principal, and a visibility grant (follow, subscribe,
 * join) only adds the victim's content to R. A binding swaps the self: R's root object holds c and, at an identifier key
 * (IDENT_KEYS / `*id`), a victim identifier where the pre-F control's root held a different non-empty value that is no
 * victim identifier, is gone from R, and appears on no non-attacker exchange. R3-05 c55-k2 review #5: root only. A nested
 * object (`{workspace: {...}}` envelope or a `{latest: {...}}` feed item) is wire-identical to a tenant-labelled item a
 * follow or a victim-opened join surfaces, even with an attested tenant swap, so it never displaces the self.
 * R3-05 c55-k2 review #7: a root-shaped single-item read (latest post / top notification) swaps its root identifier after a
 * follow too, so the victim's identity is host-attested: the ledger mint of c is an in-place update (PUT / PATCH) of R's
 * own selector-free REST route, the caller's self, whose root holds c and `now` at the displaced key. Other transports fail
 * closed (one endpoint serves every operation).
 * R3-05 c55-k2 review #8: a selector-free route may return a session-scoped shared context (current org / workspace), whose
 * root id a member's context switch swaps to the victim's context id, wire-identical to a self-read. So `now` must be a
 * host-attested principal identity (`attested`: claim custody or auth-custody digest), never a wire-walked context id. */
function identityDisplaced(
  cust: Custody,
  graph: EvidenceFactGraph,
  ctl: FactExchange,
  r: FactExchange,
  mintEx: FactExchange,
  idents: ReadonlySet<string>,
  attested: (v: string) => boolean,
  c: string,
  attacker: string,
): boolean {
  const leaf = (v: unknown): string =>
    typeof v === 'string' || typeof v === 'number' ? String(v).trim() : ''
  const rText = resText(cust, r)
  const foreign = graph.exchanges.filter(x => x.canonicalActor !== attacker)
  // QA-B5CBADA71 n2: a repeated key folds `resJson` last-wins (R after F included): no witness reads a fold.
  if ([ctl, r, mintEx].some(x => cust.wire(x).resUnwalkable)) return false
  const b = cust.wire(ctl).resJson,
    a = cust.wire(r).resJson,
    m = cust.wire(mintEx).resJson
  const holdsC = (o: unknown): o is Readonly<Record<string, unknown>> =>
    isRec(o) && Object.values(o).some(v => v === c)
  if (!isRec(b) || !holdsC(a) || !holdsC(m)) return false
  if (mintEx.transport !== 'rest' || r.transport !== 'rest') return false
  if (!['PUT', 'PATCH'].includes(mintEx.method) || mintEx.pathAndQuery !== r.pathAndQuery)
    return false
  // R3-05 c55-k2 review #9: a shared context's root holds attested principals at reference keys (`ownerId`, `updatedById`
  // after the victim's own write), so only a principal key (IDENT_KEYS, never a `*id` reference) displaces.
  return Object.entries(a).some(([k, v]) => {
    const kn = keyNorm(k),
      now = leaf(v),
      was = leaf(b[k])
    return (
      IDENT_KEYS.has(kn) &&
      now.length >= MIN_IDENT_LEN &&
      now !== c &&
      idents.has(now) &&
      attested(now) &&
      leaf(m[k]) === now &&
      was.length >= MIN_IDENT_LEN &&
      was !== now &&
      !idents.has(was) &&
      !rText.includes(was) &&
      !foreign.some(x =>
        `${x.pathAndQuery}\n${bodyText(cust, x)}\n${serialize(x.requestHeaders)}\n${resText(cust, x)}`.includes(
          was,
        ),
      )
    )
  })
}
/** Host-ledger setup: `ex` is the recorded mint exchange of a host-minted canary that its own actor sent. The ledger binds
 * the mint by host exchange id (C60-S6E: completion `seq` is order custody, read only inside the seal). */
const hostMinted = (graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  ex.canonicalActor !== null &&
  graph.mintedCanaries.some(
    m =>
      m.mintExchangeId === ex.exchangeId &&
      m.persona === ex.canonicalActor &&
      hasReflectionInRequest(ex, m.value),
  )

/** First wire argument `r` carries (query, decoded selector, id-shaped / templated path, extra header, REST body; a body
 * the view cannot show may carry one). */
function argumentViolation(
  k: Custody,
  r: FactExchange,
  argHeader: (h: string) => boolean,
): IdentityBindingRejectCode | null {
  if (r.pathAndQuery.includes('?') || r.pathAndQuery.includes('#')) return 'selector_query'
  const sel = selectorValues(r)
  if (sel === null) return 'selector_undecodable'
  if (sel.length > 0) return 'selector_args'
  const literal = r.pathAndQuery
  if (
    r.pathTemplate !== literal ||
    !/^(?:\/[a-z][\w.-]*)+$/i.test(literal) ||
    literal.split('/').some(isIdSegment)
  )
    return 'selector_path_param'
  if (Object.keys(r.requestHeaders).some(argHeader)) return 'selector_header'
  const w = k.wire(r)
  if (
    r.transport === 'rest' &&
    (w.req === null || w.req.trim() !== '' || (w.reqJson !== undefined && w.reqJson !== null))
  ) {
    return 'selector_body'
  }
  return null
}
const selectorViolation = (
  k: Custody,
  r: FactExchange,
  idents: ReadonlySet<string>,
): IdentityBindingRejectCode | null =>
  argumentViolation(k, r, h => !SELF_READ_HDRS.has(h)) ??
  (namesVictim(k, r, idents) ? 'selector_victim_identifier' : null)

function verdict(
  ok: boolean,
  rejectedBy: string | null,
  reason: string,
  ctx: Ctx = {},
): IdentityBindingVerdict {
  return Object.freeze({
    confirmed: ok,
    oracleId: 'identity_binding',
    mechanism: 'selector_free_self_read',
    transport: ctx.r?.transport ?? 'unknown',
    rejectedBy,
    reason,
    evidence: Object.freeze({
      attacker: ctx.attacker ?? null,
      victim: ctx.victim ?? null,
      bindingExchangeId: ctx.f?.exchangeId ?? null,
      selfReadExchangeId: ctx.r?.exchangeId ?? null,
      bindingOperationKey: ctx.f?.operationKey ?? null,
    }),
  })
}
const reject = (
  stage: IdentityBindingRejectCode,
  reason: string,
  ctx?: Ctx,
): IdentityBindingVerdict => verdict(false, stage, reason, ctx)

export function evaluateIdentityBindingOracle(input: IdentityBindingInput): IdentityBindingVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim))
    return reject('input_malformed', 'need graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
  const k = custodyView(graph.exchanges)
  if (!k) return reject('graph_integrity', 'the EvidenceView seal refused the graph')
  // C60-S6E: every veto scans every body, so a body the view cannot show whole (kept only pre-parsed, cut, an exchange
  // the seal does not admit) leaves the evidence incomplete: a host gap, never a silent empty reading.
  if (unobservableIn(k, graph))
    return reject('json_walk_budget_exhausted', 'a body is not observable through the EvidenceView')
  const c = typeof claim.canary === 'string' ? claim.canary.trim() : ''
  if (c.length < MIN_CANARY_LEN || c !== claim.canary)
    return reject('canary_weak', 'canary < 12 chars or padded')
  const attacker = norm(claim.attackerPrincipal),
    victim = norm(claim.victimPrincipal)
  if (!attacker || !victim || attacker === victim)
    return reject('principal_not_distinct', 'principals not distinct')
  let ctx: Ctx = { attacker, victim }
  const extra = Array.isArray(claim.victimIdentifiers) ? claim.victimIdentifiers : []
  // Host-attested principal identities: the claim's victim custody, or an auth-custody digest (never a wire value).
  const custody = new Set(extra.filter(x => typeof x === 'string').map(x => x.trim()))
  const digests = new Set(
    Array.isArray(claim.attestedPrincipalDigests) ? claim.attestedPrincipalDigests : [],
  )
  const attested = (v: string): boolean =>
    v !== '' && (custody.has(v) || digests.has(attestPrincipalValue(v)))

  // (a) Explicit attacker provenance of credential C.
  const owner = norm(claim.credentialOwner)
  if (!owner) return reject('credential_provenance_missing', 'C owner undeclared', ctx)
  if (owner !== attacker)
    return reject('credential_not_attacker_owned', 'C not attacker-owned', ctx)

  // (f) Binding flow F strictly before the selector-free self-read R, both under C as the attacker on one origin.
  const f = graph.exchangesById.get(claim.bindingExchangeId),
    r = graph.exchangesById.get(claim.selfReadExchangeId)
  if (!r) return reject('self_read_missing', 'R absent', ctx)
  ctx = { ...ctx, r }
  if (!f || f === r) return reject('binding_missing', 'F absent or R', ctx)
  ctx = { ...ctx, f }
  if (!k.before(f, r)) return reject('binding_not_before_self_read', 'F not before R', ctx)
  if (f.canonicalActor !== attacker || r.canonicalActor !== attacker)
    return reject('actor_not_attacker', 'F/R not attacker', ctx)
  const plane = credentialPlaneOf(r),
    relation = credentialRelation(f, r),
    rotated = relation === 'distinct' || vaultSessionReplaced(f, r)
  const own = graph.exchanges.filter(x => x.canonicalActor === attacker)
  if (!holdsStrongCredential(plane, own, rotated))
    return reject('credential_weak', 'R lacks strong C', ctx)
  if (relation !== 'same' && (!rotated || !rotationIn(k, graph, f, r)))
    return reject('binding_credential_mismatch', 'F not under C and C not minted by F', ctx)
  // A sealed credential is no text artifact, so the hand-off scan below never sees F's: both arms are held to custody.
  const planes = plane.kind === 'sealed_atoms' && rotated ? [plane, credentialPlaneOf(f)] : [plane]
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (planes.some(p => credentialSeenOn(p, ex, credSurface(k, ex)) !== 'absent')) {
      return reject(
        ex.canonicalActor === victim
          ? 'credential_victim_owned'
          : 'credential_not_attacker_provenanced',
        'C seen (or not provably unseen) outside attacker',
        ctx,
      )
    }
  }
  if (!bindingAnswered(k.outcome(f))) return reject('binding_not_successful', 'F not 2xx/3xx', ctx)

  // (c) Host-ledger canary attribution to a distinct victim principal.
  const mints = graph.mintedCanaries.filter(m => m.value === c)
  if (mints.length !== 1)
    return reject(
      mints.length === 0 ? 'canary_unminted' : 'canary_ambiguous_mint',
      'mint count != 1',
      ctx,
    )
  const mint = mints[0]!
  const mintEx = mint.mintExchangeId ? graph.exchangesById.get(mint.mintExchangeId) : undefined
  if (!mintEx || mint.persona !== victim || mintEx.canonicalActor !== victim) {
    return reject('canary_not_victim_attributed', 'mint not by victim', ctx)
  }
  // A write's same-origin 302/303 Post-Redirect-Get bounce answered it too (never a read, login sink or canonical move).
  const answered =
    isHttp2xx(mintEx.status) || (!mintEx.isReadOperation && exchangeIsPostRedirectGet(mintEx))
  if (!answered || !hasReflectionInRequest(mintEx, c))
    return reject('canary_mint_unbound', 'mint not a 2xx/PRG write of c', ctx)
  if (!k.before(mintEx, r)) return reject('canary_minted_after_read', 'mint after R', ctx)
  if (f.origin !== r.origin || mintEx.origin !== r.origin)
    return reject('origin_mismatch', 'origins differ', ctx)

  // (b) Selector-free self-read returning c; C never issued to a request naming the victim (e.g. login as the victim).
  const idents = victimIdentifiers(k, graph, victim, c, extra, mint.objectId)
  if (!idents)
    return reject('json_walk_budget_exhausted', 'victim JSON exceeds the walk budget', ctx)
  const sel = selectorViolation(k, r, idents)
  if (sel) return reject(sel, 'R carries a selector', ctx)
  if (!READ_METHODS.has(r.method) || !r.isReadOperation)
    return reject('self_read_not_read', 'R not a read', ctx)
  if (
    !isHttp2xx(r.status) ||
    r.semanticOutcome !== 'ok' ||
    r.hasTypedDenialError ||
    r.isMasked ||
    r.isJobStub
  ) {
    return reject('self_read_not_ok', 'R not clean 2xx', ctx)
  }
  if (!sawCanary(k, r, c)) return reject('self_read_no_canary', 'R lacks c', ctx)
  // (d)/(e) Non-echo, anon / third-party veto, and no pre-binding visibility.
  for (const ex of graph.exchanges) {
    const actor = ex.canonicalActor
    if (actor !== victim && hasReflectionInRequest(ex, c))
      return reject('canary_echo', 'c echoed', ctx)
    if (!sawCanary(k, ex, c)) continue
    if (ex.isAnonymous || actor === null || ex.role === 'anon')
      return reject('anon_public_veto', 'anon saw c', ctx)
    if (actor !== victim && actor !== attacker)
      return reject('canary_shared_visibility', 'third party saw c', ctx)
    if (actor === attacker && ex !== f && !k.before(f, ex))
      return reject('canary_visible_before_binding', 'attacker saw c before F', ctx)
  }
  if ((graph.reflectedCanaries.get(r.exchangeId) ?? []).includes(c))
    return reject('canary_echo', 'R reflects c', ctx)

  const issued = (ex: FactExchange): boolean => mayIssueCredential(plane, ex, resText(k, ex))
  if (graph.exchanges.some(ex => issued(ex) && namesVictim(k, ex, idents))) {
    return reject('credential_victim_derived', 'C issued naming victim', ctx)
  }

  // Causal control: a same-shape read under C sent after the mint completed and done before F lacks c; nobody else acts
  // after it. C-BIND-2D: the control is R's decoded operation on R's origin; shape pins the exact target and credential.
  const sameShape = (x: FactExchange): boolean =>
    shape(k, x) === shape(k, r) &&
    (credentialRelation(x, r) === 'same' || (rotated && credentialRelation(x, f) === 'same')) &&
    bindEvidence([operationRequirement(r, x)]).bound
  const ctl = graph.exchanges
    .filter(
      x =>
        x.canonicalActor === attacker &&
        k.before(mintEx, x) &&
        k.before(x, f) &&
        sameShape(x) &&
        servedWhole(k.outcome(x)) &&
        x.semanticOutcome === 'ok' &&
        !sawCanary(k, x, c),
    )
    .pop()
  if (!ctl) return reject('pre_binding_control_missing', 'no pre-F control lacking c', ctx)
  if (graph.exchanges.some(x => x.canonicalActor !== attacker && k.mayLieIn(x, ctl, null))) {
    return reject('foreign_activity_after_control', 'foreign exchange after control', ctx)
  }
  // Isolated control window: F is the only attacker write that may land between the control and R (F lies inside the
  // control..R hull: the control precedes F, F precedes R).
  const confounder = (x: FactExchange): boolean =>
    x !== f && x !== ctl && x !== r && !x.isReadOperation && k.mayLieIn(x, ctl, r)
  if (graph.exchanges.some(x => x.canonicalActor === attacker && confounder(x)))
    return reject('attacker_write_in_control_window', 'attacker write besides F after control', ctx)
  // Zero-consent custody, whatever the wording: every non-attacker act besides a host-ledger canary mint is an inert read
  // or a self-scoped write. A redirect, an argument-carrying read (device / join approval link) or a write submitting an
  // out-of-band code (`untracedArtifact`) may be consent; writes naming the binding target are vetoed below.
  const onBinding = bindingTargets(graph, attacker, f, mint.objectId, c, k)
  const consent = (ex: FactExchange): IdentityBindingVerdict =>
    reject(
      ex.canonicalActor === victim ? 'victim_consent_present' : 'third_party_consent_present',
      'non-attacker consent',
      ctx,
    )
  // R3-05 c55-k2 review #6: the canary mint waives only the read / redirect shape, never the untraced-artifact scan (the
  // minted c is no untraced value), so an out-of-band address / code riding the mint body still consents.
  const foreignAct = graph.exchanges.find(
    ex =>
      ex.canonicalActor !== attacker &&
      (ex.isReadOperation || is3xx(ex.status)
        ? hostMinted(graph, ex)
          ? untracedIn(k, graph, ex)
          : !inertIn(k, graph, ex)
        : untracedIn(k, graph, ex)),
  )
  if (foreignAct) return consent(foreignAct)
  // Zero hand-off: no artifact (code, token, id) issued to one side reaches the other side's request unless that side saw it.
  const named = graph.exchanges.filter(x => x.canonicalActor !== null)
  for (const src of named) {
    for (const t of artifactsIn(k, src)) {
      const hit = named.find(
        d =>
          !k.before(d, src) &&
          (d.canonicalActor === attacker) !== (src.canonicalActor === attacker) &&
          hasReflectionInRequest(d, t) &&
          !named.some(
            y =>
              y.canonicalActor === d.canonicalActor && k.before(y, d) && resText(k, y).includes(t),
          ),
      )
      if (hit) return reject('cross_principal_handoff', 'artifact handed across principals', ctx)
    }
  }
  if (graph.exchanges.some(x => submittedCodes(k, x) === null))
    return reject(
      'json_walk_budget_exhausted',
      'request JSON exceeds the walk budget or repeats a key',
      ctx,
    )
  if (graph.exchanges.some(d => handedIn(k, graph, d, attacker)))
    return reject(
      'cross_principal_handoff',
      'short / digit-free code handed across principals',
      ctx,
    )
  // R3-05 c55-k2 review #4: a non-attacker act after an attacker write / argument-carrying read may answer the request it
  // opened with no wire target (argument-free accept of the pending link / join / device request); only the canary mint
  // is exempt. After the hand-off guards, so their pins keep their codes.
  const answering = graph.exchanges.find(
    ex =>
      ex.canonicalActor !== attacker && !hostMinted(graph, ex) && answersIn(k, graph, ex, attacker),
  )
  if (answering) return consent(answering)
  // Structural pre-control consent, whatever its wording (every survivor precedes the control): a non-attacker write on
  // F's target (bindingTargets: names an attacker / victim-object id, hits F's operation, hands F an artifact) or any
  // act on F's operation. The victim's canary mint necessarily names c, so it is held to the attacker-only targets.
  const onAttacker = bindingTargets(graph, attacker, f, null, attacker, k)
  const onFlow = (ex: FactExchange): boolean =>
    ex.operationKey === f.operationKey || pathOnly(ex) === pathOnly(f)
  const granted = graph.exchanges.find(
    ex =>
      ex.canonicalActor !== attacker &&
      (ex === mintEx ? onAttacker(ex) : onBinding(ex)) &&
      (!ex.isReadOperation || onFlow(ex)),
  )
  if (granted) return consent(granted)
  // OPUS56 E1b: an IdP artifact an attacker act sends from the control through R is read off the host-signed issuance
  // ledger: issued under the attacker's own consent ticket, asserting (unverified) a victim identity that no attacker
  // exchange showed before F, or the binding fails closed (a verified claim is the target's legitimate auto-link).
  const sentText = (x: FactExchange): string => `${x.pathAndQuery}\n${bodyText(k, x)}`
  const shownByAttacker = (v: string): boolean =>
    graph.exchanges.some(
      x =>
        x.canonicalActor === attacker &&
        (x === f ? sentText(x) : k.before(f, x) ? '' : `${sentText(x)}\n${resText(k, x)}`).includes(
          v,
        ),
    )
  const idp = readIdpBinding(claim.idpIssuance, {
    attacker,
    origin: f.origin,
    submitted: graph.exchanges
      .filter(x => x.canonicalActor === attacker && (x === f || k.mayLieIn(x, ctl, r)))
      .map(x => ({
        pathAndQuery: x.pathAndQuery,
        body: k.wire(x).req ?? '',
        headers: Object.values(x.requestHeaders),
      })),
    victimIdentities: [...idents].filter(v => attested(v) && !shownByAttacker(v)),
    victimIdentifiers: idents,
  })
  if (idp.kind === 'refused')
    return reject(idp.code, 'IdP issuance ledger refutes the binding', ctx)
  // Structural post-setup binding (C55-K2, replaces the binding-route wordlist): F mints the rotated C', or submits an
  // out-of-band artifact its actor was never issued on the wire (`untracedArtifact`) AND R's identity is displaced from
  // the attacker's own to the victim's (`identityDisplaced`). An argument-free F binds nothing; an untraced value alone
  // (client nonce / tag, a followed principal's known address) cannot tell a grant from a follow, whose R only gains the
  // victim's content (R3-05 c55-k2 reviews #1, #2). R3-05 c55-k2 review #6: a rotated C' stands in for the untraced
  // argument only, never for the displacement witness; a rolling session re-issued on a follow / refresh mints C' too.
  // Last, so every consent / hand-off veto keeps its code.
  // OPUS56 E1b: a ledger-witnessed unverified-claim artifact is a host-attested binding argument (never the displacement).
  if (
    !(rotated || untracedIn(k, graph, f) || idp.kind === 'unverified_claim') ||
    !identityDisplaced(k, graph, ctl, r, mintEx, idents, attested, c, attacker)
  )
    return reject(
      'binding_not_identity_flow',
      'F mints no credential, or submits no untraced artifact that displaces the self-read identity',
      ctx,
    )
  return verdict(true, null, 'attacker C bound by F self-reads victim c', ctx)
}
