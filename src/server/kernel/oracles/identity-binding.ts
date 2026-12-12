/**
 * V11-M6a K4 Identity Binding Witness (`identity_binding` / `selector_free_self_read`). Pure, sync, fail-closed. Confirms
 * only if: attacker-owned C (never outside the attacker, never issued naming the victim, no unseen cross-principal
 * artifact); F under C after a same-shape pre-F control lacking c (nobody else acts after it, and no attacker write
 * but F lands between it and R), before selector-free self-read R on one origin; R returns victim-minted c; no echo /
 * anon / third-party view; zero consent. C55-K2, no wordlists: F mints C' or submits an untraced binding artifact, and
 * after it R's root identity is displaced from the attacker's to the victim's host-attested one (`identityDisplaced`), and
 * every non-attacker act is a host-ledger canary mint, an inert read (`isInertRead`) or a self-scoped write
 * (`untracedArtifact`), and none may follow an attacker write / argument-carrying read (`answersAttacker`). BH94: every window and chronology step compares host event order (`host-window.ts`), never
 * completion-ordered `seq` alone.
 */
import { attestPrincipalValue } from '../../core/http/auth-custody-facts.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import { selectorValues } from '../fact-graph/builder.ts'
import { hasReflectionInRequest, isHttp2xx } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { mayLieInWindow, precedes } from '../support/host-window.ts'

export interface IdentityBindingClaim {
  readonly canary: string
  readonly attackerPrincipal: string
  readonly victimPrincipal: string
  readonly credentialOwner: string
  readonly bindingExchangeId: string
  readonly selfReadExchangeId: string
  /** Host custody of the victim principal (vault login identifier, JWT `sub`; never wire-walked). */
  readonly victimIdentifiers?: readonly string[]
  /** Host auth-custody principal digests (`attestPrincipalValue` of vault login identifiers / observed JWT `sub`). */
  readonly attestedPrincipalDigests?: readonly string[]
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
  MIN_ATOM_LEN = 8,
  STRONG_ATOM_LEN = 12,
  MIN_IDENT_LEN = 4,
  MAX_IDENT_LEN = 128
export const CRED_HDRS: readonly string[] = ['authorization', 'cookie', 'x-api-key', 'x-auth-token']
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
const is3xx = (s: number | null): boolean => typeof s === 'number' && s >= 300 && s < 400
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
export const responseText = (ex: FactExchange): string =>
  `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}\n${serialize(ex.responseHeaders)}`
const sawCanary = (ex: FactExchange, c: string): boolean =>
  `${ex.responseBody ?? ''}\n${serialize(ex.responseJson)}`.includes(c)
export const reqBody = (ex: FactExchange): string =>
  `${ex.requestBody ?? ''} ${serialize(ex.requestJson)}`

/** Bearer / api-key tokens and cookie values (>= 8 chars). */
export function credAtoms(ex: FactExchange): string[] {
  const out: string[] = []
  for (const h of CRED_HDRS) {
    const v = ex.requestHeaders[h]
    if (typeof v !== 'string' || !v.trim()) continue
    const parts =
      h === 'cookie'
        ? v.split(';').map(p => p.slice(p.indexOf('=') + 1))
        : [v.trim().split(/\s+/).pop() ?? '']
    for (const p of parts) if (p.trim().length >= MIN_ATOM_LEN) out.push(p.trim())
  }
  return out
}
export const credKey = (ex: FactExchange): string =>
  CRED_HDRS.map(h => ex.requestHeaders[h] ?? '').join('\u0000')
const credSurface = (ex: FactExchange): string =>
  `${serialize(ex.requestHeaders)}\n${responseText(ex)}`
const shape = (ex: FactExchange, cred = credKey(ex)): string =>
  [ex.method, ex.pathAndQuery, reqBody(ex), cred].join('\u0000')
/** Rotated C': every strong R atom F did not present is minted verbatim in F's response (Set-Cookie / JSON token), never
 * supplied on F's or any earlier request (echoed attacker token) and never seen in a response before F. */
export function rotationAttested(
  graph: EvidenceFactGraph,
  f: FactExchange,
  r: FactExchange,
): boolean {
  const held = new Set(credAtoms(f)),
    fresh = credAtoms(r).filter(a => !held.has(a))
  const prior = (x: FactExchange, a: string): boolean =>
    x.seq <= f.seq &&
    (hasReflectionInRequest(x, a) ||
      serialize(x.requestHeaders).includes(a) ||
      (x.seq < f.seq && responseText(x).includes(a)))
  return (
    held.size > 0 &&
    fresh.length > 0 &&
    fresh.every(
      a =>
        a.length >= STRONG_ATOM_LEN &&
        responseText(f).includes(a) &&
        !graph.exchanges.some(x => prior(x, a)),
    )
  )
}
/** C55-K2 structural replacement of the consent / recon wordlists: an argument-free (`argumentViolation` null),
 * non-redirecting read names no target, so it can neither approve, accept nor grant anything. A correlation header
 * (`correlationHeader`) is no argument. */
export const isInertRead = (graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  ex.isReadOperation &&
  !is3xx(ex.status) &&
  argumentViolation(ex, h => !SELF_READ_HDRS.has(h) && !correlationHeader(graph, ex, h)) === null
/** R3-05 c55-k2 review #4: a non-attacker act is self-scoped only if it surely completed before every attacker act that is
 * not an inert read. Once the attacker wrote or sent an argument (opened a link / join / device request), an
 * argument-free accept of the pending request carries no target on the wire, whatever its wording, so it may consent. */
export const answersAttacker = (
  graph: EvidenceFactGraph,
  ex: FactExchange,
  attacker: string,
): boolean =>
  graph.exchanges.some(
    y => y !== ex && y.canonicalActor === attacker && !precedes(ex, y) && !isInertRead(graph, y),
  )
/** Correlation header (request / trace id, client tag): its actor sends `h` on every one of its >= 2 exchanges, and the
 * value is never returned by an exchange that did not send it nor sent by another actor, so it names no target. A
 * one-off header (approval code) or a value issued on the wire (tenant / object id) never is. */
function correlationHeader(graph: EvidenceFactGraph, ex: FactExchange, h: string): boolean {
  const own = graph.exchanges.filter(y => y.canonicalActor === ex.canonicalActor)
  const v = (ex.requestHeaders[h] ?? '').trim()
  if (v === '' || own.length < 2 || own.some(y => (y.requestHeaders[h] ?? '').trim() === ''))
    return false
  return graph.exchanges.every(y =>
    y.canonicalActor === ex.canonicalActor
      ? (y.requestHeaders[h] ?? '').trim() === v || !responseText(y).includes(v)
      : !`${y.pathAndQuery}\n${reqBody(y)}\n${serialize(y.requestHeaders)}\n${responseText(y)}`.includes(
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
export function bindingTargets(
  graph: EvidenceFactGraph,
  attacker: string,
  f: FactExchange,
  objectId: string | null,
  c: string,
) {
  const idents = new Set<string>([attacker, c, ...(objectId ? [objectId] : [])])
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor !== attacker || ex.seq >= f.seq) continue
    for (const oid of ex.objectIds) idents.add(oid)
    // Nested too: an attacker email / id under {data:{user:{email}}} is as much a binding target as a top-level one.
    if (!walkIdents(ex.responseJson, idents)) return (): boolean => true
  }
  const ids = new Set([...idents].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
  return (ex: FactExchange): boolean =>
    namesVictim(ex, ids) ||
    ex.operationKey === f.operationKey ||
    pathOnly(ex) === pathOnly(f) ||
    [...artifacts(ex)].some(t => hasReflectionInRequest(f, t))
}
const isArtifact = (t: string): boolean => /\d\D*\d/.test(t) && /[a-z][^a-z]*[a-z]/i.test(t)
/** DNS-name principal address (`label.label`, alphabetic top label): a claimed / verified domain names a tenant. */
const DNS_NAME_RE = /(?<![\w.@-])(?:[a-z\d](?:[\w-]*[a-z\d])?\.)+[a-z]{2,}(?![\w.@-])/gi
/** A token-shaped or principal-address (`local@domain`, DNS name) query / body value (never a path selector or header credential)
 * its actor was never issued on the wire before sending it and that is no host-minted canary: an out-of-band grant
 * (device user code, invite / approval token, an invited address). */
export function untracedArtifact(graph: EvidenceFactGraph, ex: FactExchange): boolean {
  const q = ex.pathAndQuery.split('#', 1)[0] ?? '',
    qi = q.indexOf('?')
  const qs = qi < 0 ? '' : q.slice(qi + 1)
  // Raw plus URL / form-decoded values, so a percent-encoded address or code cannot hide from the scan.
  const decoded = [qs, ex.requestBody ?? ''].flatMap(v => [...new URLSearchParams(v)].flat())
  const raw = `${qs} ${reqBody(ex)} ${decoded.join(' ')}`
  const sent = raw.match(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+|[\w-]{8,}/g) ?? []
  const issued = (t: string): boolean =>
    graph.mintedCanaries.some(m => m.value === t) ||
    graph.exchanges.some(
      y => y.canonicalActor === ex.canonicalActor && precedes(y, ex) && responseText(y).includes(t),
    )
  return (
    sent.some(t => (t.includes('@') || isArtifact(t)) && !issued(t)) ||
    (raw.match(DNS_NAME_RE) ?? []).some(d => !issued(d))
  )
}
/** Code-shaped (`[\w-]{6,128}`) scalar leaves an exchange submits in its JSON body, query or form body; `null` when the
 * request JSON exceeds the registered kernel walk budget (pmr-0824aeea0bf1: never a silent prefix). */
function submittedCodes(ex: FactExchange): string[] | null {
  const leaves = jsonLeaves(ex.requestJson)
  if (leaves === null) return null
  const out = leaves.map(([, v]) => v)
  const q = ex.pathAndQuery.split('#', 1)[0] ?? ''
  const qs = q.includes('?') ? q.slice(q.indexOf('?') + 1) : ''
  for (const v of [qs, ex.requestBody ?? ''])
    for (const [, x] of new URLSearchParams(v)) out.push(x.trim())
  return out.filter(v => /^[\w-]{6,128}$/.test(v))
}
/** `ex`'s request JSON exceeds the kernel walk budget, so `handedCode` cannot judge it (callers reject
 * `json_walk_budget_exhausted`, a host gap, before the `cross_principal_handoff` refutation). */
export const codesUnwalkable = (ex: FactExchange): boolean => submittedCodes(ex) === null
const responseTokens = (ex: FactExchange): Set<string> => new Set(responseText(ex).split(/[^\w-]+/))
/** R3-05 c55-k2 review #3: hand-off of a code too short or digit-free to be one of `artifacts` (an RFC 8628 device user
 * code is letters only; a pairing / join code may be 6 characters). `ex` submits a code-shaped leaf that an exchange on
 * the other side of `attacker` was issued (not after `ex`) and that `ex`'s own actor never was. */
export function handedCode(graph: EvidenceFactGraph, ex: FactExchange, attacker: string): boolean {
  const side = (y: FactExchange): boolean => y.canonicalActor === attacker
  const codes = submittedCodes(ex)
  // Fail closed: a request too large to walk whole may hand over a code the walk never reached.
  if (codes === null) return true
  return codes.some(
    t =>
      !graph.mintedCanaries.some(m => m.value === t) &&
      !graph.exchanges.some(
        y => y.canonicalActor === ex.canonicalActor && precedes(y, ex) && responseTokens(y).has(t),
      ) &&
      graph.exchanges.some(
        y => side(y) !== side(ex) && !precedes(ex, y) && y !== ex && responseTokens(y).has(t),
      ),
  )
}
/** Token-shaped artifacts (>= 2 digits and letters) an exchange holds or was issued. */
export const artifacts = (ex: FactExchange): Set<string> =>
  new Set([...credAtoms(ex), ...(responseText(ex).match(/[\w-]{8,}/g) ?? [])].filter(isArtifact))

/** Victim identifiers (claim custody, host-ledger ids, identifier-keyed victim JSON leaves); `null` when a victim JSON
 * body exceeds the kernel walk budget (the caller fails closed). */
function victimIdentifiers(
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
    if (!walkIdents(ex.responseJson, out) || !walkIdents(ex.requestJson, out)) return null
  }
  return new Set([...out].filter(t => t.length > 0 && t.length <= MAX_IDENT_LEN))
}
/** Decoded reflection (>= 4 chars) or exact alnum token match (short ids). */
function namesVictim(ex: FactExchange, idents: ReadonlySet<string>): boolean {
  const hdrs = TOKEN_HDRS.map(h => ex.requestHeaders[h] ?? '').join(' ')
  const tk = new Set(`${ex.pathAndQuery} ${reqBody(ex)} ${hdrs}`.toLowerCase().split(/[^a-z0-9]+/))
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
  const rText = responseText(r)
  const foreign = graph.exchanges.filter(x => x.canonicalActor !== attacker)
  const b = ctl.responseJson,
    a = r.responseJson,
    m = mintEx.responseJson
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
        `${x.pathAndQuery}\n${reqBody(x)}\n${serialize(x.requestHeaders)}\n${responseText(x)}`.includes(
          was,
        ),
      )
    )
  })
}
/** Host-ledger setup: `ex` is the recorded mint exchange of a host-minted canary that its own actor sent. */
const hostMinted = (graph: EvidenceFactGraph, ex: FactExchange): boolean =>
  ex.canonicalActor !== null &&
  graph.mintedCanaries.some(
    m =>
      m.mintExchangeId === ex.exchangeId &&
      m.persona === ex.canonicalActor &&
      (m.mintSeq === null || m.mintSeq === ex.seq) &&
      hasReflectionInRequest(ex, m.value),
  )

/** First wire argument `r` carries (query, decoded selector, id-shaped / templated path, extra header, REST body). */
function argumentViolation(r: FactExchange, argHeader: (h: string) => boolean): string | null {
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
  if (
    r.transport === 'rest' &&
    ((r.requestBody ?? '').trim() !== '' || (r.requestJson !== undefined && r.requestJson !== null))
  ) {
    return 'selector_body'
  }
  return null
}
const selectorViolation = (r: FactExchange, idents: ReadonlySet<string>): string | null =>
  argumentViolation(r, h => !SELF_READ_HDRS.has(h)) ??
  (namesVictim(r, idents) ? 'selector_victim_identifier' : null)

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
const reject = (stage: string, reason: string, ctx?: Ctx): IdentityBindingVerdict =>
  verdict(false, stage, reason, ctx)

export function evaluateIdentityBindingOracle(input: IdentityBindingInput): IdentityBindingVerdict {
  if (!isRec(input) || !isRec(input.graph) || !isRec(input.claim))
    return reject('input_malformed', 'need graph and claim')
  const { graph, claim } = input
  if (!graph.integrity?.ok) return reject('graph_integrity', 'graph integrity failed')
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
  if (!precedes(f, r)) return reject('binding_not_before_self_read', 'F not before R', ctx)
  if (f.canonicalActor !== attacker || r.canonicalActor !== attacker)
    return reject('actor_not_attacker', 'F/R not attacker', ctx)
  const atoms = credAtoms(r)
  if (atoms.length === 0 || !atoms.some(a => a.length >= STRONG_ATOM_LEN))
    return reject('credential_weak', 'R lacks strong C', ctx)
  const rotated = credKey(f) !== credKey(r)
  if (rotated && !rotationAttested(graph, f, r))
    return reject('binding_credential_mismatch', 'F not under C and C not minted by F', ctx)
  for (const ex of graph.exchanges) {
    if (ex.canonicalActor === attacker) continue
    if (atoms.some(a => credSurface(ex).includes(a))) {
      return reject(
        ex.canonicalActor === victim
          ? 'credential_victim_owned'
          : 'credential_not_attacker_provenanced',
        'C seen outside attacker',
        ctx,
      )
    }
  }
  if (!isHttp2xx(f.status) && !is3xx(f.status)) {
    return reject('binding_not_successful', 'F not 2xx/3xx', ctx)
  }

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
  if (
    !isHttp2xx(mintEx.status) ||
    !hasReflectionInRequest(mintEx, c) ||
    (mint.mintSeq !== null && mint.mintSeq !== mintEx.seq)
  ) {
    return reject('canary_mint_unbound', 'mint not a 2xx write of c', ctx)
  }
  if (mintEx.seq >= r.seq) return reject('canary_minted_after_read', 'mint after R', ctx)
  if (f.origin !== r.origin || mintEx.origin !== r.origin)
    return reject('origin_mismatch', 'origins differ', ctx)

  // (b) Selector-free self-read returning c; C never issued to a request naming the victim (e.g. login as the victim).
  const idents = victimIdentifiers(graph, victim, c, extra, mint.objectId)
  if (!idents)
    return reject('json_walk_budget_exhausted', 'victim JSON exceeds the walk budget', ctx)
  const sel = selectorViolation(r, idents)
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
  if (!sawCanary(r, c)) return reject('self_read_no_canary', 'R lacks c', ctx)
  // (d)/(e) Non-echo, anon / third-party veto, and no pre-binding visibility.
  for (const ex of graph.exchanges) {
    const actor = ex.canonicalActor
    if (actor !== victim && hasReflectionInRequest(ex, c))
      return reject('canary_echo', 'c echoed', ctx)
    if (!sawCanary(ex, c)) continue
    if (ex.isAnonymous || actor === null || ex.role === 'anon')
      return reject('anon_public_veto', 'anon saw c', ctx)
    if (actor !== victim && actor !== attacker)
      return reject('canary_shared_visibility', 'third party saw c', ctx)
    if (actor === attacker && ex !== f && !precedes(f, ex))
      return reject('canary_visible_before_binding', 'attacker saw c before F', ctx)
  }
  if ((graph.reflectedCanaries.get(r.exchangeId) ?? []).includes(c))
    return reject('canary_echo', 'R reflects c', ctx)

  const issued = (ex: FactExchange): boolean =>
    atoms.some(a => responseText(ex).includes(a) && !serialize(ex.requestHeaders).includes(a))
  if (graph.exchanges.some(ex => issued(ex) && namesVictim(ex, idents))) {
    return reject('credential_victim_derived', 'C issued naming victim', ctx)
  }

  // Causal control: a same-shape read under C sent after the mint completed and done before F lacks c; nobody else acts
  // after it. C-BIND-2D: the control is R's decoded operation on R's origin; shape pins the exact target and credential.
  const sameShape = (x: FactExchange): boolean =>
    (shape(x) === shape(r) || (rotated && shape(x) === shape(r, credKey(f)))) &&
    bindEvidence([operationRequirement(r, x)]).bound
  const ctl = graph.exchanges
    .filter(
      x =>
        x.canonicalActor === attacker &&
        precedes(mintEx, x) &&
        precedes(x, f) &&
        sameShape(x) &&
        isHttp2xx(x.status) &&
        x.semanticOutcome === 'ok' &&
        !sawCanary(x, c),
    )
    .pop()
  if (!ctl) return reject('pre_binding_control_missing', 'no pre-F control lacking c', ctx)
  if (graph.exchanges.some(x => x.canonicalActor !== attacker && mayLieInWindow(x, ctl, null))) {
    return reject('foreign_activity_after_control', 'foreign exchange after control', ctx)
  }
  // Isolated control window: F is the only attacker write that may land between the control and R.
  const confounder = (x: FactExchange): boolean =>
    x !== f && x !== ctl && x !== r && !x.isReadOperation && mayLieInWindow(x, ctl, r, [f])
  if (graph.exchanges.some(x => x.canonicalActor === attacker && confounder(x)))
    return reject('attacker_write_in_control_window', 'attacker write besides F after control', ctx)
  // Zero-consent custody, whatever the wording: every non-attacker act besides a host-ledger canary mint is an inert read
  // or a self-scoped write. A redirect, an argument-carrying read (device / join approval link) or a write submitting an
  // out-of-band code (`untracedArtifact`) may be consent; writes naming the binding target are vetoed below.
  const onBinding = bindingTargets(graph, attacker, f, mint.objectId, c)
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
        ? !hostMinted(graph, ex) && !isInertRead(graph, ex)
        : untracedArtifact(graph, ex)),
  )
  if (foreignAct) return consent(foreignAct)
  // Zero hand-off: no artifact (code, token, id) issued to one side reaches the other side's request unless that side saw it.
  const named = graph.exchanges.filter(x => x.canonicalActor !== null)
  for (const src of named) {
    for (const t of artifacts(src)) {
      const hit = named.find(
        d =>
          !precedes(d, src) &&
          (d.canonicalActor === attacker) !== (src.canonicalActor === attacker) &&
          hasReflectionInRequest(d, t) &&
          !named.some(
            y =>
              y.canonicalActor === d.canonicalActor &&
              precedes(y, d) &&
              responseText(y).includes(t),
          ),
      )
      if (hit) return reject('cross_principal_handoff', 'artifact handed across principals', ctx)
    }
  }
  if (graph.exchanges.some(codesUnwalkable))
    return reject('json_walk_budget_exhausted', 'request JSON exceeds the walk budget', ctx)
  if (graph.exchanges.some(d => handedCode(graph, d, attacker)))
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
      ex.canonicalActor !== attacker &&
      !hostMinted(graph, ex) &&
      answersAttacker(graph, ex, attacker),
  )
  if (answering) return consent(answering)
  // Structural pre-control consent, whatever its wording (every survivor precedes the control): a non-attacker write on
  // F's target (bindingTargets: names an attacker / victim-object id, hits F's operation, hands F an artifact) or any
  // act on F's operation. The victim's canary mint necessarily names c, so it is held to the attacker-only targets.
  const onAttacker = bindingTargets(graph, attacker, f, null, attacker)
  const onFlow = (ex: FactExchange): boolean =>
    ex.operationKey === f.operationKey || pathOnly(ex) === pathOnly(f)
  const granted = graph.exchanges.find(
    ex =>
      ex.canonicalActor !== attacker &&
      (ex === mintEx ? onAttacker(ex) : onBinding(ex)) &&
      (!ex.isReadOperation || onFlow(ex)),
  )
  if (granted) return consent(granted)
  // Structural post-setup binding (C55-K2, replaces the binding-route wordlist): F mints the rotated C', or submits an
  // out-of-band artifact its actor was never issued on the wire (`untracedArtifact`) AND R's identity is displaced from
  // the attacker's own to the victim's (`identityDisplaced`). An argument-free F binds nothing; an untraced value alone
  // (client nonce / tag, a followed principal's known address) cannot tell a grant from a follow, whose R only gains the
  // victim's content (R3-05 c55-k2 reviews #1, #2). R3-05 c55-k2 review #6: a rotated C' stands in for the untraced
  // argument only, never for the displacement witness; a rolling session re-issued on a follow / refresh mints C' too.
  // Last, so every consent / hand-off veto keeps its code.
  if (
    !(rotated || untracedArtifact(graph, f)) ||
    !identityDisplaced(graph, ctl, r, mintEx, idents, attested, c, attacker)
  )
    return reject(
      'binding_not_identity_flow',
      'F mints no credential, or submits no untraced artifact that displaces the self-read identity',
      ctx,
    )
  return verdict(true, null, 'attacker C bound by F self-reads victim c', ctx)
}
