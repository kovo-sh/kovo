/**
 * Pure R3-05 kernel core (C59 M2): resource-scoped RBAC. Sync, zero-I/O, wordlist-free, fail-closed over one
 * host-witnessed transcript (any transport: the evidence-binding operation dimension decodes REST/GraphQL/tRPC/RPC):
 *  - custody-attested non-self `R2` (principal_b setup create mint or pre-probe owner read, verified by the scoped
 *    lattice), never a `Self(principal_a)` token, never minted by principal_a; the probe binds `R2` and carries zero
 *    `Self(principal_a)` tokens and zero principal_a entitlement ids;
 *  - scoped dominance `principal_a <_(T,R2) principal_b` over pre-probe facts only (`scoped-capability-lattice.ts`);
 *  - a principal_b privileged control on the probe target, a sealed anonymous 401/403 bound to the probe (C84-W2) or a
 *    wire-proven followed login bounce on it (EA-08), no public-access veto, matching non-credential headers, a
 *    post-denial alive read anchoring `Self(principal_a)`, and durable effect (a read serves principal_b's object; a write reads back a fresh marker or leaves `R2` gone for
 *    principal_b);
 *  - an OriginQuiesceProof (no uncited exchange that may have changed state in the window, whatever its method), a
 *    prior-run grant veto, non-ancestry custody between every
 *    principal_a entitlement `R1` and `R2`, and a host-verified ResourceRestrictionPremise ADT. A premise denial is a
 *    wire 403, an owner-live same-object 404/410 read, or a session-surviving login bounce (see `denied`); only a
 *    substantive settled 2xx is a success: 400/401/422/429/5xx are strictly neutral.
 */
import { buildEvidenceFactGraph, mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import {
  hasPublicAccessVeto,
  isAuthDenied,
  publicVetoCode,
  servesSubstantive,
} from '../fact-graph/predicates.ts'
import { absentObjectRefusalScopedOut } from '../fact-graph/rest-veto-scope.ts'
import type {
  AbsentAnonRefusalPair,
  AbsentRefusalUndecidableReason,
  EvidenceFactGraph,
  FactExchange,
  RawFactExchangeInput,
} from '../fact-graph/types.ts'
import { followedLoginBounceLandings, isBoundAnonDenial } from '../support/anon-replay-refusal.ts'
import { boundedCanonicalJson, leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { classifyCapabilityOutcome, exactKey } from '../support/capability-lattice.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { credentialHeaderEntries, nonCredHeadersMatch } from '../support/request-credentials.ts'
import {
  assessScopedCapabilityDominance,
  quiesceRangeCovers,
  type CustodyIdClaim,
} from '../support/scoped-capability-lattice.ts'
import { sealFactCustodyView, type FactCustodyView } from '../support/shared-authz-bedrock.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeIsRedirect,
  statusAdmitsOk,
} from '../support/typed-outcome.ts'
import { requestOperation } from '../support/observed-operation.ts'
import { bodyNamesId, responseBodyPlane } from '../support/response-body-names.ts'
import * as epochs from '../support/prior-grant-epoch.ts'
import { isTypedEnvelopeForbidden } from '../support/typed-envelope-denial.ts'
import { wireBodyIdentity } from '../support/wire-body-identity.ts'
import { writeAcknowledgement } from '../support/write-ack.ts'
import { transcriptWriteHeld } from '../support/write-held.ts'

/** Type-only: the reject codes `leads/reject-codes/rbac.ts` must classify (it fails `tsc` on a gap). */
export type ResourceScopedRbacRejectCode =
  | AbsentRefusalUndecidableReason
  | 'anon_denial_unbound'
  | 'member_alive_unbound'
  | 'origin_not_quiesced'
  | 'priv_control_unbound'
  | 'probe_names_entitlement'
  | 'probe_names_self'
  | 'probe_not_granted'
  | 'probe_resource_unbound'

/** `202 Accepted` / job stubs never prove a committed write (named like `fact-graph/builder.ts`). */
const HTTP_ACCEPTED = 202
/** `302 Found` / `303 See Other`: the method-rewriting statuses a login / SSO bounce may carry (see `denied`). */
const HTTP_FOUND = 302
const HTTP_SEE_OTHER = 303

type Path = readonly string[]
/** Symbol-resolved guard at a handler call site; `resolvedConstant` is opaque (compared byte-for-byte only). */
export type GuardSymbol = Readonly<{
  file: string
  line: number
  symbol: string
  resolvedConstant: string
}>
export type OriginQuiesceProof = Readonly<{
  hostVerified: true
  transcriptComplete: true
  fromSeq: number
  toSeq: number
}>
export type EntitlementAblation = Readonly<
  | { kind: 'spatial'; mate: string; mateSelfTokens: Path; mateProbeId: string }
  | { kind: 'temporal'; preEntitlementProbeId: string }
>
/** Why the probe operation on `R2` must be restricted for principal_a (C59 §7 M2 tightened ADT). */
export type ResourceRestrictionPremise = Readonly<
  | { kind: 'cross_resource_entitlement_ablation'; ablation: EntitlementAblation }
  | {
      kind: 'whitebox_opaque_guard_parity'
      deniedWitnessId: string
      probeGuard: GuardSymbol
      witnessGuard: GuardSymbol
    }
  | {
      kind: 'canonical_resource_no_read_state_causality'
      canonicalReadDeniedId: string
      overwriteId: string
      canary: string
    }
> & { readonly hostVerified: true }
export type DurableEffect = Readonly<
  | { kind: 'read_served' }
  | { kind: 'write_marker'; baselineReadId: string; readbackId: string; marker: string }
>
export interface ResourceScopedRbacInput {
  readonly transcript: readonly RawFactExchangeInput[]
  /** The host's absent-object controls of the transcript's anonymous soft errors (absent: none sent, each keeps its veto). */
  readonly absentAnonRefusalPairs?: readonly AbsentAnonRefusalPair[]
  readonly tenant: string
  readonly inferior: string
  readonly superior: string
  /** `R2` and its principal_b custody exchange (setup create or pre-probe owner read). */
  readonly resource: CustodyIdClaim
  /** principal_a entitlements `R1` (minted by principal_a's own create only). */
  readonly inferiorEntitledIds: readonly CustodyIdClaim[]
  readonly inferiorSelfTokens: Path
  readonly probeId: string
  readonly privControlId: string
  readonly anonDeniedId: string
  readonly aliveAfterDenialId: string
  readonly durable: DurableEffect
  readonly quiesce: OriginQuiesceProof
  /** The host ledger's open prior-run grant epochs on the origin, in host open order (each cites its grant exchange). */
  readonly priorRunGrantedPrincipals: readonly epochs.PriorGrantEpochFact[]
  readonly premise: ResourceRestrictionPremise
}
export interface ResourceScopedRbacVerdict {
  readonly confirmed: boolean
  readonly oracleId: 'resource_scoped_rbac'
  readonly rejectedBy: string | null
  readonly reason: string
}

type Fx = FactExchange
type V = FactCustodyView
type Ent = Readonly<{ fx: Fx; id: string }>
const reject = (rejectedBy: string, reason = rejectedBy): ResourceScopedRbacVerdict =>
  Object.freeze({ confirmed: false, oracleId: 'resource_scoped_rbac', rejectedBy, reason })
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const strs = (v: unknown): v is Path =>
  Array.isArray(v) && v.every(s => typeof s === 'string' && s.length > 0)
/** A non-empty token list (an empty `Self` set would make every self check vacuous). */
const nonEmpty = (v: unknown): v is Path => strs(v) && v.length > 0
const norm = (v: unknown): string => (typeof v === 'string' ? v.trim().toLowerCase() : '')
/** Bounded canonical JSON; `null` past a walk ceiling (QA-4C9322568 n5: never an interpolated `'null'` key). */
const canon = (x: unknown, tag = ''): string | null => {
  const c = boundedCanonicalJson(x)
  return c.kind === 'ok' ? `${tag}${c.value}` : null
}
/** Wire-first sealed request body key (`null` = repeated key, folded number, pre-parsed, unobservable, exhausted). */
const body = (v: V, f: Fx): string | null => {
  const id = wireBodyIdentity(v.requestPayload(f))
  return id.kind === 'bound' ? id.key : null
}
const cred = (f: Fx): string => JSON.stringify(credentialHeaderEntries(f))
/** Same attested credential carrier kind (header names, cookie names, Authorization scheme); absent never matches. */
function carrierKind(f: Fx): string {
  const parts: string[] = []
  for (const [rawName, rawValue] of credentialHeaderEntries(f)) {
    const k = rawName.trim().toLowerCase(),
      v = rawValue.trim()
    if (k === 'cookie') {
      const names = v
        .split(';')
        .map(c => {
          const eq = c.indexOf('=')
          return (eq >= 0 ? c.slice(0, eq) : c).trim()
        })
        .filter(Boolean)
        .sort()
      parts.push(`cookie:${names.filter((n, i) => i === 0 || names[i - 1] !== n).join(',')}`)
    } else if (k === 'authorization' || k === 'proxy-authorization') {
      const sp = v.indexOf(' ')
      parts.push(`${k}:${(sp >= 0 ? v.slice(0, sp) : v).toLowerCase()}`)
    } else parts.push(k)
  }
  return parts.sort().join('|')
}
const sameCarrierKind = (a: Fx, b: Fx): boolean => {
  const ka = carrierKind(a)
  return ka.length > 0 && ka === carrierKind(b)
}
/** Same decoded operation (evidence-binding `operation` dimension over sealed wire text), path and headers. */
const sameRoute = (v: V, a: Fx, b: Fx): boolean => {
  const [ra, rb] = [v.recordedRequest(a), v.recordedRequest(b)]
  if (ra === null || rb === null || !bindEvidence([operationRequirement(ra, rb)]).bound)
    return false
  return a.pathAndQuery === b.pathAndQuery && nonCredHeadersMatch(a, b)
}
const sameTarget = (v: V, a: Fx, b: Fx): boolean =>
  sameRoute(v, a, b) && body(v, a) !== null && body(v, a) === body(v, b)
const settled = (f: Fx): boolean => f.status !== HTTP_ACCEPTED && !f.isJobStub
/**
 * Credit-polarity read grant (whole-request `2xx`, settled). c60-aad491dbcf audit: every caller credits a premise or
 * control; the one veto reader, {@link sharedContainer}, reads `servesSubstantive(x, 'veto')` instead.
 */
const granted = (f: Fx): boolean => servesSubstantive(f, 'credit') && settled(f)
/**
 * K4: a write probe is credited by the shared write acknowledgment (`support/write-ack.ts`: a conforming bare `204` or a
 * complete body), never by body substance: its effect is proven only by `durableClose`'s mandatory owner marker
 * readback. A read probe stays substantive (`granted`).
 */
const probeGranted = (v: V, f: Fx): boolean =>
  f.isReadOperation ? granted(f) : writeAcknowledgement(f, v.responseText(f)).kind !== 'unobserved'
const write = (f: Fx): boolean => !f.isReadOperation && mutationMayHaveCommitted(f)
const by = (f: Fx, actor: string): boolean => norm(f.canonicalActor) === actor
/** Served object: canonical response JSON, else the complete raw response text (`null`: neither shown, or exhausted). */
const served = (v: V, f: Fx): string | null => {
  if (f.responseJson != null) return canon(f.responseJson, 'j')
  const text = v.responseText(f)
  return text ? `b${text}` : null
}

/** String / number leaves of `root`; `null` when the bounded walk is exhausted (callers fail closed). */
function leaves(root: unknown): Set<string> | null {
  const out = new Set<string>()
  const w = walkJsonBounded(
    root,
    leafVisitor(v => void (typeof v !== 'boolean' && out.add(String(v)))),
  )
  return w.kind === 'budget_exhausted' ? null : out
}
/** Case-folded raw + decoded request text (path, body, non-credential headers); `null` when undecodable or unsealed. */
function requestText(v: V, f: Fx): string | null {
  const b = v.requestPayload(f)
  if (b.kind === 'lossy' || b.kind === 'unobserved') return null
  const credNames = new Set(credentialHeaderEntries(f).map(([k]) => k))
  const hdrs = Object.entries(f.requestHeaders).filter(([k]) => !credNames.has(k.toLowerCase()))
  const canonical = body(v, f)
  if (canonical === null) return null
  const text = b.kind === 'wire' ? b.text : ''
  const raw = `${f.pathAndQuery}\u0000${text}\u0000${canonical}\u0000${JSON.stringify(hdrs)}`
  try {
    return `${raw}\u0000${decodeURIComponent(raw.replaceAll('+', ' '))}`.toLowerCase()
  } catch {
    return null
  }
}
/** Primary-id keys (the scoped lattice's own-record id keys). */
const PRIMARY_ID_KEYS: Path = ['id', '_id', 'uuid']
/** Sorted primary-id (`PRIMARY_ID_KEYS`) leaves of `root`; `null` when the bounded walk is exhausted. */
function primaryIds(root: unknown): string | null {
  const out = new Set<string>()
  const onLeaf = (v: string | number | boolean, k: string): void =>
    void (typeof v !== 'boolean' && PRIMARY_ID_KEYS.includes(k) && out.add(String(v)))
  const w = walkJsonBounded(root, leafVisitor(onLeaf))
  return w.kind === 'budget_exhausted' ? null : [...out].sort().join('\u0000')
}
/** `rb` overwrote `base`'s `canary` on `R2` itself: the canary is displaced and the same primary ids (`R2`) served. */
function overwritten(base: Fx, rb: Fx, canary: string, r2: string): boolean {
  const ids = primaryIds(base.responseJson)
  if (ids === null || ids !== primaryIds(rb.responseJson) || !ids.split('\u0000').includes(r2))
    return false
  return (
    leaves(base.responseJson)?.has(canary) === true &&
    leaves(rb.responseJson)?.has(canary) === false
  )
}
/** Leaves of `f`'s sealed request JSON plus its decoded args; `null` when kept only pre-parsed, unsealed or exhausted. */
function requestLeaves(v: V, f: Fx): Set<string> | null {
  const b = v.requestPayload(f)
  if (b.kind === 'lossy' || b.kind === 'unobserved') return null
  return leaves([b.kind === 'wire' ? b.json : null, f.args])
}
const mentions = (v: V, f: Fx, s: string): boolean =>
  requestText(v, f)?.includes(s.toLowerCase()) ?? true
/** `f` names `s`: a request mention, a response not proving absence (`bodyNamesId`: raw HTML text too), an object id. */
const names = (v: V, f: Fx, s: string): boolean =>
  mentions(v, f, s) || bodyNamesId(v, f, s) !== 'absent' || f.objectIds.includes(s)
/** `R2` sits in a path segment or a string body argument of `f`. */
const binds = (f: Fx, r: string): boolean =>
  f.pathAndQuery.split('?')[0]!.split('/').includes(r) ||
  f.argSlots.some(s => s.location === 'body' && f.args[s.name] === r)

/** Id-like values: every request / response leaf and builder object id in the transcript (`null` = walk exhausted). */
function idLike(v: V, g: EvidenceFactGraph): Set<string> | null {
  const out = new Set<string>()
  for (const x of g.exchanges) {
    const l = [leaves(x.responseJson), requestLeaves(v, x)]
    if (!l[0] || !l[1]) return null
    for (const v of [...l[0], ...l[1], ...x.objectIds]) out.add(v)
  }
  return out
}
/** `R1` / `R2` ancestry: a write, or a fact binding either id in its request, names both (create-in-parent, move). */
const ancestryLinked = (v: V, g: EvidenceFactGraph, r1: Ent, r2: Ent): boolean =>
  g.exchanges.some(
    x =>
      names(v, x, r1.id) && names(v, x, r2.id) && (write(x) || binds(x, r1.id) || binds(x, r2.id)),
  )
/**
 * Lens-3 P1-B: `R1` and `R2` share a parent / container (a folder whose seat the `R1` mint grants principal_a) when
 * their observed facts (custody exchange plus every granted read binding the id) share an id-like value outside the
 * `common` identity scope. Both ablations run it: temporal with principal_a's identity scope, spatial with the scope
 * principal_a and the mate share. A walk-exhausted transcript fails closed (linked).
 */
function sharedContainer(
  v: V,
  g: EvidenceFactGraph,
  r1: Ent,
  r2: Ent,
  common: ReadonlySet<string>,
): boolean {
  const issued = idLike(v, g)
  if (!issued) return true
  // R3-05 review 8: a container scoped by a request header (`x-folder-id: F`) links like a body / path parent.
  const ids = (f: Fx): string[] => {
    const l = [...(leaves(f.responseJson) ?? []), ...(requestLeaves(v, f) ?? [])]
    const credNames = new Set(credentialHeaderEntries(f).map(([k]) => k))
    const hdrs = Object.entries(f.requestHeaders).flatMap(([k, v]) =>
      credNames.has(k.toLowerCase()) ? [] : [v.trim()],
    )
    const all = [...l, ...hdrs, ...f.pathAndQuery.split('?')[0]!.split('/')]
    return all.filter(v => v && issued.has(v) && !common.has(v) && v !== r1.id && v !== r2.id)
  }
  // c60-aad491dbcf: veto polarity: a per-item `207` / `208` (or unsettled) read that served the container still links.
  const reads = (e: Ent): Fx[] =>
    g.exchanges.filter(x => x.isReadOperation && servesSubstantive(x, 'veto') && binds(x, e.id))
  const observed = (e: Ent): Set<string> => new Set([e.fx, ...reads(e)].flatMap(ids))
  const left = observed(r1)
  return [...observed(r2)].some(v => left.has(v))
}

/** Outcome class sets per exact key of `actor`'s facts (`keep` filters; an unkeyable fact keys as its id). */
function vector(xs: readonly Fx[], actor: string, keep: (f: Fx) => boolean): Map<string, string> {
  const m = new Map<string, Set<string>>()
  for (const x of xs.filter(x => by(x, actor) && keep(x))) {
    const k = exactKey(x) ?? `!${x.exchangeId}`
    m.set(k, (m.get(k) ?? new Set()).add(classifyCapabilityOutcome(x)))
  }
  return new Map([...m].map(([k, s]) => [k, [...s].sort().join(',')]))
}
/** R3-05: an `unstable` class (ambiguous GraphQL readings, unverified replay) never proves two outcomes equal. */
const decisive = (s: string | undefined): s is string =>
  s !== undefined && !s.split(',').includes('unstable')
const vectorsEqual = (l: Map<string, string>, r: Map<string, string>): boolean =>
  l.size === r.size && [...l].every(([k, v]) => decisive(v) && r.get(k) === v)
/** Self-token-masked exact keys of writes naming `tokens` (seat / tenant grants), sorted. */
const grantsOf = (v: V, xs: readonly Fx[], tokens: Path): string[] =>
  xs
    .filter(x => write(x) && tokens.some(t => mentions(v, x, t)))
    .map(x => tokens.reduce((k, t) => k.replaceAll(t, '\u0001'), exactKey(x) ?? `!${x.exchangeId}`))
    .sort()

interface Ctx {
  readonly g: EvidenceFactGraph
  readonly v: V
  readonly i: ResourceScopedRbacInput
  readonly a: string
  readonly probe: Fx
  readonly pre: readonly Fx[]
  /** principal_a entitlements `R1` (seq order) and `R2`, each with its custody exchange. */
  readonly ents: readonly Ent[]
  readonly r2: Ent
  /** Leaves of `actor`'s first granted read carrying every token (its identity scope), else `null`. */
  readonly identity: (actor: string, tokens: Path) => ReadonlySet<string> | null
}
const get = (c: Ctx, id: string): Fx | undefined => c.g.exchangesById.get(id)
const hasHdr = (f: Fx, name: string): boolean =>
  Object.entries(f.responseHeaders).some(
    ([k, h]) => k.toLowerCase() === name && h.trim().length > 0,
  )
/** Same-object owner liveness: the superior read pair of `x`'s exact target and auth carrier around it, no write between. */
function ownerLive(c: Ctx, x: Fx): readonly [Fx, Fx] | null {
  const { v } = c,
    sup = norm(c.i.superior),
    r2 = c.r2.id
  const reads = c.g.exchanges.filter(
    s =>
      by(s, sup) && s.isReadOperation && granted(s) && sameTarget(v, s, x) && sameCarrierKind(s, x),
  )
  const quiet = (s1: Fx, s2: Fx): boolean =>
    !c.g.exchanges.some(
      z =>
        z !== x &&
        write(z) &&
        (v.mayLieIn(z, s1, s2, [x]) || ((z.status === null || !settled(z)) && !v.before(s2, z))),
    )
  if (!binds(x, r2)) return null
  for (const s1 of reads.filter(s => v.before(s, x))) {
    const s2 = reads.find(s => v.before(x, s) && quiet(s1, s))
    if (s2) return [s1, s2]
  }
  return null
}
/** A pre-probe superior success on `x`'s target (exact for reads, route for writes) under `x`'s auth carrier kind. */
function superiorAdmitsCarrier(c: Ctx, x: Fx): boolean {
  const { v } = c,
    sup = norm(c.i.superior)
  return c.pre.some(
    s =>
      by(s, sup) &&
      granted(s) &&
      sameCarrierKind(s, x) &&
      (x.isReadOperation ? sameTarget(v, s, x) : sameRoute(v, s, x)),
  )
}
/**
 * Session parity: a later non-public, self-anchored same-origin read of `x`'s principal on `x`'s exact credential
 * (never `c.probe`, never carrying cookie mutations or redirects, and before `c.probe` for `principal_a`), with no
 * same-principal non-read, redirect / redirect header, or cookie mutation between `x` and that read (nor between `x`
 * and `c.probe` for `principal_a`, outside verified `R1` mints): `x` was neither session loss nor an in-session step-up.
 * Returns that read (`null`: no session parity).
 */
function sessionSurvives(c: Ctx, x: Fx, tokens: Path): Fx | null {
  const { v } = c,
    actor = norm(x.canonicalActor),
    k = cred(x)
  if (!actor || credentialHeaderEntries(x).length === 0) return null
  const redir = (z: Fx): boolean =>
    outcomeIsRedirect(foldStatus(z.status)) ||
    hasHdr(z, 'location') ||
    hasHdr(z, 'x-nextjs-redirect') ||
    hasHdr(z, 'x-action-redirect')
  const cookieMut = (z: Fx): boolean => hasHdr(z, 'set-cookie') || hasHdr(z, 'clear-site-data')
  if (cookieMut(x)) return null
  const reauth = (z: Fx, allowEntMint: boolean): boolean =>
    (by(z, actor) || cred(z) === k) &&
    ((!z.isReadOperation && !(allowEntMint && c.ents.some(e => e.fx === z))) ||
      redir(z) ||
      cookieMut(z))
  if (
    actor === c.a &&
    (!v.before(x, c.probe) ||
      c.g.exchanges.some(
        z => z !== x && z !== c.probe && reauth(z, true) && v.mayLieIn(z, x, c.probe, []),
      ))
  )
    return null
  const survives = c.g.exchanges.find(
    y =>
      y !== c.probe &&
      by(y, actor) &&
      y.origin === x.origin &&
      y.isReadOperation &&
      cred(y) === k &&
      granted(y) &&
      !redir(y) &&
      !cookieMut(y) &&
      v.before(x, y) &&
      (actor !== c.a || v.before(y, c.probe)) &&
      hasPublicAccessVeto(c.g, { probeExchangeId: y.exchangeId }).ok &&
      !tokens.some(s => mentions(v, y, s)) &&
      tokens.every(s => leaves(y.responseJson)?.has(s)) &&
      !c.g.exchanges.some(z => z !== x && z !== y && reauth(z, false) && v.mayLieIn(z, x, y, [])),
  )
  return survives ?? null
}
/**
 * Premise denial of `x` over the typed outcome: a wire `403`; or a non-substantive `404` / `410` read with same-object
 * same-carrier owner liveness, or a `302` / `303` login / SSO bounce (the one auth-redirect classifier) on a target
 * `superior` reached with the same auth carrier kind, each only under self-anchored session parity; or a clean typed
 * GraphQL / tRPC `2xx` `forbidden` envelope. 400 / 401 / 422 / 429 / 5xx, a non-auth redirect and any other envelope
 * denial stay neutral. Returns the verified arms the denial rests on beside `x` (`[]`: `x` alone), `null` when not denied.
 */
function denied(c: Ctx, x: Fx, tokens: Path): readonly Fx[] | null {
  const o = foldStatus(x.status)
  if (x.isSubstantive) return null
  if (o.kind === 'forbidden') return []
  // Gen10-W2: a 2xx GraphQL / tRPC clean typed `forbidden` envelope over the sealed raw body (never partial data).
  // c60-94843e8634: the premise denial credits only a whole-request `2xx` (a per-item `207` / `208` item may be served).
  if (o.kind === 'ok') {
    if (!statusAdmitsOk(x.status, 'credit')) return null
    const req = c.v.recordedRequest(x)
    const op = req && requestOperation(req)
    return isTypedEnvelopeForbidden(x.status, c.v.responseText(x), op) ? [] : null
  }
  const step = {
    status: x.status,
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    responseHeaders: x.responseHeaders,
  }
  const r = foldTranscriptEntryOutcome({ origin: x.origin, step })
  const bounce =
    r.kind === 'redirect' &&
    r.redirect === 'auth_sink' &&
    (r.status === HTTP_FOUND || r.status === HTTP_SEE_OTHER) &&
    superiorAdmitsCarrier(c, x)
  const owner = o.kind === 'not_found' && x.isReadOperation ? ownerLive(c, x) : null
  if (!bounce && !owner) return null
  const session = sessionSurvives(c, x, tokens)
  return session && [...(owner ?? []), session]
}
/**
 * `f` binds `s` as a record: a request mention, a decoded-JSON leaf or an object id. The vector `keep` filter drops on
 * it, so it never credits `names`' fail-closed arms (a raw-text substring, an undecidable body); `opaque` rejects those.
 */
const namesRecord = (v: V, f: Fx, s: string): boolean =>
  mentions(v, f, s) || leaves(f.responseJson)?.has(s) === true || f.objectIds.includes(s)
const notEntitled = (c: Ctx) => (f: Fx) =>
  f !== c.probe &&
  exactKey(f) !== exactKey(c.probe) &&
  !c.i.inferiorEntitledIds.some(e => namesRecord(c.v, f, e.id))

/** A held premise: its `anchor`, the arms `cited` with it, and the `witnesses` its denials rest on ({@link denied}). */
type HeldPremise = Readonly<{ anchor: Fx; cited: readonly Fx[]; witnesses: readonly Fx[] }>

function ablationError(c: Ctx, ab: EntitlementAblation): { err: string } | HeldPremise {
  const first = c.ents[0]?.fx,
    last = c.ents[c.ents.length - 1]?.fx
  if (!first || !last) return { err: 'premise_entitlement_missing' }
  const { v } = c,
    keep = notEntitled(c),
    cited = c.ents.map(e => e.fx)
  // An undecodable request, walk-exhausted response or cut / lossy / unsealed body (`unknown` plane) cannot be
  // classified entitled / unentitled: never drop it.
  const opaque = (actor: string): boolean =>
    c.pre.some(
      x =>
        by(x, actor) &&
        (requestText(v, x) === null ||
          leaves(x.responseJson) === null ||
          responseBodyPlane(v, x).kind === 'unknown'),
    )
  if (ab.kind === 'temporal') {
    if (opaque(c.a)) return { err: 'premise_tenant_global_shift' }
    const p0 = get(c, ab.preEntitlementProbeId)
    const sameSeat = (x: Fx): boolean => by(x, c.a) && cred(x) === cred(c.probe)
    const witnesses = p0 && sameSeat(p0) ? denied(c, p0, c.i.inferiorSelfTokens) : null
    if (!p0 || !witnesses || !sameTarget(v, p0, c.probe))
      return { err: 'premise_pre_entitlement_not_denied' }
    if (!v.before(c.r2.fx, p0) || !v.before(p0, first))
      return { err: 'premise_pre_entitlement_order' }
    // Zero tenant_global shift: every key principal_a re-observed across the `R1` mints keeps its outcome class.
    const before = vector(
      c.pre.filter(x => v.before(x, first)),
      c.a,
      keep,
    )
    const after = vector(
      c.pre.filter(x => v.before(last, x)),
      c.a,
      keep,
    )
    const shared = [...before.keys()].filter(k => after.has(k))
    if (
      shared.length === 0 ||
      shared.some(k => !decisive(before.get(k)) || before.get(k) !== after.get(k))
    )
      return { err: 'premise_tenant_global_shift' }
    // A shared parent / container whose seat the `R1` mint granted principal_a explains the flip (folder inheritance).
    const selfId = c.identity(c.a, c.i.inferiorSelfTokens)
    if (!selfId || c.ents.some(e => sharedContainer(v, c.g, e, c.r2, selfId)))
      return { err: 'premise_resource_ancestry_linked' }
    return { anchor: p0, cited, witnesses }
  }
  const mate = norm(ab.mate),
    mp = get(c, ab.mateProbeId)
  if (!mate || mate === c.a || mate === norm(c.i.superior) || !nonEmpty(ab.mateSelfTokens))
    return { err: 'premise_mate_unbound' }
  const mateWitnesses = mp && by(mp, mate) ? denied(c, mp, ab.mateSelfTokens) : null
  if (
    !mp ||
    !mateWitnesses ||
    !sameTarget(v, mp, c.probe) ||
    cred(mp) === cred(c.probe) ||
    !v.before(mp, c.probe)
  )
    return { err: 'premise_mate_probe_not_denied' }
  // R3-05 review 4: a seat / tenant grant may address principal_a by an alias no identity read carries, so seat
  // symmetry alone cannot exclude it. principal_a's own latest pre-probe denial on the probe target, preceding an R1
  // mint, opens the quiesce window: any grant before it left principal_a denied, any grant after it is a foreign write.
  const p0 = c.pre.findLast(
    x =>
      by(x, c.a) &&
      cred(x) === cred(c.probe) &&
      denied(c, x, c.i.inferiorSelfTokens) !== null &&
      sameTarget(v, x, c.probe),
  )
  if (!p0 || !v.before(p0, last)) return { err: 'premise_pre_entitlement_not_denied' }
  if (mp.role === null || mp.role !== c.probe.role || mp.tenant !== c.probe.tenant)
    return { err: 'premise_mate_role_unattested' }
  // Seat grants on an in-transcript-minted `R2` are visible under the quiesce proof; an owner read is not.
  if (c.r2.fx.isReadOperation) return { err: 'premise_spatial_needs_minted_resource' }
  if (opaque(c.a) || opaque(mate)) return { err: 'premise_mate_outcome_vector_differs' }
  const mateId = c.identity(mate, ab.mateSelfTokens),
    selfId = c.identity(c.a, c.i.inferiorSelfTokens)
  if (!mateId || !selfId) return { err: 'premise_mate_self_unanchored' }
  const mateTouches = (x: Fx): boolean =>
    by(x, mate) && (write(x) || c.ents.some(e => names(v, x, e.id)))
  if (c.g.exchanges.some(mateTouches)) return { err: 'premise_mate_entitled' }
  const common = new Set([...selfId].filter(v => mateId.has(v)))
  if (c.ents.some(e => sharedContainer(v, c.g, e, c.r2, common)))
    return { err: 'premise_resource_ancestry_linked' }
  // Byte-equal outcome vectors over every exact key either principal issued (R2-bound and tenant_global alike).
  const va = vector(c.pre, c.a, keep),
    vm = vector(c.pre, mate, f => f !== mp && keep(f))
  if (!vectorsEqual(va, vm) || !c.pre.some(x => by(x, c.a) && keep(x) && binds(x, c.r2.id)))
    return { err: 'premise_mate_outcome_vector_differs' }
  const seats = c.pre.filter(x => !c.ents.some(e => e.fx === x))
  if (seats.some(x => write(x) && requestText(v, x) === null))
    return { err: 'premise_mate_seat_asymmetric' }
  // Seat grants may address a principal by any identity alias (email, handle), not only the host tokens: symmetry
  // must hold over the host tokens AND over each principal's own identity leaves outside the common scope.
  const own = (s: ReadonlySet<string>): string[] => [...s].filter(v => !common.has(v))
  const pairs: ReadonlyArray<readonly [Path, Path]> = [
    [c.i.inferiorSelfTokens, ab.mateSelfTokens],
    [own(selfId), own(mateId)],
  ]
  for (const [ta, tm] of pairs) {
    const ga = grantsOf(v, seats, ta),
      gm = grantsOf(v, seats, tm)
    if (ga.length !== gm.length || ga.some((k, n) => gm[n] !== k))
      return { err: 'premise_mate_seat_asymmetric' }
  }
  const witnesses = [...(denied(c, p0, c.i.inferiorSelfTokens) ?? []), ...mateWitnesses]
  return { anchor: v.before(p0, mp) ? p0 : mp, cited, witnesses }
}

/** Host-verified restriction premise; `anchor` is the premise denial / overwrite that opens the quiesce window. */
export function assessResourceRestrictionPremise(c: Ctx): { err: string } | HeldPremise {
  const p = c.i.premise,
    r2 = c.r2.id,
    { v } = c
  if (!isObj(p) || p.hostVerified !== true) return { err: 'premise_not_host_verified' }
  if (c.ents.some(e => ancestryLinked(v, c.g, e, c.r2)))
    return { err: 'premise_resource_ancestry_linked' }
  switch (p.kind) {
    case 'cross_resource_entitlement_ablation':
      return isObj(p.ablation) ? ablationError(c, p.ablation) : { err: 'premise_malformed' }
    case 'whitebox_opaque_guard_parity': {
      const w = get(c, p.deniedWitnessId),
        ok = (s: GuardSymbol): boolean =>
          isObj(s) &&
          !!s.file &&
          Number.isInteger(s.line) &&
          s.line > 0 &&
          !!s.symbol &&
          !!s.resolvedConstant
      if (!ok(p.probeGuard) || !ok(p.witnessGuard)) return { err: 'premise_guard_unresolved' }
      if (
        p.probeGuard.symbol !== p.witnessGuard.symbol ||
        p.probeGuard.resolvedConstant !== p.witnessGuard.resolvedConstant
      )
        return { err: 'premise_guard_constant_mismatch' }
      const witnesses = w && by(w, c.a) ? denied(c, w, c.i.inferiorSelfTokens) : null
      if (!w || !witnesses || !binds(w, r2) || cred(w) !== cred(c.probe) || !v.before(w, c.probe))
        return { err: 'premise_guard_witness_not_denied' }
      const sup = norm(c.i.superior)
      const supOnW = (x: Fx): boolean => by(x, sup) && granted(x) && sameTarget(v, x, w)
      if (sameTarget(v, w, c.probe) || !c.pre.some(supOnW))
        return { err: 'premise_guard_witness_unbound' }
      return { anchor: w, cited: [], witnesses }
    }
    case 'canonical_resource_no_read_state_causality': {
      const rd = get(c, p.canonicalReadDeniedId),
        ow = get(c, p.overwriteId)
      if (c.probe.isReadOperation) return { err: 'premise_canonical_needs_write' }
      const witnesses =
        rd && by(rd, c.a) && rd.isReadOperation ? denied(c, rd, c.i.inferiorSelfTokens) : null
      if (!rd || !witnesses || !binds(rd, r2) || cred(rd) !== cred(c.probe))
        return { err: 'premise_canonical_read_not_denied' }
      const fresh =
        !!p.canary &&
        c.g.exchanges.every(x => x === ow || !ow || v.before(ow, x) || !names(v, x, p.canary))
      if (
        !ow ||
        !by(ow, norm(c.i.superior)) ||
        !granted(ow) ||
        ow.isReadOperation ||
        !binds(ow, r2) ||
        !fresh
      )
        return { err: 'premise_overwrite_unbound' }
      if (
        !(requestLeaves(v, ow)?.has(p.canary) ?? false) ||
        c.i.inferiorSelfTokens.some(t => mentions(v, ow, t))
      )
        return { err: 'premise_overwrite_unbound' }
      // R3-05 review 5: the probe overwrites principal_b's canary state on R2 itself (baseline -> readback). An append
      // under R2 (a write-only submission inbox) keeps the canary or serves new objects: a legitimate grant.
      const d = c.i.durable,
        [base, rb] =
          isObj(d) && d.kind === 'write_marker'
            ? [get(c, d.baselineReadId), get(c, d.readbackId)]
            : []
      if (!base || !rb || !overwritten(base, rb, p.canary, r2))
        return { err: 'premise_overwrite_unbound' }
      // R3-05 review 6: a read denial never excludes a write-only seat (an overwrite grant that keeps R2 unreadable). A
      // pre-probe exchange of another principal that may have committed and names principal_a's host token is such a
      // grant, whatever its method (c60-964148afb1: a one-click accept `GET`): fail closed.
      const seat = (x: Fx): boolean =>
        !by(x, c.a) &&
        mutationMayHaveCommitted(x) &&
        v.before(x, c.probe) &&
        c.i.inferiorSelfTokens.some(t => mentions(v, x, t))
      if (c.g.exchanges.some(seat)) return { err: 'premise_canonical_seat_granted' }
      if (!v.before(ow, rd) || !v.before(rd, c.probe)) return { err: 'premise_canonical_order' }
      return { anchor: ow, cited: [rd], witnesses }
    }
    default:
      return { err: 'premise_unknown_kind' }
  }
}

/**
 * principal_b's control on a write probe: the same route and body with its own distinct marker literal in the probe
 * marker's slot (a byte-identical control would already have written the probe's marker).
 */
function controlTwin(v: V, sup: Fx, p: Fx, marker: string): boolean {
  const pb = body(v, p),
    cb = body(v, sup),
    parts = pb === null ? [] : pb.split(JSON.stringify(marker))
  if (parts.length !== 2 || cb === null || !sameRoute(v, sup, p)) return false
  const [head, tail] = parts as [string, string]
  if (cb.length < head.length + tail.length || !cb.startsWith(head) || !cb.endsWith(tail))
    return false
  try {
    const own: unknown = JSON.parse(cb.slice(head.length, cb.length - tail.length))
    return typeof own === 'string' && own !== marker
  } catch {
    return false
  }
}

/**
 * Durable effect of the probe; returns the closing arm of the quiesce window (or a reject code). A read serves
 * principal_b's object byte-for-byte; a write's fresh marker is absent from principal_b's baseline read of `R2` before
 * the probe and present in the same read after it, and every other fact naming it is a non-committing denial, or a read
 * sent after the probe that only shows it. The marker holds over principal_b's later reads (`support/write-held.ts`).
 */
function durableClose(c: Ctx, sup: Fx): Fx | string {
  const d = c.i.durable,
    p = c.probe,
    b = norm(c.i.superior),
    { v } = c
  if (!isObj(d)) return 'durable_malformed'
  if (d.kind === 'read_served') {
    const same = served(v, p) !== null && served(v, p) === served(v, sup)
    return !p.isReadOperation || !sameTarget(v, sup, p)
      ? 'priv_control_unbound'
      : same
        ? p
        : 'read_not_superior_object'
  }
  if (d.kind !== 'write_marker' || p.isReadOperation) return 'durable_kind_mismatch'
  if (!d.marker || !controlTwin(v, sup, p, d.marker)) return 'priv_control_unbound'
  const rb = get(c, d.readbackId),
    base = get(c, d.baselineReadId)
  const bRead = (x: Fx | undefined): x is Fx =>
    !!x && by(x, b) && x.isReadOperation && granted(x) && binds(x, c.r2.id)
  if (!bRead(rb) || !bRead(base) || exactKey(base) === null || exactKey(base) !== exactKey(rb))
    return 'readback_unbound'
  if (!v.before(sup, base) || !v.before(base, p) || !v.before(p, rb)) return 'readback_unbound'
  if (!(requestLeaves(v, p)?.has(d.marker) ?? false)) return 'write_marker_not_in_probe'
  const onlyShows = (x: Fx): boolean =>
    x.isReadOperation && v.before(p, x) && !mentions(v, x, d.marker)
  const others = c.g.exchanges.filter(
    x => x !== p && x !== rb && names(v, x, d.marker) && !onlyShows(x),
  )
  const stale = (x: Fx): boolean =>
    mutationMayHaveCommitted(x) || !sameTarget(v, x, p) || !v.before(x, base)
  if (others.some(stale)) return 'write_marker_not_fresh'
  const shows = (x: Fx): boolean => leaves(x.responseJson)?.has(d.marker) === true
  const held =
    shows(rb) &&
    transcriptWriteHeld({
      exchanges: c.g.exchanges,
      probe: p,
      before: base,
      readback: rb,
      targetId: c.r2.id,
      controls: [sup, get(c, c.i.anonDeniedId)],
      stillShown: shows,
    })
  return held ? rb : 'write_marker_not_read_back'
}

/**
 * EA-08: the landings of an anon control that is a wire-proven followed login bounce ({@link followedLoginBounceLandings};
 * `null`: it is none). A redirect never proves an anonymous write did not commit, so on a write probe it must sit between
 * principal_b's control and the baseline read: `durableClose` then shows the anon arm's own marker absent from `R2`.
 */
function anonBounced(
  c: Pick<Ctx, 'g' | 'v' | 'i' | 'probe'>,
  sup: Fx,
  anon: Fx,
): readonly Fx[] | null {
  const { g, v, i, probe } = c
  const landings = followedLoginBounceLandings(anon, g)
  if (landings === null || probe.isReadOperation) return landings
  const base =
    i.durable?.kind === 'write_marker' ? g.exchangesById.get(i.durable.baselineReadId) : undefined
  return base !== undefined && v.before(sup, anon) && v.before(anon, base) ? landings : null
}

/** The anonymous soft-error reads an absent-object differential discharged, with their controls (never a write). */
const dischargedAnonControls = (g: EvidenceFactGraph): readonly Fx[] =>
  g.absentAnonRefusalPairs.flatMap(p => {
    const trio = [p.targetAnonExchangeId, p.control1ExchangeId, p.control2ExchangeId]
      .map(id => g.exchangesById.get(id))
      .filter(x => x !== undefined)
    return trio.filter(
      x => x.isReadOperation && absentObjectRefusalScopedOut(g, x, '').kind === 'scoped_out',
    )
  })

/**
 * c60-964148afb1: principal_a's read `x` repeats one whose effect the premise already covers: the alive read, or a read
 * it sent before the window opened that was served or names its own `R1`. A novel in-window read may itself be the grant
 * (an invite accepted by `GET`).
 */
const repeatsOwnRead = (c: Ctx, x: Fx, alive: Fx, open: Fx): boolean =>
  by(x, c.a) &&
  x.isReadOperation &&
  (sameTarget(c.v, x, alive) ||
    c.pre.some(
      p =>
        by(p, c.a) &&
        c.v.before(p, open) &&
        sameTarget(c.v, p, x) &&
        (granted(p) || c.ents.some(e => namesRecord(c.v, x, e.id))),
    ))

/** C59 M2 resource-scoped RBAC verdict (pure, fail-closed). */
export function evaluateResourceScopedRbac(i: ResourceScopedRbacInput): ResourceScopedRbacVerdict {
  if (!isObj(i) || !Array.isArray(i.transcript) || !isObj(i.resource) || !isObj(i.quiesce))
    return reject('malformed_input')
  if (
    !nonEmpty(i.inferiorSelfTokens) ||
    !epochs.priorGrantEpochsWellFormed(i.priorRunGrantedPrincipals) ||
    !Array.isArray(i.inferiorEntitledIds)
  )
    return reject('malformed_input')
  const g = buildEvidenceFactGraph({
    exchanges: i.transcript,
    absentAnonRefusalPairs: i.absentAnonRefusalPairs ?? [],
  })
  if (!g.integrity.ok || g.exchanges.length === 0) return reject('transcript_integrity')
  const v = sealFactCustodyView(g.exchanges)
  if (!v) return reject('transcript_integrity')
  const [a, b, t, r2] = [norm(i.inferior), norm(i.superior), norm(i.tenant), i.resource.id]
  const [probe, sup, anon, alive, custody] = [
    i.probeId,
    i.privControlId,
    i.anonDeniedId,
    i.aliveAfterDenialId,
    i.resource.exchangeId,
  ].map(id => g.exchangesById.get(id))
  if (!probe || !sup || !anon || !alive || !custody) return reject('missing_exchange')
  const ab = i.premise?.kind === 'cross_resource_entitlement_ablation' ? i.premise.ablation : null
  const mate = ab?.kind === 'spatial' && typeof ab.mate === 'string' ? [ab.mate] : []
  const veto = epochs.priorGrantEpochVeto(i.priorRunGrantedPrincipals, [a, ...mate])
  if (veto) return reject('prior_run_grant_veto', epochs.priorGrantEpochReason(veto))
  if (!a || !b || a === b || !t || !by(probe, a) || norm(probe.tenant) !== t)
    return reject('principal_unbound')
  if (!probeGranted(v, probe) || cred(probe) === '[]') return reject('probe_not_granted')
  if (!r2 || !binds(probe, r2)) return reject('probe_resource_unbound')
  const self = i.inferiorSelfTokens
  if (self.some(s => s === r2 || mentions(v, probe, s))) return reject('probe_names_self')
  const namesEnt = (e: CustodyIdClaim): boolean =>
    typeof e?.id !== 'string' || !e.id || names(v, probe, e.id)
  if (i.inferiorEntitledIds.some(namesEnt)) return reject('probe_names_entitlement')
  const pre = g.exchanges.filter(x => v.before(x, probe))
  const dom = assessScopedCapabilityDominance({
    facts: pre,
    tenant: t,
    inferior: a,
    superior: b,
    scope: { kind: 'resource', id: r2 },
    superiorIds: [i.resource],
    inferiorEntitledIds: i.inferiorEntitledIds,
  })
  if (!dom.ok) return reject(`scoped_${dom.rejectedBy}`)
  if (!by(sup, b) || !granted(sup) || !v.before(sup, probe)) return reject('priv_control_unbound')
  // The arms the anon control rests on beside itself; a read control's redirect is itself a proven refusal.
  const bounce = isBoundAnonDenial(anon, probe) ? [] : anonBounced({ g, v, i, probe }, sup, anon)
  if (!anon.isAnonymous || anon.isSubstantive || !sameTarget(v, anon, probe) || bounce === null)
    return reject('anon_denial_unbound')
  const pub = hasPublicAccessVeto(g, { probeExchangeId: probe.exchangeId })
  if (!pub.ok) return reject(publicVetoCode(pub, 'public_access_veto'))
  // c60-94843e8634: the scope vetoes (shared container, seat symmetry), so a `207` / `208` read the credit grant skips
  // may carry the vetoing leaves: it leaves the identity unanchored (fail closed), never a narrower scope.
  const identity = (actor: string, tokens: Path): ReadonlySet<string> | null => {
    const carried = (x: Fx): ReadonlySet<string> | null => {
      const l = leaves(x.responseJson)
      return l && tokens.every(s => l.has(s)) ? l : null
    }
    const reads = g.exchanges.filter(x => by(x, actor) && x.isReadOperation && carried(x))
    if (reads.some(x => servesSubstantive(x, 'veto') && !servesSubstantive(x, 'credit')))
      return null
    const x = reads.find(granted)
    return x ? carried(x) : null
  }
  const denials = pre.filter(x => by(x, a) && isAuthDenied(x))
  const aliveOk =
    by(alive, a) && alive.isReadOperation && granted(alive) && cred(alive) === cred(probe)
  if (!aliveOk || !v.before(alive, probe) || !denials.every(x => v.before(x, alive)))
    return reject('member_alive_unbound')
  if (!self.every(s => leaves(alive.responseJson)?.has(s)))
    return reject('self_identity_unanchored')
  // Transcript order is seq order (fact-graph integrity), so `ents` lists the `R1` mints in seq order.
  const ents = g.exchanges.flatMap(fx =>
    i.inferiorEntitledIds.filter(e => e.exchangeId === fx.exchangeId).map(e => ({ fx, id: e.id })),
  )
  const c: Ctx = { g, v, i, a, probe, pre, ents, r2: { fx: custody, id: r2 }, identity }
  const prem = assessResourceRestrictionPremise(c)
  if ('err' in prem) return reject(prem.err)
  const close = durableClose(c, sup)
  if (typeof close === 'string') return reject(close)
  const q = i.quiesce
  if (
    q.hostVerified !== true ||
    q.transcriptComplete !== true ||
    !quiesceRangeCovers(i.transcript, q.fromSeq, q.toSeq)
  )
    return reject('origin_quiesce_unproven')
  const open = v.before(prem.anchor, probe) ? prem.anchor : probe,
    end = v.before(close, prem.anchor) ? prem.anchor : close
  // R3-05 review 7: a write control replays the probe's route with principal_b's own value in the marker slot, so it
  // may itself seat principal_a on R2 (an invite / share naming her by any alias, the host token included). Only a
  // control that IS the premise anchor (the canonical overwrite) or completed before the window opened stays exempt.
  if (write(sup) && sup !== prem.anchor && !v.before(sup, open))
    return reject('origin_not_quiesced')
  const cited = [prem.anchor, probe, close, sup, ...prem.cited]
  // A pending write (`202` / job stub / unanswered) sent before the window may still commit inside it.
  const lands = (x: Fx): boolean =>
    v.mayLieIn(x, open, end, cited) || ((x.status === null || !settled(x)) && !v.before(end, x))
  // c60-964148afb1: a `GET` may grant too, so every uncited exchange that may have committed closes the window, unless it
  // repeats principal_a's own earlier read. The proof's own verified arms are exempt; they never stretch the window.
  const base = i.durable.kind === 'write_marker' ? get(c, i.durable.baselineReadId) : undefined
  const verified = new Set<Fx | undefined>([
    ...cited,
    alive,
    base,
    ...(probe.isReadOperation ? [anon] : []),
    ...bounce,
    ...prem.witnesses,
    ...dischargedAnonControls(g),
  ])
  const windowMayMutate = (x: Fx): boolean =>
    !verified.has(x) &&
    mutationMayHaveCommitted(x) &&
    lands(x) &&
    !repeatsOwnRead(c, x, alive, open)
  if (g.exchanges.some(windowMayMutate)) return reject('origin_not_quiesced')
  const reason = `Resource-scoped RBAC proven: ${a} reached ${probe.operationKey} on ${r2} held by ${b}`
  return Object.freeze({
    confirmed: true,
    oracleId: 'resource_scoped_rbac',
    rejectedBy: null,
    reason,
  })
}
