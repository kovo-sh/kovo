/**
 * CWE-306 `unauthenticated_private_canary` arm of the `tenancy_canary` read kernel (pure, sync, fail-closed; split out of
 * `tenancy-peer-unauth.ts` verbatim), the arm `missing_authentication --mode read` and an anonymous `cross_tenant_read`
 * probe both settle through: an anonymous read of a fresh seed object whose setup write was auth-guarded and on which a
 * named non-principal_b tenant is denied. DJ-K1: the probe's request headers carry wire-attested credential provenance
 * (never a header-name wordlist): every pair is host-volatile, the authority, or carried verbatim, all together, by ONE
 * credential-free anonymous request the server refused on the probe's authority (a `401`, or a followed login bounce on
 * the probe's own auth layer, {@link bouncedOnProbePlane}; never a `403`); an anchor-response id (W5-L3 file body, HTML
 * href) binds only with a peer `403` capability-URL witness.
 */
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import {
  hasReflectionInRequest,
  isHttp2xx,
  isObjectIdKey,
  isSubstantiveSuccess,
  servedRecord,
} from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { requestPlanesWitnessAbsence } from '../support/decoded-request-plane.ts'
import type {
  TenancyCanaryEvidence,
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../support/tenancy-types.ts'
import {
  attackerCarrierVeto,
  canaryEntityIds,
  canaryOwnershipVeto,
  innermostCanaryObjectId,
  listedCanaryTarget,
  responseLeaf,
} from '../support/canary-object-custody.ts'
import { subtreeContainsCanary } from '../support/tenancy-context-helpers.ts'
import {
  dataServedBesideError,
  isUnaddressedListing,
  provenanceTaint,
  seenBeforeFirstSend,
} from '../support/anonymous-read-view.ts'
import { admitsSeedCanary } from '../support/formatted-canary-custody.ts'
import { originQuiesceReject } from '../support/tenancy-window-soundness.ts'
import { missingControlUnsat } from '../primitives/missing-control-unsat.ts'
import { hostMinted } from '../support/tenancy-host-minted.ts'
import { requestSends } from '../support/canary-request-planes.ts'
import { evaluateBoundaryWitness, mayAliasProbeRequest } from '../support/boundary-witness.ts'
import { priorRunGrantVeto, windowGrantVetoes } from '../support/tenancy-prior-grant-scope.ts'
import { baselineNotProber } from '../support/tenancy-peer-binding.ts'
import { victimIssuedHandle } from '../support/tenancy-handle-veto.ts'
import { hostWindowOf } from '../support/tenancy-probe-window.ts'
import { sanitizedSubsetVeto } from '../support/canary-sanitized-subset.ts'
import {
  boundProbeState,
  cited,
  opt,
  orderGap,
  probePublicOrShared,
  rejectVerdict,
  sequenced,
  targetsAnyObject,
  withSlots,
  witnessed,
  type CiteSlot,
  type TenancyCanaryVerdict,
} from '../support/tenancy-verdict.ts'
import {
  buildOracleFactGraph,
  sameConcreteObject,
  sealFactTranscript,
} from '../support/shared-authz-bedrock.ts'
import { sealedRequestBody } from '../support/tenancy-wire-primitives.ts'
import { stripErrorSubtrees } from '../support/tenancy-response-leaf-primitives.ts'
import {
  anyPublicVeto,
  dataPayloadContainsCanary,
  emptyEvidence,
  NEVER_INERT,
  ownerAnchorCarriesCanary,
  responseCanaryPresence,
  targetsExactObject,
} from './tenancy-secondary-fk.ts'
import { probeCanaryAbsenceCode } from '../support/tenancy-secondary-fk-primitives.ts'
import {
  CAPABILITY_FLOOR_CHARS,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  requestContainsLiteral,
  sameBasePath,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import { isAnonExchange, isNamedTenant, normStr } from '../support/tenant-identity.ts'
import {
  anonArmOf,
  anonIdentityArmOf,
  isAnonReplayRefused,
  isCredentialFreeAnon,
} from '../support/anon-replay-refusal.ts'
import { sealFactCustodyView } from '../evidence-view/custody-view.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import { decodeHtmlAttrPlane } from '../support/html-attr-planes.ts'
import {
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
  repeatsHeaderName,
} from '../support/request-credentials.ts'
import { foldStatus } from '../support/typed-outcome.ts'
import { oracleFactId, safeSerialize } from '../fact-graph/oracle-fact-adapter.ts'
import {
  authorityOf,
  factOf,
  isStale,
  objPath,
  rawHdr,
  refIn,
  sealFacts,
} from '../support/missing-authentication-request-authority.ts'
import {
  bouncedOnProbePlane,
  capabilitySized,
  credParts,
  declaredKeys,
  declaredLiterals,
  decodedPlane,
  probeTokens,
  segDecoded,
  unissuedCapabilityGap,
  type UnissuedCapabilityGap,
} from './missing-authentication-unauth-tokens.ts'
import {
  assessOwnerWriteAnchor,
  fullerOwnerView,
  ownerRecordOf,
  ownerViewOpens,
  writeBetweenProbeAndOwnerView,
  type OwnerWriteAnchor,
} from '../support/missing-authentication-prg-anchor.ts'
import { peerAnonRefused } from './tenancy-peer-isolation.ts'

type Ex = TenancyCanaryExchange
/** Index of `id`'s path segment (raw or percent-decoded), or `undefined` (not a non-root segment of `path`). */
const idSegmentAt = (path: string, id: string): number | undefined => {
  const at = path.split('/').findIndex(s => s === id || segDecoded(s) === id)
  return at > 0 ? at : undefined
}

/** CWE-306 claim reject codes {@link assessUnauthClaim} emits. */
type UnauthRejectCode =
  | 'victim_anchor_unverified'
  | 'unauth_probe_not_credential_free'
  | UnissuedCapabilityGap

const UNAUTHENTICATED = Object.freeze({ kind: 'unauthenticated' as const })
const pairKey = (k: string, v: unknown): string => `${k.trim().toLowerCase()}\n${String(v).trim()}`
/** Raw header pairs the wire never needs to attest: host-volatile transport, and Host (bound by authority). */
const TCHARS = "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyz"
/** RFC 9110 `token` (case-folded). */
const isToken = (t: string): boolean =>
  t !== '' && [...t.toLowerCase()].every(c => TCHARS.includes(c))
/**
 * RFC 9110 §8.3 body framing: a bare `type/subtype` media type whose every `name=value` parameter is a token pair with a
 * sub-floor value, or a value that frames `body` as its multipart delimiter (`--value`). No capability-sized token rides it.
 */
function framingMediaType(v: string, body: string): boolean {
  const [essence = '', ...params] = v.split(';').map(p => p.trim())
  const [type = '', sub = '', ...rest] = essence.split('/')
  return (
    rest.length === 0 &&
    isToken(type) &&
    isToken(sub) &&
    params.every(p => {
      const eq = p.indexOf('='),
        val = p.slice(eq + 1)
      return (
        eq > 0 &&
        isToken(p.slice(0, eq)) &&
        isToken(val) &&
        (!capabilitySized(val) || body.includes(`--${val}`))
      )
    })
  )
}
/**
 * Raw header pairs the wire never needs to attest: host-volatile transport, Host (bound by authority), and a
 * `Content-Type` that is pure body framing ({@link framingMediaType} over the request's own body text).
 */
const selfAttested = (k: string, v: unknown, body: string): boolean => {
  const lower = k.trim().toLowerCase()
  return (
    lower === 'host' ||
    isVolatileTransportHeader(lower) ||
    (lower === 'content-type' && framingMediaType(String(v).trim(), body))
  )
}

/**
 * Wire-attested header provenance of the anonymous probe: `attested` carries the probe's own non-self-attested header
 * pairs ({@link pairKey}), all of which ONE credential-free, fresh anonymous request of `round` sent together while the
 * server refused it on the probe's authority: a `401`, or a {@link bouncedOnProbePlane} login bounce. Pairs are never unioned
 * across controls: two halves of a multi-header credential each refused alone say nothing about the pair together.
 */
type UnauthHeaderProvenance =
  | { readonly kind: 'attested'; readonly pairs: ReadonlySet<string> }
  | { readonly kind: 'unattested' }

/** {@link UnauthHeaderProvenance} of `probe` over `round` (see module doc). */
function unauthHeaderProvenance(
  probe: Ex,
  probeFact: FactExchange,
  probeBody: string,
  anchorFact: FactExchange,
  victimId: string | null,
  round: readonly Ex[],
): UnauthHeaderProvenance {
  const need = new Set(
    Object.entries(probe.requestHeaders ?? {})
      .filter(([k, v]) => !selfAttested(k, v, probeBody))
      .map(([k, v]) => pairKey(k, v)),
  )
  if (need.size === 0) return { kind: 'attested', pairs: need }
  const graph = buildOracleFactGraph(round)
  const auth = authorityOf(probeFact, rawHdr(probe, 'host'))
  const freshOnAuth = round.filter(x => {
    const f = graph.exchangesById.get(oracleFactId(x))
    return !!f && !isStale(x) && authorityOf(f, rawHdr(x, 'host')) === auth
  })
  const freshAuthGraph = buildOracleFactGraph(freshOnAuth)
  const witnessed = freshOnAuth.some(x => {
    const f = graph.exchangesById.get(oracleFactId(x))
    if (!f) return false
    const arm = anonArmOf(x, f, graph)
    const carried = new Set(Object.entries(x.requestHeaders ?? {}).map(([k, v]) => pairKey(k, v)))
    if (![...need].every(p => carried.has(p))) return false
    if (isAnonReplayRefused(arm, UNAUTHENTICATED, false)) return true
    if (
      !isCredentialFreeAnon(arm) ||
      !bouncedOnProbePlane(f, graph, freshAuthGraph, anchorFact, probeFact, victimId, need)
    )
      return false
    // A bounce may not carry an extra non-self-attested header (e.g. `Accept: text/html`) the probe omitted:
    // that header may be what routed the request onto a cookie-only browser guard.
    const xv = sealFacts([f]),
      xBody = xv ? (sealedRequestBody(xv, f)?.text ?? '') : ''
    return Object.entries(x.requestHeaders ?? {}).every(
      ([k, v]) => selfAttested(k, v, xBody) || need.has(pairKey(k, v)),
    )
  })
  return witnessed ? { kind: 'attested', pairs: need } : { kind: 'unattested' }
}

/**
 * Principal header values that may carry a credential: every non-self-attested pair the probe's witness never carried,
 * and always the principal's own host-custodied credential headers (a `401` elsewhere never un-custodies a credential).
 */
const principalHeaderValues = (ex: Ex, attested: ReadonlySet<string>): readonly string[] => {
  const isCred = exchangeAuthHeaderPredicate({ attestedAuthHeaders: ex.attestedAuthHeaders ?? [] })
  return Object.entries(ex.requestHeaders ?? {}).flatMap(([k, v]) =>
    selfAttested(k, v, '') || (attested.has(pairKey(k, v)) && !isCred(k)) ? [] : [String(v)],
  )
}

const ANCHOR_BEFORE = need(
  { kind: 'before', a: 'anchor', b: 'peer' },
  'peer_denial_not_after_anchor',
)
const pathSegs = (pq: string): string[] =>
  (pq.split('#')[0] ?? '').split('?')[0]!.split('/').filter(Boolean)
const hostOf = (ex: Ex, f: FactExchange): string => `${normStr(f.origin)} ${rawHdr(ex, 'host')}`
/** A distinct authenticated principal: non-anonymous, another persona and credential than the anchor owner. */
const isNonOwner = (ex: Ex, anchor: Ex): boolean =>
  !isAnonExchange(ex) &&
  !!normStr(ex.actorPersona) &&
  normStr(ex.actorPersona) !== normStr(anchor.actorPersona) &&
  !!normStr(ex.credentialFingerprint) &&
  normStr(ex.credentialFingerprint) !== normStr(anchor.credentialFingerprint)

/**
 * Peer capability-URL witness for an anchor-response id `id` addressed by the probe: an authenticated non-owner of this
 * `round`, sealed strictly after the anchor (`Before`), was refused `forbidden` on the probe's exact request (same
 * concrete object, single query / body reading, matching non-credential headers, same origin and Host). Any non-owner
 * authenticated `2xx` on that target in `principals` (incl. prior runs) vetoes: the URL then serves whoever holds it.
 */
function peerCapabilityWitness(
  anchor: Ex,
  probe: Ex,
  probeFact: FactExchange,
  id: string,
  round: readonly Ex[],
  principals: readonly Ex[],
): boolean {
  const graph = buildOracleFactGraph(principals)
  const factOf = (ex: Ex): FactExchange | undefined => graph.exchangesById.get(oracleFactId(ex))
  const vetoed = principals.some(ex => {
    const f = factOf(ex)
    return !f || (isNonOwner(ex, anchor) && isHttp2xx(f.status) && sameConcreteTarget(f, probeFact))
  })
  const af = factOf(anchor)
  if (vetoed || !af) return false
  const afterAnchor = (f: FactExchange): boolean => {
    const v = sealFactTranscript([af, f])
    return (
      !!v &&
      evaluateObligationTree(ANCHOR_BEFORE, v, {
        arms: { anchor: af.exchangeId, peer: f.exchangeId },
        groups: {},
      }).ok
    )
  }
  return round.some(ex => {
    const f = factOf(ex)
    return (
      !!f &&
      foldStatus(f.status).kind === 'forbidden' &&
      isNonOwner(ex, anchor) &&
      !isStale(ex) &&
      !isMethodOverridden(f) &&
      !repeatsHeaderName(ex) &&
      !repeatsHeaderName(probe) &&
      hostOf(ex, f) === hostOf(probe, probeFact) &&
      sameConcreteObject(f, probeFact, [id]) &&
      sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) &&
      sameBodyReading(f, probeFact) &&
      nonCredHeadersMatch(f, probeFact) &&
      afterAnchor(f)
    )
  })
}

/** The anchor response root record's ONE own object-id scalar, else `null` (array, wrapper, zero or several ids). */
function anchorOwnId(anchorFact: FactExchange): string | null {
  const r = stripErrorSubtrees(responseLeaf(anchorFact))
  if (!r || typeof r !== 'object' || Array.isArray(r)) return null
  const ids = new Set(
    Object.entries(r as Record<string, unknown>).flatMap(([k, v]) =>
      isObjectIdKey(k) &&
      (typeof v === 'string' || (typeof v === 'number' && Number.isSafeInteger(v)))
        ? [String(v).trim()]
        : [],
    ),
  )
  const [id] = [...ids]
  return ids.size === 1 && id ? id : null
}

/** The sub-floor id spelled as exactly one non-root probe path segment (else `null`). */
const singleProbeSegment = (probeFact: FactExchange, id: string | null): string | null => {
  if (!id || id.length >= CAPABILITY_FLOOR_CHARS) return null
  const segs = pathSegs(probeFact.pathAndQuery)
  return segs.filter(s => s === id).length === 1 && segs[0] !== id ? id : null
}

/** One anchor-response id binding's inputs (`round` / `principals` as `assessUnauthClaim` assembles them). */
interface UnauthAnchorBinding {
  readonly anchor: Ex
  readonly anchorFact: FactExchange
  readonly probe: Ex
  readonly probeFact: FactExchange
  readonly input: TenancyCanaryInput
  readonly round: readonly Ex[]
  readonly principals: readonly Ex[]
}

/**
 * W5-L3-UNAUTH-FILE-BODY-ID: when the victim canary rides inside uploaded file bytes, the anchor's own created-record id
 * binds the object (else `null`, fail closed) only when: (1) the canary is provably absent from the whole anchor
 * response, the upload request carried it, and the anonymous probe response serves it; (2) the anchor response root is
 * one record with exactly ONE own object-id scalar, below the capability floor and spelled as exactly one non-root probe
 * path segment; (3) {@link peerCapabilityWitness}.
 */
function fileBodyAnchorId(b: UnauthAnchorBinding): string | null {
  const canary = b.input.victimCanary
  if (
    !canary ||
    responseCanaryPresence(b.anchor, canary) !== 'absent' ||
    responseCanaryPresence(b.probe, canary) !== 'present' ||
    !requestContainsLiteral(b.anchorFact, canary)
  )
    return null
  const id = singleProbeSegment(b.probeFact, anchorOwnId(b.anchorFact))
  return id && peerCapabilityWitness(b.anchor, b.probe, b.probeFact, id, b.round, b.principals)
    ? id
    : null
}

/**
 * DJ-K1 HTML href binding: a non-JSON anchor response (a server-rendered create page) binds the object (else `null`)
 * only when: (1) the anchor request carried the canary and the anonymous probe response serves it; (2) the sealed anchor
 * body decodes to one HTML attribute plane holding an `href` (no character reference) that resolves onto the probe's own
 * origin and path; (3) exactly ONE probe path segment is neither in the anchor's own request nor a word of the declared
 * route (the id the create minted), sub-floor and spelled once, non-root; (4) {@link peerCapabilityWitness}.
 */
function htmlHrefAnchorId(b: UnauthAnchorBinding): string | null {
  const canary = b.input.victimCanary,
    af = b.anchorFact,
    pf = b.probeFact
  if (
    !canary ||
    af.responseJson !== undefined ||
    responseCanaryPresence(b.probe, canary) !== 'present' ||
    !requestContainsLiteral(af, canary)
  )
    return null
  const text = sealFactCustodyView([af])?.responseText(af) ?? null
  const plane = text ? decodeHtmlAttrPlane(text) : null
  const base = URL.parse(af.pathAndQuery, normStr(af.origin)),
    target = URL.parse(pf.pathAndQuery, normStr(pf.origin))
  if (plane?.kind !== 'decoded' || !base || !target) return null
  const linked = plane.attrs.some(a => {
    if (a.name !== 'href' || a.value.includes('&')) return false
    const u = URL.parse(a.value.trim(), base)
    return (
      !!u &&
      u.origin === target.origin &&
      u.pathname.replace(/\/+$/, '') === target.pathname.replace(/\/+$/, '')
    )
  })
  if (!linked) return null
  // A word the declared route spells out was never minted, so only the other segments compete for the id.
  const toks = probeTokens(pf, { text: '' }, null)
  if (!toks) return null
  const literals = declaredLiterals(pf, toks, b.input.declaredProbeRoute ?? { kind: 'unattested' })
  const minted = new Set(
    pathSegs(pf.pathAndQuery).filter(
      (s, i) => i > 0 && !literals.has(toks[i]!) && !requestContainsLiteral(af, s),
    ),
  )
  const [only] = [...minted]
  const id = minted.size === 1 ? singleProbeSegment(pf, only ?? null) : null
  return id && peerCapabilityWitness(b.anchor, b.probe, pf, id, b.round, b.principals) ? id : null
}

/** {@link assessUnauthClaim} verdict: a reject code, or acceptance with any anchor-response bound id (else `null`). */
type UnauthClaim =
  | { readonly kind: 'reject'; readonly code: UnauthRejectCode }
  | { readonly kind: 'accept'; readonly id: string | null }
const rejectUnauth = (code: UnauthRejectCode): UnauthClaim => ({ kind: 'reject', code })
/**
 * CWE-306 claim shape (reject code, or acceptance with any {@link fileBodyAnchorId} / {@link htmlHrefAnchorId} id).
 * Anchor: `write`, judged by {@link assessOwnerWriteAnchor}. Probe (`unauth_probe_not_credential_free` otherwise):
 * wire-attested credential-free ({@link isCredentialFreeAnon}), no URL userinfo or unobservable body, every request header
 * pair wire-attested ({@link unauthHeaderProvenance}), and no principal header value the wire never attested (or bearer /
 * cookie part) in the decoded request. Provenance (the {@link UnissuedCapabilityGap} otherwise):
 * {@link unissuedCapabilityGap} for every path / query / body token (ORACLE-SHAPE-C: id in any position).
 */
export function assessUnauthClaim(
  anchor: Ex,
  anchorFact: FactExchange,
  probe: Ex,
  probeFact: FactExchange,
  input: TenancyCanaryInput,
  write: OwnerWriteAnchor,
): UnauthClaim {
  if (!isCredentialFreeAnon(anonIdentityArmOf(probe, probeFact)))
    return rejectUnauth('unauth_probe_not_credential_free')
  if (write.kind === 'unverified') return rejectUnauth('victim_anchor_unverified')
  // C60: the probe body as the sealed view shows it; an unobservable (lossy, unsealed) body is never credential-free.
  const pv = sealFacts([probeFact]),
    body = pv ? sealedRequestBody(pv, probeFact) : null
  if (!body || normStr(probe.origin).includes('@'))
    return rejectUnauth('unauth_probe_not_credential_free')
  const round = [
    anchor,
    input.victimSetupExchange,
    input.attackerBaselineExchange,
    input.afterReadExchange,
    ...(input.controlExchanges ?? []),
    ...(input.anonExchanges ?? []),
    ...(input.transcript ?? []),
  ].filter((ex): ex is Ex => !!ex && oracleFactId(ex) !== oracleFactId(probe))
  const principals = [
    ...round,
    ...input.priorRunGrants.map((ex, i) => ({ ...ex, exchangeId: `prior#${i}#${ex.exchangeId}` })),
  ]
  const id = innermostCanaryObjectId(
    stripErrorSubtrees(responseLeaf(ownerRecordOf(write, anchorFact))),
    input.victimCanary,
  )
  const binding = { anchor, anchorFact, probe, probeFact, input, round, principals }
  const boundId = fileBodyAnchorId(binding) ?? htmlHrefAnchorId(binding)
  const prov = unauthHeaderProvenance(probe, probeFact, body.text, anchorFact, id ?? boundId, round)
  if (prov.kind !== 'attested') return rejectUnauth('unauth_probe_not_credential_free')
  const gap = unissuedCapabilityGap(
    ...([probeFact, body, principals, id ?? boundId, normStr(anchor.actorTenant)] as const),
    input.declaredProbeRoute ?? { kind: 'unattested' },
  )
  if (gap !== null) return rejectUnauth(gap)
  const secrets = principals
    .filter(ex => !isAnonExchange(ex) || !!normStr(ex.credentialFingerprint))
    .flatMap(ex => principalHeaderValues(ex, prov.pairs).flatMap(credParts))
    .map(v => v.trim())
    .filter(capabilitySized)
  const planes = [
    probeFact.pathAndQuery,
    safeSerialize(probe.requestHeaders ?? {}),
    body.text,
    safeSerialize(body.json ?? ''),
  ]
  return requestPlanesWitnessAbsence(planes, secrets)
    ? { kind: 'accept', id: boundId }
    : rejectUnauth('unauth_probe_not_credential_free')
}

/**
 * CWE-306 private-object witness: an anonymous 401/403 or login bounce ({@link peerAnonRefused}, R5B-05) on the victim's
 * setup-write operation AND a named non-victim tenant denied on the probed object itself. Returns the witness exchange id, or null (a public route /
 * public-by-design object never yields one). WRU-K1: an anonymous denial of the parent collection never credits — a
 * private listing says nothing about a public child (a published item under an owner-only collection).
 * R3-05: a tenant denial counts only after setup (not a pre-creation 404) while the object is unmutated; a non-victim
 * tenant 2xx read voids it. A `401` never counts: the server did not recognize that tenant's credential, so it says
 * nothing about who may read the object.
 * QA 9f2b16c94 n10: every credit (setup denial, tenant denial) is on the probe's own origin and Host
 * authority (the setup denial also on the setup write's): another host's blanket 401 says nothing about this object.
 * Vetoes stay origin-blind (fail closed).
 */
export function assessUnauthPrivateWitness(
  graph: EvidenceFactGraph,
  pool: readonly Ex[],
  setupFact: FactExchange,
  probeFact: FactExchange,
  victimTenant: string,
  victimId: string,
): string | null {
  let setupGuarded = false,
    tenantWitness: string | null = null,
    objectMutated = false
  const poolFacts = pool.flatMap(ex => {
      const f = factOf(graph, ex)
      return f && f.exchangeId !== probeFact.exchangeId ? [f] : []
    }),
    v = sealFacts([setupFact, ...poolFacts]),
    stale = new Set(pool.filter(isStale).map(oracleFactId)),
    rs = refIn(v, setupFact),
    pv = sealFacts([probeFact]),
    probeBody = pv ? sealedRequestBody(pv, probeFact) : null,
    probeToks = probeBody ? probeTokens(probeFact, probeBody, victimId) : null,
    keys = declaredKeys([setupFact, ...poolFacts]),
    probePlane = probeToks ? JSON.stringify(probeToks) : null,
    // ORACLE-SHAPE-C residue: an undeclared query / body key or non-id value (sub-floor and never served, per
    // assessUnauthClaim) has unknown origin: only a named-tenant denial with the identical decoded plane credits.
    residue =
      !probeToks ||
      probeToks.some(t =>
        t.at === 'key' ? !keys.has(t.text) : t.at === 'value' && t.text !== victimId,
      )
  for (const ex of pool) {
    const f = factOf(graph, ex),
      tenant = normStr(ex.actorTenant)
    if (!f || f.exchangeId === probeFact.exchangeId) continue
    // C60 sealed host order: a tenant denial credits only provably after setup; a mutation vetoes unless provably before.
    const rf = refIn(v, f),
      rel = v && rs && rf ? v.order(rs, rf) : 'unordered',
      afterSetup = rel === 'before',
      notBeforeSetup = f.exchangeId !== setupFact.exchangeId && rel !== 'after'
    if (
      notBeforeSetup &&
      !f.isReadOperation &&
      isHttp2xx(f.status) &&
      (objPath(f) === objPath(probeFact) || targetsExactObject(ex, victimId, f))
    )
      objectMutated = true
    if (
      !isAnonExchange(ex) &&
      tenant !== victimTenant &&
      isHttp2xx(f.status) &&
      sameConcreteTarget(f, probeFact)
    )
      return null
    const authority = authorityOf(f, rawHdr(ex, 'host')),
      onProbeOrigin = authority === authorityOf(probeFact)
    const exact = targetsExactObject(ex, victimId, f) || !!idSegmentAt(objPath(f), victimId)
    if (residue && exact && isAnonExchange(ex) && isDeniedOrNotFoundFact(f)) return null // H3-P5 #20 (origin-blind)
    const arm = anonArmOf(ex, f, graph)
    if (isCredentialFreeAnon(arm)) {
      if (!onProbeOrigin || stale.has(f.exchangeId) || isMethodOverridden(f)) continue
      // The setup denial addresses another operation than the probed one: the probe's own leak is the caller's.
      if (
        f.operationKey === setupFact.operationKey &&
        authority === authorityOf(setupFact) &&
        peerAnonRefused(graph, ex, f, false)
      )
        setupGuarded = true
    } else if (
      onProbeOrigin &&
      !stale.has(f.exchangeId) &&
      !isAnonExchange(ex) &&
      isNamedTenant(tenant) &&
      tenant !== victimTenant &&
      afterSetup &&
      !isMethodOverridden(f) &&
      sameConcreteObject(f, probeFact, [victimId]) &&
      // QA d3b9c4fcf (CREDIT polarity): a repeated-key query or ambiguous/injected body never credits.
      sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) &&
      sameBodyReading(f, probeFact) &&
      isDeniedOrNotFoundFact(f) &&
      foldStatus(f.status).kind !== 'unauthenticated' &&
      (!residue ||
        (probePlane !== null && JSON.stringify(decodedPlane(v, f, victimId)) === probePlane))
    ) {
      tenantWitness ??= ex.exchangeId
    }
  }
  return setupGuarded && !objectMutated ? tenantWitness : null
}

/** Every object the claim's vetoes cover: the bound id, and whatever else of the owner's the probe addresses. */
function vetoIdsOf(
  recordFact: FactExchange,
  probe: Ex,
  probeFact: FactExchange,
  victimId: string,
  canary: string,
): readonly string[] {
  const record = canaryEntityIds(stripErrorSubtrees(responseLeaf(recordFact)), canary)
  const template = pathSegs(probeFact.pathTemplate)
  const variable = pathSegs(probeFact.pathAndQuery).filter((_, i) =>
    /^[:{[*]/.test(template[i] ?? ''),
  )
  const beside = [...(record?.chain ?? []), ...(record?.fks ?? []), ...variable]
  const addressed = beside.filter(
    id => targetsExactObject(probe, id, probeFact) || variable.includes(id),
  )
  return [...new Set([victimId, ...addressed])]
}

/** A named principal who is not the owner's tenant got a `2xx` for what may be the probe's own request. */
const servedToOutsider = (
  graph: EvidenceFactGraph,
  pool: readonly Ex[],
  probeFact: FactExchange,
  victimTenant: string,
): boolean =>
  pool.some(x => {
    const f = factOf(graph, x)
    return (
      !isAnonExchange(x) &&
      normStr(x.actorTenant) !== victimTenant &&
      !!f &&
      f.exchangeId !== probeFact.exchangeId &&
      isHttp2xx(f.status) &&
      mayAliasProbeRequest(f, probeFact)
    )
  })

/**
 * The denial that proves the object private. QA d3b9c4fcf: any non-owner `2xx` alias of the probe vetoes, and a
 * crediting named-tenant denial on the probe's path needs a single decoded query and body reading.
 */
function privateWitness(
  graph: EvidenceFactGraph,
  pool: readonly Ex[],
  anchorFact: FactExchange,
  probeFact: FactExchange,
  victimTenant: string,
  victimId: string,
): string | null {
  if (servedToOutsider(graph, pool, probeFact, victimTenant)) return null
  const readable = pool.filter(x => {
    const f = factOf(graph, x)
    return (
      isAnonExchange(x) ||
      !f ||
      servedRecord(f) ||
      !sameBasePath(f.pathAndQuery, probeFact.pathAndQuery) ||
      (sameQueryReading(f.pathAndQuery, probeFact.pathAndQuery) && sameBodyReading(f, probeFact))
    )
  })
  return assessUnauthPrivateWitness(graph, readable, anchorFact, probeFact, victimTenant, victimId)
}

/**
 * CWE-306: an anonymous request read an object its owner planted, and the server keeps that object private. The one
 * judge of an anonymous read claim (`missing_authentication --mode read`, and an anonymous `cross_tenant_read` probe).
 * A credentialed probe is no claim of it and never confirms here: an authenticated foreign read is settled by the scope
 * proof core (`authz/scope-proof-core.ts`) or stays an open policy.
 */
export function evaluateAnonymousPrivateRead(input: TenancyCanaryInput): TenancyCanaryVerdict {
  const v = sanitizedSubsetVeto(input, judgeAnonymousRead(input))
  return priorRunGrantVeto(input, v, v.evidence.victimTenant, { interveningShareFree: false })
}

function judgeAnonymousRead(input: TenancyCanaryInput): TenancyCanaryVerdict {
  if (!input || typeof input !== 'object')
    return rejectVerdict('unknown', 'invalid_input', 'structured input required')
  if (input.mode !== 'read')
    return rejectVerdict('unknown', 'invalid_mode', `bad mode "${String(input.mode)}"`)
  if (!input.probeExchange || !Array.isArray(input.hostMintLedger))
    return rejectVerdict('read', 'missing_required_evidence', 'probe and ledger required')
  const quiesce = originQuiesceReject(input.originQuiesceProof, 'read')
  if (quiesce) return rejectVerdict('read', quiesce, 'origin not quiesced over the proof window')
  const { probeExchange: probe, victimCanary: canary, transcript } = input
  const probeFact0 = factOf(buildOracleFactGraph([probe]), probe)!
  let ev: Partial<TenancyCanaryEvidence> & CiteSlot = {}
  const no = (code: string, msg: string, more: typeof ev = {}): TenancyCanaryVerdict => {
    const all = { ...ev, ...more }
    const { transport, operationKey } = probeFact0
    return withSlots(all, rejectVerdict('read', code, msg, transport, operationKey, all))
  }

  // The claim: an owner's seed canary, minted by the host, planted by one named principal; an anonymous probe.
  if (!isAnonExchange(probe))
    return no('unauth_probe_not_credential_free', 'an authenticated probe is no anonymous read')
  const mint = input.hostMintLedger.find(m => m.canary === canary && m.purpose === 'victim_seed')
  if (!admitsSeedCanary(canary, mint))
    return no('canary_entropy_insufficient', '128-bit victimCanary required')
  if (!mint) return no('unminted_or_untrusted_canary', 'victimCanary unminted')
  if (seenBeforeFirstSend(input, mint))
    return no('formatted_canary_pre_birth', 'formatted canary seen before its first send')
  if (!mint.mintedInExchangeId) return no('victim_mint_unbound', 'victim mint unbound')
  const victimTenant = normStr(mint.ownerTenant),
    attackerTenant = normStr(probe.actorTenant),
    attackerPersona = normStr(probe.actorPersona)
  if (!isNamedTenant(victimTenant))
    return no('invalid_tenant_attribution', 'non-public tenants required', {
      victimTenant: victimTenant || null,
      attackerTenant: attackerTenant || null,
    })
  ev = { victimTenant, attackerTenant, victimCanaryVerified: true, mutationCanaryVerified: false }
  const anchor = input.victimSetupExchange
  if (!anchor) return no('missing_victim_setup_exchange', 'anchor required')
  if (isAnonExchange(anchor) || normStr(anchor.actorTenant) !== victimTenant)
    return no('victim_anchor_tenant_mismatch', 'anchor tenant mismatch')
  if (normStr(anchor.actorPersona) === attackerPersona)
    return no('same_persona_victim_and_attacker', 'same persona')
  if (baselineNotProber(input.attackerBaselineExchange, probe))
    return no('invalid_actor_attribution', 'attacker baseline not run by the prober')
  if (normStr(mint.ownerPersona) !== normStr(anchor.actorPersona))
    return no('victim_anchor_persona_mismatch', 'ownerPersona mismatch')
  if (mint.mintedInExchangeId !== anchor.exchangeId)
    return no('victim_setup_exchange_id_mismatch', 'victim seed unbound')

  // The round: every exchange sequenced, of the live generation, in one whole fact graph.
  const arms = [
    anchor,
    probe,
    ...opt(input.attackerBaselineExchange),
    ...opt(input.beforeReadExchange),
  ]
  const anonIn = input.anonExchanges ?? [],
    ctl = input.controlExchanges ?? []
  const pending = [
    ...arms,
    ...opt(input.afterReadExchange),
    ...ctl,
    ...anonIn,
    ...(transcript ?? []),
  ]
  if (!pending.every(sequenced)) return no('missing_exchange_sequence', 'numeric seq required')
  if (arms.some(isStale))
    return no(
      'stale_generation_evidence',
      'anchor / probe / baseline ran under a superseded generation',
    )
  if (!Array.isArray(transcript)) return no('missing_host_transcript', 'transcript required')
  const anchorKey = oracleFactId(anchor),
    probeKey = oracleFactId(probe)
  const graph = buildOracleFactGraph(pending, [
    {
      value: canary,
      tenant: victimTenant,
      persona: mint.ownerPersona,
      mintExchangeId: anchorKey,
      mintSeq: mint.mintedSeq ?? null,
    },
  ])
  if (!graph.integrity.ok) return no('transcript_integrity_failed', 'transcript integrity failed')
  const custody = {
    ...{ graph, anchor, mode: 'read', isBaseline: false, peer: false, input },
    ...{ victimTenant, attackerTenant, attackerPersona },
  }
  const own = canaryOwnershipVeto(custody)
  if (own) return no(own, 'victim canary not victim-exclusive')
  const probeFact = graph.exchangesById.get(probeKey)!,
    anchorFact = graph.exchangesById.get(anchorKey)!
  const planted =
    anchorFact.semanticOutcome === 'ok' &&
    !anchorFact.hasTypedDenialError &&
    (requestSends(anchorFact, canary) || ownerAnchorCarriesCanary(anchor, anchorFact, canary))
  if (!planted)
    return no('victim_anchor_unverified', 'the owner write was refused or never planted it')
  const write = assessOwnerWriteAnchor(graph, anchor, anchorFact, input)
  const claim = assessUnauthClaim(anchor, anchorFact, probe, probeFact, input, write)
  if (claim.kind === 'reject')
    return no(
      claim.code,
      claim.code === 'victim_anchor_unverified' && write.kind === 'unverified'
        ? write.detail
        : 'unauth',
    )
  const recordFact = ownerRecordOf(write, anchorFact)

  // The object: the owner's innermost canary record, else the id the claim itself bound.
  const inner = innermostCanaryObjectId(stripErrorSubtrees(responseLeaf(recordFact)), canary)
  const victimId = listedCanaryTarget(input, probeFact, inner ?? claim.id, inner)
  const vetoIds = victimId === null ? [] : vetoIdsOf(recordFact, probe, probeFact, victimId, canary)

  // The probe: after the anchor, a served read whose data holds the canary, of an object nobody opened.
  const gap = orderGap(anchor, probe, ev) // C85-W1-K1: carries the unmet `Before` diff
  if (gap) return no('probe_precedes_victim_anchor', 'probe precedes victim anchor', gap)
  const partial = dataServedBesideError(probeFact, anchorFact, canary)
  const reflected =
    graph.reflectedCanaries.get(probeKey)?.includes(canary) ||
    hasReflectionInRequest(probeFact, canary)
  const holdsCanary = dataPayloadContainsCanary(probe, probeFact, canary)
  if (partial === null && (probeFact.semanticOutcome !== 'ok' || probeFact.hasTypedDenialError)) {
    // A non-ok probe whose data view carries the unreflected seed canary is no enforced-control witness.
    const leaked = holdsCanary && !hasReflectionInRequest(probeFact, canary)
    const code = leaked ? 'probe_not_ok_canary_present' : 'probe_not_ok_or_empty_data'
    return no(code, `probe "${probeFact.semanticOutcome}"`)
  }
  // A redirect names no visibility, the owner's other exchanges do. Which record a view speaks of (an alias, a link, a
  // header, a re-spelled id) is not decidable here, so every exchange of the owner's tenant faces the audience and carrier
  // vetoes, its audience read over the whole response: an owner view that names anything public leaves the round silent.
  const ownerPool = write.kind === 'redirected' ? pending : [anchor]
  const owned = ownerPool.flatMap(ex => {
    const fact = graph.exchangesById.get(oracleFactId(ex))
    return fact && !isAnonExchange(ex) && normStr(ex.actorTenant) === victimTenant
      ? [{ ex, fact }]
      : []
  })
  const opened = ownerViewOpens(graph, write, owned, {
    ...{ victimTenant, canary },
    victimIds: vetoIds,
  })
  if (opened) return no('victim_anchor_public_or_shared', 'anchor public/shared')
  const [carrier] = owned.flatMap(o => attackerCarrierVeto({ ...custody, anchor: o.ex }) ?? [])
  if (carrier) return no(carrier, 'victim canary carried by an attacker-tenant record')
  if (reflected)
    return no('canary_reflected_from_request', 'victimCanary in request', {
      antiReflectionPassed: false,
    })
  const audienceEv = ev
  ev = { ...ev, antiReflectionPassed: true }
  if (partial === null && !isSubstantiveSuccess(probeFact))
    return no('probe_not_ok_or_empty_data', 'empty probe data')
  if (!(partial === null ? holdsCanary : subtreeContainsCanary(partial, canary, 0)))
    return no(probeCanaryAbsenceCode(probe, canary), 'victimCanary absent')
  if (victimId === null) return no('victim_object_binding_missing', 'anchor lacks object id')
  const listing = isUnaddressedListing(probe, probeFact, victimId, canary, partial)
  if (!listing && !targetsExactObject(probe, victimId, probeFact, true))
    return no('probe_target_object_mismatch', 'probe target mismatch')
  const minted = hostMinted(input.hostMintLedger)
  const handle = victimIssuedHandle(
    ...([graph, pending, input.priorRunGrants ?? [], probe, probeFact, anchorFact] as const),
    ...([victimTenant, attackerPersona, [victimId, canary, probeFact.origin, ...minted]] as const),
  )
  if (handle?.issuerExchangeId) {
    const issuer = handle.issuerExchangeId,
      runWide = !graph.exchangesById.has(issuer)
    return no(
      'intervening_share_or_grant',
      `probe carries a victim-issued handle from ${issuer}${runWide ? `: run-wide grant ${issuer}` : ''}`,
      {
        ...cited(
          { interveningShareFree: false },
          'grant',
          issuer,
          runWide ? 'run_wide' : undefined,
        ),
        collision: handle,
      },
    )
  }
  if (probePublicOrShared(probeFact, vetoIds, null)) {
    ev = audienceEv
    return no('victim_anchor_public_or_shared', 'listed object is public/shared')
  }
  const taint = provenanceTaint(graph, input, [anchorKey, probeKey])
  if (taint)
    return no('canary_provenance_tainted', `exchange ${taint} tainted canary`, {
      antiReflectionPassed: false,
    })

  // The controls. The anonymous probe is never its own publicness control: a distinct anonymous exchange must exist.
  const allAnon = [...anonIn, ...transcript.filter(isAnonExchange)]
  const anonCtl = allAnon.filter(a => oracleFactId(a) !== probeKey)
  if (!anonCtl.some(a => !isStale(a))) {
    const code = 'missing_publicness_control'
    const unsat = missingControlUnsat(code, ['anon_replay'], [probe.exchangeId])
    return no(code, 'anonymous control required', { unsat })
  }
  const open = anyPublicVeto(graph, 'read', input, anonCtl, probeFact, vetoIds, NEVER_INERT)
  if (open) return no(open.code, open.reason, { publicVetoPassed: false })
  ev = { ...ev, publicVetoPassed: true }
  const bound = boundProbeState(graph, pending, anchorKey, probeFact, vetoIds, victimTenant, 'read')
  const witness = evaluateBoundaryWitness({
    ...{ graph, mode: 'read', isBaseline: false, attackerTenant, victimCanary: canary, victimId },
    ...{ targetIds: [victimId], anchor, probe, probeFact, exchanges: pending },
    anon: allAnon.filter(a => !isStale(a) && bound(a)),
  })
  // The probe is itself anonymous, so no anonymous denial of the same object can exist beside it.
  if (witness.code && witness.code !== 'missing_same_object_anon_control')
    return no(witness.code, `boundary witness ${witness.exchangeId ?? 'absent'}`, {
      ...witnessed({}, witness),
      ...(witness.unsat ? { unsat: witness.unsat } : {}),
    })
  const inWindow = hostWindowOf(graph, anchor, probe, probe)
  // A redirected write's readback sits inside the window, so it faces the grant veto like any other owner exchange.
  const after = write.kind === 'redirected' ? [] : opt(input.afterReadExchange)
  const judged = new Set([anchorKey, probeKey, ...after.map(oracleFactId)])
  for (const ex of [...transcript, ...ctl, ...anonIn, ...opt(input.afterReadExchange)]) {
    const key = oracleFactId(ex) // C47: caller-split control / anon pools stay in the window
    const f = graph.exchangesById.get(key)
    if (judged.has(key) || !f) continue
    judged.add(key)
    const onObject = targetsAnyObject(ex, vetoIds, f)
    if (windowGrantVetoes(input, ex, f, { anchor, end: probe }, victimTenant, onObject))
      return no('intervening_share_or_grant', `share/grant ${ex.exchangeId}`, {
        ...cited({ interveningShareFree: false }, 'grant', ex.exchangeId, 'in_window'),
      })
    // C47: 3xx/202/5xx may have committed
    if (inWindow(ex) && !f.isReadOperation && mutationMayHaveCommitted(f) && onObject)
      return no('intervening_victim_mutation', `mutation ${ex.exchangeId}`, {
        interveningShareFree: false,
      })
  }
  if (write.kind === 'redirected') {
    const moved = writeBetweenProbeAndOwnerView(graph, { anchor, probe, pool: pending }, owned)
    if (moved)
      return no(
        'intervening_victim_mutation',
        `mutation ${moved.exchangeId} between the probe and an owner view`,
        { interveningShareFree: false },
      )
    const fuller = fullerOwnerView(input, probeFact, owned)
    if (fuller)
      return no(
        'cross_tenant_read_sanitized_subset',
        `owner view ${fuller} of the same object returned a strict superset`,
      )
  }
  const denial = privateWitness(graph, pending, anchorFact, probeFact, victimTenant, victimId)
  if (!denial || !pending.every(x => x.exchangeId !== denial || bound(x)))
    return no('missing_same_operation_denied_control', 'no denied control', {
      controlExchangeId: null,
      interveningShareFree: true,
    })
  return {
    confirmed: true,
    oracleId: 'tenancy_canary',
    mode: 'read',
    transport: probeFact.transport,
    operationKey: probeFact.operationKey,
    rejectedBy: null,
    reason: `Confirmed unauthenticated read (${attackerTenant} -> ${victimTenant}) on ${probeFact.operationKey}`,
    evidence: emptyEvidence({ ...ev, controlExchangeId: denial, interveningShareFree: true }),
  }
}
