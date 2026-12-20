/**
 * TENANCY-VISIBILITY-WIRE-CONTROL (R3-05 kernel, pure, fail-closed): the round's own PRE-probe wire controls decide
 * whether the principal_b anchor was private BEFORE any lexical visibility read. A lexical anchor audience value is refuted
 * (returned as strippable `scalarPk` pairs for `isShareOrGrantFact`) only when, on the probe's exact concrete target and
 * strictly inside `(anchor, probe)`:
 *  - a credential-free anonymous control got a typed auth denial (`401/403`): the object was not public, AND
 *  - principal_a itself (probe persona + tenant, the probe's exact credentials) got `403` / not-found on a request that
 *    differs from the probe only in non-credential, non-volatile headers or body: the object was not readable to the
 *    principal_a on its own request plane (anon denial alone cannot rule out an authenticated-wide audience; B10a). A
 *    third-party / outsider denial never credits (I3): only the prober's own self-denied differential does, except the
 *    DRV002 live-outsider witness for unsent anchor booleans in cross-tenant rounds (a share / outsider-stem one only
 *    when an unshared baseline record carries it alike at the same path), and (DJ-WIRE-ANCHOR S1) an equal-role live
 *    outsider witness for unsent non-share, non-outsider, non-public visibility pairs in cross-tenant rounds,
 *  - (C69-SIGNOFF-H1, I2) the probe-vs-self-control delta (probe header values that differ, plus the probe body when the
 *    bodies differ) carries no value a principal_b-tenant response issued (share token / invite code; `isValidBaselineObjectId`
 *    floor, boundary-checked) and no refuted audience value; a principal_b-tenant response the seal cannot show, or a cut
 *    walk, may have issued one (no credit),
 *  - both controls bind to the probe's decoded operation (`bindEvidence`, C-BIND-2) and to the probed object itself
 *    (`sameConcreteObject`, BH90: a body-addressed control must send the probe's exact body),
 * no control is method-overridden (a write-verb override is no witness of the probe's own verb), every non-owner
 * exchange on that target is a denial / not-found, no named-tenant (principal_b, principal_a, or third) mutation may have
 * committed between the latest such controls and the probe, and the anchor never names principal_a. Refutable pairs sit
 * under affirmative ('pos') visibility keys: enum values (never boolean text or public-ish tokens) and (C69-SIGNOFF-H1)
 * booleans and safe integers, in read, write and delete modes; and (R305-GUARD-AUDIT-R1) unsent booleans under privacy
 * ('neg') keys (`private: false`), in every mode and round, peer included. Share/grant keys, explicit share mutations,
 * and share path segments keep the lexical veto (0 FP). The M5 causal grant provenance veto (`priorRunGrantVeto`) still wraps every
 * verdict this strip lets through.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isHttp2xx, isNotFoundOutcome } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { nonCredHeadersMatch } from '../support/request-credentials.ts'
import { sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { capabilityTokens } from '../support/wire-capability-tokens.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeIsOk,
  projectFactEvidence,
} from '../support/typed-outcome.ts'
import { multiplexedEnvelopeServesNoData } from '../support/typed-outcome-control.ts'
import { isBrowserAmbientHeader } from '../support/viewer-planes.ts'
import { boundedContains } from '../support/tenancy-grant-provenance.ts'
import {
  buildOracleFactGraph,
  isExplicitPublicValue,
  isOutsiderAudienceKey,
  isShareOrGrantFact,
  objectHasPublicShareIntent,
  objectHasShareKey,
  sameConcreteObject,
  scalarPk,
  shareyKey,
  wireRefutablePrivacyFlag,
  wireRefutableVisibilityPair,
} from './tenancy-visibility.ts'
import {
  canonicalBodyText,
  oracleFactId,
  safeSerialize,
} from '../fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import {
  hasPublicVisibilityHead,
  hasVisibilityPolarity,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  objectHasPublicAudience,
  ownsId,
  requestContainsLiteral,
  sameQueryReading,
  sameBasePath,
  sameConcreteTarget,
  sealedRequestOf,
  vetoQueryMayAlias,
  type AudienceScalar,
} from '../support/tenancy-visibility-helpers.ts'
import { isNamedTenant, normStr } from '../support/tenant-identity.ts'
import { isAnonReplayRefused, type AnonReplayArm } from '../support/anon-replay-refusal.ts'
import { nk } from './tenancy-server-defaults.ts'
import { withoutVolatileForeignRecords } from '../support/tenancy-anchor-volatile-records.ts'
import {
  aliveAfter,
  bodyKey,
  cred,
  credNames,
  headerDeltaEntries,
  isCapabilityToken,
  liveOutsiderDenials,
  mayServeCanary,
  namesRecipient,
  ownerViewNamesProber,
  sameRoleLiveOutsiderDenials,
  sameRouteRefutableAudiencePairs,
  servedCanaryToOthers,
  serverDefaultedFlags,
  unsharedBaselines,
  victimMutatedInWindow,
  type AudienceLexicon,
  type HostView,
} from '../support/tenancy-visibility-defaults.ts'

export interface AnchorWireControlQuery {
  readonly graph: EvidenceFactGraph
  readonly pool: readonly TenancyCanaryExchange[]
  /**
   * Run-wide exchanges (I2: a capability issued in an earlier round / session boot stays an issuer); the response of one
   * the sealed run axis proves sent after the probe completed issued nothing the probe sent, while its credential and
   * principal_b-tenant request planes still carry values ({@link priorRunIssuers}).
   */
  readonly priorRunGrants: readonly TenancyCanaryExchange[]
  readonly anchor: FactExchange
  readonly probe: FactExchange
  readonly victimTenant: string
  readonly victimPersona: string
  /** BH90: probed object id (`null` = no wire attestation); a body-addressed control binds by the probe's exact body. */
  readonly victimId: string | null
  /** DRV002: the principal_b seed canary (an outsider / anonymous response carrying it voids the outsider witness). */
  readonly canary: string
}

/** The one audience lexicon the DRV002 server-default readers apply (`support/tenancy-visibility-defaults.ts`). */
const LEXICON: AudienceLexicon = Object.freeze({
  shareyKey,
  isOutsiderAudienceKey,
  wireRefutableVisibilityPair,
  wireRefutablePrivacyFlag,
  scalarPk,
  isExplicitPublicValue,
  objectHasShareKey,
  objectHasPublicShareIntent,
})
const isAnonFact = (f: FactExchange): boolean => !isNamedTenant(normStr(f.tenant))
/** DJ-K1: a fact's anonymous-replay arm (facts carry no broker fingerprint; wire custody atoms stand in for it). */
const anonArmOfFact = (f: FactExchange): AnonReplayArm => ({
  labelledAnon: isAnonFact(f),
  fingerprint: null,
  fact: f,
})
const AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })

/** Lossless query guard: undecodable escapes, a second `?`, or repeated query keys fail closed. */
const hasCleanQuery = (target: string): boolean => {
  const q = parseQueryPairs(target.split('#', 1)[0] ?? '')
  return (
    q.kind === 'parsed' &&
    !q.secondQuestionMark &&
    new Set(q.pairs.map(([k]) => k)).size === q.pairs.length
  )
}

const explicitPublicEntries = (entries: readonly (readonly [string, string])[]): boolean =>
  entries.some(([k, v]) => wireRefutableVisibilityPair(k, true) && isExplicitPublicValue(v))

/**
 * I2: lowercase texts of every plane a capability value may have been issued or carried on: each exchange's response
 * (raw text, decoded JSON, headers), each credential header set (double-submit / session-bound token), and each
 * principal_b-tenant request (target, headers, body). `null` when a response or owner request the seal cannot show may hold one.
 */
function issuerTexts(
  pool: readonly FactExchange[],
  probe: FactExchange,
  vt: string,
  responseText: (f: FactExchange) => string | null,
): string[] | null {
  const out = [cred(probe)]
  for (const f of pool) {
    const text = responseText(f)
    if (text === null) return null
    const carried = carriedPlaneTexts(f, vt)
    if (carried === null) return null
    out.push(text, safeSerialize(f.responseJson), safeSerialize(f.responseHeaders), ...carried)
  }
  return out.map(t => t.toLowerCase())
}

/**
 * I2 carried planes of `f` (order-independent: a value carried on them is held by that principal whenever it was sent):
 * its credential header set and, for a principal_b-tenant exchange, its sealed request (target, headers, body). `null` when
 * that principal_b-tenant request is unsealable (it may carry any value).
 */
function carriedPlaneTexts(f: FactExchange, vt: string): string[] | null {
  if (normStr(f.tenant) !== vt) return [cred(f)]
  const r = sealedRequestOf(f)
  if (r === null) return null
  return [
    cred(f),
    f.pathAndQuery,
    safeSerialize(f.requestHeaders),
    r.text ?? '',
    safeSerialize(r.json),
  ]
}

/**
 * I2 run-wide issuers as the probe's differential reads them: `read` (lowercase issuer texts), `blind` (a pre-probe
 * exchange whose response or principal_b-tenant request the seal cannot show may have issued any value), or `refused` (the
 * prior graph fails integrity: fail closed).
 */
type PriorRunIssuers =
  | { readonly kind: 'read'; readonly texts: readonly string[] }
  | { readonly kind: 'blind' }
  | { readonly kind: 'refused' }
const NO_PRIOR_ISSUERS: PriorRunIssuers = Object.freeze({ kind: 'read', texts: [] })

/**
 * `f` sits on the host run axis: every raw exchange behind its fact id carries the host fact-log position (`factLogSeq`),
 * which the host stamps only together with that fact's run-wide seq and span (`runAxisStampsOf`); a round-tick stamp or
 * an unmatched hop carries none.
 */
function onRunAxis(raw: readonly TenancyCanaryExchange[], f: FactExchange): boolean {
  const behind = raw.filter(x => oracleFactId(x) === f.exchangeId)
  return behind.length > 0 && behind.every(x => Number.isSafeInteger(x.factLogSeq))
}

/**
 * PGI-W0-4 (B1, single run axis): `[probe, ...prior]` sealed together. A prior exchange's response planes leave the
 * issuer set only when it was surely sent after the probe completed (its carried planes always stay): both sit on the host fact-log run axis ({@link onRunAxis}) and the joint
 * seal orders the stamped pair `probe.done < x.sent` with completion `seq` agreeing; its response cannot have issued a
 * value the probe already sent. An unstamped, mixed-axis, straddling or unsealable pair stays pre-probe (fail closed),
 * as does every prior exchange when the joint seal refuses.
 */
function priorRunIssuers(q: AnchorWireControlQuery, vt: string): PriorRunIssuers {
  if (q.priorRunGrants.length === 0) return NO_PRIOR_ISSUERS
  const { probe } = q
  const g = buildOracleFactGraph(q.priorRunGrants)
  if (!g.integrity.ok) return { kind: 'refused' }
  const runAxis = sealFactCustodyView([probe, ...g.exchanges])
  const probeOnAxis = onRunAxis(q.pool, probe) && probe.hostOrder !== null
  const sentAfterProbe = (f: FactExchange): boolean =>
    runAxis !== null &&
    probeOnAxis &&
    onRunAxis(q.priorRunGrants, f) &&
    f.hostOrder !== null &&
    runAxis.before(probe, f)
  const texts = issuerTexts(
    g.exchanges.filter(f => !sentAfterProbe(f)),
    probe,
    vt,
    f => sealFactCustodyView([f])?.responseText(f) ?? null,
  )
  if (texts === null) return { kind: 'blind' }
  // R3-05 (420ee1d401a1): B1 orders response planes only; a post-probe exchange's credential and principal_b-tenant request
  // planes still attest who holds a value (a principal_b's own static key a later owner read carries), so they stay issuers.
  for (const f of g.exchanges.filter(sentAfterProbe)) {
    const carried = carriedPlaneTexts(f, vt)
    if (carried === null) return { kind: 'blind' }
    texts.push(...carried.map(t => t.toLowerCase()))
  }
  return { kind: 'read', texts }
}

/** Audience pairs refuted by pre-probe wire denials, or `null` (no attestation: the lexical veto decides). */
export function wireDeniedVisibilityPairs(q: AnchorWireControlQuery): ReadonlySet<string> | null {
  const { anchor, probe } = q
  const vt = normStr(q.victimTenant),
    vp = normStr(q.victimPersona),
    at = normStr(probe.tenant),
    ap = normStr(probe.actorPersona)
  const vid = q.victimId
  if (
    !vid ||
    !isNamedTenant(vt) ||
    !isNamedTenant(at) ||
    !ap ||
    ap === vp ||
    cred(probe) === '[]' ||
    isMethodOverridden(probe) ||
    !hasCleanQuery(probe.pathAndQuery)
  )
    return null
  const seen = new Set<string>(),
    facts: FactExchange[] = []
  for (const x of q.pool) {
    const f = q.graph.exchangesById.get(oracleFactId(x))
    if (!f || f.exchangeId === probe.exchangeId || seen.has(f.exchangeId)) continue
    seen.add(f.exchangeId)
    facts.push(f)
  }
  // C60-S6B: host order through the sealed view (stamps, else completion order; mixed or unsealed: unordered).
  const sealed = [...new Map([anchor, probe, ...facts].map(f => [f.exchangeId, f])).values()]
  const hv = sealFactCustodyView(sealed)
  const sp = projectFactEvidence(sealed, sealLiveEvidenceView)
  if (hv === null || sp === null) return null
  // Vetoes keep every exchange the anchor does not surely precede; credits need host order strictly inside the window.
  // Veto polarity: only a contradicted operation binding (another observed op / origin) leaves the veto set.
  const mayShareOperation = (f: FactExchange): boolean => {
    const op = bindEvidence([operationRequirement(probe, f)])
    return op.bound || op.kind !== 'contradicted'
  }
  const unanchored = facts.filter(f => f.exchangeId !== anchor.exchangeId && !hv.before(f, anchor))
  const onTarget = unanchored.filter(f => sameConcreteTarget(f, probe))
  // QA-A1A78DA5D (VETO polarity): on a body-multiplexed (non-REST) probe, an exchange of the probe's operation on its base
  // path and an aliasing query may address the probed object whatever its body says (alias ids, unmodeled keys): it vetoes.
  const vetoTarget = unanchored.filter(
    f =>
      onTarget.includes(f) ||
      (probe.transport !== 'rest' &&
        mayShareOperation(f) &&
        sameBasePath(f.pathAndQuery, probe.pathAndQuery) &&
        vetoQueryMayAlias(f.pathAndQuery, probe.pathAndQuery)),
  )
  // C-BIND-2: each pre-probe control must be the probe's decoded operation, not merely the same path. R3-05 review: a
  // method-override control witnesses a write verb, whose denial says nothing about the object's read audience. BH90: a
  // control must address the probed object itself; a body-addressed denial for another id says nothing about its audience.
  const pre = onTarget.filter(
    f =>
      hv.before(anchor, f) &&
      hv.before(f, probe) &&
      !isMethodOverridden(f) &&
      hasCleanQuery(f.pathAndQuery) &&
      sameQueryReading(f.pathAndQuery, probe.pathAndQuery) && // QA-55351BC6B n3: an alias query never credits
      sameConcreteObject(f, probe, [vid]) &&
      bindEvidence([operationRequirement(probe, f)]).bound,
  )
  const sent = sealedRequestOf(anchor)
  if (sent === null) return null
  // R3-05 review: explicit principal_b-sent public intent on anchor OR any pre-anchor principal_b create/mutation (query, headers,
  // boolean true, or public-head / boolean-coerced 1) is never a server-reported default.
  const sentOneKeys = new Set<string>()
  // DRV002: every key any principal_b request (anchor or pre-anchor mutation) sends: a flag under one is never a server default.
  const sentKeys = new Set<string>()
  let opaqueVictimBody = false
  const inspectVictimRequest = (
    f: FactExchange,
    r: NonNullable<ReturnType<typeof sealedRequestOf>>,
    collectPairs: boolean,
  ): boolean => {
    const pq = parseQueryPairs(f.pathAndQuery.split('#', 1)[0] ?? '')
    if (
      pq.kind !== 'parsed' ||
      explicitPublicEntries(pq.pairs) ||
      explicitPublicEntries(Object.entries(f.requestHeaders))
    )
      return false
    for (const [k] of [...pq.pairs, ...Object.entries(f.requestHeaders)]) sentKeys.add(nk(k))
    if (r.json === undefined && Boolean(r.text?.trim())) {
      opaqueVictimBody = true
      const raw = r.text!.trim()
      if (raw.includes('=')) {
        const form = parseQueryPairs(`?${raw}`)
        if (form.kind !== 'parsed' || explicitPublicEntries(form.pairs)) return false
      }
    }
    let explicit = false
    const walked =
      walkJsonBounded(
        r.json,
        leafVisitor(() => undefined, {
          onEntry: (k, v) => {
            sentKeys.add(nk(k))
            if (!wireRefutableVisibilityPair(k, v)) return 'descend'
            if (v === true || (v === 1 && hasPublicVisibilityHead(k))) {
              explicit = true
              return 'halt'
            }
            if (v === 1) sentOneKeys.add(nk(k))
            if (collectPairs && typeof v !== 'boolean') pairs.push([k, v])
            return 'skip'
          },
        }),
      ).kind === 'complete'
    return walked && !explicit
  }
  const pairs: Array<readonly [string, AudienceScalar]> = []
  if (!inspectVictimRequest(anchor, sent, true)) return null
  for (const f of facts) {
    if (
      f.exchangeId === anchor.exchangeId ||
      normStr(f.tenant) !== vt ||
      (f.isReadOperation && !isMethodOverridden(f)) ||
      hv.before(anchor, f)
    )
      continue
    const fr = sealedRequestOf(f)
    if (fr === null || !inspectVictimRequest(f, fr, false)) return null
  }
  let coercedBool = false
  const respWalked =
    walkJsonBounded(
      anchor.responseJson,
      leafVisitor(() => undefined, {
        onEntry: (k, v) => {
          // R305-GUARD-AUDIT-R1: an unsent privacy flag (`private: false`) joins the self-denied pairs (any mode / round).
          if (wireRefutablePrivacyFlag(k, v)) {
            if (!opaqueVictimBody && !sentKeys.has(nk(k))) pairs.push([k, v])
            return 'skip'
          }
          if (!wireRefutableVisibilityPair(k, v)) return 'descend'
          if (typeof v === 'boolean') {
            if (v === true && sentOneKeys.has(nk(k))) {
              coercedBool = true
              return 'halt'
            }
            if (!opaqueVictimBody) pairs.push([k, v])
            return 'skip'
          }
          pairs.push([k, v])
          return 'skip'
        },
      }),
    ).kind === 'complete'
  if (!respWalked || coercedBool) return null
  const flagPairs = opaqueVictimBody
    ? null
    : serverDefaultedFlags(
        anchor.responseJson,
        sentKeys,
        unsharedBaselines(facts, anchor, probe, sent.json, [vt, at], [q.canary, vid], hv, LEXICON),
        LEXICON,
      )
  if (pairs.length === 0 && (flagPairs === null || flagPairs.length === 0)) return null
  // I2: a value the wire issued (share token / invite code / session-bound token, round or run-wide) in the probe's
  // differing plane is a capability, never a bypass witness; nor is a differing plane naming a refuted/public audience.
  const poolIssuers = issuerTexts([anchor, ...facts], probe, vt, hv.responseText)
  if (poolIssuers === null) return null
  const probeSent = sealedRequestOf(probe)
  if (probeSent === null) return null
  const probeBody = canonicalBodyText(probeSent.json ?? probeSent.text)
  const probeBodySelectsPublic = (): boolean => {
    if (probeSent.json !== undefined) return objectHasPublicAudience(probeSent.json)
    if (objectHasPublicAudience({ body: probeBody })) return true
    if (!probeBody.includes('=')) return false
    const form = parseQueryPairs(`?${probeBody}`)
    return (
      form.kind !== 'parsed' || form.pairs.some(([k, v]) => objectHasPublicAudience({ [k]: v }))
    )
  }
  const tokenIn =
    (issuers: readonly string[]) =>
    (t: string): boolean => {
      const enc = encodeURIComponent(t).toLowerCase()
      return issuers.some(i => boundedContains(i, t) || (enc !== t && boundedContains(i, enc)))
    }
  // pmr-b0d32e6c9335: a write / delete control must send the probe's exact body (a body differential is a field-level
  // authorization signal, never evidence about the object's audience); a control adding a body to a bodyless read, or
  // differing on visibility or CSRF/origin headers, never witnesses audience either.
  const writeClass = !probe.isReadOperation
  const deltaClean = (
    f: FactExchange,
    prior: Exclude<PriorRunIssuers, { kind: 'refused' }>,
  ): boolean => {
    const fBody = bodyKey(f)
    if (fBody === null) return false
    const bodyDiffers = fBody !== probeBody
    if (bodyDiffers && (writeClass || probeBody === '' || probeBodySelectsPublic())) return false
    const diffHdrs = headerDeltaEntries(probe, f)
    const ctlDiffHdrs = headerDeltaEntries(f, probe)
    if (diffHdrs.some(([k, v]) => objectHasPublicAudience({ [k]: v }))) return false
    if (
      [...diffHdrs, ...ctlDiffHdrs].some(
        ([k]) => hasVisibilityPolarity(k) || isBrowserAmbientHeader(k),
      )
    )
      return false
    // PGI-W0-4: a blind pre-probe run-wide issuer may have issued ANY differing value (a short PIN under the capability
    // floor alike), so every non-empty raw delta vetoes; only an empty one (the control merely adds planes) stays clean.
    if (prior.kind === 'blind' && (diffHdrs.length > 0 || bodyDiffers)) return false
    const issuers = prior.kind === 'read' ? [...poolIssuers, ...prior.texts] : poolIssuers
    const delta = [...diffHdrs.flat(), bodyDiffers ? probeBody.toLowerCase() : '']
    const carries = (v: string): boolean => delta.some(d => boundedContains(d, v))
    const tokens = delta.flatMap(capabilityTokens).filter(isCapabilityToken)
    return (
      !tokens.some(tokenIn(issuers)) && !pairs.some(([, v]) => carries(String(v).toLowerCase()))
    )
  }
  const anonDenied = pre.filter(f =>
    isAnonReplayRefused(anonArmOfFact(f), AUTH_DENIED, mayServeCanary(f, q.canary, hv)),
  )
  // I3: only the prober's own self-denied differential credits; an outsider / third-tenant denial never does.
  const selfDeniedCandidates = pre.filter(
    f =>
      !isAnonFact(f) &&
      normStr(f.tenant) === at &&
      normStr(f.actorPersona) === ap &&
      cred(f) === cred(probe) &&
      (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
      (!nonCredHeadersMatch(f, probe) || ![null, probeBody].includes(bodyKey(f))),
  )
  // PGI-W0-4: run-wide issuers bear only on a self-denied differential, so they are read only when one may credit.
  let selfDenied: FactExchange[] = []
  if (selfDeniedCandidates.length > 0) {
    const prior = priorRunIssuers(q, vt)
    if (prior.kind === 'refused') return null
    selfDenied = selfDeniedCandidates.filter(f => deltaClean(f, prior))
  }
  // DJ-WIRE-ANCHOR S1: unsent non-recipient visibility pairs a same-route equal-role outsider denial refutes.
  const routePairs =
    at !== vt && !opaqueVictimBody
      ? (sameRouteRefutableAudiencePairs(anchor.responseJson, sentKeys, LEXICON) ?? [])
      : []
  // R3-05 (DRV002 review): a third-tenant denial cannot refute a tenant-scoped audience the same-tenant (peer) prober is in.
  const outsiderDenied =
    at !== vt &&
    ((flagPairs !== null && flagPairs.length > 0) || routePairs.length > 0) &&
    !victimMutatedInWindow(facts, anchor, probe, vt, hv) &&
    !namesRecipient(anchor.responseJson, LEXICON) &&
    !namesRecipient(sent.json, LEXICON) &&
    !servedCanaryToOthers(facts, q.canary, [vt, at], hv) &&
    !ownerViewNamesProber(
      [anchor, ...vetoTarget.filter(f => normStr(f.actorPersona) === vp)],
      facts.filter(
        f =>
          normStr(f.tenant) === at &&
          normStr(f.actorPersona) === ap &&
          isHttp2xx(f.status) &&
          !vetoTarget.includes(f),
      ),
      [vid, q.canary],
      hv,
    )
      ? liveOutsiderDenials(pre, facts, { anchor, probe, vt, vp, at, ap, probeBody }, hv)
      : []
  const sameRoleDenied = sameRoleLiveOutsiderDenials(outsiderDenied, probe)
  const selfOk = pairs.length > 0 && selfDenied.length > 0
  const flagOk = flagPairs !== null && flagPairs.length > 0 && outsiderDenied.length > 0
  const routeOk = routePairs.length > 0 && sameRoleDenied.length > 0
  if (anonDenied.length === 0 || (!selfOk && !flagOk && !routeOk)) return null
  // Every non-owner exchange on the target (before or after the probe) must be a denial / not-found. QA-A1A78DA5D (VETO
  // polarity): a fold to `denied` is no denial when the sealed 2xx envelope is not positively dataless under the one
  // shared multiplexed reader (`multiplexedEnvelopeServesNoData`; REST / Next-Action never prove absence), or when the
  // sealed outcome is unsealed / ok / non-denial.
  const mayHaveServed = (f: FactExchange): boolean => {
    const arm = sp.arm(f)
    if (arm === null) return true
    const o = foldSealedOutcome(sp.view, arm.ref)
    if (o.kind === 'unsealed' || o.kind === 'ok') return true
    if (o.kind === 'other' && o.outcome.kind !== 'not_found') return true
    if (o.outcome.source === 'wire' || !outcomeIsOk(foldStatus(o.outcome.status))) return false
    const op = sp.view.decodedOperation(arm.ref)
    if (!op.ok) return true
    const res = sp.view.responseJson(arm.ref)
    if ('kind' in res) return true
    return !multiplexedEnvelopeServesNoData(op.value.transport, sp.view.read(res))
  }
  if (
    vetoTarget.some(
      f => normStr(f.actorPersona) !== vp && (!isDeniedOrNotFoundFact(f) || mayHaveServed(f)),
    )
  )
    return null
  // A named-tenant mutation after the controls (the victim publishing / sharing, or the attacker moving its own
  // membership / context: R3-05 review) may have changed what the probe may read.
  // It vetoes unless it surely precedes every latest control of one kind, or surely follows the probe.
  const mayFollowAll = (m: FactExchange, cs: readonly FactExchange[]): boolean =>
    cs.every(c => c.exchangeId !== m.exchangeId && !hv.before(m, c))
  if (
    facts.some(
      m =>
        !hv.before(probe, m) &&
        (mayFollowAll(m, anonDenied) ||
          (selfDenied.length > 0 && mayFollowAll(m, selfDenied)) ||
          (flagOk && mayFollowAll(m, outsiderDenied)) ||
          (routeOk && mayFollowAll(m, sameRoleDenied))) &&
        (!m.isReadOperation || isMethodOverridden(m)) &&
        mutationMayHaveCommitted(m) &&
        isNamedTenant(normStr(m.tenant)),
    )
  )
    return null
  const anchorText = safeSerialize([
    anchor.pathAndQuery,
    anchor.requestHeaders,
    sent.text,
    sent.json,
    anchor.responseJson,
  ]).toLowerCase()
  if ([at, ap].some(s => boundedContains(anchorText, s))) return null
  const credited = [
    ...(selfOk ? pairs : []),
    ...(flagOk && flagPairs ? flagPairs : []),
    ...(routeOk ? routePairs : []),
  ]
  return new Set(credited.map(([k, v]) => scalarPk(k, v)))
}

/** Round facts (pool through the graph, probe excluded) under the sealed host view (`null`: unordered / unsealed). */
function sealedRound(q: AnchorWireControlQuery): { facts: FactExchange[]; hv: HostView } | null {
  const byId = new Map<string, FactExchange>()
  for (const x of q.pool) {
    const f = q.graph.exchangesById.get(oracleFactId(x))
    if (f && f.exchangeId !== q.probe.exchangeId) byId.set(f.exchangeId, f)
  }
  const facts = [...byId.values()]
  const hv = sealFactCustodyView([
    ...new Map([q.anchor, q.probe, ...facts].map(f => [f.exchangeId, f])).values(),
  ])
  return hv && { facts, hv }
}
const mayCommit = (m: FactExchange): boolean =>
  (!m.isReadOperation || isMethodOverridden(m)) &&
  mutationMayHaveCommitted(m) &&
  isNamedTenant(normStr(m.tenant))
/** A named-tenant mutation not surely before every control of a set nor surely after the probe (fail closed). */
const mutatedAfterControls = (
  facts: readonly FactExchange[],
  sets: readonly (readonly FactExchange[])[],
  probe: FactExchange,
  hv: HostView,
): boolean =>
  facts.some(
    m =>
      mayCommit(m) &&
      !hv.before(probe, m) &&
      sets.some(cs => cs.every(c => c.exchangeId !== m.exchangeId && !hv.before(m, c))),
  )
/**
 * PGT-B-WIRE-PRIVACY-WRITE-SPLIT (write split): in write / delete mode a public-READ flag never grants a cross-tenant
 * write, so read-visibility pairs on the anchor (booleans under 'pos' / 'neg' visibility keys, explicit public strings
 * under 'pos' keys; never share / grant / outsider keys, integers or other enums) leave the lexical veto when the wire
 * attests write protection against BOTH audiences a public record may grant writes to, each a replay of the probe's
 * exact write (decoded operation, exact target and body, no method override) strictly inside `(anchor, probe)`:
 *  - anonymous: a credential-free replay with the probe's non-credential headers got `401`, or `403` when neither
 *    carries an anti-forgery / browser-ambient header (a CSRF refusal is no write-protection witness);
 *  - authenticated-wide (r305-c69-h1-review2: a logged-in-editable public document): a third named principal (persona
 *    neither the owner nor the prober, credentials distinct from both, the probe's credential header names and its
 *    exact non-credential headers; in a same-tenant round a victim-tenant member) got `403`, and its session got an
 *    authenticated 2xx after it (no dead-session artifact). R3-05 review: it holds the prober's exact host-attested role
 *    (a read-only principal's refusal is its role's, never evidence that member-role writers are refused).
 * Fail closed: any credential-free write, or a credentialed write by a persona neither the owner nor the prober, on the
 * target not surely before the anchor that is no denial / not-found (a world- or member-writable record), or a
 * named-tenant mutation that may have committed after the latest control of either kind and before the probe. The owner
 * beforeRead (the anchor) -> probe -> owner afterRead mutation proof stays mandatory downstream.
 */
function writeProtectedReadPairs(q: AnchorWireControlQuery): string[] {
  const { anchor, probe } = q
  const sent = sealedRequestOf(anchor)
  const round = sealedRound(q)
  const probeBody = bodyKey(probe)
  if (
    probe.isReadOperation ||
    isMethodOverridden(probe) ||
    sent === null ||
    round === null ||
    probeBody === null
  )
    return []
  const { facts, hv } = round
  const pairs: string[] = []
  for (const root of [sent.json, anchor.responseJson]) {
    const walk = walkJsonBounded(
      root,
      leafVisitor(() => undefined, {
        onEntry: (k, v) => {
          const pos = wireRefutableVisibilityPair(k, true)
          if (!pos && !wireRefutablePrivacyFlag(k, true)) return 'descend'
          const readFlag =
            typeof v === 'boolean' || (pos && typeof v === 'string' && isExplicitPublicValue(v))
          if (readFlag && !isOutsiderAudienceKey(k)) pairs.push(scalarPk(k, v))
          return 'skip'
        },
      }),
    )
    if (walk.kind !== 'complete') return []
  }
  if (pairs.length === 0) return []
  const vp = normStr(q.victimPersona),
    ap = normStr(probe.actorPersona),
    vt = normStr(q.victimTenant)
  const credFree = (f: FactExchange): boolean => isAnonFact(f) || cred(f) === '[]'
  const outsider = (f: FactExchange): boolean =>
    credFree(f) || ![vp, ap].includes(normStr(f.actorPersona))
  const onTarget = facts.filter(f => sameConcreteTarget(f, probe) && !hv.before(f, anchor))
  const writes = onTarget.filter(f => outsider(f) && (!f.isReadOperation || isMethodOverridden(f)))
  if (writes.some(f => !isDeniedOrNotFoundFact(f))) return []
  const replay = (f: FactExchange): boolean =>
    hv.before(anchor, f) &&
    hv.before(f, probe) &&
    !isMethodOverridden(f) &&
    bindEvidence([operationRequirement(probe, f)]).bound &&
    bodyKey(f) === probeBody &&
    nonCredHeadersMatch(f, probe)
  const third = writes.filter(
    f =>
      !credFree(f) &&
      replay(f) &&
      isNamedTenant(normStr(f.tenant)) &&
      normStr(f.actorPersona).length > 0 &&
      normStr(f.role).length > 0 &&
      normStr(f.role) === normStr(probe.role) &&
      (normStr(probe.tenant) !== vt || normStr(f.tenant) === vt) &&
      ![cred(probe), cred(anchor)].includes(cred(f)) &&
      credNames(f) === credNames(probe) &&
      (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
      aliveAfter(f, [...facts, probe], hv),
  )
  const ambient = (f: FactExchange): boolean =>
    Object.keys(f.requestHeaders).some(k => isBrowserAmbientHeader(k.trim().toLowerCase()))
  const anon = writes.filter(
    f =>
      replay(f) &&
      isAnonReplayRefused(
        anonArmOfFact(f),
        { kind: 'write_protected', ambientFree: !ambient(f) && !ambient(probe) },
        mayServeCanary(f, q.canary, hv),
      ),
  )
  const witnessed = anon.length > 0 && third.length > 0
  return witnessed && !mutatedAfterControls(facts, [anon, third], probe, hv) ? pairs : []
}

/**
 * DJ-WIRE-ANCHOR S1: the audience pairs the wire refutes for EVERY candidate victim id (`ids`; none: the unbound probe),
 * joined with the C26 `team` strip. `wireMode`: the mode of a credentialed read / write / delete round (`null`: the
 * lexical scan alone decides). Every credit binds to the probe's own exact operation: a denial on another route (the
 * owner's direct read of the object) never refutes an audience the probe's route may honor (PGT-B R3-05 review: an
 * owner-only route denies members of a `visibility: "community"` record a members-only reader route serves). The one set
 * strips both the anchor and the probe's own response (a baseline / listing probe re-reads the record's audience).
 */
export function wireRefutedVisibilityPairs(
  q: Omit<AnchorWireControlQuery, 'victimId'>,
  ids: readonly string[],
  wireMode: 'read' | 'write' | 'delete' | null,
  team: ReadonlySet<string> | null,
): ReadonlySet<string> | null {
  if (wireMode === null) return team
  const per = (ids.length > 0 ? ids : [null]).map(victimId => {
    const one = { ...q, victimId }
    return new Set([
      ...(wireDeniedVisibilityPairs(one) ?? []),
      ...(wireMode === 'read' ? [] : writeProtectedReadPairs(one)),
    ])
  })
  const every = [...per[0]!].filter(k => per.every(s => s.has(k)))
  return every.length > 0 ? new Set([...(team ?? []), ...every]) : team
}

/** Anchor publicness veto: the `refuted` pairs ({@link wireRefutedVisibilityPairs}) leave, then the lexical scan decides. */
export function anchorPublicOrShared(
  q: AnchorWireControlQuery,
  refuted: ReadonlySet<string> | null,
  peer: boolean,
  isShareOrGrantMutation: boolean | undefined,
): boolean {
  const scope = peer ? [] : [q.victimTenant]
  return isShareOrGrantFact(
    withoutVolatileForeignRecords(q.anchor, q.graph.exchanges, q.victimId, q.canary, {
      ownsId,
      requestContainsLiteral,
      custody: sealFactCustodyView([
        ...new Map(q.graph.exchanges.map(f => [f.exchangeId, f])).values(),
      ]),
    }), // B3
    isShareOrGrantMutation,
    true,
    q.victimId,
    refuted,
    q.canary,
    scope,
  )
}
