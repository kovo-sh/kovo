/**
 * TENANCY-VISIBILITY-WIRE-CONTROL (R3-05 kernel, pure, fail-closed): the round's own PRE-probe wire controls decide
 * whether the victim anchor was private BEFORE any lexical visibility read. A lexical anchor audience value is refuted
 * (returned as strippable `scalarPk` pairs for `isShareOrGrantFact`) only when, on the probe's exact concrete target and
 * strictly inside `(anchor, probe)`:
 *  - a credential-free anonymous control got a typed auth denial (`401/403`): the object was not public, AND
 *  - the attacker itself (probe persona + tenant, the probe's exact credentials) got `403` / not-found on a request that
 *    differs from the probe only in non-credential, non-volatile headers or body: the object was not readable to the
 *    attacker on its own request plane (anon denial alone cannot rule out an authenticated-wide audience; B10a). A
 *    third-party / outsider denial never credits (I3): only the prober's own self-denied differential does, except the
 *    DRV002 live-outsider witness for unsent anchor booleans in cross-tenant rounds (a share / outsider-stem one only
 *    when an unshared baseline record carries it alike at the same path),
 *  - (C69-SIGNOFF-H1, I2) the probe-vs-self-control delta (probe header values that differ, plus the probe body when the
 *    bodies differ) carries no value a victim-tenant response issued (share token / invite code; `isValidBaselineObjectId`
 *    floor, boundary-checked) and no refuted audience value; a victim-tenant response the seal cannot show, or a cut
 *    walk, may have issued one (no credit),
 *  - both controls bind to the probe's decoded operation (`bindEvidence`, C-BIND-2) and to the probed object itself
 *    (`sameConcreteObject`, BH90: a body-addressed control must send the probe's exact body),
 * no control is method-overridden (a write-verb override is no witness of the probe's own verb), every non-owner
 * exchange on that target is a denial / not-found, no named-tenant (victim, attacker, or third) mutation may have
 * committed between the latest such controls and the probe, and the anchor never names the attacker. Refutable pairs sit
 * under affirmative ('pos') visibility keys: enum values (never boolean text or public-ish tokens) and (C69-SIGNOFF-H1)
 * booleans and safe integers, in read, write and delete modes; and (R305-GUARD-AUDIT-R1) unsent booleans under privacy
 * ('neg') keys (`private: false`), in every mode and round, peer included. Share/grant keys, explicit share mutations,
 * and share path segments keep the lexical veto (0 FP). The M5 causal grant provenance veto (`priorRunGrantVeto`) still wraps every
 * verdict this strip lets through.
 */
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx, isNotFoundOutcome } from '../fact-graph/predicates.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import {
  collectJsonLeavesBounded,
  leafVisitor,
  walkJsonBounded,
} from '../support/bounded-json-walk.ts'
import { bindEvidence, operationRequirement } from '../support/evidence-binding.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import {
  credentialHeaderEntries,
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
} from '../support/request-credentials.ts'
import { sealFactCustodyView } from '../support/scoped-capability-lattice.ts'
import { capabilityTokens, isWireCapabilityToken } from '../support/wire-capability-tokens.ts'
import {
  foldSealedOutcome,
  foldStatus,
  outcomeIsOk,
  projectFactEvidence,
} from '../support/typed-outcome.ts'
import { multiplexedEnvelopeServesNoData } from '../support/typed-outcome-control.ts'
import {
  baselineBooleanLeaves,
  baselineSend,
  browserAmbientKey,
  isBrowserAmbientHeader,
  valueAtSamePath,
  withoutBrowserAmbient,
} from '../support/viewer-planes.ts'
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
  stableJson,
  type OracleExchangeLike,
} from '../fact-graph/oracle-fact-adapter.ts'
import {
  hasPublicVisibilityHead,
  hasVisibilityPolarity,
  isAudienceList,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  objectHasPublicAudience,
  ownsId,
  requestContainsLiteral,
  sameQueryReading,
  CAPABILITY_FLOOR_CHARS,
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

export interface AnchorWireControlQuery {
  readonly graph: EvidenceFactGraph
  readonly pool: readonly OracleExchangeLike[]
  /** Run-wide pre-probe exchanges (I2: a capability issued in an earlier round / session boot stays an issuer). */
  readonly priorRunGrants: readonly OracleExchangeLike[]
  readonly anchor: FactExchange
  readonly probe: FactExchange
  readonly victimTenant: string
  readonly victimPersona: string
  /** BH90: probed object id (`null` = no wire attestation); a body-addressed control binds by the probe's exact body. */
  readonly victimId: string | null
  /** DRV002: the victim seed canary (an outsider / anonymous response carrying it voids the outsider witness). */
  readonly canary: string
}

const cred = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))
const isAnonFact = (f: FactExchange): boolean => !isNamedTenant(normStr(f.tenant))
/** DJ-K1: a fact's anonymous-replay arm (facts carry no broker fingerprint; wire custody atoms stand in for it). */
const anonArmOfFact = (f: FactExchange): AnonReplayArm => ({
  labelledAnon: isAnonFact(f),
  fingerprint: null,
  fact: f,
})
const AUTH_DENIED = Object.freeze({ kind: 'auth_denied' as const })
/** Canonical request body (`null` = the sealed view cannot read it: no body difference is ever proven). */
const bodyKey = (f: FactExchange): string | null => {
  const r = sealedRequestOf(f)
  return r && canonicalBodyText(r.json ?? r.text)
}

/**
 * Non-credential, non-volatile header `[name, value]` pairs (lowercase) of `a` that `b` omits or sends differently.
 * Lossless: every entry of `b` is read (no case-folded last-wins map); a repeated name counts unless each repeat matches.
 */
const headerDeltaEntries = (a: FactExchange, b: FactExchange): Array<readonly [string, string]> => {
  const isAuth = exchangeAuthHeaderPredicate(a)
  const other = Object.entries(b.requestHeaders)
  return Object.entries(a.requestHeaders)
    .filter(([k, v]) => {
      const lk = k.trim().toLowerCase()
      if (!lk || isAuth(lk) || isVolatileTransportHeader(lk)) return false
      const same = other.filter(([ck]) => ck.trim().toLowerCase() === lk)
      return same.length === 0 || same.some(([, cv]) => cv.trim() !== v.trim())
    })
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim().toLowerCase()] as const)
}

/** Lossless query guard: undecodable escapes, a second `?`, or repeated query keys fail closed. */
const hasCleanQuery = (target: string): boolean => {
  const q = parseQueryPairs(target.split('#', 1)[0] ?? '')
  return (
    q.kind === 'parsed' &&
    !q.secondQuestionMark &&
    new Set(q.pairs.map(([k]) => k)).size === q.pairs.length
  )
}

const isCapabilityToken = (t: string): boolean => isWireCapabilityToken(t, CAPABILITY_FLOOR_CHARS)

const explicitPublicEntries = (entries: readonly (readonly [string, string])[]): boolean =>
  entries.some(([k, v]) => wireRefutableVisibilityPair(k, true) && isExplicitPublicValue(v))

/**
 * I2: lowercase texts of every plane a capability value may have been issued or carried on: each exchange's response
 * (raw text, decoded JSON, headers), each credential header set (double-submit / session-bound token), and each
 * victim-tenant request (target, headers, body). `null` when a response or owner request the seal cannot show may hold one.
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
    out.push(text, safeSerialize(f.responseJson), safeSerialize(f.responseHeaders), cred(f))
    if (normStr(f.tenant) !== vt) continue
    const r = sealedRequestOf(f)
    if (r === null) return null
    out.push(f.pathAndQuery, safeSerialize(f.requestHeaders), r.text ?? '', safeSerialize(r.json))
  }
  return out.map(t => t.toLowerCase())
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
  // R3-05 review: explicit victim-sent public intent on anchor OR any pre-anchor victim create/mutation (query, headers,
  // boolean true, or public-head / boolean-coerced 1) is never a server-reported default.
  const sentOneKeys = new Set<string>()
  // DRV002: every key any victim request (anchor or pre-anchor mutation) sends: a flag under one is never a server default.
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
        unsharedBaselines(facts, anchor, probe, sent.json, [vt, at], [q.canary, vid], hv),
      )
  if (pairs.length === 0 && (flagPairs === null || flagPairs.length === 0)) return null
  // I2: a value the wire issued (share token / invite code / session-bound token, round or run-wide) in the probe's
  // differing plane is a capability, never a bypass witness; nor is a differing plane naming a refuted/public audience.
  const poolIssuers = issuerTexts([anchor, ...facts], probe, vt, hv.responseText)
  if (poolIssuers === null) return null
  const priorGraph = q.priorRunGrants.length > 0 ? buildOracleFactGraph(q.priorRunGrants) : null
  if (priorGraph && !priorGraph.integrity.ok) return null
  const priorIssuers =
    priorGraph && priorGraph.exchanges.length > 0
      ? issuerTexts(
          priorGraph.exchanges,
          probe,
          vt,
          f => sealFactCustodyView([f])?.responseText(f) ?? null,
        )
      : []
  if (priorIssuers === null) return null
  const issuers = [...poolIssuers, ...priorIssuers]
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
  const tokenInIssuers = (t: string): boolean => {
    const enc = encodeURIComponent(t).toLowerCase()
    return issuers.some(i => boundedContains(i, t) || (enc !== t && boundedContains(i, enc)))
  }
  // pmr-b0d32e6c9335: a write / delete control must send the probe's exact body (a body differential is a field-level
  // authorization signal, never evidence about the object's audience); a control adding a body to a bodyless read, or
  // differing on visibility or CSRF/origin headers, never witnesses audience either.
  const writeClass = !probe.isReadOperation
  const deltaClean = (f: FactExchange): boolean => {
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
    const delta = [...diffHdrs.flat(), bodyDiffers ? probeBody.toLowerCase() : '']
    const carries = (v: string): boolean => delta.some(d => boundedContains(d, v))
    const tokens = delta.flatMap(capabilityTokens).filter(isCapabilityToken)
    return !tokens.some(tokenInIssuers) && !pairs.some(([, v]) => carries(String(v).toLowerCase()))
  }
  const anonDenied = pre.filter(f =>
    isAnonReplayRefused(anonArmOfFact(f), AUTH_DENIED, mayServeCanary(f, q.canary, hv)),
  )
  // I3: only the prober's own self-denied differential credits; an outsider / third-tenant denial never does.
  const selfDenied = pre.filter(
    f =>
      !isAnonFact(f) &&
      normStr(f.tenant) === at &&
      normStr(f.actorPersona) === ap &&
      cred(f) === cred(probe) &&
      (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
      (!nonCredHeadersMatch(f, probe) || ![null, probeBody].includes(bodyKey(f))) &&
      deltaClean(f),
  )
  // R3-05 (DRV002 review): a third-tenant denial cannot refute a tenant-scoped audience the same-tenant (peer) prober is in.
  const outsiderDenied =
    at !== vt &&
    flagPairs &&
    flagPairs.length > 0 &&
    !victimMutatedInWindow(facts, anchor, probe, vt, hv) &&
    !namesRecipient(anchor.responseJson) &&
    !namesRecipient(sent.json) &&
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
  const selfOk = pairs.length > 0 && selfDenied.length > 0
  const outsiderOk = outsiderDenied.length > 0
  if (anonDenied.length === 0 || (!selfOk && !outsiderOk)) return null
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
          (outsiderOk && mayFollowAll(m, outsiderDenied))) &&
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
  const credited = [...(selfOk ? pairs : []), ...(outsiderOk && flagPairs ? flagPairs : [])]
  return new Set(credited.map(([k, v]) => scalarPk(k, v)))
}

/**
 * DRV002: server-reported boolean flags on the anchor response under a key no victim request sent (`null` = cut walk).
 * A boolean names no recipient, so the outsider witness can only refute a recipient-free audience reading; every
 * recipient-bound grant (grantee lists, ACL entries, identity scalars) stays under the lexical veto. A scalar audience
 * state (`link_reach: "public"`) is never credited here.
 *
 * DRV-002 (wire over field names, R3-05 r2): a share / outsider-stem boolean may report object state (an unlisted
 * recipient set that may hold the prober), so it is credited only when the wire shows it is a server default: every
 * occurrence of the pair is a record leaf that an unshared baseline record ({@link unsharedBaselines}) carries with the
 * identical boolean at the identical path (`abilities.invite_owner: true` on every owner's fresh private folder). The
 * prober's own read never stands in (a server may mask share state per reader: owner `has_shares: true`, recipient
 * `false`), and a flag no unshared baseline carries alike (`has_shares: false` there) keeps the lexical veto.
 *
 * DRV-002 (R3-05 review): a list's tokens may name a recipient (`public: ["bob"]` can grant the prober's own handle, which
 * no outsider denial refutes), so no token shape ever credits a list. A string list under an affirmative visibility key
 * is credited only as an INACTIVE row of a per-state table (`isInactiveStateRow`): an option menu
 * `link_select_options: { public: ["reader"], restricted: null }` beside the anchor's reported `link_reach: "restricted"`.
 */
function serverDefaultedFlags(
  json: unknown,
  sentKeys: ReadonlySet<string>,
  baselines: readonly unknown[],
): Array<readonly [string, boolean | readonly string[]]> | null {
  const out: Array<readonly [string, boolean | readonly string[]]> = []
  const stemFlags = new Map<string, readonly [string, boolean]>()
  const rows: Array<{ readonly k: string; readonly v: readonly string[]; readonly table: object }> =
    []
  // R3-05 review: the C26 strip is path-free (key + exact list), so every occurrence of a credited list must itself be
  // an inactive row; a duplicate anywhere else (a top-level recipient grant) keeps the lexical veto.
  const listSeen = new Map<string, number>()
  // Normalized string scalars the anchor reports, each with every owning object's ancestor chain (current-state witness).
  const scalarOwners = new Map<string, Array<readonly object[]>>()
  const parents: object[] = []
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      skipObject: obj => {
        parents.push(obj)
        return false
      },
      onObjectEnd: () => {
        parents.pop()
      },
      onEntry: (k, v) => {
        const parent = parents[parents.length - 1]
        if (typeof v === 'string' && parent) {
          const owners = scalarOwners.get(nk(v)) ?? []
          owners.push(parents.slice())
          scalarOwners.set(nk(v), owners)
        }
        // R3-05 (DRV002 review): a share / guest / invite / link-stem flag reports an unlisted recipient set (may hold the
        // prober), which an outsider denial never refutes: it keeps the lexical veto.
        if (isAudienceList(v)) listSeen.set(scalarPk(k, v), (listSeen.get(scalarPk(k, v)) ?? 0) + 1)
        if (sentKeys.has(nk(k))) return 'descend'
        if (shareyKey(k) || isOutsiderAudienceKey(k)) {
          if (typeof v === 'boolean') stemFlags.set(scalarPk(k, v), [k, v])
          return 'descend'
        }
        if (typeof v === 'boolean') out.push([k, v])
        else if (
          isAudienceList(v) &&
          parent &&
          parents.length > 1 &&
          v.every(t => wireRefutableVisibilityPair(k, t))
        ) {
          rows.push({ k, v, table: parent })
          return 'skip'
        }
        return 'descend'
      },
    }),
  )
  if (walk.kind !== 'complete') return null
  const leaves = stemFlags.size > 0 ? baselineBooleanLeaves(json, baselines) : null
  if (leaves?.kind === 'ok')
    for (const [pk0, pair] of stemFlags) {
      const occ = leaves.value.filter(l => scalarPk(l.key, l.value) === pk0)
      if (occ.length > 0 && occ.every(l => l.baselineDefault)) out.push(pair)
    }
  const inactive = rows.filter(r => isInactiveStateRow(r.k, r.table, scalarOwners))
  for (const r of inactive) {
    const key = scalarPk(r.k, r.v)
    if (inactive.filter(x => scalarPk(x.k, x.v) === key).length === listSeen.get(key))
      out.push([r.k, r.v])
  }
  return out
}

/**
 * DRV-002 (R3-05 r2): response records of baseline creates that the wire shows nobody shared. Each one is a 2xx of the
 * anchor create's own decoded operation (REST: method + path template), by a named tenant other than the prober's (the
 * prober never mints its own baseline) and the victim's (R3-05 r3: the victim's own create shares the victim context, an
 * account auto-share to the prober, alike), sealed, and for a distinct object (no victim id or canary in its response).
 * Its request sends no query, no header the anchor omits (browser-ambient aside), and no body leaf except strings where
 * the anchor's request carries the seed canary, or digit-free top-level strings the anchor sends alike that name no
 * audience or identity ({@link baselineSend}: `type: "folder"`; the anchor sent that key, so a flag under it is never a
 * server default). R3-05 r2: such an echo may place both objects in one shared container (`space: "alpha"`), whose
 * inherited share flag the baseline then reports alike, so an echoing baseline counts only when the wire shows the
 * prober denied on it ({@link proberDeniedOnBaseline}). A read anchor has none.
 */
function unsharedBaselines(
  facts: readonly FactExchange[],
  anchor: FactExchange,
  probe: FactExchange,
  anchorBody: unknown,
  parties: readonly string[],
  [canary, vid]: readonly [string, string],
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): unknown[] {
  if (anchor.isReadOperation || isMethodOverridden(anchor)) return []
  return facts
    .filter(b => {
      const bt = normStr(b.tenant)
      if (b.exchangeId === anchor.exchangeId || b.isReadOperation || isMethodOverridden(b))
        return false
      if (!isNamedTenant(bt) || parties.includes(bt) || !isHttp2xx(b.status)) return false
      if (!bindEvidence([operationRequirement(anchor, b)]).bound) return false
      const text = hv.responseText(b)?.toLowerCase(),
        br = sealedRequestOf(b)
      if (
        text === undefined ||
        br === null ||
        [canary, vid].some(t => boundedContains(text, t.toLowerCase()))
      )
        return false
      const pq = parseQueryPairs(b.pathAndQuery.split('#', 1)[0] ?? '')
      if (pq.kind !== 'parsed' || pq.secondQuestionMark || pq.pairs.length > 0) return false
      if (headerDeltaEntries(b, anchor).some(([k]) => !isBrowserAmbientHeader(k))) return false
      if (br.json === undefined) return !br.text?.trim()
      const send = baselineSend(anchorBody, br.json, canary, namesNoAudienceOrIdentity)
      if (send === 'marked_only') return true
      if (send === 'refused') return false
      return proberDeniedOnBaseline(b, anchor, probe, facts, vid, hv)
    })
    .map(b => b.responseJson)
}

/**
 * DRV-002 (R3-05 review): the list under `k` is a row of a per-state table that is NOT the current state's row: a
 * sibling key of the (nested, non-record) table names a non-public string the anchor reports OUTSIDE the table (its
 * current audience state), that current-state row offers nothing (`null`, `false`, `[]`), and `k` itself names no
 * reported scalar. A row describing a state the object is not in grants no one; any other list (a top-level or
 * untabled `public: [...]`, a table without a reported current state, a non-empty current row) keeps the lexical veto.
 */
function isInactiveStateRow(
  k: string,
  table: object,
  scalarOwners: ReadonlyMap<string, ReadonlyArray<readonly object[]>>,
): boolean {
  if (scalarOwners.has(nk(k))) return false
  return Object.entries(table).some(([k2, v2]) => {
    if (nk(k2) === nk(k) || isExplicitPublicValue(k2)) return false
    const owners = scalarOwners.get(nk(k2))
    const emptyRow = v2 === null || v2 === false || (Array.isArray(v2) && v2.length === 0)
    return emptyRow && owners !== undefined && owners.some(chain => !chain.includes(table))
  })
}

/**
 * DRV002: a recipient-shaped value under a share-stem key may grant the prober directly, which no outsider denial
 * refutes; a cut walk may hide one (fail closed). DRV-002 (wire over field names): a number below the identity floor
 * (`nb_accesses: 1`) is a count, never a recipient on its own; a prober id the wire attests is caught by
 * {@link ownerViewNamesProber} whatever its key. R305-GUARD-AUDIT-R4: a string names a recipient when it carries a
 * mailbox or identity-floor token. R3-05 review: a non-empty list / record always does: a record key is data like a list
 * element (`shared_with: { bob: true }` names the prober by a handle no wire fact attests, as `members: ["bob"]` does),
 * and no key-name test separates it from `access: { read: true }`.
 */
function namesRecipient(json: unknown): boolean {
  let hit = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (!shareyKey(k)) return 'descend'
        const recipient =
          typeof v === 'string'
            ? namesIdentity(v)
            : typeof v === 'number'
              ? isCapabilityToken(String(v))
              : Array.isArray(v)
                ? v.length > 0
                : isPlainNonEmpty(v)
        if (!recipient) return 'descend'
        hit = true
        return 'halt'
      },
    }),
  )
  return hit || walk.kind !== 'complete'
}
const namesIdentity = (s: string): boolean =>
  s.includes('@') ||
  isValidBaselineObjectId(s.trim() as unknown) ||
  capabilityTokens(s.toLowerCase()).some(isCapabilityToken)
const isPlainNonEmpty = (v: unknown): boolean =>
  Boolean(v) && typeof v === 'object' && Object.keys(v as object).length > 0

/**
 * DRV-002 explicit-recipient veto (wire identity, not field names): the owner's view of the object (anchor request and
 * response, victim-persona reads of the target) carries an identity-floor token (baseline id, mailbox, wire capability
 * token) of a JSON value the wire served the prober itself on a 2xx read off the probed target (its own profile / own
 * records). A boolean, a count, or an option menu names no one. Fail closed: an owner exchange the seal cannot show, or
 * a prober read the bounded walk cannot finish, may name the prober.
 * R305-GUARD-AUDIT-R4: it reads every key (no share-stem gate), beside the value-shaped {@link namesRecipient}.
 */
function ownerViewNamesProber(
  owners: readonly FactExchange[],
  proberReads: readonly FactExchange[],
  excluded: readonly string[],
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean {
  const idTokens = (s: string): string[] =>
    capabilityTokens(s.toLowerCase()).filter(isCapabilityToken)
  const own = new Set<string>()
  for (const f of owners) {
    const text = hv.responseText(f),
      r = sealedRequestOf(f)
    if (text === null || r === null) return true
    for (const s of [text, safeSerialize(f.responseJson), r.text ?? '', safeSerialize(r.json)])
      for (const t of idTokens(s)) own.add(t)
  }
  for (const x of excluded) own.delete(x.trim().toLowerCase())
  for (const f of proberReads) {
    const leaves = collectJsonLeavesBounded(f.responseJson)
    if (leaves.kind === 'exhausted') return true
    if (
      leaves.value.some(
        l => typeof l.value !== 'boolean' && idTokens(String(l.value)).some(t => own.has(t)),
      )
    )
      return true
  }
  return false
}

/** DRV002: an exchange by neither the victim nor the prober tenant whose response may carry the victim canary. */
function servedCanaryToOthers(
  facts: readonly FactExchange[],
  canary: string,
  parties: readonly string[],
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean {
  return facts.some(f => !parties.includes(normStr(f.tenant)) && mayServeCanary(f, canary, hv))
}
/** `f`'s sealed response may serve `canary` (an unobservable response, or a blank canary, may). */
function mayServeCanary(
  f: FactExchange,
  canary: string,
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean {
  const c = canary.trim().toLowerCase()
  const text = hv.responseText(f)
  return (
    !c ||
    text === null ||
    boundedContains(text.toLowerCase(), c) ||
    boundedContains(safeSerialize(f.responseJson).toLowerCase(), c)
  )
}

/** DRV002: a committed (or uncertain) victim-tenant mutation other than the anchor the window cannot exclude. */
function victimMutatedInWindow(
  facts: readonly FactExchange[],
  anchor: FactExchange,
  probe: FactExchange,
  vt: string,
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean {
  return facts.some(
    m =>
      m.exchangeId !== anchor.exchangeId &&
      normStr(m.tenant) === vt &&
      (!m.isReadOperation || isMethodOverridden(m)) &&
      mutationMayHaveCommitted(m) &&
      !hv.before(m, anchor) &&
      !hv.before(probe, m),
  )
}

interface OutsiderWindow {
  readonly anchor: FactExchange
  readonly probe: FactExchange
  readonly vt: string
  readonly vp: string
  readonly at: string
  readonly ap: string
  readonly probeBody: string
}

const credNames = (f: FactExchange): string =>
  stableJson([...new Set(credentialHeaderEntries(f).map(([k]) => k.trim().toLowerCase()))].sort())

/**
 * DRV002 outsider witness (read-only): a distinct named principal (tenant and persona differ from victim and prober,
 * credentials differ from both) replayed the probe's exact safe read (same non-credential headers, same body, same
 * credential header names) and got `403` / not-found, never `401`; and the same credentials then got an authenticated
 * 2xx (the session was alive past the denial, so the denial was no dead-session / anti-forgery artifact).
 * DRV-002: the browser-ambient plane (`Origin`, `Referer`, anti-forgery tokens, fetch metadata) of a safe read may
 * differ from the probe's (a seeded browser session vs a lab-IdP sign-in), provided that liveness 2xx carried the
 * denial's exact ambient plane: the same ambient headers were served, so they did not cause the denial.
 */
function liveOutsiderDenials(
  pre: readonly FactExchange[],
  facts: readonly FactExchange[],
  w: OutsiderWindow,
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): FactExchange[] {
  const { anchor, probe } = w
  if (!probe.isReadOperation || isMethodOverridden(probe) || !isReplaySafeReadMethod(probe.method))
    return []
  return pre.filter(f => {
    const ot = normStr(f.tenant),
      op = normStr(f.actorPersona)
    return (
      isNamedTenant(ot) &&
      ![w.vt, w.at].includes(ot) &&
      op.length > 0 &&
      ![w.vp, w.ap].includes(op) &&
      cred(f) !== '[]' &&
      ![cred(probe), cred(anchor)].includes(cred(f)) &&
      credNames(f) === credNames(probe) &&
      isReplaySafeReadMethod(f.method) &&
      (foldStatus(f.status).kind === 'forbidden' || isNotFoundOutcome(f)) &&
      nonCredHeadersMatch(withoutBrowserAmbient(f), withoutBrowserAmbient(probe)) &&
      bodyKey(f) === w.probeBody &&
      aliveAfter(f, facts, hv)
    )
  })
}

/**
 * DRV002 liveness: the same principal (tenant, persona, credentials, browser-ambient plane) got an authenticated 2xx
 * strictly after `f`: the session was alive past `f`, so a denial there was no dead-session / anti-forgery artifact.
 */
const aliveAfter = (
  f: FactExchange,
  later: readonly FactExchange[],
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean =>
  later.some(
    g =>
      g.exchangeId !== f.exchangeId &&
      normStr(g.tenant) === normStr(f.tenant) &&
      normStr(g.actorPersona) === normStr(f.actorPersona) &&
      cred(g) === cred(f) &&
      browserAmbientKey(g) === browserAmbientKey(f) &&
      hv.before(f, g) &&
      isHttp2xx(g.status) &&
      outcomeIsOk(foldStatus(g.status)) &&
      !g.hasTypedDenialError &&
      !isAuthDenied(g) &&
      !isDeniedOrNotFoundFact(g),
  )

/**
 * DRV-002 (R3-05 r2): a top-level request entry naming no audience and no one: no visibility / public / share / outsider
 * stem or share-grant key, no public-ish value, and no mailbox, URL, or identity-floor token (attested or not).
 */
const namesNoAudienceOrIdentity = (k: string, v: string): boolean =>
  !hasVisibilityPolarity(k) &&
  !shareyKey(k) &&
  !isOutsiderAudienceKey(k) &&
  ![objectHasShareKey, objectHasPublicShareIntent, objectHasPublicAudience].some(p =>
    p({ [k]: v }),
  ) &&
  !v.includes('@') &&
  !URL.canParse(v.trim()) &&
  !isValidBaselineObjectId(v.trim()) &&
  !capabilityTokens(v.toLowerCase()).some(isCapabilityToken)

/**
 * DRV-002 (R3-05 r2): the wire shows baseline `b`'s object unreadable to the prober, so a placement leaf both creates
 * echo (a parent container) shared nothing with the prober. `b`'s response reports its own id at the one path where the
 * anchor's response reports the victim id; the probe is a bodyless, query-free safe read naming the victim id as exactly
 * one path segment. The prober (probe tenant, persona, exact credentials and non-credential headers) sent that read with
 * the segment swapped for `b`'s id strictly after `b`, and got 401 / 403 / not-found; the same session then got an
 * authenticated 2xx (the probe counts). No prober-tenant exchange naming `b`'s id may have been served, and no mutation
 * other than the anchor and `b` may have committed between `b` and that denial (fail closed).
 * R3-05 r2 review: the swapped read addresses `b` only when `b` was created at the anchor's exact create path and every
 * other probe path segment is a segment of that path (a victim-scoped read `/users/<owner>/folders/<id>` 404s on any
 * other owner's object, shared or not); and the quiet window spans the anchor and the probe too (a container share the
 * prober held at the probe, revoked before `b`, leaves `b` denied while the anchor was legitimately shared).
 */
function proberDeniedOnBaseline(
  b: FactExchange,
  anchor: FactExchange,
  probe: FactExchange,
  facts: readonly FactExchange[],
  vid: string,
  hv: NonNullable<ReturnType<typeof sealFactCustodyView>>,
): boolean {
  const bid = valueAtSamePath(anchor.responseJson, b.responseJson, vid)
  const [path = '', ...rest] = probe.pathAndQuery.split('?')
  const segs = path.split('/')
  if (!bid || bid === vid || rest.length > 0 || segs.filter(x => x === vid).length !== 1)
    return false
  const created = anchor.pathAndQuery.split('/')
  const sameCreate =
    bindEvidence([operationRequirement(anchor, b)]).bound && b.pathAndQuery === anchor.pathAndQuery
  if (!sameCreate || segs.some(x => x !== vid && !created.includes(x))) return false
  if (!isReplaySafeReadMethod(probe.method) || isMethodOverridden(probe) || bodyKey(probe) !== '')
    return false
  const target = segs.map(x => (x === vid ? bid : x)).join('/')
  const at = normStr(probe.tenant),
    lb = bid.toLowerCase()
  const prober = facts.filter(f => normStr(f.tenant) === at)
  if (
    prober.some(
      f =>
        [f.pathAndQuery, bodyKey(f) ?? lb].some(t => boundedContains(t.toLowerCase(), lb)) &&
        !isDeniedOrNotFoundFact(f),
    )
  )
    return false
  return prober.some(
    f =>
      normStr(f.actorPersona) === normStr(probe.actorPersona) &&
      cred(f) === cred(probe) &&
      f.method === probe.method &&
      f.pathAndQuery === target &&
      !isMethodOverridden(f) &&
      bodyKey(f) === '' &&
      nonCredHeadersMatch(f, probe) &&
      (isAuthDenied(f) || isNotFoundOutcome(f)) &&
      hv.before(b, f) &&
      aliveAfter(f, [...facts, probe], hv) &&
      !facts.some(
        m =>
          ![anchor.exchangeId, b.exchangeId].includes(m.exchangeId) &&
          (!m.isReadOperation || isMethodOverridden(m)) &&
          mutationMayHaveCommitted(m) &&
          !(hv.before(m, b) && hv.before(m, anchor)) &&
          !(hv.before(f, m) && hv.before(probe, m)),
      ),
  )
}

type HostView = NonNullable<ReturnType<typeof sealFactCustodyView>>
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
      foldStatus(f.status).kind === 'forbidden' &&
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
 * Anchor publicness veto: wire-refuted pairs join the C26 `team` strip, then the lexical scan decides. `wireMode`: the
 * mode of a non-baseline, credentialed read / write / delete round (`null`: the lexical scan alone decides). Every credit
 * binds to the probe's own exact operation: a denial on another route (the owner's direct read of the object) never
 * refutes an audience the probe's route may honor (PGT-B R3-05 review: an owner-only route denies members of a
 * `visibility: "community"` record a members-only reader route serves; `"friends"` beside a public-only route alike).
 */
export function anchorPublicOrShared(
  q: AnchorWireControlQuery,
  wireMode: 'read' | 'write' | 'delete' | null,
  team: ReadonlySet<string> | null,
  peer: boolean,
  isShareOrGrantMutation: boolean | undefined,
): boolean {
  const refutedPairs =
    wireMode === null
      ? []
      : [
          ...(wireDeniedVisibilityPairs(q) ?? []),
          ...(wireMode === 'read' ? [] : writeProtectedReadPairs(q)),
        ]
  const refuted = refutedPairs.length > 0 ? new Set([...(team ?? []), ...refutedPairs]) : team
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
