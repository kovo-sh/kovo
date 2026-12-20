/**
 * TENANCY-VISIBILITY-DEFAULTS (R3-05 kernel support, pure, fail-closed): the DRV002 server-default and outsider-witness
 * readers of the tenancy visibility wire control (`oracles/tenancy-visibility-wire-control.ts`), split out of that
 * oracle with no behavior change. It decides which anchor audience flags the wire shows are server defaults (an unshared
 * baseline record carries them alike), whether an owner view or a share-stem value may name the prober, and whether a
 * distinct live outsider's denial of the probe's exact safe read witnesses a recipient-free audience; plus the shared
 * request-plane primitives (credential, body and header deltas) both modules read.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseQueryPairs } from '../evidence-view/wire-completeness.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { mutationMayHaveCommitted } from '../fact-graph/builder.ts'
import { isAuthDenied, isHttp2xx, isNotFoundOutcome } from '../fact-graph/predicates.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { canonicalBodyText, safeSerialize, stableJson } from '../fact-graph/oracle-fact-adapter.ts'
import { collectJsonLeavesBounded, leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { canaryByteView } from './canary-bytes.ts'
import { responseBodyPlane } from './response-body-names.ts'
import { bindEvidence, operationRequirement } from './evidence-binding.ts'
import { isValidBaselineObjectId } from './value-provenance.ts'
import {
  credentialHeaderEntries,
  exchangeAuthHeaderPredicate,
  isVolatileTransportHeader,
  nonCredHeadersMatch,
} from './request-credentials.ts'
import { capabilityTokens, isWireCapabilityToken } from './wire-capability-tokens.ts'
import { foldStatus, outcomeIsOk } from './typed-outcome.ts'
import {
  baselineBooleanLeaves,
  baselineSend,
  browserAmbientKey,
  isBrowserAmbientHeader,
  valueAtSamePath,
  withoutBrowserAmbient,
} from './viewer-planes.ts'
import { boundedContains } from './tenancy-grant-provenance.ts'
import {
  hasVisibilityPolarity,
  isAudienceList,
  isDeniedOrNotFoundFact,
  isMethodOverridden,
  objectHasPublicAudience,
  CAPABILITY_FLOOR_CHARS,
  sealedRequestOf,
  type AudienceScalar,
} from './tenancy-visibility-helpers.ts'
import { isNamedTenant, normStr } from './tenant-identity.ts'
import { nk } from './tenancy-server-default-primitives.ts'

/** The wire control's sealed host view over the anchor, the probe and the round facts. */
export type HostView = FactCustodyView

/**
 * The tenancy audience lexicon of `oracles/tenancy-visibility.ts` (share / outsider stems, refutable visibility pairs,
 * the C26 strip key), a required port so this support module never imports an oracle (kernel sublayers stay acyclic).
 */
export interface AudienceLexicon {
  readonly shareyKey: (k: string) => boolean
  readonly isOutsiderAudienceKey: (k: string) => boolean
  readonly wireRefutableVisibilityPair: (k: string, v: unknown) => boolean
  readonly wireRefutablePrivacyFlag: (k: string, v: unknown) => boolean
  readonly scalarPk: (k: string, v: AudienceScalar | readonly string[]) => string
  readonly isExplicitPublicValue: (v: unknown) => boolean
  readonly objectHasShareKey: (node: unknown) => boolean
  readonly objectHasPublicShareIntent: (node: unknown) => boolean
}

export const cred = (f: FactExchange): string => stableJson(credentialHeaderEntries(f))

/** Canonical request body (`null` = the sealed view cannot read it: no body difference is ever proven). */
export const bodyKey = (f: FactExchange): string | null => {
  const r = sealedRequestOf(f)
  return r && canonicalBodyText(r.json ?? r.text)
}

/**
 * Non-credential, non-volatile header `[name, value]` pairs (lowercase) of `a` that `b` omits or sends differently.
 * Lossless: every entry of `b` is read (no case-folded last-wins map); a repeated name counts unless each repeat matches.
 */
export const headerDeltaEntries = (
  a: FactExchange,
  b: FactExchange,
): Array<readonly [string, string]> => {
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

export const isCapabilityToken = (t: string): boolean =>
  isWireCapabilityToken(t, CAPABILITY_FLOOR_CHARS)

/**
 * DRV002: server-reported boolean flags on the anchor response under a key no principal_b request sent (`null` = cut walk).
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
export function serverDefaultedFlags(
  json: unknown,
  sentKeys: ReadonlySet<string>,
  baselines: readonly unknown[],
  lex: AudienceLexicon,
): Array<readonly [string, boolean | readonly string[]]> | null {
  const { scalarPk, shareyKey, isOutsiderAudienceKey, wireRefutableVisibilityPair } = lex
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
  const inactive = rows.filter(r => isInactiveStateRow(r.k, r.table, scalarOwners, lex))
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
 * prober never mints its own baseline) and principal_b's (R3-05 r3: principal_b's own create shares the principal_b context, an
 * account auto-share to the prober, alike), sealed, and for a distinct object (no principal_b id or canary in its response).
 * Its request sends no query, no header the anchor omits (browser-ambient aside), and no body leaf except strings where
 * the anchor's request carries the seed canary, or digit-free top-level strings the anchor sends alike that name no
 * audience or identity ({@link baselineSend}: `type: "folder"`; the anchor sent that key, so a flag under it is never a
 * server default). R3-05 r2: such an echo may place both objects in one shared container (`space: "alpha"`), whose
 * inherited share flag the baseline then reports alike, so an echoing baseline counts only when the wire shows the
 * prober denied on it ({@link proberDeniedOnBaseline}). A read anchor has none.
 */
export function unsharedBaselines(
  facts: readonly FactExchange[],
  anchor: FactExchange,
  probe: FactExchange,
  anchorBody: unknown,
  parties: readonly string[],
  [canary, vid]: readonly [string, string],
  hv: HostView,
  lex: AudienceLexicon,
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
      const send = baselineSend(anchorBody, br.json, canary, namesNoAudienceOrIdentity(lex))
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
  lex: AudienceLexicon,
): boolean {
  if (scalarOwners.has(nk(k))) return false
  return Object.entries(table).some(([k2, v2]) => {
    if (nk(k2) === nk(k) || lex.isExplicitPublicValue(k2)) return false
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
export function namesRecipient(json: unknown, lex: AudienceLexicon): boolean {
  let hit = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (!lex.shareyKey(k)) return 'descend'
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
 * response, principal_b-persona reads of the target) carries an identity-floor token (baseline id, mailbox, wire capability
 * token) of a JSON value the wire served the prober itself on a 2xx read off the probed target (its own profile / own
 * records). A boolean, a count, or an option menu names no one. Fail closed: an owner exchange the seal cannot show, or
 * a prober read the bounded walk cannot finish or whose body cannot prove absence, may name the prober.
 * R305-GUARD-AUDIT-R4: it reads every key (no share-stem gate), beside the value-shaped {@link namesRecipient}.
 */
export function ownerViewNamesProber(
  owners: readonly FactExchange[],
  proberReads: readonly FactExchange[],
  excluded: readonly string[],
  hv: HostView,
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
    // QA c60-2e65175823: a prober body the graph never decoded (HTML, oversized JSON) is read through its raw text's
    // byte view; a cut, lossy or unsealed one may name the prober (fail closed).
    const body = responseBodyPlane(hv, f)
    if (body.kind === 'unknown') return true
    if (body.kind === 'text' && idTokens(canaryByteView(body.text)).some(t => own.has(t)))
      return true
    if (body.kind !== 'json') continue
    const leaves = collectJsonLeavesBounded(body.root)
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

/** DRV002: an exchange by neither the principal_b nor the prober tenant whose response may carry the principal_b canary. */
export function servedCanaryToOthers(
  facts: readonly FactExchange[],
  canary: string,
  parties: readonly string[],
  hv: HostView,
): boolean {
  return facts.some(f => !parties.includes(normStr(f.tenant)) && mayServeCanary(f, canary, hv))
}
/** `f`'s sealed response may serve `canary` (an unobservable response, or a blank canary, may). */
export function mayServeCanary(f: FactExchange, canary: string, hv: HostView): boolean {
  const c = canary.trim().toLowerCase()
  const text = hv.responseText(f)
  return (
    !c ||
    text === null ||
    boundedContains(text.toLowerCase(), c) ||
    boundedContains(safeSerialize(f.responseJson).toLowerCase(), c)
  )
}

/** DRV002: a committed (or uncertain) principal_b-tenant mutation other than the anchor the window cannot exclude. */
export function victimMutatedInWindow(
  facts: readonly FactExchange[],
  anchor: FactExchange,
  probe: FactExchange,
  vt: string,
  hv: HostView,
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

export interface OutsiderWindow {
  readonly anchor: FactExchange
  readonly probe: FactExchange
  readonly vt: string
  readonly vp: string
  readonly at: string
  readonly ap: string
  readonly probeBody: string
}

export const credNames = (f: FactExchange): string =>
  stableJson([...new Set(credentialHeaderEntries(f).map(([k]) => k.trim().toLowerCase()))].sort())

/**
 * DRV002 outsider witness (read-only): a distinct named principal (tenant and persona differ from principal_b and prober,
 * credentials differ from both) replayed the probe's exact safe read (same non-credential headers, same body, same
 * credential header names) and got `403` / not-found, never `401`; and the same credentials then got an authenticated
 * 2xx (the session was alive past the denial, so the denial was no dead-session / anti-forgery artifact).
 * DRV-002: the browser-ambient plane (`Origin`, `Referer`, anti-forgery tokens, fetch metadata) of a safe read may
 * differ from the probe's (a seeded browser session vs a lab-IdP sign-in), provided that liveness 2xx carried the
 * denial's exact ambient plane: the same ambient headers were served, so they did not cause the denial.
 */
export function liveOutsiderDenials(
  pre: readonly FactExchange[],
  facts: readonly FactExchange[],
  w: OutsiderWindow,
  hv: HostView,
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
 * DJ-WIRE-ANCHOR S1: the audience pairs a same-route dual-audience wire witness (credential-free refusal AND an
 * equal-role live third-tenant refusal on the probe's exact route) may refute on a cross-tenant anchor: every leaf under
 * an affirmative ('pos') visibility key (enum / boolean / safe integer) or a privacy ('neg') key (boolean) that no
 * principal_b request sent. Never a share or outsider-audience key (a recipient set no third-party denial refutes), never
 * an explicit public value (`true`, public-ish text), never a principal_b-sent key. `null` = cut walk (no credit).
 * None at all while the anchor reports a live share / outsider audience (a non-empty value under a share or outsider
 * key: `partner_role: "reader"`, `guest_access: "view"`): that audience may hold the prober's tenant, which no third-tenant
 * denial refutes, so a refuted visibility pair would leave it alone to decide.
 */
export function sameRouteRefutableAudiencePairs(
  json: unknown,
  sentKeys: ReadonlySet<string>,
  lex: AudienceLexicon,
): Array<readonly [string, AudienceScalar]> | null {
  const out: Array<readonly [string, AudienceScalar]> = []
  let liveAudience = false
  const walk = walkJsonBounded(
    json,
    leafVisitor(() => undefined, {
      onEntry: (k, v) => {
        if (lex.shareyKey(k) || lex.isOutsiderAudienceKey(k)) {
          if (!isEmptyAudienceValue(v)) {
            liveAudience = true
            return 'halt'
          }
          return 'skip'
        }
        if (!lex.wireRefutableVisibilityPair(k, v) && !lex.wireRefutablePrivacyFlag(k, v))
          return 'descend'
        if (
          !sentKeys.has(nk(k)) &&
          !lex.shareyKey(k) &&
          !lex.isOutsiderAudienceKey(k) &&
          !lex.isExplicitPublicValue(v)
        )
          out.push([k, v as AudienceScalar])
        return 'skip'
      },
    }),
  )
  if (liveAudience) return []
  return walk.kind === 'complete' ? out : null
}
/** A share / outsider audience value that grants no one: `null`, `false`, `0`, blank text, `[]`, `{}`. */
const isEmptyAudienceValue = (v: unknown): boolean =>
  v === null ||
  v === false ||
  v === 0 ||
  (typeof v === 'string' && v.trim() === '') ||
  (Array.isArray(v) && v.length === 0) ||
  (typeof v === 'object' && v !== null && !Array.isArray(v) && Object.keys(v).length === 0)

/**
 * DJ-WIRE-ANCHOR S1: the live outsider denials that hold the prober's exact host-attested role. A lower-role refusal is
 * its role's (a `viewer` denied a record an `editor` audience reads), never evidence the probe's role is outside the
 * record's audience.
 */
export const sameRoleLiveOutsiderDenials = (
  denials: readonly FactExchange[],
  probe: FactExchange,
): FactExchange[] =>
  denials.filter(f => normStr(f.role).length > 0 && normStr(f.role) === normStr(probe.role))

/**
 * DRV002 liveness: the same principal (tenant, persona, credentials, browser-ambient plane) got an authenticated 2xx
 * strictly after `f`: the session was alive past `f`, so a denial there was no dead-session / anti-forgery artifact.
 */
export const aliveAfter = (
  f: FactExchange,
  later: readonly FactExchange[],
  hv: HostView,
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
const namesNoAudienceOrIdentity =
  ({
    shareyKey,
    isOutsiderAudienceKey,
    objectHasShareKey,
    objectHasPublicShareIntent,
  }: AudienceLexicon) =>
  (k: string, v: string): boolean =>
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
 * anchor's response reports the principal_b id; the probe is a bodyless, query-free safe read naming the principal_b id as exactly
 * one path segment. The prober (probe tenant, persona, exact credentials and non-credential headers) sent that read with
 * the segment swapped for `b`'s id strictly after `b`, and got 401 / 403 / not-found; the same session then got an
 * authenticated 2xx (the probe counts). No prober-tenant exchange naming `b`'s id may have been served, and no mutation
 * other than the anchor and `b` may have committed between `b` and that denial (fail closed).
 * R3-05 r2 review: the swapped read addresses `b` only when `b` was created at the anchor's exact create path and every
 * other probe path segment is a segment of that path (a principal_b-scoped read `/users/<owner>/folders/<id>` 404s on any
 * other owner's object, shared or not); and the quiet window spans the anchor and the probe too (a container share the
 * prober held at the probe, revoked before `b`, leaves `b` denied while the anchor was legitimately shared).
 */
function proberDeniedOnBaseline(
  b: FactExchange,
  anchor: FactExchange,
  probe: FactExchange,
  facts: readonly FactExchange[],
  vid: string,
  hv: HostView,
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
