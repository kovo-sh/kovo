/**
 * PGI Wave 1 (M3 composition, R3-05 confirmation kernel): the unified run-grant isolation verdict of one proof probe.
 *
 * A probe proves a broken access boundary only when nothing else on the run could have granted the prober access. Two
 * pure leaves answer two disjoint halves of that question, and a probe is isolated only when BOTH clear:
 *  - the causal authority edge (`./authority-edge.ts`, bedrock B3 + B4): every non-prober exchange of the run (owner,
 *    third tenant or unauthenticated jar, any HTTP method) vetoes by default unless a wire-verifiable discharge clears
 *    it. It covers grants bound to the prober's identity (an owner write naming the prober, a pre-run tenant link).
 *  - the bearer handle-flow cone (`./handle-flow.ts`, bedrock B1 + B2): no value any hop of the prober's principal
 *    state presented may have been handed over by another principal's response. It covers bearer grants (an invite
 *    token, a capability URL, a relayed credential), including a body-only `200 GET` invite acceptance that the
 *    authority edge's pre-anchor debt filter may clear.
 *
 * One input, one exchange set, one run axis: the proof round plus every `priorRunGrants` exchange, unfiltered by
 * worker, origin or round. Both leaves read the exchanges through the shared lossless value planes
 * (`./wire-value-planes.ts`), and both order them by the one host custody seal (`legacy_host_window`) over the same
 * exchanges. If either seal refuses (duplicate, empty or unsequenced id), the verdict is `run_grant_unsealed`.
 *
 * W1.7 epoch split: the authority edge's view seals `legacy_host_window` custody where the proof round and every
 * host-stamped prior-run exchange share the `fact-transcript` epoch, and (off the host's `single_timeline` axis) each
 * unstamped prior-run exchange seals in its own `prior-run:<exchangeId>` epoch: its raw `seq` sits on a foreign timeline,
 * so it is `unordered` against every other arm, while the round's own unstamped arms keep their transcript order.
 *
 * The composer adds no discharge of its own. It projects each sealed exchange onto the authority edge's typed planes:
 *  - principal: the probe's attested persona is the prober. Every other exchange is a candidate grantor. It is `null`
 *    when anonymous, `outsider` when it carries a tenant other than principal_b's, and otherwise `owner`. An
 *    unattributed or tenant-less authenticated exchange is the owner, the reading that adds the most link vetoes.
 *  - refusal: a complete clean `denied_or_not_found` refusal that set no cookie (as the handle-flow cone reads it).
 *  - `sent.held`: every decoded request value (path segments, query, header, cookie, JSON / form / HTML body leaves,
 *    decoded operation args); `sent.readings`: the request's decoded field names (a role map keyed by user id names
 *    that id). A blind request side is `blind`.
 *  - `issued`: the decoded response body values, `Set-Cookie` values and `Location` value (the grant-window issued
 *    plane; W1.11: never a WAI-ARIA enumerated token of an HTML `aria-*` attribute, nor a `<meta>` label or a same-tag
 *    exact copy of one); `null` when the response side is blind.
 *  - vault custody: an exchange's credential is `pre_run_vault` only when the host bound it to its persona and every
 *    atom is that persona's own attested vault atom, held by no other persona. Its fingerprint is the exact
 *    `(carrier, name, hmac)` set, so a `pre_write_ablation` replay must ride the probe's exact credential.
 *  - principal_b canary: a whole response body carrying, as an exact value, a host-minted canary the anchor carries.
 *
 * Scope (`IsolationScope`) passes through to the authority edge: B4 H2 runs for `cross_tenant` only, `same_tenant`
 * exempts its shared tenant handle, and `handle_squat` skips the prober-identity-in-anchor rule. An anonymous probe
 * (`probe.isAnonymous`) is always the `unauthenticated` scope (W1.5 b1.4): every other credential-less exchange is the
 * prober's own, identity rules and H2 are vacuous, and the candidate loop and the bearer cone stay active. The bearer
 * cone is otherwise scope-independent: it exempts no value by scope.
 *
 * W1.5 (b1.1) wire projections the composer adds: `readSafety` (an in-window candidate's `inert_safe_read` judgment,
 * W1.7: or its credential-less `refused_sessionless_read` / `sessionless_cookieless` judgment, W1.8: or its credentialed
 * `refused_outsider_read` judgment), each candidate's `outcome`, request path slots and (W1.8) `timeline` (an unstamped
 * prior-run exchange off the `single_timeline` axis), the anchor's actor, and each prober hop's `selfGrant`. The host
 * adapter's per-exchange {@link GrantShape} (the Residual Heuristic (Debt) `isEffectiveGrant` verdict, the
 * `bareObjectActionGet` acknowledgement read, the W1.8 `inertGrantObjectRead` read and the W1.9 `thirdPartyReach` read)
 * folds into one W1.9 read clearance (`grantVerdictOf`) that a candidate's `readSafety` and its pre-anchor / unstamped
 * residual filter read identically; a prober hop's `selfGrant` still reads the raw bare-action-or-effective shape.
 *
 * A veto cites the intervening exchange through the typed citation adapter
 * (`./adapters/tenancy-run-grant-adapter.ts`): every reason ends with `: run-wide grant <id>`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isCleanWireRefusal, type ResponseEnvelope } from '../support/clean-wire-refusal.ts'
import { isMethodOverridden } from '../support/tenancy-visibility-helpers.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import {
  handleFlowRunGrantVeto,
  runGrantVeto,
  type RunGrantVeto,
} from './adapters/tenancy-run-grant-adapter.ts'
import {
  evaluateAuthorityEdge,
  type AblationReplay,
  type AuthorityActor,
  type AuthorityCandidate,
  type AuthorityDischargeRecord,
  type AuthorityProberHop,
  type AuthorityRefusal,
  type IsolationScope,
  type ProbeCustody,
  type ReadSafety,
  type RequestPathSlots,
} from './authority-edge.ts'
import type { GrantHopSent } from './grant-window.ts'
import {
  traceCausalHandleFlow,
  type PreRunVaultCustody,
  type UnstampedAxis,
} from './handle-flow.ts'
import type { WithRunGrantCustody } from './run-grant-custody-input.ts'
import {
  exchangeValuePlanes,
  type ExchangeValuePlanes,
  type WirePlaneValue,
  type WireSidePlanes,
} from './wire-value-planes.ts'

/**
 * The host adapter's per-exchange grant reads (never computed here):
 *  - `isEffectiveGrant`: Residual Heuristic (Debt), the legacy word-based verdict; deletion trigger in `authority-edge.ts`;
 *  - `bareObjectActionGet`: the `support/bare-object-action-get.ts` acknowledgement read against the probe route;
 *  - `inertGrantObjectRead` (W1.8 b): the `support/tenancy-third-party-reach.ts` `inertGrantObjectRead` read (a plain
 *    REST read of one grant object record by short decimal id that hands over no value: `GET /api/roles/1`);
 *  - `thirdPartyReach` (W1.9): `unreaching_third_party` exactly when the `support/tenancy-third-party-reach.ts`
 *    `thirdPartyReachOf` read is `unreaching_safe_read` (a named third tenant's plain REST read the whole run shows
 *    cannot have reached the prober); anything else `may_reach`. Read only for a prior-run exchange.
 * The last two only lift the effective-grant bar ({@link grantVerdictOf}); every other wire fact of a judgment still holds.
 */
export interface GrantShape {
  readonly isEffectiveGrant: 'effective_grant' | 'non_grant'
  readonly bareObjectActionGet: 'bare_action_get' | 'not_bare_action_get'
  readonly inertGrantObjectRead: 'inert_grant_object_read' | 'not_inert_grant_object_read'
  readonly thirdPartyReach: 'unreaching_third_party' | 'may_reach'
}

export type RunGrantIsolationInput = WithRunGrantCustody<{
  readonly scope: IsolationScope
  readonly probe: FactExchange
  /** The principal_b anchor (owner create / first canary sighting) that opens the window. */
  readonly anchor: FactExchange
  /** Tenant whose object the probe claims to reach (its controls are never third-tenant). */
  readonly victimTenant: string
  /** Every other exchange of the proof round and of the run (`priorRunGrants`), unfiltered; probe and anchor excluded. */
  readonly exchanges: readonly FactExchange[]
  /** Host-minted run canaries (the mint ledger). */
  readonly hostMinted: ReadonlySet<string>
  /** Leaf target object id(s) the probe directly addresses (its bound slot). */
  readonly probedObjectIds: ReadonlySet<string>
  /** The host adapter's {@link GrantShape} of a non-probe exchange. */
  readonly grantShapeOf: (f: FactExchange) => GrantShape
  /**
   * The bearer cone's unstamped order axis (`handle-flow.ts` R1): the host adapter sets `single_timeline` only when
   * `priorRunGrants` is empty or every exchange carries its host fact-log sequence as `seq`; otherwise `none`.
   */
  readonly unstampedAxis: UnstampedAxis
  /**
   * W1.7: the ids of `exchanges` recorded outside the proof round (`priorRunGrants`). Off the `single_timeline` axis each
   * unstamped one seals in its own epoch (its raw `seq` is never compared with the round's).
   */
  readonly priorRunExchangeIds: ReadonlySet<string>
}>

export type RunGrantIsolationVerdict =
  | {
      readonly kind: 'isolated'
      readonly scope: IsolationScope['kind']
      /** The bearer cone's exchange ids (the probe first). */
      readonly cone: readonly string[]
      /** Every candidate the authority edge discharged, with its wire discharge. */
      readonly discharged: readonly AuthorityDischargeRecord[]
    }
  | RunGrantVeto

const CUSTODY_EPOCH = Object.freeze({ id: 'fact-transcript' })
const BLIND: GrantHopSent = Object.freeze({ kind: 'blind' })
const UNATTESTED_CUSTODY: ProbeCustody = Object.freeze({ kind: 'unattested' })
const NO_SLOTS: RequestPathSlots = Object.freeze({ path: [], query: new Map() })
const UNAUTHENTICATED: IsolationScope = Object.freeze({ kind: 'unauthenticated' })
const INERT: ReadSafety = Object.freeze({ kind: 'inert_safe_read' })
const REFUSED_SESSIONLESS_READ: ReadSafety = Object.freeze({ kind: 'refused_sessionless_read' })
const REFUSED_OUTSIDER_READ: ReadSafety = Object.freeze({ kind: 'refused_outsider_read' })
const SESSIONLESS_COOKIELESS: ReadSafety = Object.freeze({ kind: 'sessionless_cookieless' })
const NO_PRIOR_RUN: ReadonlySet<string> = new Set()
const MAY_CHANGE: ReadSafety = Object.freeze({ kind: 'may_change_state' })

function unreachable(x: never): never {
  throw new Error(`run-grant-isolation: unhandled variant ${JSON.stringify(x)}`)
}

/**
 * The prior-run exchanges whose raw `seq` is off the round timeline (W1.6 / W1.7): none on the host's `single_timeline`
 * axis (every `seq` is the host fact-log sequence); otherwise every prior-run exchange (an unstamped one seals in its
 * own epoch), so a foreign `seq` never discharges a candidate as `sent_after_probe` nor opens a window.
 */
function offTimelinePriorRun(axis: UnstampedAxis, ids: ReadonlySet<string>): ReadonlySet<string> {
  switch (axis) {
    case 'single_timeline':
      return NO_PRIOR_RUN
    case 'none':
      return ids
    default:
      return unreachable(axis)
  }
}

/** The sealed `ObligationView` over the run (`null`: the seal refused, fail closed). */
function sealRunView(
  exchanges: readonly FactExchange[],
  priorRunExchangeIds: ReadonlySet<string>,
): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'run_fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
      priorRunExchangeIds,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}

function envelopeOf(view: FactCustodyView, f: FactExchange): ResponseEnvelope {
  const body = view.responsePayload(f)
  switch (body.kind) {
    case 'wire':
      return 'complete'
    case 'none':
      return 'absent'
    case 'lossy':
      return 'pre_parsed_lossy'
    case 'unobserved':
      return 'unobserved'
    default:
      return unreachable(body)
  }
}

const mintsCookie = (f: FactExchange): boolean =>
  f.wireAuthCustody?.setCookieTransitions.some(t => t.kind === 'minted') ?? false

const responseHeader = (f: FactExchange, name: string): string => f.responseHeaders[name] ?? ''

/** A complete clean denial that set no cookie committed nothing; anything else may have taken effect. */
function refusalOf(view: FactCustodyView, f: FactExchange): AuthorityRefusal {
  return isCleanWireRefusal(f, 'denied_or_not_found', envelopeOf(view, f)) &&
    responseHeader(f, 'set-cookie') === '' &&
    !mintsCookie(f)
    ? 'clean_refusal'
    : 'may_have_taken_effect'
}

/** The sealed request carried no body at all (an empty wire body included). */
function emptyRequestBody(view: FactCustodyView, f: FactExchange): boolean {
  const body = view.requestPayload(f)
  return body.kind === 'none' || (body.kind === 'wire' && body.text.length === 0)
}

/** Every response header value named `name` (case-insensitive; a folded repeat stays one entry). */
const responseHeaderValues = (f: FactExchange, name: string): string[] =>
  Object.entries(f.responseHeaders).flatMap(([k, v]) => (k.toLowerCase() === name ? [v] : []))

/** No credential rode the request: anonymous, no auth header and no sealed wire credential atom. */
const sessionless = (f: FactExchange): boolean =>
  f.isAnonymous && !f.hasAuthHeaders && (f.wireAuthCustody?.wireCredentialAtoms.length ?? 0) === 0

/**
 * W1.9 unified read clearance, the one grant verdict of a non-prober candidate that both {@link readSafetyOf} and the
 * pre-anchor / unstamped residual filter read: `effective_grant` iff a bare object action `GET`, or an effective grant
 * that is neither an attested `inertGrantObjectRead` nor (prior-run only) an `unreaching_third_party` read. The prober's
 * own `selfGrant` never reads it (a prober hop that may have self-granted stays {@link grantLike}).
 */
function grantVerdictOf(shape: GrantShape, priorRun: boolean): 'effective_grant' | 'non_grant' {
  if (shape.bareObjectActionGet === 'bare_action_get') return 'effective_grant'
  const cleared =
    shape.inertGrantObjectRead === 'inert_grant_object_read' ||
    (priorRun && shape.thirdPartyReach === 'unreaching_third_party')
  return shape.isEffectiveGrant === 'effective_grant' && !cleared ? 'effective_grant' : 'non_grant'
}

/**
 * b1.1: an in-window candidate is `inert_safe_read` only when every wire fact rules a state change out (W1.9: and its
 * unified {@link grantVerdictOf} read clearance is `non_grant`). Otherwise a cookie-less, non-grant exchange
 * for which every request fact of a safe read holds and that is a clean complete `client_rejection` is a
 * `refused_sessionless_read` (W1.7) when sessionless, else a `refused_outsider_read` (W1.8 b; the authority edge
 * discharges it only for a third tenant). Any other sessionless, cookie-less, non-grant exchange is
 * `sessionless_cookieless` (the authority edge discharges it only when it replays the probe's own request values).
 * Anything else `may_change_state`.
 */
function readSafetyOf(
  view: FactCustodyView,
  f: FactExchange,
  grant: 'effective_grant' | 'non_grant',
): ReadSafety {
  const method = f.method.toUpperCase()
  const safeRead =
    (method === 'GET' || method === 'HEAD') &&
    f.isReadOperation &&
    !isMethodOverridden(f) &&
    responseHeader(f, 'set-cookie') === '' &&
    !mintsCookie(f) &&
    responseHeader(f, 'refresh') === '' &&
    emptyRequestBody(view, f) &&
    grant === 'non_grant'
  const envelope = envelopeOf(view, f)
  if (
    safeRead &&
    outcomeIsOk(foldStatus(f.status)) &&
    envelope === 'complete' &&
    responseHeader(f, 'location') === ''
  )
    return INERT
  if (
    responseHeaderValues(f, 'set-cookie').length > 0 ||
    mintsCookie(f) ||
    grant === 'effective_grant'
  )
    return MAY_CHANGE
  const refusedRead = safeRead && isCleanWireRefusal(f, 'client_rejection', envelope)
  if (!sessionless(f)) return refusedRead ? REFUSED_OUTSIDER_READ : MAY_CHANGE
  return refusedRead ? REFUSED_SESSIONLESS_READ : SESSIONLESS_COOKIELESS
}

/** A bare object action `GET` or an effective grant: a prober hop's `selfGrant` read (never the W1.9 read clearance). */
const grantLike = (shape: GrantShape): boolean =>
  shape.isEffectiveGrant === 'effective_grant' || shape.bareObjectActionGet === 'bare_action_get'

const valuesOf = (vs: readonly WirePlaneValue[], keep: (v: WirePlaneValue) => boolean) =>
  new Set(vs.flatMap(v => (keep(v) ? [v.value] : [])))

/** The request side as the authority edge's two planes (`held` values, `readings` field names). */
function sentOf(side: WireSidePlanes): GrantHopSent {
  switch (side.kind) {
    case 'blind':
      return BLIND
    case 'complete':
      return Object.freeze({
        kind: 'read',
        held: valuesOf(side.values, v => v.role === 'value'),
        readings: valuesOf(side.values, v => v.role === 'key'),
      })
    default:
      return unreachable(side)
  }
}

/** The request target slot readings (path segments, query values) of a whole request side (none for a blind one). */
function requestPathOf(side: WireSidePlanes): RequestPathSlots {
  switch (side.kind) {
    case 'blind':
      return NO_SLOTS
    case 'complete': {
      const path: Set<string>[] = []
      const query = new Map<string, Set<string>>()
      for (const v of side.values) {
        if (v.plane === 'path') {
          const k = Number(v.key)
          for (let i = path.length; i <= k; i++) path.push(new Set())
          path[k]!.add(v.value)
        } else if (v.plane === 'query' && v.role === 'value') {
          const slot = query.get(v.key) ?? new Set<string>()
          slot.add(v.value)
          query.set(v.key, slot)
        }
      }
      return { path, query }
    }
    default:
      return unreachable(side)
  }
}

/**
 * W1.11 (pgt-cdf6c7a9d4): the WAI-ARIA 1.2 enumerated state / property tokens (`true | false | mixed | undefined`, the
 * spec's `true/false`, `tristate` and `true/false/undefined` value types). An HTML response's `aria-*` attribute holding
 * one of them is accessibility markup grammar, never a value the server handed over. Matched exactly as stored: any
 * other casing, any other token (`aria-label="tok_9x8y7z"`), any other attribute and every JSON / text value stays.
 */
// @syntactic-regex: WAI-ARIA 1.2 enumerated attribute value tokens (markup grammar, not app vocabulary).
const ARIA_ENUMERATED_TOKENS: ReadonlySet<string> = new Set(['true', 'false', 'mixed', 'undefined'])

/** An `html:<element>@aria-*` response body attribute value (exactly one `@`: an unambiguous element / name split). */
const isAriaEnumeratedToken = (v: WirePlaneValue): boolean => {
  if (v.plane !== 'response_body' || !v.key.startsWith('html:')) return false
  const name = v.key.slice(v.key.indexOf('@') + 1)
  return name.startsWith('aria-') && !name.includes('@') && ARIA_ENUMERATED_TOKENS.has(v.value)
}

const isIssuedPlane = (v: WirePlaneValue): boolean =>
  v.role === 'value' &&
  !isAriaEnumeratedToken(v) &&
  (v.plane === 'response_body' ||
    v.plane === 'set_cookie' ||
    (v.plane === 'response_header' && v.key === 'location'))

/**
 * W1.11 Fix A: `<meta>` metadata labels (WHATWG HTML §4.2.5, the grammar `tenancy-grant-scope-helpers.ts` reads).
 *  - Part 1 (spec grammar): a `<meta>` element's `name`, `http-equiv` and `itemprop` attribute names the metadata its
 *    `content` carries. A label is a key, exactly like a JSON response object key, never a value the server handed over.
 *  - Part 2 (a structural judgment, not a spec rule): any other attribute of that same `<meta>` start tag (same
 *    `htmlTag`) whose exact stored reading (never folded) equals one of the tag's own Part 1 label readings is a copy of
 *    the label, so it is no handed-over value either. No attribute name is special-cased.
 * `content` always stays issued, and so does every other attribute value that is not such an exact copy
 * (`<meta name="robots" data-ref="lantern">` keeps `lantern`), every other element's attributes and every JSON / text
 * value. A value the response carries anywhere else as a non-label stays in the issued set (fail closed).
 */
// @syntactic-regex: WHATWG HTML §4.2.5 `<meta>` label attributes (markup grammar, not app vocabulary).
const META_LABEL_KEYS: ReadonlySet<string> = new Set([
  'html:meta@name',
  'html:meta@http-equiv',
  'html:meta@itemprop',
])

/** One complete response side's `<meta>` label filter: `false` for a Part 1 label or a Part 2 same-tag exact copy. */
function notMetaLabel(vs: readonly WirePlaneValue[]): (v: WirePlaneValue) => boolean {
  const labelsByTag = new Map<number, Set<string>>()
  for (const v of vs)
    if (v.plane === 'response_body' && v.htmlTag !== undefined && META_LABEL_KEYS.has(v.key))
      labelsByTag.set(v.htmlTag, (labelsByTag.get(v.htmlTag) ?? new Set<string>()).add(v.value))
  return v => {
    // A Part 1 label key names exactly one element (`meta`), so a tag with labels is a `<meta>` start tag.
    const labels =
      v.plane === 'response_body' && v.htmlTag !== undefined
        ? labelsByTag.get(v.htmlTag)
        : undefined
    if (labels === undefined) return true
    if (META_LABEL_KEYS.has(v.key)) return false
    return v.key === 'html:meta@content' || !labels.has(v.value)
  }
}

/** The response values the exchange issued (`null`: a blind response side). */
function issuedOf(side: WireSidePlanes): ReadonlySet<string> | null {
  switch (side.kind) {
    case 'blind':
      return null
    case 'complete': {
      const unlabelled = notMetaLabel(side.values)
      return valuesOf(side.values, v => isIssuedPlane(v) && unlabelled(v))
    }
    default:
      return unreachable(side)
  }
}

const atomKey = (a: WireCredentialAtom): string => JSON.stringify([a.carrier, a.name, a.valueHmac])

/** `pre_run_vault` when every credential atom is the persona's own attested vault atom, held by no other persona. */
function custodyOf(vault: PreRunVaultCustody, f: FactExchange): ProbeCustody {
  const persona = f.actorPersona
  const custody = f.wireAuthCustody
  if (vault.kind !== 'attested' || persona === null || custody === null) return UNATTESTED_CUSTODY
  const binding = custody.hostPersonaBinding
  if (binding.kind !== 'persona' || binding.personaHandle !== persona) return UNATTESTED_CUSTODY
  const own = new Set(vault.atomsByPersona.get(persona) ?? [])
  const foreign = new Set(
    [...vault.atomsByPersona].flatMap(([p, atoms]) => (p === persona ? [] : atoms)),
  )
  const atoms = custody.wireCredentialAtoms
  if (atoms.length === 0 || !atoms.every(a => own.has(a.valueHmac) && !foreign.has(a.valueHmac)))
    return UNATTESTED_CUSTODY
  return Object.freeze({
    kind: 'pre_run_vault',
    fingerprint: [...new Set(atoms.map(atomKey))].sort().join('\n'),
  })
}

/** A served response: a `2xx` wire outcome (the `TypedOutcome` fold) on a complete body envelope. */
const isServed = (view: FactCustodyView, f: FactExchange): boolean =>
  outcomeIsOk(foldStatus(f.status)) && envelopeOf(view, f) === 'complete'

/** A total order independent of input order (order itself is read only through the custody seal). */
const byExchangeId = (a: FactExchange, b: FactExchange): number =>
  a.exchangeId < b.exchangeId ? -1 : a.exchangeId > b.exchangeId ? 1 : 0

/** The candidate grantor a non-prober exchange's attested actor names. */
function actorOf(f: FactExchange, victimTenant: string): AuthorityActor {
  if (f.isAnonymous) return { grantor: 'null' }
  const persona = f.actorPersona ?? f.canonicalActor ?? f.exchangeId
  const outsider = f.tenant !== null && f.tenant !== victimTenant
  return { grantor: outsider ? 'outsider' : 'owner', persona }
}

/** The probe's principal: an attested persona, the credential-less jar, or unattributed (fail closed). */
type ProbePrincipal =
  | { readonly kind: 'persona'; readonly persona: string; readonly scope: IsolationScope }
  | { readonly kind: 'unauthenticated' }
  | { readonly kind: 'unattributed' }

function principalOf(probe: FactExchange, scope: IsolationScope): ProbePrincipal {
  if (probe.isAnonymous) return { kind: 'unauthenticated' }
  if (probe.actorPersona === null || scope.kind === 'unauthenticated')
    return { kind: 'unattributed' }
  return { kind: 'persona', persona: probe.actorPersona, scope }
}

/**
 * The unified run-grant isolation verdict of `input.probe`: `isolated` when the causal authority edge and the bearer
 * handle-flow cone both clear over one sealed run, else the first veto (seal, then authority edge, then handle flow).
 */
export function evaluateRunGrantIsolation(input: RunGrantIsolationInput): RunGrantIsolationVerdict {
  const { probe, anchor, victimTenant } = input
  const { vault, identity } = input.runGrantCustody
  const principal = principalOf(probe, input.scope)
  if (principal.kind === 'unattributed')
    return runGrantVeto(
      'seal',
      'run_grant_probe_unattributed',
      probe.exchangeId,
      `run_grant_probe_unattributed: probe ${probe.exchangeId} carries no attested persona`,
    )
  const scope = principal.kind === 'persona' ? principal.scope : UNAUTHENTICATED
  const persona = principal.kind === 'persona' ? principal.persona : null
  const others = input.exchanges
    .filter(f => f.exchangeId !== probe.exchangeId && f.exchangeId !== anchor.exchangeId)
    .sort(byExchangeId)
  const sealed = [probe, anchor, ...others]
  const custodyView = sealFactCustodyView(sealed)
  const view =
    custodyView === null
      ? null
      : sealRunView(sealed, offTimelinePriorRun(input.unstampedAxis, input.priorRunExchangeIds))
  if (custodyView === null || view === null)
    return runGrantVeto(
      'seal',
      'run_grant_unsealed',
      probe.exchangeId,
      `run_grant_unsealed: the custody seal refused the run of probe ${probe.exchangeId}`,
    )
  const memo = new Map<string, ExchangeValuePlanes>()
  const planes = (f: FactExchange): ExchangeValuePlanes => {
    const hit = memo.get(f.exchangeId)
    if (hit !== undefined) return hit
    const read = exchangeValuePlanes(custodyView, f)
    memo.set(f.exchangeId, read)
    return read
  }
  const sentOfF = (f: FactExchange) => sentOf(planes(f).request)
  const issuedOfF = (f: FactExchange) => issuedOf(planes(f).response)
  const pathOfF = (f: FactExchange) => requestPathOf(planes(f).request)

  const anchorSent = sentOfF(anchor)
  const anchorIssued = issuedOfF(anchor)
  const victimCanaries = new Set(
    [...input.hostMinted].filter(
      v => (anchorSent.kind === 'read' && anchorSent.held.has(v)) || anchorIssued?.has(v) === true,
    ),
  )
  const canaryOf = (f: FactExchange): AblationReplay['victimCanary'] => {
    const response = planes(f).response
    return response.kind === 'complete' &&
      response.values.some(
        v => v.plane === 'response_body' && v.role === 'value' && victimCanaries.has(v.value),
      )
      ? 'carried_whole'
      : 'absent_or_cut'
  }

  // The prober's own exchanges: its persona, or (unauthenticated) every other credential-less exchange.
  const isProber = (f: FactExchange): boolean =>
    persona === null ? f.isAnonymous : f.actorPersona === persona
  const proberExchanges = others.filter(isProber)
  // W1.8 (d): the prior-run exchanges the seal places in their own epoch (off the round timeline) and the host never stamped.
  const offTimeline = offTimelinePriorRun(input.unstampedAxis, input.priorRunExchangeIds)
  const timelineOf = (f: FactExchange): AuthorityCandidate['timeline'] =>
    offTimeline.has(f.exchangeId) && f.hostOrder === null ? 'unstamped_prior_run' : 'run_axis'
  const candidates = others
    .filter(f => !isProber(f))
    .map((f): AuthorityCandidate => {
      const grant = grantVerdictOf(
        input.grantShapeOf(f),
        input.priorRunExchangeIds.has(f.exchangeId),
      )
      return {
        id: f.exchangeId,
        method: f.method,
        actor: actorOf(f, victimTenant),
        refusal: refusalOf(custodyView, f),
        sent: sentOfF(f),
        issued: issuedOfF(f),
        residualGrantFilter: { kind: 'residual_heuristic_debt', isEffectiveGrant: grant },
        readSafety: readSafetyOf(custodyView, f, grant),
        requestPath: pathOfF(f),
        outcome: isServed(custodyView, f) ? 'served' : 'not_served',
        timeline: timelineOf(f),
      }
    })
  const proberHops = proberExchanges.map((f): AuthorityProberHop => {
    const refusal = refusalOf(custodyView, f)
    return {
      id: f.exchangeId,
      refusal,
      operation: f.isReadOperation ? 'read' : 'write',
      selfGrant:
        refusal === 'may_have_taken_effect' && grantLike(input.grantShapeOf(f))
          ? 'may_self_grant'
          : 'no_self_grant',
      sent: sentOfF(f),
      requestPath: pathOfF(f),
      issued: issuedOfF(f),
    }
  })
  const ablationReplays = proberExchanges.map((f): AblationReplay => ({
    id: f.exchangeId,
    custody: custodyOf(vault, f),
    sent: sentOfF(f),
    outcome: isServed(custodyView, f) ? 'served' : 'not_served',
    victimCanary: canaryOf(f),
    issued: issuedOfF(f),
  }))

  const authority = evaluateAuthorityEdge({
    view,
    scope,
    identity,
    anchor: {
      id: anchor.exchangeId,
      actor: actorOf(anchor, victimTenant),
      sent: anchorSent,
      requestPath: pathOfF(anchor),
      issued: anchorIssued,
    },
    probe: {
      id: probe.exchangeId,
      persona,
      custody: custodyOf(vault, probe),
      sent: sentOfF(probe),
      requestPath: pathOfF(probe),
      issued: issuedOfF(probe),
    },
    candidates,
    proberHops,
    ablationReplays,
    hostMinted: input.hostMinted,
    probedObjectIds: input.probedObjectIds,
  })
  switch (authority.kind) {
    case 'vetoed':
      return runGrantVeto('authority_edge', authority.code, authority.exchangeId, authority.reason)
    case 'isolated':
      break
    default:
      return unreachable(authority)
  }

  const flow = traceCausalHandleFlow({
    probe,
    victimTenant,
    exchanges: [anchor, ...others],
    vault,
    unstampedAxis: input.unstampedAxis,
    subject: { anchor, probedObjectIds: input.probedObjectIds },
    hostMinted: input.hostMinted,
  })
  switch (flow.kind) {
    case 'veto':
      return handleFlowRunGrantVeto(flow.veto, probe.exchangeId)
    case 'clear':
      return Object.freeze({
        kind: 'isolated',
        scope: scope.kind,
        cone: flow.cone,
        discharged: authority.discharged,
      })
    default:
      return unreachable(flow)
  }
}
