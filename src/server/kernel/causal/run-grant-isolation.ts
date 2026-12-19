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
 * The composer adds no discharge of its own. It projects each sealed exchange onto the authority edge's typed planes:
 *  - principal: the probe's attested persona is the prober. Every other exchange is a candidate grantor. It is `null`
 *    when anonymous, `outsider` when it carries a tenant other than the victim's, and otherwise `owner`. An
 *    unattributed or tenant-less authenticated exchange is the owner, the reading that adds the most link vetoes.
 *  - refusal: a complete clean `denied_or_not_found` refusal that set no cookie (as the handle-flow cone reads it).
 *  - `sent.held`: every decoded request value (path segments, query, header, cookie, JSON / form / HTML body leaves,
 *    decoded operation args); `sent.readings`: the request's decoded field names (a role map keyed by user id names
 *    that id). A blind request side is `blind`.
 *  - `issued`: the decoded response body values, `Set-Cookie` values and `Location` value (the grant-window issued
 *    plane); `null` when the response side is blind.
 *  - vault custody: an exchange's credential is `pre_run_vault` only when the host bound it to its persona and every
 *    atom is that persona's own attested vault atom, held by no other persona. Its fingerprint is the exact
 *    `(carrier, name, hmac)` set, so a `pre_write_ablation` replay must ride the probe's exact credential.
 *  - victim canary: a whole response body carrying, as an exact value, a host-minted canary the anchor carries.
 *
 * Scope (`IsolationScope`) passes through to the authority edge: B4 H2 runs for `cross_tenant` only, `same_tenant`
 * exempts its shared tenant handle, and `handle_squat` skips the prober-identity-in-anchor rule. The bearer cone is
 * scope-independent: it exempts no value by scope.
 *
 * A veto cites the intervening exchange with the `: run-wide grant <id>` citation parity
 * (`prove-rejection-detail.ts`). A handle-flow reason names the presented value's plane and key, never the value.
 *
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import { sealFactCustodyView, type FactCustodyView } from '../evidence-view/custody-view.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { isCleanWireRefusal, type ResponseEnvelope } from '../support/clean-wire-refusal.ts'
import { foldStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import {
  evaluateAuthorityEdge,
  type AblationReplay,
  type AuthorityActor,
  type AuthorityCandidate,
  type AuthorityDischargeRecord,
  type AuthorityEdgeRejectCode,
  type AuthorityProberHop,
  type AuthorityRefusal,
  type IsolationScope,
  type ProbeCustody,
  type ProberIdentityAttestation,
  type ResidualGrantFilter,
} from './authority-edge.ts'
import type { GrantHopSent } from './grant-window.ts'
import {
  traceCausalHandleFlow,
  type HandleFlowVeto,
  type PreRunVaultCustody,
} from './handle-flow.ts'
import {
  exchangeValuePlanes,
  type ExchangeValuePlanes,
  type WirePlaneValue,
  type WireSidePlanes,
} from './wire-value-planes.ts'

export interface RunGrantIsolationInput {
  readonly scope: IsolationScope
  readonly probe: FactExchange
  /** The victim anchor (owner create / first canary sighting) that opens the window. */
  readonly anchor: FactExchange
  /** Tenant whose object the probe claims to reach (its controls are never third-tenant). */
  readonly victimTenant: string
  /** Every other exchange of the proof round and of the run (`priorRunGrants`), unfiltered; probe and anchor excluded. */
  readonly exchanges: readonly FactExchange[]
  readonly vault: PreRunVaultCustody
  readonly identity: ProberIdentityAttestation
  /** Host-minted run canaries (the mint ledger). */
  readonly hostMinted: ReadonlySet<string>
  /** Leaf target object id(s) the probe directly addresses (its bound slot). */
  readonly probedObjectIds: ReadonlySet<string>
  /**
   * Residual Heuristic (Debt): the legacy `isEffectiveGrant` verdict on a candidate, computed by the adapter (never
   * here). The authority edge reads it only for a candidate surely before the anchor; deletion trigger there.
   */
  readonly residualGrantFilter: (candidate: FactExchange) => ResidualGrantFilter
}

export type RunGrantIsolationRejectCode =
  | 'run_grant_unsealed'
  | 'run_grant_probe_unattributed'
  | `handle_flow_${HandleFlowVeto['kind']}`
  | AuthorityEdgeRejectCode

export type RunGrantIsolationVerdict =
  | {
      readonly kind: 'isolated'
      readonly scope: IsolationScope['kind']
      /** The bearer cone's exchange ids (the probe first). */
      readonly cone: readonly string[]
      /** Every candidate the authority edge discharged, with its wire discharge. */
      readonly discharged: readonly AuthorityDischargeRecord[]
    }
  | {
      readonly kind: 'vetoed'
      readonly edge: 'seal' | 'handle_flow' | 'authority_edge'
      readonly code: RunGrantIsolationRejectCode
      /** The intervening exchange the veto cites (the probe for a seal veto). */
      readonly exchangeId: string
      readonly reason: string
    }

const CUSTODY_EPOCH = Object.freeze({ id: 'fact-transcript' })
const BLIND: GrantHopSent = Object.freeze({ kind: 'blind' })
const UNATTESTED_CUSTODY: ProbeCustody = Object.freeze({ kind: 'unattested' })

function unreachable(x: never): never {
  throw new Error(`run-grant-isolation: unhandled variant ${JSON.stringify(x)}`)
}

const vetoed = (
  edge: 'seal' | 'handle_flow' | 'authority_edge',
  code: RunGrantIsolationRejectCode,
  exchangeId: string,
  reason: string,
): RunGrantIsolationVerdict => Object.freeze({ kind: 'vetoed', edge, code, exchangeId, reason })

/** The sealed `ObligationView` over the run (`null`: the seal refused, fail closed). */
function sealRunView(exchanges: readonly FactExchange[]): EvidenceView | null {
  try {
    return sealLiveEvidenceView({
      kind: 'fact_exchanges',
      epoch: CUSTODY_EPOCH,
      custody: 'legacy_host_window',
      exchanges,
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

/** A complete clean denial that set no cookie committed nothing; anything else may have taken effect. */
function refusalOf(view: FactCustodyView, f: FactExchange): AuthorityRefusal {
  const minted = f.wireAuthCustody?.setCookieTransitions.some(t => t.kind === 'minted') ?? false
  return isCleanWireRefusal(f, 'denied_or_not_found', envelopeOf(view, f)) &&
    (f.responseHeaders['set-cookie'] ?? '') === '' &&
    !minted
    ? 'clean_refusal'
    : 'may_have_taken_effect'
}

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

const isIssuedPlane = (v: WirePlaneValue): boolean =>
  v.role === 'value' &&
  (v.plane === 'response_body' ||
    v.plane === 'set_cookie' ||
    (v.plane === 'response_header' && v.key === 'location'))

/** The response values the exchange issued (`null`: a blind response side). */
function issuedOf(side: WireSidePlanes): ReadonlySet<string> | null {
  switch (side.kind) {
    case 'blind':
      return null
    case 'complete':
      return valuesOf(side.values, isIssuedPlane)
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

/**
 * The unified run-grant isolation verdict of `input.probe`: `isolated` when the causal authority edge and the bearer
 * handle-flow cone both clear over one sealed run, else the first veto (seal, then authority edge, then handle flow).
 */
export function evaluateRunGrantIsolation(input: RunGrantIsolationInput): RunGrantIsolationVerdict {
  const { probe, anchor, scope, victimTenant } = input
  const persona = probe.actorPersona
  if (persona === null)
    return vetoed(
      'seal',
      'run_grant_probe_unattributed',
      probe.exchangeId,
      `run_grant_probe_unattributed: probe ${probe.exchangeId} carries no attested persona`,
    )
  const others = input.exchanges
    .filter(f => f.exchangeId !== probe.exchangeId && f.exchangeId !== anchor.exchangeId)
    .sort(byExchangeId)
  const sealed = [probe, anchor, ...others]
  const custodyView = sealFactCustodyView(sealed)
  const view = custodyView === null ? null : sealRunView(sealed)
  if (custodyView === null || view === null)
    return vetoed(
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

  const proberExchanges = others.filter(f => f.actorPersona === persona)
  const candidates = others
    .filter(f => f.actorPersona !== persona)
    .map((f): AuthorityCandidate => ({
      id: f.exchangeId,
      method: f.method,
      actor: actorOf(f, victimTenant),
      refusal: refusalOf(custodyView, f),
      sent: sentOfF(f),
      issued: issuedOfF(f),
      residualGrantFilter: input.residualGrantFilter(f),
    }))
  const proberHops = proberExchanges.map((f): AuthorityProberHop => ({
    id: f.exchangeId,
    refusal: refusalOf(custodyView, f),
    sent: sentOfF(f),
    issued: issuedOfF(f),
  }))
  const ablationReplays = proberExchanges.map((f): AblationReplay => ({
    id: f.exchangeId,
    custody: custodyOf(input.vault, f),
    sent: sentOfF(f),
    outcome: isServed(custodyView, f) ? 'served' : 'not_served',
    victimCanary: canaryOf(f),
    issued: issuedOfF(f),
  }))

  const authority = evaluateAuthorityEdge({
    view,
    scope,
    identity: input.identity,
    anchor: { id: anchor.exchangeId, sent: anchorSent, issued: anchorIssued },
    probe: {
      id: probe.exchangeId,
      persona,
      custody: custodyOf(input.vault, probe),
      sent: sentOfF(probe),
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
      return vetoed('authority_edge', authority.code, authority.exchangeId, authority.reason)
    case 'isolated':
      break
    default:
      return unreachable(authority)
  }

  const flow = traceCausalHandleFlow({
    probe,
    victimTenant,
    exchanges: [anchor, ...others],
    vault: input.vault,
  })
  switch (flow.kind) {
    case 'veto':
      return handleFlowVeto(flow.veto, probe.exchangeId)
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

/** The handle-flow veto as a cited run-grant veto (plane and key named, the presented value never echoed). */
function handleFlowVeto(v: HandleFlowVeto, probeId: string): RunGrantIsolationVerdict {
  const code: RunGrantIsolationRejectCode = `handle_flow_${v.kind}`
  switch (v.kind) {
    case 'unsealed':
      return vetoed('handle_flow', code, probeId, `${code}: the custody seal refused the run`)
    case 'issued_handle':
    case 'blind_issuer':
      return vetoed(
        'handle_flow',
        code,
        v.issuer,
        `${code}: hop ${v.hop} presents ${v.token.plane}:${v.token.key} that ${v.issuer} may have issued: ` +
          `run-wide grant ${v.issuer}`,
      )
    case 'blind_hop':
      return vetoed(
        'handle_flow',
        code,
        v.issuer,
        `${code}: hop ${v.hop} request is not whole and ${v.issuer} may have reached it: ` +
          `run-wide grant ${v.issuer}`,
      )
    default:
      return unreachable(v)
  }
}
