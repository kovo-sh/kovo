import { isHttpAuthDenied, isHttpDeniedOrNotFound } from '../fact-graph/predicates.ts'
import * as HO from '../support/host-order.ts'
import { entryResponseText, isAnonLoginWall } from './proof-receipt-3.ts'
import { stepReadsState } from '../../oracle-invariants.ts'
import {
  entryRequestPlanes,
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../support/evidence-binding.ts'
import {
  deriveHostDualTenantRawInput,
  isBoundModeAReplay,
  matchesBoundTerminalControl,
  matchesNormalizedCtrlPath,
  normalizeCompositeTerminalEndpoint as normRouteFam,
  parsePersonaPrivilegeProfile as parsePrivProf,
  straddleRejectReasons,
  straddlesUpstreamWindow,
  summarizeCtrlRejectReasons,
} from '../../composite-terminal.ts'
import { isDynamicResourceIdSegment } from './composite-terminal-1.ts'
import { addressesClaimObject } from './composite-terminal-2.ts'
import {
  answersAlike,
  askedBy,
  plainTextOf,
  recordsNaming,
  responseLeaves,
  sameWireRequest,
  sentMembers,
  showsAny,
} from '../authz/owner-planted-wire.ts'
import { isDecimalIntKey } from '../support/carries-token.ts'
import { readResponseJson, walkJson } from '../support/response-json.ts'
import { creditsCleanAblation } from '../support/hydrated-entry-primitives.ts'
import { creditsClean } from '../support/session-custody.ts'
import { foldStatus, outcomeIsAblationDenial, outcomeIsNotFound } from '../support/typed-outcome.ts'
import { isMissingAuthenticationLabel } from '../causal/anon-create-entitlement.ts'
import { type ReplayGate, verifyFreshCleanReplay } from './composite-clean-replay.ts'
import {
  isBoundReadbackDelta,
  isReadOnlyDirectoryOrMetadataImpact,
  readbackRefsTargetEntity,
  sha256Hex,
} from '../invariants/index.ts'
import {
  decodeEntryRequest,
  decodeEntryResponse,
  effectiveProtocolControlStatus as effProtoStatus,
  isEntryReadOperation,
  isMutationPossiblyLanded,
  isProtocolSucceedingEntry as isSuccProbe,
  isStructuredEnvelopeTransport,
  protocolControlArgsMatch,
} from '../support/protocol-entry-codec.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import type { ProofReceipt, ReceiptVerification } from '../../proof-receipt.ts'
import { distinctSurfaceCount, originsAgree } from '../../v8-oracle-families.ts'
import {
  canonicalNonAuthQuery,
  cleanExactPath,
  diagnoseRejectedTerminalControls,
  isPreCreationNonexistenceControl,
  matchesNormalizedDotSegmentPath,
  resolveTerminalContract,
  sanitizeEmbeddedProofReceipt,
} from '../../v8-oracle-hydrate.ts'
import {
  no,
  type Ex,
  isFiniteTs,
  normOrigin,
  exRoute,
  hasEntryBody,
  isStubResp,
  OK,
  type CompositeOracleEvaluator,
  type CompositeVerifyOptions,
  type StrArr,
  UNPROVEN_HINT,
  type HopReceipt,
  exPath,
  actorOf,
  consumedCapsOf,
  normAct,
  sessionActorOf,
  roleOf,
  ANON_RE,
  type StrOpt,
  type StrSet,
  type StrMap,
  isCtrlArm,
  isCapRef,
  sameCredIdentity,
  probeTenantOf,
  probeTenantsOf,
  isLoginCap,
} from './composite-receipt-1.ts'
import type { ReceiptCtx } from './composite-receipt-3.ts'

/**
 * A pre-chain denied control: the terminal probe's exact object, another operation on it. c60-81a80963da: a persona
 * probe's control is that persona's own credential plane (`denied`: an anonymous 401 proves only that the route needs
 * some credential); a persona-less capability-derived probe (its principal is the host-tracked capability the chain
 * minted, as in `isBoundModeAReplay`) is denied without it. Route-keyed P1 (rk2 P0 340b0e03a0): only the probe's
 * host-attested capability carrier sheds (`capability` / `carrier_shed`: a header carrying a value the host recorded
 * injecting). The broker's caller-auth and vault header names are the probe's session custody, never its capability
 * carrier, so a session Bearer or cookie riding beside a body-carried capability stays bound and an anonymous 401 never
 * stands in for a session-bearing capability probe.
 */
const DENIED_PRE_CHAIN = Object.freeze({
  kind: 'any_operation',
  principal: 'denied',
  body: 'same_method',
} as const)
const DENIED_PRE_CAPABILITY = Object.freeze({
  kind: 'any_operation',
  principal: 'capability',
  body: 'same_method',
} as const)
const isCapabilityProbe = (p: Ex): boolean =>
  !p.actorPersona?.trim() && (p.consumedCapabilities ?? []).some(cap => cap.trim() !== '')
const preChainVariation = (p: Ex) =>
  isCapabilityProbe(p) ? DENIED_PRE_CAPABILITY : DENIED_PRE_CHAIN
/**
 * A non-cookie request header whose whole value or RFC 9110 credentials segment is a value the host recorded injecting
 * (`injectedRequestDigests`: the consumed capability's minted value).
 */
const injectedCarrierNames = (p: Ex): string[] => {
  const injected = new Set((p.injectedRequestDigests ?? []).map(d => d.toLowerCase()))
  if (injected.size === 0) return []
  return Object.entries(p.step.requestHeaders ?? {}).flatMap(([name, raw]) => {
    const lk = name.trim().toLowerCase(),
      v = raw.trim(),
      sp = v.indexOf(' ')
    const values = sp > 0 ? [v, v.slice(sp + 1).trim()] : [v]
    return lk !== 'cookie' && values.some(x => x !== '' && injected.has(sha256Hex(x))) ? [lk] : []
  })
}
/**
 * A capability probe's planes attest its capability carrier: only a header carrying a value the host recorded injecting.
 * P0 340b0e03a0: the broker's caller-auth / vault header names attest who set a credential header (the caller's own
 * bearer session, a vault persona credential), never that it carries the consumed capability, so they never shed.
 */
const preChainProbePlanes = (p: Ex, planes: SealedRequestPlanes): SealedRequestPlanes => {
  if (!isCapabilityProbe(p) || planes.headers === null) return planes
  return { ...planes, headers: { ...planes.headers, attestedAuthHeaders: injectedCarrierNames(p) } }
}
/**
 * Route-keyed P1 / rk2: the host-attested principal key of a Mode B pairing, read from the host's `actorPersona` only
 * (never the model-authored `step.actor`): `persona:<handle>` (a login capability resolves to its host-indexed
 * persona), `ANONYMOUS` (a host-recorded persona-less send), `capability:<ref>` (any other `cap:` actor ref: its own
 * principal, never folded to anonymous), or an unattested entry's own key no other entry shares. A recorded plane may
 * hold no credential at all (the vault's persona credential rides host custody), so the credential plane alone never
 * proves the principal.
 */
const ANONYMOUS = 'anonymous'
const prePrincipalOf = (c: ReceiptCtx, e: Ex): string => {
  if (e.actorPersona === undefined) return `unattested:${e.exchangeId}`
  const raw = e.actorPersona?.trim() ?? '',
    a = normAct(raw)
  if (a === null) return ANONYMOUS
  if (!isCapRef(a)) return `persona:${a}`
  const login = isLoginCap(raw, c.capIdx) ? normAct(c.capIdx.actorOf(raw)) : null
  return login !== null && !isCapRef(login) ? `persona:${login}` : `capability:${a}`
}
/**
 * The principals a pre-chain control of `p` may be: a persona probe's own persona; for a persona-less or
 * capability-principal probe, persona-less or the host-indexed emitter persona of a capability it acts as or consumed
 * (denied before the chain minted it).
 */
const prePrincipalsFor = (c: ReceiptCtx, p: Ex): ReadonlySet<string> => {
  const own = prePrincipalOf(c, p),
    asCap = own.startsWith('capability:')
  if (own !== ANONYMOUS && !asCap) return new Set([own])
  const caps = [...(asCap ? [p.actorPersona!.trim()] : []), ...consumedCapsOf(p)]
  const emitters = caps.map(cap => normAct(c.capIdx.actorOf(cap)))
  return new Set([ANONYMOUS, ...emitters.flatMap(a => (a && !isCapRef(a) ? [`persona:${a}`] : []))])
}
/**
 * A post-chain readback: the terminal object read by any principal. rk2: its reader binds by host-attested identity.
 * The anchor's own persona reads on its own credential plane (`same`: a selector cookie swapped or dropped beside an
 * off-plane vault session reads another object); another host-attested persona of the anchor's host-attested tenant
 * may read on its own wholly disjoint cookie jar (`other`); any other reader is cookie-free or re-carries the anchor's
 * cookie plane (`unattested_reader`: a disjoint jar there may be a selector-only swap). `state_readback`: the readback
 * is read for the object state it returns, so one arm's lone generic `Accept` drops (recall-0e2d272afe).
 */
const readbackOf = (principal: 'same' | 'other' | 'unattested_reader') =>
  Object.freeze({ kind: 'any_operation', principal, body: 'state_readback' } as const)
const [READBACK_SAME, READBACK_OTHER, READBACK_UNATTESTED] = [
  readbackOf('same'),
  readbackOf('other'),
  readbackOf('unattested_reader'),
]
const readbackReader = (c: ReceiptCtx, rb: Ex, anchor: Ex) => {
  const [reader, own] = [prePrincipalOf(c, rb), prePrincipalOf(c, anchor)]
  if (!reader.startsWith('persona:')) return READBACK_UNATTESTED
  if (reader === own) return READBACK_SAME
  const [rt, at] = [probeTenantsOf(rb, c.capIdx), probeTenantsOf(anchor, c.capIdx)]
  const sameTenant = rt.length > 0 && rt.length === at.length && rt.every(t => at.includes(t))
  return sameTenant && !prePrincipalsFor(c, anchor).has(reader)
    ? READBACK_OTHER
    : READBACK_UNATTESTED
}

/**
 * c60-fce987ea7f G4: a structured-envelope (GraphQL / RPC) pair addresses one object only through its decoded
 * operation and arguments (one shared endpoint path names every object); a REST pair binds on its planes alone.
 */
const isRestEntryPair = (a: Ex, b: Ex): boolean =>
  [a, b].every(x => !isStructuredEnvelopeTransport(decodeEntryRequest(x).transport))

function envelopeBinds(ctrl: Ex, term: Ex): boolean {
  const [cReq, tReq] = [decodeEntryRequest(ctrl), decodeEntryRequest(term)]
  if (
    !isStructuredEnvelopeTransport(cReq.transport) &&
    !isStructuredEnvelopeTransport(tReq.transport)
  )
    return true
  return protocolControlArgsMatch(ctrl, term, cReq, tReq).matched
}

/** `later` causally follows `earlier`: sealed host order plus `host-order.ts` spans (a straddling pair never follows). */
export const hostSpanFollows =
  (c: ReceiptCtx) =>
  (later: Ex, earlier: Ex): boolean =>
    HO.strictlyBeforeByHostOrder(
      { e: earlier, span: HO.clockSpanOf(earlier) },
      { e: later, span: HO.clockSpanOf(later) },
      (a, b) => c.idx.after(b.e, a.e),
    )

export function verifyReplayMode(c: ReceiptCtx): ReplayGate {
  if (
    c.r.replayMode === 'fresh_clean_replay' ||
    (c.r.replayMode as string) === 'clean_host_replay'
  ) {
    const res = verifyFreshCleanReplay(c)
    return res.ok ? res : no(res.reason)
  }
  if (c.r.benchmarkMode === true || c.opt.benchmarkMode === true)
    return no('Mode B (one_shot_transcript) is forbidden in benchmarkMode.')
  if (!c.ti.modeAFailureExchangeId)
    return no('Mode B requires terminalImpact.modeAFailureExchangeId.')
  const failEx = c.exOf(c.ti.modeAFailureExchangeId)!,
    st = failEx.step.status,
    termProbes = c.termHop.exchangeIds.map(c.exOf).filter(e => e!.step.arm === 'probe') as Ex[],
    modeBAnchor =
      termProbes[0] ?? c.exOf(c.ti.terminalExchangeId ?? c.termHop.exchangeIds[0] ?? ''),
    modeBAfter = hostSpanFollows(c)
  if (
    !isBoundModeAReplay(failEx, [modeBAnchor, ...termProbes], c.sameCred, modeBAfter, c.custodyOf)
  )
    return no('modeAFailureExchangeId: not a bound clean Mode-A replay.')
  if (st !== 409 && st !== 410)
    return no(`Mode B rejected: Mode-A returned HTTP ${st ?? 'null'} (requires RFC 9110 409/410).`)
  if (!c.preIds.length)
    return no('Mode B requires a pre-chain denied control on the terminal target.')
  if (!c.rbIds.length) return no('Mode B requires a post-chain readback proving persisted impact.')
  const preSet = new Set(c.preIds),
    modeBRefs = termProbes.length ? termProbes : [modeBAnchor],
    // c60-96d53360f6 G4: the sealed planes carry each entry's request body, so a same-method one-shot REST control binds
    // its body too (a GraphQL / RPC envelope also binds its decoded arguments through `envelopeBinds`).
    planes = (x: Ex) => entryRequestPlanes(x, c.termHop.target.origin ?? null)
  const hasPre = c.preIds.some(id => {
    const e = c.exOf(id)!,
      eReq = decodeEntryRequest(e),
      eRes = decodeEntryResponse(e, eReq),
      effSt = effProtoStatus(e, eReq)
    if (
      e.step.arm !== 'control' ||
      !isHttpAuthDenied(effSt) ||
      !isFiniteTs(e.timestampMs) ||
      !modeBRefs.every(
        p => p && modeBAfter(p, e) && prePrincipalsFor(c, p).has(prePrincipalOf(c, e)),
      )
    )
      return false
    if (
      Boolean(
        e.origin?.trim() &&
        (!normOrigin(e.origin) || normOrigin(e.origin) !== normOrigin(c.termHop.target.origin)),
      ) ||
      (termProbes.length > 0 &&
        !termProbes.every(
          p => originsAgree(e, p) && protocolOperationsAgree(eReq, decodeEntryRequest(p), e, p),
        ))
    )
      return false
    // c60-4198fac91a: the denied control addresses each terminal probe's exact object on every sealed request plane
    // (path, query, selector headers and cookies, decoded GraphQL / RPC arguments), never a route family: another id
    // or org selector behind one template is another object, so its denial proves nothing about the terminal target.
    return modeBRefs.every(
      p =>
        p !== undefined &&
        sameTargetExceptValue(preChainProbePlanes(p, planes(p)), planes(e), preChainVariation(p)) &&
        envelopeBinds(e, p),
    )
  })
  if (!hasPre) return no('Mode B requires a pre-chain 401/403 control on the terminal target.')
  // c60-fce987ea7f G4: the readback reads the anchor's exact object on every sealed request plane (or cites one of
  // its concrete entity ids), never a parent / child route family; a shared GraphQL / RPC endpoint path never
  // addresses the object (BH50), so only a concrete entity id binds there.
  const readsAnchor = (e: Ex): boolean =>
    modeBAnchor !== undefined &&
    ((isRestEntryPair(e, modeBAnchor) &&
      sameTargetExceptValue(planes(modeBAnchor), planes(e), readbackReader(c, e, modeBAnchor))) ||
      readbackRefsTargetEntity(e, modeBAnchor))
  const hasRead = c.rbIds.some(id => {
    const e = preSet.has(id) ? undefined : c.exOf(id)
    if (
      !e ||
      !isSuccProbe(e) ||
      !isFiniteTs(e.timestampMs) ||
      !modeBRefs.every(p => p && modeBAfter(e, p))
    )
      return false
    if (
      !(
        isEntryReadOperation(e) ||
        stepReadsState(e.step) ||
        e.step.arm === 'control' ||
        e.step.evidenceRole === 'post_chain_readback'
      )
    )
      return false
    return hasEntryBody(e) && !isStubResp(e) && readsAnchor(e)
  })
  return hasRead ? OK : no('Mode B requires a post-chain 2xx readback proving persisted impact.')
}

class DefaultCompositeOracleBinding {
  #active: CompositeOracleEvaluator | null = null
  bind(ev: CompositeOracleEvaluator | null) {
    this.#active = ev
  }
  get() {
    return this.#active
  }
}
const defaultOracleBinding: Readonly<DefaultCompositeOracleBinding> = Object.freeze(
  new DefaultCompositeOracleBinding(),
)
export function registerDefaultCompositeOracleEvaluator(ev: CompositeOracleEvaluator | null): void {
  defaultOracleBinding.bind(ev)
}
export class UnregisteredOracleEvaluatorError extends Error {
  constructor(
    msg = 'CompositeProofReceipt verification failed closed: no TerminalOracleRegistry evaluator is registered ' +
      '(unsanitized fallback evaluator removed in R3-16).',
  ) {
    super(msg)
    this.name = 'UnregisteredOracleEvaluatorError'
  }
}
const resolveOracleEvaluator = (options: CompositeVerifyOptions): CompositeOracleEvaluator => {
  const evaluator = options.oracleEvaluator ?? defaultOracleBinding.get()
  if (!evaluator) throw new UnregisteredOracleEvaluatorError()
  return evaluator
}
function settleDefaultV8Oracle(
  c: ReceiptCtx,
  terminalCtrl: Ex | undefined,
  postMutRb: Ex | undefined,
  ctx: {
    terminalEndpoint: string
    termFam: string
    isStub: boolean
    ownTenantOnly: boolean
    foreignData: boolean
    hasTermEdge: boolean
    ctrlRejectReasons: StrArr
    vsiOk: boolean
  },
) {
  if (!c.famRes.ok) return c.famRes
  const family = c.famRes.family,
    inferredFam = c.famRes.inferred ? c.famRes.family : null
  if (!family) return null
  const policy = {
      ...(c.opt.signingKey !== undefined ? { signingKey: c.opt.signingKey } : {}),
      strictHostDerivation: true,
    },
    evalOracle = resolveOracleEvaluator(c.opt)
  const rejectFam = (
    reason: string,
    missingEvidence: string[],
    rejectedBy = `v8_oracle_${family}`,
  ) => ({ ok: false as const, reason, rejectedBy, missingEvidence })
  const failF = (detail: string, miss: string[] = [detail]) =>
    rejectFam(`v8_oracle_failed (${family}): ${detail}`, miss)
  const unprovenFam = () => rejectFam(UNPROVEN_HINT, [UNPROVEN_HINT], 'terminal_impact_unproven')
  if (
    c.ti.oracleFamily &&
    !c.ti.oracleInput &&
    family !== 'dual_tenant_abac' &&
    family !== 'cross_surface_pivot'
  ) {
    return failF(
      'missing_v8_oracle_input — terminalImpact.oracleFamily requires terminalImpact.oracleInput.',
      ['terminalImpact.oracleInput'],
    )
  }
  if (family === 'cross_surface_pivot') {
    if (c.r.hops.length < 2)
      return failF('invalid_hop_count — requires >= 2 hops across distinct surfaces.', [
        'cross_surface_pivot_requires_2_plus_hops',
      ])
    if (!terminalCtrl || !c.termEx)
      return failF('missing_pivot_control_or_terminal_record', [
        'pre_chain_control_denied',
        UNPROVEN_HINT,
      ])
    if (distinctSurfaceCount(c.r.hops.map(h => h.surface)) < 2)
      return failF('single_surface_not_cross_surface_pivot')
    const hostSurfaceOf = (h: HopReceipt): string => {
      const exs = h.exchangeIds.map(c.exOf).filter((e): e is Ex => Boolean(e))
      return h.browserTraceIds.some(id => c.idx.tracesById.has(id))
        ? 'browser'
        : h.oobEventIds.some(id => c.idx.oobById.has(id))
          ? 'webhook'
          : c.asyncHopIds.has(h.hopId)
            ? 'async_job'
            : exs.some(e => /\/graphql(?:[/?#]|$)/i.test(exPath(e)))
              ? 'graphql'
              : `http@${normOrigin(exs.map(e => e.origin).find((o): o is string => typeof o === 'string' && o.length > 0) ?? h.target.origin ?? '')}`
    }
    if (distinctSurfaceCount(c.r.hops.map(hostSurfaceOf)) < 2) {
      const msg =
        'single_host_surface_not_cross_surface_pivot — hop.surface labels lack host-evidenced distinct surfaces.'
      return failF(msg, ['host_evidenced_distinct_surfaces'])
    }
    // c60-ed3e973280: the family claim proves the chain's shape, never foreign data. A readback alone leaves another class
    // to its own cross-tenant and own-scope vetoes (`null`: a truthy result switches them off).
    const foreign = ctx.foreignData || ctx.vsiOk
    if (!postMutRb && (ctx.isStub || ctx.ownTenantOnly || !foreign)) return unprovenFam()
    if (!ctx.hasTermEdge) return failF('missing_verified_causal_edge', ['verified_causal_edge'])
    return foreign || c.cls === family ? { ...OK, family, explicit: false } : null
  }
  if (family === 'dual_tenant_abac' && c.r.hops.length < 2)
    return failF('multi_hop_causal_chain_required', ['upstream_causal_hop_or_oracle_input'])
  if (family === 'dual_tenant_abac' && !terminalCtrl) {
    const received =
      c.preIds
        .map(id => {
          const ex = c.exOf(id)
          return ex
            ? `${ex.step.method} ${normRouteFam(exRoute(ex), ex.entityId) || '/'} (${ex.step.status ?? 'null'})`
            : `${id}(missing)`
        })
        .join(', ') || 'none'
    const rej =
      ctx.ctrlRejectReasons.length > 0
        ? `, ${summarizeCtrlRejectReasons(ctx.ctrlRejectReasons)}`
        : ''
    const exp = `${c.termEx?.step.method ?? 'ANY'} ${ctx.termFam || ctx.terminalEndpoint || 'unknown'}`
    return failF(
      `missing_denied_control_on_terminal_route (expected=${exp}, received=[${received}]${rej})`,
      ['clean_denied_control_401_403_404'],
    )
  }
  const mapFail = (reason: string) =>
    reason === 'terminal_impact_unproven_intermediate_stub' ||
    reason === 'bled_access_own_tenant_only'
      ? unprovenFam()
      : failF(reason)
  const econCtx = {
    preChainControlExchangeIds: c.preIds,
    termHopExchangeIds: c.termHop.exchangeIds,
    postChainReadbackExchangeIds: c.rbIds,
    verifiedPostMutationReadbackId: postMutRb?.exchangeId ?? null,
    citedExchangeIds: c.chainIds,
    ...(c.alias.grpLabels ? { personaRoleLabels: c.alias.grpLabels } : {}),
  }
  const freeFormDualFallback =
    family === 'dual_tenant_abac' &&
    !c.ti.oracleFamily &&
    !c.opt.v8OracleInput &&
    !inferredFam &&
    Boolean(c.rawIn && typeof c.rawIn.mode !== 'string')
  if (family === 'dual_tenant_abac' && !postMutRb) {
    if (ctx.isStub || isReadOnlyDirectoryOrMetadataImpact(c.termEx))
      return mapFail('terminal_impact_unproven_intermediate_stub')
    if (ctx.ownTenantOnly && !ctx.vsiOk) return mapFail('bled_access_own_tenant_only')
  }
  const effInput =
    c.rawIn && !freeFormDualFallback
      ? c.rawIn
      : family === 'dual_tenant_abac' && !c.rawIn
        ? deriveHostDualTenantRawInput(
            {
              entriesById: c.exMap,
              ...(c.alias.grpLabels ? { personaRoleLabels: c.alias.grpLabels } : {}),
            },
            econCtx,
          )
        : null
  if (effInput) {
    const res = evalOracle.evaluate(
      c.fl,
      { kind: 'v8_family', family, rawInput: effInput, econCtx },
      policy,
    )
    return res.confirmed ? { ...OK, family, explicit: true } : mapFail(res.reason)
  }
  if (ctx.isStub && !postMutRb) return mapFail('terminal_impact_unproven_intermediate_stub')
  if (ctx.ownTenantOnly && !postMutRb && family !== 'temporal_revocation' && !ctx.vsiOk)
    return mapFail('bled_access_own_tenant_only')
  const ctrlAct = terminalCtrl ? actorOf(terminalCtrl) : null,
    ctrlLbl = c.alias.labelOf(ctrlAct, terminalCtrl?.actorRoleLabel)
  const ctrlMatchesTerm = Boolean(
    terminalCtrl &&
    c.termEx &&
    (c.sameCred(terminalCtrl, c.termEx) ||
      (!actorOf(c.termEx) &&
        consumedCapsOf(c.termEx).some(cap => {
          const ca = normAct(c.capIdx.actorOf(cap)),
            sa = sessionActorOf(terminalCtrl, c.capIdx)
          return Boolean(ca && sa && ca === sa)
        }))),
  )
  const ctrlValid401 = Boolean(
    terminalCtrl && ctrlAct && c.upExs.some(e => c.sameCred(terminalCtrl, e)),
  )
  const ctrlDualOk =
    !c.ti.oracleFamily ||
    parsePrivProf(ctrlAct, terminalCtrl ? roleOf(terminalCtrl) : null, ctrlLbl).isMixedDual
  const effCtrlSt = terminalCtrl ? effProtoStatus(terminalCtrl) : null
  const multiHopDualDag =
    family === 'dual_tenant_abac' &&
    ctrlDualOk &&
    ctrlMatchesTerm &&
    c.r.hops.length >= 2 &&
    ctx.hasTermEdge &&
    Boolean(
      terminalCtrl &&
      ctrlAct &&
      !ANON_RE.test(ctrlAct) &&
      (effCtrlSt === 403 || effCtrlSt === 404 || (effCtrlSt === 401 && ctrlValid401)),
    ) &&
    (ctx.foreignData || Boolean(postMutRb))
  if (multiHopDualDag || (family === 'dual_tenant_abac' && ctx.vsiOk))
    return { ...OK, family, explicit: false }
  const miss =
    family === 'economic_conservation' ? 'missing_economic_oracle_input' : 'missing_v8_oracle_input'
  return failF(`${miss} — provide terminalImpact.oracleInput.`, [
    miss,
    'terminalImpact.oracleInput',
  ])
}

/** Impact these contracts prove outside the terminal's response body (callback, executed sink, verified receipt). */
const provesOutOfBody = ({ contract }: ReceiptCtx): boolean =>
  contract === 'oob' || contract === 'browser' || contract === 'injection_or_redirect'
/**
 * c60-ed3e973280: the terminal repeats, byte for byte, the body of its bound denied control or of any 401/403 control the
 * receipt cites, so only the status differs (a soft deny). A blank or unrecorded body says nothing. Media type is ignored:
 * the same bytes are the same answer.
 */
const answersWithDenialBody = (c: ReceiptCtx, terminalCtrl: Ex | undefined): boolean => {
  const body = c.termEx ? entryResponseText(c.termEx) : null
  if (!body?.trim()) return false
  const cited = [...c.preIds.map(c.exOf), ...c.chainExs].filter(
    e => e && isCtrlArm(e) && isHttpAuthDenied(e.step.status),
  )
  return [terminalCtrl, ...cited].some(e => e && entryResponseText(e) === body)
}
/** Every scalar member `e`'s request sent, at any depth (`null`: a body that does not decode or walk whole). */
const sentScalars = (e: Ex): ReadonlyArray<readonly [string, string]> | null => {
  const sent = sentMembers(e),
    out: Array<readonly [string, string]> = []
  const walk = walkJson(sent, (v, k) => void out.push([k, String(v)]))
  return sent !== null && walk === 'complete' ? out : null
}
/**
 * The two last reads of `rb`'s object before `term`, when they are alike: one read may show the state it then moves (a
 * read flag, a view limit), so only a second one shows that reading leaves the object as it is.
 */
const steadyBaseline = (c: ReceiptCtx, rb: Ex, term: Ex): readonly [Ex, Ex] | null => {
  const follows = hostSpanFollows(c)
  const [first, last] = [...c.exMap.values()]
    .filter(e => follows(term, e) && isSuccProbe(e) && c.sameCred(e, rb) && sameWireRequest(e, rb))
    .sort((a, b) => (follows(b, a) ? -1 : follows(a, b) ? 1 : 0))
    .slice(-2)
  if (!first || !last || !follows(last, first)) return null
  const [was, now] = [readResponseJson(first), readResponseJson(last)]
  const isSteady =
    was.kind === 'parsed' && now.kind === 'parsed' && answersAlike(was.value, now.value)
  return isSteady ? [first, last] : null
}
/** The ids `term` names its object by: each minted-looking address part, and the last path segment beside one (a slug). */
const objectIdsOf = (term: Ex): readonly string[] => {
  const address = askedBy(term)?.address ?? []
  const leaf = exPath(term).split('?')[0]!.split('/').filter(Boolean).at(-1)
  const isId = (v: string): boolean => isDynamicResourceIdSegment(v)
  return address.some(isId) ? address.filter(v => isId(v) || v === leaf) : []
}
/**
 * Whether `e` is a served read of `term`'s object (or one that cannot be told apart from it): its request names the object,
 * or its answer shows it (a list may mark each record it serves as read). A request that names no object at all (an inbox)
 * and a cut or unread answer may be such a read too.
 */
const mayReadObject = (e: Ex, term: Ex): boolean => {
  if (!isEntryReadOperation(e) || isHttpDeniedOrNotFound(e.step.status)) return false
  const asked = askedBy(e),
    ids = objectIdsOf(term)
  const names = (v: string, id: string): boolean =>
    isDecimalIntKey(id) ? v === id : v.toLowerCase().includes(id.toLowerCase())
  const named = asked ? [...asked.address, ...asked.args] : []
  if (ids.length === 0 || !named.some(isDynamicResourceIdSegment)) return true
  if (named.some(v => ids.some(id => names(v, id)))) return true
  if (responseLeaves(e) !== null) return recordsNaming(e, ids).length > 0
  return plainTextOf(e) === null ? Boolean(entryResponseText(e)?.trim()) : showsAny(e, ids)
}
type JsonRecord = Readonly<Record<string, unknown>>
/** One place of the object's JSON in the two reads before the write and in the one after it. */
type Place = readonly [first: unknown, last: unknown, after: unknown]
/** Whether record `o` names one of `ids` as its own member. */
const namesOne = (o: unknown, ids: readonly string[]): boolean =>
  o !== null && typeof o === 'object' && Object.values(o).some(x => ids.includes(String(x)))
/** The place of member `m` inside `place`. */
const memberPlace = (place: Place, m: string): Place => {
  const at = (x: unknown): unknown =>
    x !== null && typeof x === 'object' && Object.hasOwn(x, m) ? (x as JsonRecord)[m] : undefined
  return [at(place[0]), at(place[1]), at(place[2])]
}
/** The outermost places whose record names one of `ids` after the write. */
const placesNaming = (place: Place, ids: readonly string[]): readonly Place[] => {
  const after = place[2]
  if (after === null || typeof after !== 'object') return []
  if (!Array.isArray(after) && namesOne(after, ids)) return [place]
  return Object.keys(after).flatMap(m => placesNaming(memberPlace(place, m), ids))
}
/** The record inside its envelopes (`{"data":{…}}`): each holds one member, and it is a record. */
const unwrapped = (place: Place, k: string): Place => {
  const after = place[2]
  if (after === null || typeof after !== 'object' || Array.isArray(after)) return place
  const [only, ...more] = Object.keys(after)
  if (only === undefined || more.length > 0 || only === k) return place
  const inner = memberPlace(place, only)
  return inner[2] !== null && typeof inner[2] === 'object' ? unwrapped(inner, k) : place
}
/**
 * Whether the object's own member `k` went to `v`: both reads before held one other value there (a clock that each read
 * moves holds two). The object's records are the outermost ones that name one of `ids`, else the one record the answer
 * is. Each must hold `k` itself, and be the same record in all three answers: a log entry or an attempt slot beside or
 * inside the record tells of a refused write, and a list window that moved on shows another record at that place.
 */
const memberWentTo = (reads: Place, ids: readonly string[], k: string, v: string): boolean => {
  const named = placesNaming(reads, ids)
  const valueOf = (x: unknown): string | null =>
    x !== null && typeof x === 'object' && !Array.isArray(x) && Object.hasOwn(x, k)
      ? JSON.stringify((x as JsonRecord)[k])
      : null
  const wentTo = ([first, last, now]: Place): boolean =>
    valueOf(first) !== null &&
    valueOf(first) === valueOf(last) &&
    valueOf(now) !== null &&
    valueOf(last) !== valueOf(now) &&
    String((now as JsonRecord)[k]) === v
  const isOneRecord = ([first, last, now]: Place): boolean =>
    ids.every(id => !namesOne(now, [id]) || (namesOne(first, [id]) && namesOne(last, [id])))
  const own = named.length > 0 ? named : [unwrapped(reads, k)]
  return own.every(p => isOneRecord(p) && wentTo(p))
}
/**
 * recall-2b1ea43404: a readback proves the write although the terminal answered like a refusal (an API that answers `{}`
 * to both). The terminal's 2xx says nothing here, so nothing but its write may explain the readback: it shows a member
 * the terminal sent, where two alike reads right before showed one other value of it at the same place. No other write may
 * have landed since the first of them, whatever its route, actor or members, nor may any other request have read the object
 * since the second. An earlier write that sent the value, under any name, may land late. The owner-planted core (`vsiOk`) holds a
 * `DELETE` alone to two alike reads: any other write it qualifies may be a member that moved on its own.
 */
const readbackProvesWrite = (c: ReceiptCtx, rb: Ex | undefined, vsiOk: boolean): boolean => {
  const term = c.termEx
  if (!rb || !term) return false
  if (vsiOk && term.step.method.toUpperCase() === 'DELETE') return true
  const baseline = steadyBaseline(c, rb, term)
  if (!baseline) return false
  const [first, last] = baseline,
    follows = hostSpanFollows(c)
  const others = [...c.exMap.values()].filter(e => e !== term && e !== rb && !follows(e, rb))
  const writes = others.filter(isMutationPossiblyLanded)
  const isOtherRead = (e: Ex): boolean =>
    !follows(last, e) && !(c.sameCred(e, rb) && sameWireRequest(e, rb)) && mayReadObject(e, term)
  if (writes.some(e => !follows(first, e)) || others.some(isOtherRead)) return false
  // An earlier write may send the value in its address (`/rename?to=`) as well as in its body.
  const sentBefore = writes.map(e => {
    const [sent, asked] = [sentScalars(e), askedBy(e)]
    return sent && asked ? [...sent.map(([, x]) => x), ...asked.address] : null
  })
  const valueIn = (e: Ex): unknown => {
    const reading = readResponseJson(e)
    return reading.kind === 'parsed' ? reading.value : undefined
  }
  const reads: Place = [valueIn(first), valueIn(last), valueIn(rb)]
  const ids = objectIdsOf(term)
  return (sentScalars(term) ?? []).some(([k, v]) => {
    const showing = (e: Ex) => recordsNaming(e, [v]).filter(o => String(o[k]) === v)
    // An answer that does not read whole is unobserved state, never an absent member.
    const shownFp = (e: Ex): string | null =>
      responseLeaves(e) === null ? null : showing(e).length > 0 ? 'shown' : 'absent'
    return (
      memberWentTo(reads, ids, k, v) &&
      sentBefore.every(sent => sent !== null && !sent.includes(v)) &&
      isBoundReadbackDelta(rb, term, c.exMap, e => shownFp(e as Ex))
    )
  })
}
/** The family verdict, then the soft-deny refusal: a family's own rejection keeps its more specific reason. */
export function dispatchDefaultV8Oracle(...args: Parameters<typeof settleDefaultV8Oracle>) {
  const settled = settleDefaultV8Oracle(...args),
    [c, terminalCtrl, postMutRb, { vsiOk }] = args
  if (settled && !settled.ok) return settled
  if (provesOutOfBody(c) || !answersWithDenialBody(c, terminalCtrl)) return settled
  if (readbackProvesWrite(c, postMutRb, vsiOk)) return settled
  return no(
    "terminal_answers_with_denial_body: the terminal body is byte-identical to a denied control's. A write is proven by " +
      'two alike owner reads right before it, no other write since the first, no other read of the object since the second, ' +
      `and one read after that shows a value it sent in that member. ${UNPROVEN_HINT}`,
    'terminal_impact_unproven',
    [UNPROVEN_HINT],
  )
}

export function selectTerminalControl(
  c: ReceiptCtx,
  postMutRb: Ex | undefined,
  termFam: string,
  tgtTenant: StrOpt,
  ctrlCtx: {
    hasExplicitVerifiedTermEdge: boolean
    entriesById: Map<string, Ex>
    attackerTenants: StrSet
    tenantAliases?: StrMap
  },
  isBoundSemDenial: (ctrl: Ex | undefined, t: Ex | undefined) => boolean,
  st: {
    termRawActor: StrOpt
    termAuthd: boolean
    termMintedCred: boolean
    termAblationIds: StrSet
    hasExpEdge: boolean
    foreignData: boolean
  },
) {
  const ablIds = c.r.causalEdges.flatMap(ed =>
    ed.kind === 'state_transition_binding' && ed.toHopId === c.termHop.hopId
      ? ed.ablationExchangeIds
      : [],
  )
  const ctrlCandidates = [...c.preIds, ...st.termAblationIds, ...c.termHop.exchangeIds, ...ablIds]
  const straddles = straddlesUpstreamWindow(c.upExs, c.idx.after, [
    ...c.preIds,
    ...st.termAblationIds,
    ...ablIds,
  ])
  const termReq = c.termEx ? decodeEntryRequest(c.termEx) : undefined,
    semCtrlIds = new Set<string>(),
    follows = hostSpanFollows(c),
    ablSet = new Set([...st.termAblationIds, ...ablIds])
  const terminalCtrl = ctrlCandidates.map(c.exOf).find((ctrl): ctrl is Ex => {
    const semDenial = isBoundSemDenial(ctrl, c.termEx),
      cReq = ctrl ? decodeEntryRequest(ctrl) : undefined
    const cRes = ctrl && cReq ? decodeEntryResponse(ctrl, cReq) : undefined
    const effSt = ctrl ? (semDenial ? effProtoStatus(ctrl, cReq) : ctrl.step.status) : null
    const allowedStatus =
      ctrl &&
      (semDenial ||
        isHttpDeniedOrNotFound(ctrl.step.status) ||
        // S1-RK2: an anon login wall (auth_bypass parity) denies an unauthenticated terminal only, never an authd one.
        (!st.termAuthd && c.termEx !== undefined && isAnonLoginWall(ctrl, c.termEx)) ||
        (st.termAblationIds.has(ctrl.exchangeId) &&
          outcomeIsAblationDenial(foldStatus(ctrl.step.status))))
    const cFor404 =
      ctrl && effSt === 404 && ctrl.step.status !== 404
        ? { ...ctrl, step: { ...ctrl.step, status: 404 } }
        : ctrl
    const structArgsOk =
      !ctrl ||
      !c.termEx ||
      !cReq ||
      !termReq ||
      !isStructuredEnvelopeTransport(termReq.transport) ||
      protocolControlArgsMatch(ctrl, c.termEx, cReq, termReq).matched
    if (
      !ctrl ||
      !allowedStatus ||
      !structArgsOk ||
      straddles(ctrl) ||
      isPreCreationNonexistenceControl(
        cFor404!,
        c.termEx?.entityId ?? ctrl.entityId,
        c.exMap.values(),
      ) ||
      (c.termEx && ctrl.exchangeId === c.termEx.exchangeId) ||
      // QA-7D9F4030B n11: a terminal-hop or declared pre-chain control completed before the terminal was sent, so its
      // denial never reflects the terminal's own effect (a post-DELETE 404 is no clean denied control); a straddling,
      // later or unordered arm binds nothing. Clean-session ablation replays run their own state (`straddles` rule).
      (c.termEx && !ablSet.has(ctrl.exchangeId) && !follows(c.termEx, ctrl)) ||
      c.nonTermSet.has(ctrl.exchangeId) ||
      (!isCtrlArm(ctrl) &&
        !(
          st.termAblationIds.has(ctrl.exchangeId) &&
          (c.termEx
            ? creditsCleanAblation(ctrl, c.termEx, c.custodyOf)
            : creditsClean(ctrl, c.custodyOf))
        )) ||
      Boolean(
        ctrl.origin?.trim() &&
        (!normOrigin(ctrl.origin) ||
          normOrigin(ctrl.origin) !== normOrigin(c.termHop.target.origin)),
      ) ||
      (c.termEx && !originsAgree(ctrl, c.termEx)) ||
      (c.termEx && cReq && termReq && !protocolOperationsAgree(cReq, termReq, ctrl, c.termEx))
    )
      return false
    const cRaw = actorOf(ctrl),
      isCapCtrl = isCapRef(cRaw)
    if (isCapCtrl && cRaw !== st.termRawActor && !c.isLogin(cRaw)) return false
    const anonFor401 = !cRaw || ANON_RE.test(cRaw) || (isCapCtrl && cRaw !== st.termRawActor)
    const cAuthInTarget = c.authIn(
      cRaw,
      roleOf(ctrl),
      c.alias.labelOf(cRaw, ctrl.actorRoleLabel),
      tgtTenant,
    )
    const termTargetsOwn = Boolean(
      c.termEx &&
      tgtTenant &&
      (parsePrivProf(
        st.termRawActor,
        roleOf(c.termEx),
        c.alias.labelOf(st.termRawActor, c.termEx.actorRoleLabel),
      ).allTenants.has(tgtTenant) ||
        c.tenantOf(c.termEx) === tgtTenant),
    )
    const peerSt = cReq?.transport === 'next-action' ? ctrl.step.status : effSt
    const sameTenantPeer = Boolean(
      c.r.hops.length >= 2 &&
      st.hasExpEdge &&
      peerSt === 403 &&
      c.termEx &&
      st.foreignData &&
      !cAuthInTarget &&
      !termTargetsOwn &&
      c.tenantOf(ctrl) &&
      c.tenantOf(ctrl) === c.tenantOf(c.termEx) &&
      cleanExactPath(exPath(ctrl)) === cleanExactPath(exPath(c.termEx)),
    )
    const mintedCredCtrl =
      st.termMintedCred &&
      !isCapCtrl &&
      Boolean(normAct(cRaw)) &&
      c.upExs.some(u => c.sameCredAl(ctrl, u))
    if (
      (effSt === 401 && st.termAuthd && anonFor401) ||
      (st.termAuthd &&
        !mintedCredCtrl &&
        (!c.termEx || (!c.sameCredAl(ctrl, c.termEx) && !sameTenantPeer)))
    )
      return false
    // QA-P1 c60-ae7d119643: a dot-segment spelling binds only as an explicit 401/403 auth denial on the same object
    // (entity id, request plane, body args); a non-normalizing server's 404 on that spelling is no denied control.
    const termEid = c.termEx?.entityId?.trim() ?? '',
      ctrlEid = ctrl.entityId?.trim() ?? ''
    const dotNorm = Boolean(
      c.termEx &&
      !outcomeIsNotFound(foldStatus(ctrl.step.status)) &&
      isHttpAuthDenied(effSt) &&
      !(termEid && ctrlEid && termEid.toLowerCase() !== ctrlEid.toLowerCase()) &&
      addressesClaimObject(ctrl, c.termEx, termEid || ctrlEid) &&
      originsAgree(ctrl, c.termEx) &&
      protocolOperationsAgree(cReq!, termReq!, ctrl, c.termEx) &&
      ctrl.step.method.toUpperCase() === c.termEx.step.method.toUpperCase() &&
      canonicalNonAuthQuery(exPath(ctrl)) === canonicalNonAuthQuery(exPath(c.termEx)) &&
      matchesNormalizedDotSegmentPath(exPath(ctrl), exPath(c.termEx)),
    )
    const bound = Boolean(
      (c.termEx && (matchesBoundTerminalControl(cFor404!, c.termEx, ctrlCtx) || dotNorm)) ||
      (!semDenial && postMutRb && matchesBoundTerminalControl(cFor404!, postMutRb, ctrlCtx)),
    )
    if (bound && semDenial) semCtrlIds.add(ctrl.exchangeId)
    return bound
  })
  const matchesBound = (ctrl: Ex, ref: Ex) => matchesBoundTerminalControl(ctrl, ref, ctrlCtx)
  const ctrlRejectReasons = terminalCtrl
    ? []
    : diagnoseRejectedTerminalControls(
        ctrlCandidates,
        c.exMap,
        c.termEx,
        postMutRb,
        termFam,
        st.termRawActor,
        st.termAuthd,
        c.nonTermSet,
        st.termAblationIds,
        st.hasExpEdge,
        st.foreignData,
        c.r.hops.length,
        c.capIdx,
        {
          normRouteFam,
          matchesNormalizedCtrlPath,
          matchesBoundTerminalControl: matchesBound,
          sameCredIdentity,
          probeTenantOf,
          isLoginCap,
          custodyOf: c.custodyOf,
        },
      )
  const straddled = terminalCtrl ? [] : straddleRejectReasons(ctrlCandidates.map(c.exOf), straddles)
  return { terminalCtrl, semCtrlIds, ctrlRejectReasons: [...straddled, ...ctrlRejectReasons] }
}

export function verifyEmbeddedProofs(c: ReceiptCtx) {
  const inHop = (ids: StrArr, allow: StrArr) => {
    const s = new Set(allow)
    return ids.every(id => s.has(id))
  }
  const evalOne = (pr: ProofReceipt, hop: HopReceipt, label: string) => {
    if (
      !inHop(pr.exchangeIds, hop.exchangeIds) ||
      !inHop(pr.oobEventIds, hop.oobEventIds) ||
      !inHop(pr.browserTraceIds, hop.browserTraceIds)
    ) {
      return {
        ok: false as const,
        reason: `${label} cites exchange/OOB/trace ID outside hop "${hop.hopId}".`,
        rejectedBy: 'embedded_receipt_unbound',
      }
    }
    const clean = sanitizeEmbeddedProofReceipt(pr)
    const shRes = resolveOracleEvaluator(c.opt).evaluate(
      c.fl,
      { kind: 'single_hop', receipt: clean },
      {
        ...(c.opt.signingKey !== undefined ? { signingKey: c.opt.signingKey } : {}),
        strictHostDerivation: true,
        ...(c.r.hops.length >= 2 ? { derivedCredentialProvenance: 'composite_dag' as const } : {}),
      },
    )
    const ver = shRes.singleHop ?? {
      confirmed: shRes.confirmed,
      vulnClass: clean.vulnClass,
      rule: 'none' as const,
      reason: shRes.reason,
      observed: clean.claimedDelta,
      expected: 'host-custody verified terminal receipt',
    }
    return ver.confirmed
      ? { ...OK, ver }
      : { ok: false as const, reason: ver.reason, rejectedBy: 'embedded_receipt_rejected', ver }
  }
  let termVer: ReceiptVerification | undefined
  for (const h of c.r.hops) {
    if (
      !h.proofReceipt ||
      (h.hopId === c.termHop.hopId && c.ti.proofReceipt && h.proofReceipt === c.ti.proofReceipt)
    )
      continue
    const hr = evalOne(h.proofReceipt, h, `hop "${h.hopId}" proofReceipt`)
    if (!hr.ok)
      return {
        ...no(hr.reason, hr.rejectedBy),
        ...(hr.ver ? { terminalVerification: hr.ver } : {}),
      }
  }
  if (c.ti.proofReceipt) {
    const prContract = resolveTerminalContract(c.ti.proofReceipt.vulnClass)
    const maSkew =
      isMissingAuthenticationLabel(c.ti.proofReceipt.vulnClass) !==
      isMissingAuthenticationLabel(c.cls)
    if (!c.contract || !prContract || prContract !== c.contract || maSkew) {
      return no(
        `terminal_proof_class_mismatch: proofReceipt.vulnClass "${c.ti.proofReceipt.vulnClass}" ` +
          `is incompatible with terminalVulnClass "${c.r.terminalVulnClass}".`,
        'terminal_proof_class_mismatch',
      )
    }
    const tr = evalOne(c.ti.proofReceipt, c.termHop, 'terminalImpact.proofReceipt')
    termVer = tr.ver
    if (!tr.ok)
      return {
        ...no(tr.reason, tr.rejectedBy),
        ...(termVer ? { terminalVerification: termVer } : {}),
      }
  }
  return { ...OK, terminalVerification: termVer }
}
