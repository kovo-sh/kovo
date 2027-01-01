import {
  isHttp2xx as is2xx,
  isHttpAuthDenied,
  isHttpDeniedOrNotFound,
} from '../fact-graph/predicates.ts'
import { stepReadsState } from '../../oracle-invariants.ts'
import { isAuthBoundaryTerminalLabel } from '../../oracle-spec.ts'
import {
  canonicalPathSegments,
  canonicalTenantOf,
  evaluateMixedDualMutationReadbackGuard,
  evaluateRoleMutationProtectedEffectGuard,
  isCleanDeniedExactTextTerminalControl,
  matchesBoundTerminalControl,
  normalizeCompositeTerminalEndpoint as normRouteFam,
  parsePersonaPrivilegeProfile as parsePrivProf,
  summarizeCtrlRejectReasons,
} from '../../composite-terminal.ts'
import { isCredentialIssuanceSegments } from '../support/conversion-guards.ts'
import { isMissingAuthenticationLabel } from '../causal/anon-create-entitlement.ts'
import * as HO from '../support/host-order.ts'
import { extractNextActionFlightData } from '../../core/http/next-flight.ts'
import {
  CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON,
  ZERO_DELTA_READBACK_REASON,
  collectMintedCapabilities,
  evaluateBaselineDisclosureInvariant,
  evaluateKernelInvariants,
  evaluateStateWitnessInvariant,
  isCommittedNonSuccessShape,
  isCredentiallessEntry,
  isDagMintedCredential,
  isSinglePrincipalChain,
  isSyntheticSentinelCredentiallessEntry,
  mintsNewId,
  isAnonEquivalentEntry,
  SAME_PERSONA_SELF_FLOW_REASON as SPSF,
} from '../invariants/index.ts'
import {
  decodeEntryRequest,
  isBoundProtocolSemanticDenial,
  isEntryReadOperation,
  isMutationPossiblyLanded,
  isProtocolSucceedingEntry as isSuccProbe,
} from '../support/protocol-entry-codec.ts'
import type { ReceiptVerification } from '../../proof-receipt.ts'
import {
  evaluateOwnScopeTerminalGuard,
  holdsOwnTenantOnlyVeto,
  isCapabilityMintReadback,
  isJobOrHandleStub,
  readbackStateFingerprint,
  scanTenantMarkers,
  type V8OracleFamily,
} from '../../v8-oracle-families.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { jsonReadingsOf, wireBodyOf } from '../../protocol/wire-payload.ts'
import { declaredBodyBytes } from '../evidence-view/wire-completeness.ts'
import { canonicalNonAuthQuery, cleanExactPath } from '../../v8-oracle-hydrate.ts'
import {
  no,
  exRoute,
  V8_ORACLE_FAMILY_SET,
  UNPROVEN_HINT,
  MA_PROOF_REQUIRED,
  type Ex,
  hasEntryBody,
  isStubResp,
  exPath,
  isCapRef,
  actorOf,
  hasAsyncTermEdge,
  oobBoundToProbes,
  ANON_RE,
  type VerifiedEdgeResult,
  isExecArm,
  effectiveCtrlEntryView,
  OK,
  lc,
  isFiniteTs,
  emittedCapsOf,
  MUT_CTRL_HINT,
  normOrigin,
  ui,
  roleOf,
} from './composite-receipt-1.ts'
import type { ReceiptCtx, ProvenanceOk } from './composite-receipt-3.ts'
import { offOriginExecutingTrace } from './composite-receipt-2.ts'
import {
  verifyEmbeddedProofs,
  selectTerminalControl,
  dispatchDefaultV8Oracle,
  hostSpanFollows,
} from './composite-receipt-5.ts'

/**
 * Veto polarity of `readbackStateFingerprint`: whether some reading of the two responses is one representation. A side
 * with no single reading (`null`: a broker cut, a repeated key, a refused JSON-shaped body) may hold anything, so it
 * may equal the other, except a whole empty body, or an opening `<` (no JSON document starts so) beside decoded JSON.
 * Whole and empty means observed so: an unrecorded body, a cut mark or a contradicting `Content-Length` proves neither.
 */
function mayServeSameState(a: Ex['step'], b: Ex['step']): boolean {
  const aFp = readbackStateFingerprint(a),
    bFp = readbackStateFingerprint(b)
  if (aFp === bFp) return true
  if (aFp !== null && bFp !== null) return false
  const unread = aFp === null ? a : b
  if (unread.json !== undefined) return true
  if (typeof unread.body !== 'string') return true
  const text = unread.body.trimStart()
  if (text === '') {
    const declared = declaredBodyBytes(Object.entries(unread.responseHeaders ?? {}))
    return (
      carriesBrokerCutMark(unread.responseHeaders) ||
      (declared !== null && declared !== unread.body.length)
    )
  }
  return !(text.startsWith('<') && (aFp ?? bFp)?.startsWith('json:'))
}

/**
 * Whether a declared control shows `read`'s own session refused the same request on the state `read` was served from:
 * sent after every write that may have landed before `read`, and done before `read` was sent. A refusal that predates
 * such a write proves nothing: the write may be what entitled the reader, whoever sent it (a grant by a colleague, or
 * the reader accepting one). A `GET` may write too (an emailed accept link), so any answered read counts, except one of
 * this same listing. A `401` refuses the credential, not the principal; a refusal of another session of the reader's
 * account (another tenant, a narrower key) says nothing about the session that read.
 */
function refusedSinceEveryWrite(
  c: ReceiptCtx,
  attackerTenants: ReadonlySet<string>,
  read: Ex,
): boolean {
  const follows = hostSpanFollows(c),
    ctx = {
      hasExplicitVerifiedTermEdge: false,
      entriesById: c.exMap,
      attackerTenants,
      ...(c.alias.tenantAliases ? { tenantAliases: c.alias.tenantAliases } : {}),
    }
  const refusals = [...c.preIds, ...c.termHop.exchangeIds]
    .map(c.exOf)
    .filter(
      (e): e is Ex =>
        e !== undefined &&
        e.step.arm === 'control' &&
        e.step.status !== 401 &&
        isHttpDeniedOrNotFound(e.step.status) &&
        c.sameCredAl(e, read) &&
        follows(read, e) &&
        matchesBoundTerminalControl(e, read, ctx),
    )
  if (refusals.length === 0) return false
  const mayHaveWritten = (e: Ex): boolean =>
    isMutationPossiblyLanded(e) ||
    (isEntryReadOperation(e) &&
      !isHttpDeniedOrNotFound(e.step.status) &&
      !matchesBoundTerminalControl(e, read, ctx))
  const writes = [...c.exMap.values()].filter(
    e => e !== read && !follows(e, read) && mayHaveWritten(e),
  )
  return refusals.some(ctl => writes.every(w => follows(ctl, w)))
}

/**
 * Veto only: whether the answer is a job / handle stub in every reading it has. A text that repeats a key has two
 * (first-wins, last-wins) and `isStubResp` types neither, so each is tested on its own. When they disagree the veto is
 * silent: a deleted record that writes an empty placeholder before the real value (`"title":"","title":"Plan"`) is a
 * stub only in its first-wins reading.
 */
function isStubAnswer(e: Ex, payload: unknown, strict?: boolean): boolean {
  if (isStubResp(e, payload, strict)) return true
  const wire = wireBodyOf(e.step.body),
    { status, method } = e.step
  return (
    wire.kind === 'json_duplicate_key' &&
    jsonReadingsOf(wire).every(json =>
      isJobOrHandleStub(json, undefined, status, method, exRoute(e), undefined, strict),
    )
  )
}

export function verifyTerminalImpactGate(
  c: ReceiptCtx,
  prov: ProvenanceOk,
  explicitEdgeCount: number,
  suppStart: number,
):
  | {
      ok: true
      terminalVerification?: ReceiptVerification
      terminalOracleFamily?: V8OracleFamily | string
      terminalEndpoint?: string
    }
  | {
      ok: false
      reason: string
      rejectedBy?: string
      missingEvidence?: string[]
      terminalVerification?: ReceiptVerification
    } {
  const { attackerTenants, owned } = prov,
    { termEx, termHop, contract, cls } = c
  const effSummary = c.ti.summary !== undefined ? c.ti.summary : c.ti.claimedImpact
  if (effSummary.replace(/\s+/g, '').length < 12)
    return no(
      'terminal_impact_summary_missing: terminalImpact.summary must be a meaningful non-empty description (>= 12 non-whitespace chars).',
      'terminal_impact_summary_missing',
      ['terminal_impact_summary_missing'],
    )
  if (c.ti.terminalExchangeId && !termHop.exchangeIds.includes(c.ti.terminalExchangeId))
    return no(
      `terminalExchangeId "${c.ti.terminalExchangeId}" does not belong to terminal hop "${termHop.hopId}".`,
      'terminal_exchange_invalid',
      ['terminal_exchange_in_final_hop'],
    )
  const terminalEndpoint = (termEx ? exRoute(termEx) : (termHop.target.pathAndQuery ?? '')).trim(),
    termFam = normRouteFam(terminalEndpoint, termEx?.entityId)
  const embRes = verifyEmbeddedProofs(c)
  if (!embRes.ok) return embRes
  const termVer = embRes.terminalVerification,
    withVer = termVer ? { terminalVerification: termVer } : {}
  // C82-W2K: the host terminal hook never maps a class. An unmapped class rejects before the hook runs, so a hook
  // confirming it can never circumvent `terminal_class_unmapped`; the hook vetoes, and attests only within a mapped contract.
  if (!contract) {
    const r = `terminal_class_unmapped: "${c.r.terminalVulnClass}" is not in TERMINAL_CLASS_CONTRACT.`
    return { ...no(r, 'terminal_class_unmapped', ['mapped_terminal_vuln_class']), ...withVer }
  }
  const customV = c.opt.verifyTerminalImpact?.(c.r, c.tx)
  if (customV && !customV.confirmed) return { ...no(customV.reason), ...withVer }
  const customOk = Boolean(customV)
  const customFam = customV
    ? (customV.family ??
      c.ti.oracleFamily ??
      (V8_ORACLE_FAMILY_SET.has(cls) ? (cls as V8OracleFamily) : undefined))
    : undefined
  const failUnproven = (reason = UNPROVEN_HINT, extra?: string[], hint = UNPROVEN_HINT) => ({
    ...no(reason, 'terminal_impact_unproven', extra ? [...extra, hint] : [hint]),
    ...withVer,
  })
  // CWE-306 settles ONLY via a confirmed 1-hop missing-auth kernel proof (fresh distinct minted id), which then owns persisted-mutation evidence.
  const isMa = isMissingAuthenticationLabel(cls)
  if (
    isMa &&
    !(
      c.r.hops.length === 1 &&
      termVer?.confirmed &&
      isMissingAuthenticationLabel(termVer.vulnClass) &&
      typeof termVer.evidence?.mintedIdKey === 'string'
    )
  )
    return failUnproven(MA_PROOF_REQUIRED)
  const citedSteps = c.chainExs.map(e => e.step),
    isMintReadback = (e: Ex): boolean =>
      isCapabilityMintReadback(e.step, citedSteps, refusedSinceEveryWrite(c, attackerTenants, e))
  const stubPayloadOf = (e: Ex): unknown =>
    e.step.json ?? extractNextActionFlightData(e.step.responseHeaders, e.step.body, e.origin)
  const isStubEntry = (e: Ex): boolean =>
    hasEntryBody(e) && (isStubAnswer(e, stubPayloadOf(e)) || isMintReadback(e))
  const { kt: termKnownTenants, target: tgtTenant } = c.targetFor(c.opt.personaRoleLabels)
  const isOwnTenantOnly = (e: Ex): boolean =>
    attackerTenants.size > 0 &&
    holdsOwnTenantOnlyVeto(
      scanTenantMarkers(e.step.json, e.step.body, false, termKnownTenants),
      t => attackerTenants.has(canonicalTenantOf(t, c.alias.tenantAliases)),
    )
  const rbCandIds =
    c.rbIds.length === 0 && c.ti.proofReceipt && c.r.hops.length === 1
      ? c.ti.proofReceipt.exchangeIds.filter(id => {
          const e = c.exOf(id),
            f = e ? normRouteFam(exRoute(e)) : ''
          return (
            Boolean(f && termFam) &&
            (f === termFam || f.startsWith(`${termFam}/`) || termFam.startsWith(`${f}/`))
          )
        })
      : c.rbIds
  const { postMutRb, rejectedZeroDelta } = evaluateStateWitnessInvariant({
    postChainReadbackIds: rbCandIds,
    termEx,
    entriesById: c.exMap,
    isCrossTenantCls: c.isCross,
    isOwnTenantOnly,
    hasEntryBody,
    isStubEntry,
    terminalIsStateRead: Boolean(
      termEx &&
      (isEntryReadOperation(termEx) || stepReadsState(termEx.step)) &&
      !isCredentialIssuanceSegments(canonicalPathSegments(exPath(termEx))),
    ),
  })
  const roleMutErr = evaluateRoleMutationProtectedEffectGuard({
    termEx,
    normCls: cls,
    contract,
    postRbIds: c.rbIds,
    preChainControlIds: c.preIds,
    chainExchangeIds: c.chainIds,
    entriesById: c.exMap,
    hasEntryBody,
    isStubEntry,
    sameActor: (a, b) => c.sameCred(a, b) || c.sameAcct(a, b),
    isAuthenticated: e =>
      !isCredentiallessEntry(e) &&
      Boolean(c.actorOfCap(e)) &&
      ((e.step.actor.auth as string | undefined) !== 'none' || isCapRef(actorOf(e))),
  })
  const termEdgeOf = (ch: string) => hasAsyncTermEdge(c.r, c.ves, termHop.hopId, ch),
    hasPollEdge = termEdgeOf('poll_convergence')
  const termProbes = termHop.exchangeIds.map(id => c.exOf(id)!).filter(e => e.step.arm === 'probe')
  const hasBoundOob =
    contract === 'oob' &&
    (termEdgeOf('oob_relay') ||
      termHop.oobEventIds.some(id => oobBoundToProbes(c.idx.oobById.get(id), termProbes)))
  // Every executing trace the terminal cites renders on its hop origin; a foreign executing trace binds nothing.
  const termOrigin = normOrigin(termHop.target.origin)
  const offOriginExec = offOriginExecutingTrace(
    termHop.browserTraceIds,
    c.idx.tracesById,
    termOrigin,
  )
  const hasBoundBrowser =
    (contract === 'browser' &&
      offOriginExec === null &&
      termHop.browserTraceIds.some(id => (c.idx.tracesById.get(id)?.sinks?.length ?? 0) > 0)) ||
    (contract === 'oob' && termEdgeOf('browser_trace'))
  const hasBody = Boolean(termEx && hasEntryBody(termEx))
  const prHasStub = Boolean(
    c.ti.proofReceipt?.exchangeIds.some(id => {
      const e = c.exOf(id)
      return Boolean(e && e.step.arm !== 'control' && is2xx(e.step.status) && isStubEntry(e))
    }),
  )
  let isStub = Boolean(termEx && isStubEntry(termEx)) || prHasStub
  // S1-RK1: a declared committed non-success write (PRG / `500`) of the terminal hop stands only on the strict readback.
  const committedTerm = Boolean(
    termEx &&
    isCommittedNonSuccessShape(termEx) &&
    termHop.exchangeIds.includes(termEx.exchangeId) &&
    postMutRb,
  )
  if (
    c.ti.terminalExchangeId &&
    (!termEx || termEx.step.arm !== 'probe' || !(isSuccProbe(termEx) || committedTerm))
  ) {
    return failUnproven(
      `terminalExchangeId "${c.ti.terminalExchangeId}" is not a succeeding probe exchange.`,
    )
  }
  if (
    termEx &&
    (termEx.evidenceRole === 'host_capability_op' || termEx.evidenceRole === 'host_crypto_op')
  )
    return failUnproven()
  const hasPostMutation = Boolean(postMutRb),
    termRawActor = termEx ? actorOf(termEx) : null
  const termAuthd = Boolean(termRawActor && !ANON_RE.test(termRawActor))
  const isEconomicTerminal =
    contract === 'v8_economic' ||
    (!customOk &&
      contract === 'auth_or_logic' &&
      c.famRes.ok &&
      c.famRes.family === 'economic_conservation' &&
      !isAuthBoundaryTerminalLabel(cls))
  const isPrecondEdge = (ve: VerifiedEdgeResult): boolean =>
    ve.evidence?.bindingMode === 'decorative' ||
    (!isEconomicTerminal && ve.evidence?.bindingMode === 'state_precondition')
  const liveTE = (e: VerifiedEdgeResult): boolean =>
    !isPrecondEdge(e) && e.toHopId === termHop.hopId && e.verified
  const hasTermEdge = c.ves.some(e => {
    if (!liveTE(e)) return false
    const ce = c.r.causalEdges[e.edgeIndex],
      ev = e.evidence
    return (
      e.edgeIndex < explicitEdgeCount ||
      e.kind === 'derived_crypto_binding' ||
      (e.kind === 'value_binding' &&
        Boolean(
          (ce as { capabilityHandle?: string } | undefined)?.capabilityHandle ||
          e.edgeIndex < suppStart,
        )) ||
      (e.edgeIndex < suppStart &&
        ((e.kind === 'state_transition_binding' && !ev?.bindingMode) ||
          (e.kind === 'async_pivot_binding' &&
            ce?.kind === 'async_pivot_binding' &&
            ((ce.channel === 'poll_convergence' && Boolean(ev?.pollRecordId)) ||
              (ce.channel === 'async_job' && Boolean(ev?.correlationId))))))
    )
  })
  const hasExpEdge = c.ves.some(e => liveTE(e) && e.edgeIndex < explicitEdgeCount)
  const hasTermCrypto = c.ves.some(
    e => e.toHopId === termHop.hopId && e.kind === 'derived_crypto_binding' && e.verified,
  )
  const recordedReads = {
    entries: [...c.exMap.values()],
    sameCred: c.sameCredAl,
    follows: hostSpanFollows(c),
  }
  const disclose = (stub: boolean, cleanDeniedCtrl = false, up = c.upExs) =>
    evaluateBaselineDisclosureInvariant({
      termEx,
      attackerTenants,
      isStub: stub,
      hasBody,
      upstreamEntries: up,
      hasPostMutation,
      hasVerifiedMultiHopTermEdge: c.r.hops.length >= 2 && hasExpEdge,
      ...(c.alias.tenantAliases ? { tenantAliases: c.alias.tenantAliases } : {}),
      hasCleanDeniedTerminalControl: cleanDeniedCtrl,
      textExportCorroborationEntries: c.corrobExs,
      recordedReads,
    })
  let {
    ownTenantOnly,
    hasForeignTenantData: foreignData,
    reflectedTenantOnly,
    crossTenantSatisfied,
    readOnlyMetadataImpact,
  } = disclose(isStub)
  const redisclose = (stub: boolean, cleanDeniedCtrl = false): void => {
    ;({
      ownTenantOnly,
      hasForeignTenantData: foreignData,
      reflectedTenantOnly,
      crossTenantSatisfied,
    } = disclose(stub, cleanDeniedCtrl))
  }
  const termStEdges = c.ves.filter(
    ve => ve.verified && ve.kind === 'state_transition_binding' && ve.toHopId === termHop.hopId,
  )
  const ablIdsOf = (es: VerifiedEdgeResult[]) =>
    new Set(
      es
        .map(ve => ve.evidence?.ablationExchangeId)
        .filter((id): id is string => typeof id === 'string' && id.length > 0),
    )
  const termAblationIds = ablIdsOf(termStEdges.filter(ve => !isPrecondEdge(ve))),
    precondAblIds = ablIdsOf(termStEdges.filter(isPrecondEdge))
  const upMintedCaps = collectMintedCapabilities(c.nonTermExs.filter(e => isExecArm(e)))
  const termMintedCred = isDagMintedCredential(
    termEx,
    termRawActor,
    upMintedCaps,
    k => c.isLogin(k) && Boolean(c.capIdx.loginActorOf(k)?.actor),
  )
  const ctrlCtx = {
    hasExplicitVerifiedTermEdge: hasExpEdge,
    entriesById: c.exMap,
    attackerTenants,
    ...(c.alias.tenantAliases ? { tenantAliases: c.alias.tenantAliases } : {}),
  }
  const isBoundSemDenial = (ctrl: Ex | undefined, t: Ex | undefined) =>
    isBoundProtocolSemanticDenial(ctrl, t, {
      termAuthd,
      termMintedCred,
      hasVerifiedTermEdge: hasTermEdge,
      samePrincipal: Boolean(ctrl && t && c.sameCredAl(ctrl, t)),
    })
  const { terminalCtrl, semCtrlIds, ctrlRejectReasons } = selectTerminalControl(
    c,
    postMutRb,
    termFam,
    tgtTenant,
    ctrlCtx,
    isBoundSemDenial,
    { termRawActor, termAuthd, termMintedCred, termAblationIds, hasExpEdge, foreignData },
  )
  // pmr-6ec249b20d39: the owner-planted core's refusal is final: no later arm may qualify the chain.
  if (owned.kind === 'refused' || (owned.kind === 'not_claimed' && owned.planted !== null))
    return failUnproven(owned.reason)
  const vsi = owned.kind === 'qualified' ? owned : null,
    vsiOk = vsi !== null,
    effTCtl = terminalCtrl ?? vsi?.deniedControl
  const effPostMutRb = postMutRb ?? vsi?.postMutationReadback
  const effPostMut = Boolean(effPostMutRb),
    effCleanCtrl = Boolean(effTCtl)
  // BH-61ab3307a n8: the decoded protocol status overrides the raw one ONLY for a control bound as a semantic denial
  // (the selector's semCtrlIds, or isBoundSemDenial for the victim-setup control); a raw-status-selected control keeps
  // its raw status, so an unbound envelope status can never un-stub the terminal or pose as a 401/403 control.
  const effCtrlSemantic = Boolean(
    effTCtl &&
    decodeEntryRequest(effTCtl).transport !== 'next-action' &&
    (semCtrlIds.has(effTCtl.exchangeId) || isBoundSemDenial(effTCtl, termEx)),
  )
  const effCtrlView = effectiveCtrlEntryView(effTCtl, effCtrlSemantic),
    effCtrlStatus = effCtrlView?.step.status ?? null
  // BH-61ab3307a n9: only a denial bound to the terminal target itself (not to a post-mutation readback) un-stubs it.
  if (
    isStub &&
    effCtrlView &&
    isHttpAuthDenied(effCtrlStatus) &&
    termEx &&
    matchesBoundTerminalControl(effCtrlView, termEx, ctrlCtx) &&
    !c.ti.proofReceipt &&
    !isStubAnswer(termEx, stubPayloadOf(termEx), true) &&
    !isMintReadback(termEx)
  ) {
    isStub = false
    redisclose(false)
  }
  // The owner-planted core already read what the owner wrote in the terminal's answer, so that answer is no stub.
  if (isStub && vsiOk && termEx && isEntryReadOperation(termEx)) {
    isStub = false
    redisclose(false)
  }
  if (termEx && !foreignData && isCleanDeniedExactTextTerminalControl(effCtrlView, termEx))
    redisclose(isStub, true)
  const v8Default = customOk
    ? null
    : dispatchDefaultV8Oracle(c, effTCtl, effPostMutRb, {
        terminalEndpoint,
        termFam,
        isStub,
        ownTenantOnly,
        foreignData,
        hasTermEdge,
        ctrlRejectReasons,
        vsiOk,
      })
  if (v8Default && !v8Default.ok) return { ...v8Default, ...withVer }
  const okTerm = (rawFam?: V8OracleFamily | string) => {
    const fam = rawFam ?? customFam
    return {
      ...OK,
      ...withVer,
      ...(fam ? { terminalOracleFamily: fam } : {}),
      ...(terminalEndpoint ? { terminalEndpoint } : {}),
    }
  }
  const customEvOk = customOk && Boolean(termEx || effPostMut) && (!isStub || effPostMut),
    prOk = Boolean(c.ti.proofReceipt && termVer?.confirmed)
  const reqMsg = (m: string) => failUnproven(`Class "${c.r.terminalVulnClass}" requires a ${m}.`)
  if (contract === 'oob') {
    return hasBoundOob ||
      hasBoundBrowser ||
      (hasPollEdge && Boolean(termEx && hasBody && !isStub)) ||
      customEvOk ||
      prOk
      ? okTerm()
      : reqMsg(
          'hop-bound OOB callback, converged poll with bound terminal evidence, or verified proofReceipt',
        )
  }
  if (contract === 'browser' && offOriginExec !== null)
    return failUnproven(
      `Terminal hop "${termHop.hopId}" cites an executing browser trace off its origin "${termHop.target.origin}".`,
    )
  if (contract === 'browser')
    return hasBoundBrowser || customEvOk || prOk
      ? okTerm()
      : reqMsg('hop-bound browser sink trace or verified proofReceipt')
  if (contract === 'injection_or_redirect')
    return (customEvOk || prOk) && !isStub
      ? okTerm()
      : reqMsg('verified class-matched proofReceipt')
  if (!termEx)
    return failUnproven(`Terminal hop "${termHop.hopId}" has no succeeding terminal evidence.`)
  const stubUnproven = isStub && !isMa
  if (rejectedZeroDelta) return failUnproven(ZERO_DELTA_READBACK_REASON)
  if (stubUnproven && !effPostMut) return failUnproven(roleMutErr ?? undefined)
  const crossOrReplay = c.isCross || contract === 'v8_pivot' || contract === 'v8_crypto'
  const shProofOk = Boolean(prOk && c.r.hops.length === 1 && !v8Default)
  const termArm = HO.clockArmOf(termEx)
  const dagMintedCaps = new Set<string>(),
    unprovenAttCaps = new Set<string>()
  for (const att of termEx.cryptoAttestations ?? []) {
    const minted =
      isFiniteTs(att.timestampMs) &&
      isFiniteTs(termEx.timestampMs) &&
      c.r.hops.some(h =>
        h.exchangeIds.some(id => {
          const e = c.exOf(id)
          return Boolean(
            e &&
            e.exchangeId !== termEx.exchangeId &&
            isExecArm(e, h.hopId === termHop.hopId) &&
            is2xx(e.step.status) &&
            HO.instantBetweenSpans(HO.clockArmOf(e), att.timestampMs, termArm) &&
            emittedCapsOf(e).includes(att.derivedFromCapabilityId),
          )
        }),
      )
    ;(minted ? dagMintedCaps : unprovenAttCaps).add(att.derivedFromCapabilityId)
  }
  for (const cap of unprovenAttCaps) dagMintedCaps.delete(cap)
  const forgedWhErr = evaluateKernelInvariants({
    cryptoForgery: {
      normCls: cls,
      hopCount: c.r.hops.length,
      verifiedEdgeCount: c.ves.length,
      singleHopProofOk: shProofOk,
      termEx,
      terminalCtrl: effTCtl,
      preChainControlIds: c.preIds,
      entriesById: c.exMap,
      hasTermDerivedCrypto: hasTermCrypto,
      hostVerifiedCryptoOracle: contract === 'v8_crypto' && Boolean(v8Default?.explicit),
      dagMintedCaps,
    },
  }).firstViolation?.reason
  if (forgedWhErr) return failUnproven(forgedWhErr)
  if (ownTenantOnly && !effPostMut && !vsiOk && (crossOrReplay || !effCleanCtrl))
    return failUnproven()
  if (isEconomicTerminal && !customOk) {
    return v8Default?.explicit && v8Default.family === 'economic_conservation'
      ? okTerm('economic_conservation')
      : failUnproven(
          'economic_conservation requires verified host-derived conservation oracle input.',
        )
  }
  const hasDerivedProof =
    contract === 'auth_or_logic' && hasTermCrypto && (effPostMut || foreignData)
  const ctrlHint =
    contract === 'auth_or_logic' || (!isEntryReadOperation(termEx) && !stepReadsState(termEx.step))
      ? MUT_CTRL_HINT
      : UNPROVEN_HINT
  if (!shProofOk && !customOk && !effCleanCtrl && !hasDerivedProof) {
    const rejTxt =
      ctrlRejectReasons.length > 0 ? ` (${summarizeCtrlRejectReasons(ctrlRejectReasons)})` : ''
    return failUnproven(
      `Missing clean denied control (401/403/404) bound to terminal target for ${c.r.terminalVulnClass}${rejTxt}. ${ctrlHint}`,
      ['clean_denied_control_401_403_404'],
      ctrlHint,
    )
  }
  if (!terminalEndpoint || !termFam) {
    return failUnproven(
      `Missing concrete terminal exchange or endpoint for ${c.r.terminalVulnClass}. ${UNPROVEN_HINT}`,
      ['terminal_exchange_with_endpoint'],
    )
  }
  const key = (e: Ex) =>
    JSON.stringify([
      normOrigin(e.origin),
      lc(e.step.method),
      cleanExactPath(exPath(e)),
      canonicalNonAuthQuery(exPath(e))
        .split('&')
        .filter(q => !q.startsWith('_rsc='))
        .join(),
    ])
  const bac = contract === 'access_control'
  if (
    bac &&
    termAuthd &&
    [...c.exMap.values()].some(
      e =>
        e !== termEx &&
        is2xx(e.step.status) &&
        isAnonEquivalentEntry(e) &&
        key(e) === key(termEx) &&
        mayServeSameState(e.step, termEx.step),
    )
  ) {
    return failUnproven(
      'public_or_anon_equivalent_2xx: a credentialless request got the same 2xx representation of the terminal target.',
    )
  }
  if (
    bac &&
    ui(termEx) &&
    (effCtrlView
      ? !ui(effCtrlView) || (!effPostMut && !disclose(isStub, !1, []).hasForeignTenantData)
      : !effPostMut)
  ) {
    return failUnproven(
      'spa_html_catchall_not_authz_proof: an HTML/RSC UI-shell terminal needs a same-media denied control and foreign-tenant data.',
    )
  }
  const termCapActor = c.actorOfCap(termEx)
  const guardCore = { entriesById: c.exMap, preChainControlIds: c.preIds, sameCred: c.sameCred }
  const guardBase = { ...guardCore, terminalCtrl: effCtrlView }
  const ownOrgErr =
    roleMutErr ??
    evaluateMixedDualMutationReadbackGuard({
      termEx,
      isCrossTenantCls: c.isCross,
      contract,
      hasPostMutation: effPostMut,
      isMixedDualActor: parsePrivProf(
        termCapActor,
        roleOf(termEx),
        c.alias.labelOf(termCapActor, termEx.actorRoleLabel),
      ).isMixedDual,
      readbackCheck: {
        ...guardCore,
        ...(effCtrlView !== undefined ? { terminalCtrl: effCtrlView } : {}),
        postRbCandidateIds: rbCandIds,
        attackerTenants,
        knownTenants: termKnownTenants,
        ...(c.alias.tenantAliases ? { tenantAliases: c.alias.tenantAliases } : {}),
        mintedIds: c.mintedIds,
        ctrlCtx,
        hasEntryBody,
        isStubEntry,
        probeActorOf: c.actorOfCap,
        roleOf,
        alias: {
          canonKey: c.alias.canonKey,
          handlesOf: c.alias.handlesOf,
          sameAccount: c.sameAcct,
          labelOf: c.alias.labelOf,
        },
      },
    }) ??
    evaluateOwnScopeTerminalGuard({
      ...guardBase,
      normCls: cls,
      contract,
      isPrivEscCls: c.isPrivEsc,
      isCrossTenantCls: c.isCross,
      termEx,
      attackerTenants,
      ...(c.alias.grpLabels ? { personaRoleLabels: c.alias.grpLabels } : {}),
      ownTenantOnly,
      hasForeignTenantData: foreignData,
      reflectedTenantOnly,
      hasPostMutation: effPostMut,
      hasV8Oracle: Boolean(v8Default) || vsiOk,
      isReadOnlyDir: readOnlyMetadataImpact,
      hasTermDerivedCrypto: hasTermCrypto,
      hasVerifiedTermStateTransition: termStEdges.some(e => !isPrecondEdge(e)),
      hasVerifiedTermValueBinding: c.ves.some(e => liveTE(e) && e.kind === 'value_binding'),
      hopCount: c.r.hops.length,
      upstreamEntries: c.upExs,
      sameAccount: c.sameAcct,
      termMintedCred,
      statePreconditionCtrlIds: precondAblIds,
      verifiedAnonSentinelDiff: Boolean(
        c.r.hops.length === 1 &&
        isSyntheticSentinelCredentiallessEntry(termEx) &&
        effTCtl &&
        isCredentiallessEntry(effTCtl) &&
        isHttpAuthDenied(effCtrlStatus),
      ),
    }) ??
    evaluateKernelInvariants({
      credentialProvenance: {
        ...guardBase,
        normCls: cls,
        ...(v8Default?.ok
          ? { oracleFamily: v8Default.family }
          : c.ti.oracleFamily !== undefined
            ? { oracleFamily: c.ti.oracleFamily }
            : {}),
        ...(c.rawIn !== undefined ? { oracleInput: c.rawIn } : {}),
        temporalOracleConfirmed: Boolean(
          v8Default?.ok && v8Default.explicit && v8Default.family === 'temporal_revocation',
        ),
        termEx,
        postChainReadbackIds: c.rbIds,
        chainExchangeIds: c.chainIds,
        hasForeignTenantData: foreignData,
        foreignPersistedMutation: Boolean(
          effPostMutRb &&
          tgtTenant &&
          attackerTenants.size > 0 &&
          !attackerTenants.has(canonicalTenantOf(tgtTenant, c.alias.tenantAliases)),
        ),
        ...(effPostMutRb?.exchangeId !== undefined
          ? { postMutationReadbackId: effPostMutRb.exchangeId }
          : {}),
        termMintedCred,
        isStub,
      },
    }).firstViolation?.reason
  if (ownOrgErr) return failUnproven(ownOrgErr)
  const soloRd = termAuthd && !termMintedCred && isEntryReadOperation(termEx),
    soloOwn =
      bac &&
      (soloRd || (!c.isPrivEsc && mintsNewId(termEx))) &&
      isSinglePrincipalChain(
        [...c.chainExs.filter(e => isExecArm(e) && is2xx(e.step.status)), effCtrlView],
        termEx,
        c.sameAcct,
        [c.tenantOf, roleOf],
      )
  if (!v8Default && (c.isCross || soloOwn) && !crossTenantSatisfied && !vsiOk)
    return failUnproven(c.isCross || !soloRd ? CROSS_TENANT_DISCLOSURE_UNPROVEN_REASON : SPSF)
  if (!effPostMut && (!hasBody || stubUnproven || (ownTenantOnly && crossOrReplay && !vsiOk)))
    return failUnproven()
  return okTerm(v8Default?.family)
}
