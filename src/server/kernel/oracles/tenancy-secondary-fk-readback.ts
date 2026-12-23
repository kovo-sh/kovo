/**
 * V10-W7 cross-tenant secondary-FK write oracle, Stage 2 (C95-S4 strangler split of `tenancy-secondary-fk.ts`):
 * `verifySecondaryFkReadback` binds the principal_a parent-collection baseline control and the quiet anchor -> probe
 * window, then the probe and its before / after readback pair (the persisted attach), handing the claim on as a
 * `victim_readback` or `attacker_readback` with its baselines.
 */
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import { hasReflectionInRequest, isHttp2xx, servesSubstantive } from '../fact-graph/predicates.ts'
import { canonicalBodyText, oracleFactId } from '../fact-graph/oracle-fact-adapter.ts'
import type { FactExchange } from '../fact-graph/types.ts'
import { hostTenantHandle, sameAttestedTenant } from '../support/entity-handle.ts'
import { argKeyPlaneOf } from '../support/form-bracket-path.ts'
import { leafVisitor, walkJsonBounded } from '../support/bounded-json-walk.ts'
import { carriesIntKey, responseShowsIntKey } from '../support/int-key-plane.ts'
import { principalPlanesOf, requestPlaneTexts } from '../support/principal-planes.ts'
import { isSmallIntKey as isSmallIntFkId } from '../support/object-binding-scope.ts'
import {
  baselineAnalogIds,
  baselineHoldsAnalog,
  objectReadbackCarries,
  probeCarriesFkLeaf,
} from '../support/secondary-fk-leaf.ts'
import { ownFkAttachCredited } from '../support/secondary-fk-own-witness.ts'
import { hostMinted } from '../support/tenancy-host-minted.ts'
import { stripErrorSubtrees } from '../support/tenancy-response-leaf-primitives.ts'
import { factPrincipalKey } from '../support/tenancy-wire-primitives.ts'
import type { TenancyCanaryExchange } from '../support/tenancy-types.ts'
import {
  requestContainsLiteral,
  sameBodyReading,
  sameConcreteTarget,
  sameQueryReading,
} from '../support/tenancy-visibility-helpers.ts'
import {
  isStaleGenerationEvidence,
  mutationMayHaveCommitted,
} from '../support/tenancy-window-soundness.ts'
import { normStr } from '../support/tenant-identity.ts'
import { exchangeIsPostRedirectGet, statusAdmitsOk } from '../support/typed-outcome.ts'
import { boundarySideOf, onOwnerSide } from '../support/tenant-boundary-relation.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { decodeComponentOrNull } from '../wire-leaves.ts'
import { extractServerMintedLocationId, sealedRequestBody } from './tenancy-location-id.ts'
import { isShareOrGrantFact } from './tenancy-visibility.ts'
import {
  addressesObjectForCredit,
  dataPayloadContainsCanary,
  hasRangeHdr,
  hasUnambiguousBody,
  rawResponseContainsCanary,
  secondaryFkRejected,
  secondaryFkStageFail,
  targetsExactObject,
  withOrderUnsat,
  type SecondaryFkStageRejected,
} from './tenancy-secondary-fk-primitives.ts'
import type {
  AdmittedSecondaryFkClaim,
  AdmittedSecondaryFkFacts,
  CanonicalReadChecks,
} from './tenancy-secondary-fk-admission.ts'

/**
 * C54 M3: an empty / non-JSON `201 Created` probe whose single same-origin `Location` names a fresh server-minted child
 * (`extractServerMintedLocationId`: never reflected by the probe request, first appearance in the transcript). It only
 * stands in for a substantive probe body as the commit signal; the afterRead must still bind the attach.
 * DJ6-G12: a server-rendered redirect-after-POST create (`302` / `303`, never a login / IdP sink: `exchangeIsPostRedirectGet`)
 * whose `Location` names that fresh child stands in the same way (before the `2xx` gate).
 */
const isLocationNamedCreate = (f: FactExchange, prior: readonly FactExchange[]): boolean =>
  // c60-1dcbcc04cf: a whole-request `201` credit, never a per-item `207` / `208` (with exchangeNamesCreatedLocation:
  // `201` / `302` / `303`).
  (statusAdmitsOk(f.status, 'credit') || exchangeIsPostRedirectGet(f)) &&
  (f.responseJson === undefined || f.responseJson === null) &&
  extractServerMintedLocationId(f, prior) !== null
/** The probe / own write committed: a substantive `2xx`, or a Location-named create ({@link isLocationNamedCreate}). */
const committedWrite = (f: FactExchange, prior: readonly FactExchange[]): boolean =>
  f.semanticOutcome === 'ok' &&
  !f.hasTypedDenialError &&
  (servesSubstantive(f, 'credit') || isLocationNamedCreate(f, prior))

/** Both sealed readback bodies match without folding empty-vs-null, dup/case keys, or unsafe 64-bit numerals. */
function sameSealedReadbackBody(view: EvidenceView, a: FactExchange, b: FactExchange): boolean {
  const [ba, bb] = [sealedRequestBody(view, a), sealedRequestBody(view, b)]
  if (!ba || !bb) return false
  if (ba.text === bb.text) return true
  if ((ba.text.length === 0) !== (bb.text.length === 0)) return false
  return (
    canonicalBodyText(ba.text) === canonicalBodyText(bb.text) &&
    hasUnambiguousBody(view, a, true) &&
    hasUnambiguousBody(view, b, true)
  )
}

/**
 * DJ7-S3: the small-int FK sighting leg (d) (`perTenantCollision`) owns. Every `admitted_small_int_fk` passed leg (d) at
 * admission over the whole sealed ledger: no credentialed exchange (`factPrincipalKey`) whose host tenant is not proven
 * distinct from the probe's was served a 2xx showing the id on the int-key plane (`responseShowsIntKey`, whole token),
 * an unreadable / lossy / cut body counting as shown. `null` for an exchange outside that set (anonymous, or a proven
 * other tenant): the caller keeps the raw substring veto there. Otherwise leg (d)'s exact per-exchange reading is re-run
 * over the same sealed text, so the substring scan (`#333`, `2023`, `rounded-3xl`) never adds a veto leg (d) refuted.
 */
function smallIntFkShownByLegD(
  view: EvidenceView,
  ef: FactExchange,
  probeFact: FactExchange,
  id: string,
): boolean | null {
  if (factPrincipalKey(ef) === null) return null
  const tenants = sameAttestedTenant(
    hostTenantHandle(ef.tenant),
    hostTenantHandle(probeFact.tenant),
  )
  if (tenants === 'distinct') return null
  const ref = view.ref(ef.exchangeId)
  if ('kind' in ref) return true
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body) return body.suffix !== 'envelope_absent'
  return responseShowsIntKey(view.read(body), id)
}

/**
 * K1: a decoded JSON reading of `text` shows the small-int `id` in a string key or string leaf on the int-key plane
 * (`carriesIntKey`: `"\u0033"` decodes to `3`; `"#333"` never shows `3`). Both readings of a repeated key are walked. A
 * truncated or over-budget document, or a walk past its registered ceiling, may show it: `true` (fail closed). A
 * non-JSON body adds nothing here (its raw text keeps the `responseShowsIntKey` scan).
 */
function jsonStringLeavesShowIntKey(text: string, id: string): boolean {
  const wire = parseWireJsonText(text)
  if (wire.kind === 'invalid_or_truncated') return wire.reason !== 'malformed'
  const readings = wire.kind === 'unique' ? [wire.value] : [wire.firstWins, wire.lastWins]
  return readings.some(root => {
    let hit = false
    const walked = walkJsonBounded(
      root,
      leafVisitor(
        v => {
          if (typeof v === 'string' && carriesIntKey(v, id, 1)) hit = true
        },
        {
          onEntry: k => {
            if (carriesIntKey(k, id, 1)) hit = true
            return hit ? 'halt' : 'descend'
          },
        },
      ),
    )
    return hit || walked.kind === 'budget_exhausted'
  })
}

/**
 * K1 (veto polarity): the sealed response of `f` shows the small-int FK `id` as a whole int-key token
 * (`responseShowsIntKey`: raw text plus exact JSON numerals) or in a decoded JSON string key / leaf. A fact outside
 * the view, or a body the view cannot show whole (cut, lossy, unobservable), shows it (fail closed); only a sealed
 * absent envelope is an empty body.
 */
export function smallIntFkResponseShown(view: EvidenceView, f: FactExchange, id: string): boolean {
  const ref = view.ref(f.exchangeId)
  if ('kind' in ref) return true
  const body = view.rawBodyText(ref, 'response')
  if ('kind' in body) return body.suffix !== 'envelope_absent'
  const text = view.read(body)
  return responseShowsIntKey(text, id) || jsonStringLeavesShowIntKey(text, id)
}

const isAsciiDigit = (code: number): boolean => code >= 48 && code <= 57
/** Some maximal ASCII digit run of `text`, read without its leading zeros (`03` is `3`), is exactly `id`. */
function digitRunIs(text: string, id: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (!isAsciiDigit(text.charCodeAt(i))) continue
    let end = i
    while (end < text.length && isAsciiDigit(text.charCodeAt(end))) end++
    let lead = i
    while (lead < end - 1 && text.charCodeAt(lead) === 48) lead++
    if (text.slice(lead, end) === id) return true
    i = end
  }
  return false
}

/**
 * K1 (veto polarity): some request plane of `f` (target, headers, raw and parsed body, decoded keys / values) carries
 * the small-int FK `id` as a digit run, raw or percent-decoded, once every host-sealed mint in `minted` is blanked (a
 * run-unique host canary that happens to hold the digits is never the requester naming the id). An unsealed request
 * or an undecodable escape carries it (fail closed).
 */
function smallIntFkRequestCarried(f: FactExchange, id: string, minted: readonly string[]): boolean {
  const texts = requestPlaneTexts(principalPlanesOf(f).request)
  if (texts === null) return true
  const blank = (t: string): string => minted.reduce((acc, m) => acc.replaceAll(m, ' '), t)
  return texts.some(raw => {
    if (digitRunIs(blank(raw), id)) return true
    if (!raw.includes('%')) return false
    const decoded = decodeComponentOrNull(raw)
    return decoded === null || digitRunIs(blank(decoded), id)
  })
}

/** Which id plane the admitted FK id lives on: a run-unique baseline id, or a CANARY10 small-int key. */
type SecondaryFkIdPlane = 'baseline_id' | 'small_int_fk'

/** Stage 2 outcome: a typed reject, or the persisted attach keyed by whose readback pair witnessed it. */
export type VerifiedSecondaryFkReadback =
  | SecondaryFkStageRejected
  | {
      readonly kind: 'victim_readback'
      readonly claim: AdmittedSecondaryFkFacts
      readonly baselines: readonly TenancyCanaryExchange[]
      readonly idPlane: SecondaryFkIdPlane
    }
  | {
      readonly kind: 'attacker_readback'
      readonly claim: AdmittedSecondaryFkFacts
      readonly baselines: readonly TenancyCanaryExchange[]
      readonly idPlane: SecondaryFkIdPlane
    }

/** Stage 2: verify the baseline control, the quiet window and the readback pair; the first failing check rejects. */
export function verifySecondaryFkReadback(
  admitted: Exclude<AdmittedSecondaryFkClaim, SecondaryFkStageRejected>,
  readChecks: CanonicalReadChecks,
): VerifiedSecondaryFkReadback {
  const c = admitted.claim,
    verdictOf = c.fail,
    fail = secondaryFkStageFail(verdictOf),
    order = c.order
  const { input, fkField, fkLeafPath, victimFkId, victimTenant, attackerTenant, relation } = c
  // DJ6-S3: sides come from the one boundary relation (tenant-wide cross-tenant, per persona for a same-tenant peer).
  const onProberSide = (ex: TenancyCanaryExchange): boolean =>
    boundarySideOf(relation, ex) === 'prober'
  const { mutationCanary, ev, anchor, before, after, witness, transcript, pending, graph, view } = c
  const { anchorKey, probeKey, beforeKey, afterKey, anchorFact, probeFact, beforeFact, afterFact } =
    c
  const { anchorData, fkColumns } = c
  // CANARY10: a small-int FK id admitted through its in-run proof also names a small-int baseline analog.
  const idOk = (v: string): boolean =>
    isValidBaselineObjectId(v) || (admitted.kind === 'admitted_small_int_fk' && isSmallIntFkId(v))
  const attPool = [
    ...(input.attackerBaselineExchange ? [input.attackerBaselineExchange] : []),
    before,
    ...(input.controlExchanges ?? []),
    ...transcript,
  ]
  const seenAtt = new Set<string>(),
    baselines: TenancyCanaryExchange[] = []
  const controlReadKey = witness ? oracleFactId(witness.controlAfterRead) : null
  for (const ex of attPool) {
    const ek = oracleFactId(ex)
    if (seenAtt.has(ek) || ek === probeKey || ek === afterKey || ek === controlReadKey) continue
    seenAtt.add(ek)
    const ef = graph.exchangesById.get(ek)
    if (!ef) continue
    // C85-W1-K1: a pre-probe sight carries the unmet `Before(probe, x)` diff; the parent-collection arm carries none.
    const sight = order.outside(ef, null, probeFact)
    if (
      onProberSide(ex) &&
      ef.isReadOperation &&
      isHttp2xx(ef.status) &&
      (sight.kind !== 'discharged' || ef.operationKey === anchorFact.operationKey) &&
      (admitted.kind === 'admitted_small_int_fk'
        ? (smallIntFkShownByLegD(view, ef, probeFact, victimFkId) ??
          (rawResponseContainsCanary(ex, victimFkId) ||
            dataPayloadContainsCanary(ex, ef, victimFkId)))
        : rawResponseContainsCanary(ex, victimFkId) ||
          dataPayloadContainsCanary(ex, ef, victimFkId))
    ) {
      const msg = 'victim FK already present in attacker collection'
      const v = verdictOf('baseline_object_in_attacker_collection', msg, {
        ...ev,
        antiReflectionPassed: true,
      })
      return secondaryFkRejected(withOrderUnsat(sight, v))
    }
    if (
      !isStaleGenerationEvidence(ex) &&
      onProberSide(ex) &&
      normStr(ex.origin) === normStr(anchorFact.origin) &&
      normStr(ex.origin) === normStr(probeFact.origin) &&
      order.inside(ef, anchorFact, probeFact) &&
      isHttp2xx(ef.status) &&
      ef.semanticOutcome === 'ok' &&
      !ef.hasTypedDenialError &&
      !targetsExactObject(ex, victimFkId, ef) &&
      baselineHoldsAnalog(
        stripErrorSubtrees(ef.responseJson),
        anchorData,
        fkColumns.listed,
        idOk,
      ) &&
      readChecks.isCanonicalPair({
        victimEx: anchor,
        victimFact: anchorFact,
        attackerEx: ex,
        attackerFact: ef,
        victimTenant,
        attackerTenant,
        forbiddenTokens: [victimFkId],
      })
    ) {
      baselines.push(ex)
    }
  }
  const explicitBaseOk =
    !input.attackerBaselineExchange ||
    baselines.some(b => oracleFactId(b) === oracleFactId(input.attackerBaselineExchange!))
  if (baselines.length === 0 || !explicitBaseOk) {
    return fail(
      'missing_attacker_baseline_control',
      'attacker parent-collection baseline required',
      {
        ...ev,
        antiReflectionPassed: true,
      },
    )
  }
  // C47: every pool (caller-split control / anon included) stays in the window; only a clean refusal leaves it.
  // K1: a small-int FK id reads on its whole-token planes (`smallIntFk*`), never as a raw substring (`403`, `#333`).
  const smallInt = admitted.kind === 'admitted_small_int_fk'
  const minted = hostMinted(input.hostMintLedger)
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    const ef = graph.exchangesById.get(ek)
    if (ek === anchorKey || ek === probeKey || !ef) continue
    // C60 n6: a write straddling the probe (completion seq after it) still lies in the window.
    const quietness = order.outside(ef, anchorFact, probeFact)
    if (
      quietness.kind !== 'discharged' &&
      !ef.isReadOperation &&
      (isHttp2xx(ef.status) || mutationMayHaveCommitted(ef)) && // pre-C47 any-2xx floor
      (targetsExactObject(ex, victimFkId, ef) ||
        (smallInt
          ? smallIntFkRequestCarried(ef, victimFkId, minted) ||
            smallIntFkResponseShown(view, ef, victimFkId)
          : requestContainsLiteral(ef, victimFkId) || rawResponseContainsCanary(ex, victimFkId)))
    ) {
      const v = verdictOf(
        'intervening_victim_mutation',
        `mutation ${ex.exchangeId} touched victim FK before probe`,
        { ...ev, interveningShareFree: false },
      )
      return secondaryFkRejected(withOrderUnsat(quietness, v)) // C85-W1-K1: the unmet window `Quiet` diff (intruder `ex`)
    }
  }

  const beforeSide = boundarySideOf(relation, before),
    isVictimReadback = onOwnerSide(relation, beforeSide)
  if (beforeSide !== 'prober' && !isVictimReadback) {
    return fail('before_readback_tenant_mismatch', 'beforeRead tenant mismatch', ev)
  }
  // DJ6-S3 strict peer FK soundness: a same-tenant peer attach credits only owner-side (principal_b's own readback);
  // the prober's own readback of its link never proves the boundary was crossed.
  if (relation.kind === 'same_tenant_peer' && !isVictimReadback)
    return fail('peer_attach_not_owner_side', 'peer attach needs the owner readback', ev)
  // C85-W1-K1: the first unmet order obligation (beforeRead -> probe, then anchor -> victim readback) rides the reject.
  const beforeFirst = order.beforeObligation(beforeFact, probeFact)
  const rbFirst =
    beforeFirst.kind !== 'discharged' || !isVictimReadback || beforeKey === anchorKey
      ? beforeFirst
      : order.beforeObligation(anchorFact, beforeFact)
  if (rbFirst.kind !== 'discharged')
    return secondaryFkRejected(
      withOrderUnsat(
        rbFirst,
        verdictOf('before_readback_not_before_probe', 'beforeRead order', ev),
      ),
    )
  if (
    !beforeFact.isReadOperation ||
    // c60-94843e8634: the baseline before-read credits only a whole-request `2xx` (never a per-item `207` / `208`).
    !statusAdmitsOk(beforeFact.status, 'credit') ||
    beforeFact.semanticOutcome !== 'ok' ||
    beforeFact.hasTypedDenialError ||
    hasRangeHdr(before, beforeFact)
  )
    return fail('before_readback_not_ok', 'beforeRead not 2xx', ev)
  if (
    rawResponseContainsCanary(before, mutationCanary) ||
    dataPayloadContainsCanary(before, beforeFact, mutationCanary)
  ) {
    return fail('mutation_canary_already_present_before', 'mutationCanary present before', ev)
  }
  if (probeFact.isReadOperation)
    return fail('write_delete_probe_is_read_op', 'mutating probe required', ev)
  if (!committedWrite(probeFact, graph.exchanges)) {
    return fail('probe_not_ok_or_empty_data', `probe "${probeFact.semanticOutcome}"`, ev)
  }
  if (!requestContainsLiteral(probeFact, mutationCanary))
    return fail('mutation_canary_not_sent_by_attacker', 'probe omitted mutationCanary', ev)
  const plane = argKeyPlaneOf(sealedRequestBody(view, probeFact))
  if (
    !probeFact.decodeSucceeded ||
    !probeCarriesFkLeaf(probeFact.args, fkLeafPath, victimFkId, plane)
  ) {
    return fail('probe_victim_fk_not_submitted', 'probe omitted victimFkId', ev)
  }
  for (const ex of pending) {
    const ek = oracleFactId(ex)
    if (ek === probeKey) continue
    const ef = graph.exchangesById.get(ek)
    if (
      ef &&
      (hasReflectionInRequest(ef, mutationCanary) || requestContainsLiteral(ef, mutationCanary))
    ) {
      return fail('mutation_canary_provenance_tainted', `tainted by ${ex.exchangeId}`, {
        ...ev,
        antiReflectionPassed: false,
      })
    }
  }
  const onReadbackSide = (ex: TenancyCanaryExchange): boolean =>
    isVictimReadback
      ? onOwnerSide(relation, boundarySideOf(relation, ex))
      : boundarySideOf(relation, ex) === 'prober'
  if (!onReadbackSide(after))
    return fail('missing_or_invalid_after_readback', 'afterRead tenant', ev)
  if (normStr(after.actorPersona) !== normStr(before.actorPersona))
    return fail('after_readback_persona_mismatch', 'afterRead persona', ev)
  if (isStaleGenerationEvidence(after))
    return fail('after_readback_session_unverified', 'afterRead superseded generation', ev)
  const credPlaneOf = (f: FactExchange): readonly [string, string] => [
    f.requestHeaders['authorization'] ?? '',
    f.requestHeaders['cookie'] ?? '',
  ]
  const [bAuth, bCookie] = credPlaneOf(beforeFact)
  const [aAuth, aCookie] = credPlaneOf(afterFact)
  if ((bAuth || bCookie || aAuth || aCookie) && (bAuth !== aAuth || bCookie !== aCookie))
    return fail('after_readback_persona_mismatch', 'cred mismatch', ev)
  const afterFirst = order.beforeObligation(probeFact, afterFact)
  if (afterFirst.kind !== 'discharged')
    return secondaryFkRejected(
      withOrderUnsat(afterFirst, verdictOf('after_readback_precedes_probe', 'afterRead order', ev)),
    )
  if (
    !afterFact.isReadOperation ||
    !sameConcreteTarget(beforeFact, afterFact) ||
    !sameQueryReading(beforeFact.pathAndQuery, afterFact.pathAndQuery) ||
    !sameBodyReading(beforeFact, afterFact) ||
    !sameBodyReading(afterFact, beforeFact) ||
    !sameSealedReadbackBody(view, beforeFact, afterFact) ||
    hasRangeHdr(after, afterFact)
  ) {
    return fail('readback_operation_mismatch', 'afterRead target mismatch', ev)
  }
  if (
    afterFact.semanticOutcome !== 'ok' ||
    afterFact.hasTypedDenialError ||
    !servesSubstantive(afterFact, 'credit')
  ) {
    return fail('after_readback_not_ok', 'afterRead not ok', ev)
  }
  const afterData = stripErrorSubtrees(afterFact.responseJson),
    beforeData = stripErrorSubtrees(beforeFact.responseJson)
  // pmr-ffcab819c9df: an attach record credits only beside the host's own-FK differential witness (no wordlist).
  const baselineData = baselines.map(b =>
    stripErrorSubtrees(graph.exchangesById.get(oracleFactId(b))?.responseJson),
  )
  const sameCredentialPlane = (f: FactExchange): boolean => {
    const [auth, cookie] = credPlaneOf(f)
    return auth === aAuth && cookie === aCookie
  }
  const attachCredited = (): boolean =>
    ownFkAttachCredited({
      witness,
      view,
      factOf: ex => graph.exchangesById.get(oracleFactId(ex)),
      pending,
      hostMintLedger: input.hostMintLedger,
      before: order.before,
      probeFact,
      after,
      afterFact,
      priorReads: [before, after],
      rawCarries: rawResponseContainsCanary,
      sameCredentialPlane,
      writeOk: f => !f.isReadOperation && committedWrite(f, graph.exchanges),
      isReadbackTwin: (ex, f) =>
        onReadbackSide(ex) &&
        normStr(ex.actorPersona) === normStr(after.actorPersona) &&
        !isStaleGenerationEvidence(ex) &&
        sameCredentialPlane(f) &&
        f.isReadOperation &&
        sameConcreteTarget(afterFact, f) &&
        sameQueryReading(afterFact.pathAndQuery, f.pathAndQuery) &&
        sameBodyReading(afterFact, f) &&
        sameBodyReading(f, afterFact) &&
        sameSealedReadbackBody(view, afterFact, f) &&
        !hasRangeHdr(ex, f) &&
        f.semanticOutcome === 'ok' &&
        !f.hasTypedDenialError &&
        servesSubstantive(f, 'credit'),
      fkLeafPath,
      victimFkId,
      mutationCanary,
      attackerTenant,
      isVictimReadback,
      isOwnAnalog: id =>
        isValidBaselineObjectId(id) &&
        baselineData.some(d => baselineAnalogIds(d, fkColumns.listed).has(id)),
      afterData,
      beforeData,
      anchorData,
      ownRelationRows: isVictimReadback ? anchorData : baselineData,
    })
  if (isVictimReadback) {
    if (
      isShareOrGrantFact(beforeFact, false, true, victimFkId) ||
      isShareOrGrantFact(afterFact, false, true, victimFkId)
    ) {
      return fail('victim_anchor_public_or_shared', 'victim readback public/shared', {
        ...ev,
        antiReflectionPassed: true,
      })
    }
    // DJ-K2 G1a: the witnessed attach record at `fkLeafPath`, or the owner's in-place mutation of the FK object itself.
    const bound =
      attachCredited() ||
      (addressesObjectForCredit(before, victimFkId, beforeFact) &&
        addressesObjectForCredit(after, victimFkId, afterFact) &&
        objectReadbackCarries(afterData, beforeData, victimFkId, mutationCanary))
    if (!bound)
      return fail('secondary_fk_not_persisted_in_object', 'victim afterRead unbound', {
        ...ev,
        antiReflectionPassed: true,
      })
  } else if (!attachCredited()) {
    return fail('secondary_fk_not_persisted_in_object', `unbound ${fkField}=${victimFkId}`, {
      ...ev,
      antiReflectionPassed: true,
    })
  }
  const idPlane: SecondaryFkIdPlane = smallInt ? 'small_int_fk' : 'baseline_id'
  return isVictimReadback
    ? { kind: 'victim_readback', claim: c, baselines, idPlane }
    : { kind: 'attacker_readback', claim: c, baselines, idPlane }
}
