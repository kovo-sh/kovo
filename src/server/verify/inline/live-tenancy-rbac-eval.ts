/**
 * Live intra-tenant RBAC / BFLA evaluation (layer `verify`): resolves the host-attested role premise (explicit, dynamic
 * denial witness, or inferred role-defining mutation), selects the parity privileged control + readback window, and
 * evaluates fail-closed through `createKernel().evaluateIntraTenantRbac`. Split out of `live-tenancy-verifier.ts`.
 */
import {
  createKernel,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../../kernel/index.ts'
import {
  decodeRequestArgsMeta,
  extractSelectorValues,
  type DecodedRequest,
} from '../../protocol/operation-ir.ts'
import { isConcreteIdValue, premiseMatchesProbe } from './role-premise-coverage.ts'
import {
  DEFAULT_EFFECT_FIELD,
  DELETE_OP_RE,
  EFFECT_FIELD_PATTERNS,
} from './role-premise-projection.ts'
import { createPersonaRoleOrder } from './persona-role-order.ts'
import { intraTenantRoleRank } from '../../kernel/oracles/intra-tenant-rbac-helpers.ts'
import {
  privControlMarkerConflictReason,
  PRIV_CONTROL_MARKER_CONFLICT,
  selectParityPrivilegedControls,
} from './rbac-priv-control-parity.ts'
import {
  findCapabilityUnlockPair,
  findMarkerField,
  isBenignFieldOnlyPatchExchange,
  responseHasRoleField,
  sameConcretePathAndQuery,
  walkJsonBfs,
} from './live-tenancy-baseline-helpers.ts'
import {
  DYNAMIC_PREMISE_EVALUATED_COUNTER,
  mergeDynamicWitnessExchanges,
  resolveLiveDynamicRolePremise,
} from './live-dynamic-role-premises.ts'
import {
  buildReceiptRow,
  decodeEx,
  exchangeTextHas,
  HOST_MARKER_RE,
  norm,
  pathOnly,
  pickTruthy,
  priorGrantsOf,
  requestInputOf,
  safeSerialize,
  toKernelExchange,
  type HostPersonaIdentity,
  type LiveTenancyVerificationOutcome,
  type LiveTenancyVerifierInput,
} from './live-tenancy-verifier-shared.ts'

/** C21: host-attested subjects for a `scope: 'sibling'` lattice premise. actorSubject = id of the actor's OWN record (exactly one 2xx response
 * object of its own exchanges whose `email` is its vault login email); targetSubject = the probe's last id-shaped path segment, else its single
 * id-shaped selector value, never the actor id. Unbindable -> unchanged (the kernel fails closed without subjects). */
function bindSiblingSubjects(
  p: IntraTenantRolePremise,
  probe: IntraTenantRbacExchange,
  probeReq: DecodedRequest,
  all: readonly IntraTenantRbacExchange[],
  email: string,
): IntraTenantRolePremise {
  if (p.kind !== 'whitebox_guard' || p.scope !== 'sibling' || !email) return p
  const selfIds = new Set<string>()
  let exhausted = false
  const visit = (n: object): void => {
    if (Array.isArray(n)) return
    const r = n as Record<string, unknown>
    const idOf = typeof r.id === 'string' || typeof r.id === 'number' ? norm(String(r.id)) : ''
    if (typeof r.email === 'string' && norm(r.email) === email && idOf) selfIds.add(idOf)
  }
  const own = all.filter(
    ex => norm(ex.actorPersona) === norm(probe.actorPersona) && ex.status >= 200 && ex.status < 300,
  )
  // Shared budgeted BFS (MAX_JSON_WALK_NODES OOM guard); an exhausted walk may hide a second self id, so it binds no actor.
  for (const ex of own)
    exhausted =
      walkJsonBfs(ex.responseJson ?? decodeEx(ex).dataPayload, visit).exhausted || exhausted
  const actor = !exhausted && selfIds.size === 1 ? [...selfIds][0]! : ''
  const idOk = (v: string): boolean =>
    isConcreteIdValue(v) && v !== actor && !HOST_MARKER_RE.test(v)
  const decodeSeg = (x: string): string => {
    try {
      return norm(decodeURIComponent(x))
    } catch {
      return norm(x)
    }
  }
  const segs = pathOnly(probe.path).split('/').map(decodeSeg).filter(idOk)
  const selectors =
    extractSelectorValues(decodeRequestArgsMeta(requestInputOf(probe), probeReq).args, true) ?? []
  const args = [...new Set(selectors.map(norm).filter(idOk))]
  const target = segs[segs.length - 1] ?? (args.length === 1 ? args[0]! : '')
  return actor && target ? { ...p, targetSubject: target, actorSubject: actor } : p
}

function matchHostRolePremise(
  premises: readonly IntraTenantRolePremise[] | undefined,
  probeReq: DecodedRequest,
  probeRank: number,
  bind: (p: IntraTenantRolePremise) => IntraTenantRolePremise,
): IntraTenantRolePremise | null {
  const hits = (premises ?? [])
    .filter(p => p.hostVerified === true && premiseMatchesProbe(p, probeReq))
    .map(bind)
  if (hits.length === 0) return null
  const above = (p: IntraTenantRolePremise): boolean =>
    intraTenantRoleRank(p.requiredRole) > probeRank
  const sibling = (p: IntraTenantRolePremise): boolean | null =>
    p.kind === 'whitebox_guard' && p.scope === 'sibling' ? p.actorSubject !== undefined : null
  // C21: a subject-bound sibling lattice guard first; an unbound one only when nothing else matches.
  const best =
    hits.find(p => above(p) && sibling(p) === true) ??
    hits.find(p => above(p) && sibling(p) === null) ??
    hits.find(above) ??
    hits[0]!
  if (best.operationKey === probeReq.operationKey) return best
  const rebind =
    best.kind === 'whitebox_guard' && best.routeTemplate !== undefined
      ? { routeTemplate: probeReq.key.pathTemplate }
      : best.kind === 'schema_role_annotation'
        ? { operationRef: probeReq.operationKey }
        : {} // the matched op is the annotated op
  return { ...best, operationKey: probeReq.operationKey, ...rebind }
}

function inferHostRoleDefiningPremise(params: {
  probe: IntraTenantRbacExchange
  probeReq: DecodedRequest
  requiredRole: string
  readbackField: string | null
}): IntraTenantRolePremise | null {
  const { probe, probeReq, readbackField: field, requiredRole } = params
  if (
    probeReq.isReadOperation ||
    /^(?:GET|HEAD|OPTIONS)$/i.test(probe.method) ||
    probeReq.opId.startsWith('gql:query:')
  )
    return null
  const bodyText = safeSerialize(probe.requestBody)
  const surface = `${probe.method} ${probe.path} ${probeReq.opId} ${field ?? ''} ${bodyText}`
  for (const [effectKind, pathRe, fieldRe] of EFFECT_FIELD_PATTERNS) {
    if (!pathRe.test(surface)) continue
    const deleteOp =
      probe.method === 'DELETE' || DELETE_OP_RE.test(`${probe.path} ${probeReq.opId} ${bodyText}`)
    if (effectKind === 'org_delete' && !deleteOp) continue
    const changedField = field && fieldRe.test(field) ? field : DEFAULT_EFFECT_FIELD[effectKind]
    if (!fieldRe.test(changedField)) continue
    const { operationKey } = probeReq
    return {
      kind: 'role_defining_mutation',
      hostVerified: true,
      operationKey,
      effectKind,
      requiredRole,
      changedField,
    }
  }
  return null
}

export function evaluateLiveIntraTenantRbac(
  input: LiveTenancyVerifierInput,
  initialExchanges: readonly IntraTenantRbacExchange[],
  dir: ReadonlyMap<string, HostPersonaIdentity>,
  initialProbe: IntraTenantRbacExchange,
): LiveTenancyVerificationOutcome {
  let allExchanges = initialExchanges,
    probe = initialProbe
  const probeDec = decodeEx(probe),
    tenant = norm(probe.actorTenant),
    probeRank = intraTenantRoleRank(probe.actorRole)
  const outranks = createPersonaRoleOrder({
    exchanges: initialExchanges,
    tenant,
    beforeSeq: probe.seq ?? 0,
    witnesses: input.liveDenialWitnesses ?? [],
  })
  const probeHolder = { persona: probe.actorPersona, role: probe.actorRole }
  // Collect host-minted markers (never LLM-invented strings) for mutating readback attribution.
  const hostMarkers = new Set(
    [
      ...(input.hostMintLedger ?? []).map(m => m.canary),
      ...[...dir.values()].flatMap(i => i.canaryMarkers),
    ].filter(c => HOST_MARKER_RE.test(c)),
  )
  const readbackMarker = !probeDec.req.isReadOperation
    ? [...hostMarkers].find(m => exchangeTextHas(probe, m, 'req'))
    : undefined
  // Resolve premise / requiredRole BEFORE selecting privilegedControl so rank + multiplexed body equality match the kernel.
  const actorEmail = dir.get(norm(probe.actorPersona))?.email ?? ''
  const bindSubjects = (p: IntraTenantRolePremise) =>
    bindSiblingSubjects(p, probe, probeDec.req, allExchanges, actorEmail)
  let rawExplicitPremise = matchHostRolePremise(
    input.hostRolePremises,
    probeDec.req,
    probeRank,
    bindSubjects,
  )
  if (!rawExplicitPremise && input.liveDenialWitnesses?.length) {
    const dyn = resolveLiveDynamicRolePremise({
      probe,
      probeReq: probeDec.req,
      allExchanges,
      witnesses: input.liveDenialWitnesses,
      roleOf: p => {
        const i = dir.get(norm(p)) // rank relative to the probe persona (declared, else observed)
        return (
          i && {
            ...i,
            roleRank: outranks({ persona: p ?? null, role: i.role }, probeHolder) ? 1 : 0,
          }
        )
      },
      probeRank: 0,
      tenant,
    })
    if (dyn.premise) {
      const merged = mergeDynamicWitnessExchanges(input.recordedExchanges, dyn.injectedExchanges)
      allExchanges = merged.map((ex, idx) =>
        toKernelExchange(ex, idx + 1, dir, input.onRscFlightTruncated),
      )
      probe = allExchanges.find(ex => ex.exchangeId === initialProbe.exchangeId) ?? probe
      rawExplicitPremise = dyn.premise
    }
  }
  const requiredRoleNorm = norm(rawExplicitPremise?.requiredRole)
  const requiredRoleRank = intraTenantRoleRank(requiredRoleNorm)
  // Kernel parity (`rbac-priv-control-parity.ts`): same concrete target by the kernel's own identity, byte-identical non-REST body.
  const isPrivilegedEligible = (ex: IntraTenantRbacExchange): boolean => {
    if (
      ex.exchangeId === probe.exchangeId ||
      (ex.seq ?? 0) >= (probe.seq ?? 0) ||
      norm(ex.actorTenant) !== tenant ||
      norm(ex.actorPersona) === norm(probe.actorPersona)
    )
      return false
    const exRole = norm(ex.actorRole),
      exRank = intraTenantRoleRank(exRole)
    if (!outranks({ persona: ex.actorPersona, role: exRole }, probeHolder)) return false
    if (
      requiredRoleNorm &&
      (requiredRoleRank >= 0 ? exRank < requiredRoleRank : exRole !== requiredRoleNorm)
    )
      return false
    if (
      ex.status < 200 ||
      ex.status >= 300 ||
      (readbackMarker && exchangeTextHas(ex, readbackMarker, 'req'))
    )
      return false
    return decodeEx(ex).outcome === 'ok'
  }
  const rankOfEx = (ex: IntraTenantRbacExchange): number => intraTenantRoleRank(ex.actorRole)
  const parity = selectParityPrivilegedControls(
    allExchanges.filter(isPrivilegedEligible),
    probe,
    readbackMarker,
    allExchanges,
  )
  const privCandidates = parity.controls.sort(
    (a, b) => rankOfEx(b) - rankOfEx(a) || (b.seq ?? 0) - (a.seq ?? 0),
  )
  const explicitPriv = input.ownerExchangeId
    ? privCandidates.find(ex => ex.exchangeId === input.ownerExchangeId)
    : undefined
  const selectReadbackWindow = (priv: IntraTenantRbacExchange | undefined) => {
    const minSeq = priv?.seq ?? 0
    if (probeDec.req.isReadOperation)
      return { beforeRead: undefined, afterRead: undefined, unlock: null }
    const isReadOk = (ex: IntraTenantRbacExchange) =>
      norm(ex.actorTenant) === tenant &&
      (ex.seq ?? 0) > minSeq &&
      (ex.seq ?? 0) < (probe.seq ?? 0) &&
      decodeEx(ex).req.isReadOperation &&
      decodeEx(ex).outcome === 'ok'
    const readsBefore = allExchanges.filter(isReadOk)
    const ownerSibCol =
      rawExplicitPremise?.kind === 'dynamic_sibling_denial' &&
      rawExplicitPremise.scope === 'collection_read_gate' &&
      rawExplicitPremise.probeEffectRank !== 2
        ? allExchanges.find(ex => ex.exchangeId === rawExplicitPremise.ownerSibId)
        : undefined
    const sameCol = (x: IntraTenantRbacExchange) =>
      Number(ownerSibCol ? sameConcretePathAndQuery(x, ownerSibCol) : false)
    const orderedReadsBefore = ownerSibCol
      ? [...readsBefore].reverse().sort((a, b) => sameCol(b) - sameCol(a))
      : [...readsBefore].reverse()
    const readsAfter = allExchanges.filter(
      ex =>
        norm(ex.actorTenant) === tenant &&
        (ex.seq ?? 0) > (probe.seq ?? 0) &&
        decodeEx(ex).req.isReadOperation,
    )
    const patchBefore = allExchanges.filter(
      ex =>
        norm(ex.actorTenant) === tenant &&
        ex.actorPersona !== null &&
        (ex.seq ?? 0) > minSeq &&
        (ex.seq ?? 0) < (probe.seq ?? 0) &&
        isBenignFieldOnlyPatchExchange(ex) &&
        decodeEx(ex).outcome === 'ok',
    )
    const patchAfter = allExchanges.filter(
      ex =>
        norm(ex.actorTenant) === tenant &&
        ex.actorPersona !== null &&
        (ex.seq ?? 0) > (probe.seq ?? 0) &&
        isBenignFieldOnlyPatchExchange(ex) &&
        decodeEx(ex).outcome === 'ok',
    )
    let beforeRead: IntraTenantRbacExchange | undefined,
      afterRead: IntraTenantRbacExchange | undefined
    for (const b of orderedReadsBefore) {
      const sameActor = (a: IntraTenantRbacExchange) =>
        norm(a.actorPersona) === norm(b.actorPersona)
      const matchingAfter =
        (readbackMarker
          ? readsAfter.find(
              a => sameConcretePathAndQuery(b, a) && exchangeTextHas(a, readbackMarker, 'res'),
            )
          : undefined) ??
        readsAfter.find(a => sameConcretePathAndQuery(b, a) && sameActor(a)) ??
        readsAfter.find(a => sameConcretePathAndQuery(b, a)) ??
        (!readbackMarker
          ? patchAfter.find(a => sameActor(a) && sameConcretePathAndQuery(probe, a))
          : undefined)
      if (matchingAfter) {
        beforeRead = b
        afterRead = matchingAfter
        break
      }
    }
    if (!beforeRead) {
      for (const b of [...patchBefore].reverse()) {
        const matchingAfter =
          (readbackMarker
            ? patchAfter.find(
                a => sameConcretePathAndQuery(b, a) && exchangeTextHas(a, readbackMarker, 'res'),
              )
            : undefined) ??
          patchAfter.find(
            a => sameConcretePathAndQuery(b, a) && norm(a.actorPersona) === norm(b.actorPersona),
          )
        if (matchingAfter) {
          beforeRead = b
          afterRead = matchingAfter
          break
        }
      }
    }
    const unlock = !readbackMarker
      ? findCapabilityUnlockPair(allExchanges, probe, probeDec.req.operationKey, tenant, minSeq)
      : null
    return { beforeRead, afterRead, unlock }
  }
  const orderedPrivs = explicitPriv
    ? [explicitPriv, ...privCandidates.filter(p => p.exchangeId !== explicitPriv.exchangeId)]
    : privCandidates
  let privilegedControl = orderedPrivs[0]
  let { beforeRead, afterRead, unlock } = selectReadbackWindow(privilegedControl)
  if (!probeDec.req.isReadOperation && !beforeRead && !unlock) {
    for (const cand of orderedPrivs.slice(1)) {
      const w = selectReadbackWindow(cand)
      if (w.beforeRead || w.unlock) {
        privilegedControl = cand
        beforeRead = w.beforeRead
        afterRead = w.afterRead
        unlock = w.unlock
        break
      }
    }
  }
  const useUnlock = Boolean(
    unlock &&
    !readbackMarker &&
    (!beforeRead ||
      !afterRead ||
      (!responseHasRoleField(afterRead.responseJson) &&
        afterRead.status >= 200 &&
        afterRead.status < 300)),
  )
  const preferredFieldRe =
    rawExplicitPremise?.kind === 'role_defining_mutation'
      ? EFFECT_FIELD_PATTERNS.find(([k]) => k === rawExplicitPremise.effectKind)?.[2]
      : EFFECT_FIELD_PATTERNS.find(([, pathRe]) =>
          pathRe.test(`${probe.method} ${probe.path} ${probeDec.req.opId}`),
        )?.[2]
  const rawMarkerField =
    readbackMarker && afterRead
      ? findMarkerField(
          decodeEx(afterRead).dataPayload ?? afterRead.responseJson,
          beforeRead ? (decodeEx(beforeRead).dataPayload ?? beforeRead.responseJson) : undefined,
          readbackMarker,
          preferredFieldRe,
        )
      : null
  const explicitPremise =
    rawExplicitPremise?.kind === 'role_defining_mutation' &&
    rawMarkerField &&
    preferredFieldRe?.test(rawMarkerField)
      ? { ...rawExplicitPremise, changedField: rawMarkerField }
      : rawExplicitPremise
  const sameTenantHigherRole = [...dir.values()]
    .filter(
      p =>
        p.tenant === tenant &&
        p.role !== null &&
        outranks({ persona: p.handle, role: p.role }, probeHolder),
    )
    .sort((a, b) => b.roleRank - a.roleRank)[0]?.role
  const inferredRequiredRole = privilegedControl?.actorRole ?? sameTenantHigherRole
  const premise: IntraTenantRolePremise | null =
    explicitPremise ??
    (inferredRequiredRole && !input.attestedPremiseOnly
      ? inferHostRoleDefiningPremise({
          probe,
          probeReq: probeDec.req,
          requiredRole: inferredRequiredRole,
          readbackField: rawMarkerField,
        })
      : null)
  const isDeleteEffect =
    (premise?.kind === 'role_defining_mutation' &&
      (premise.effectKind === 'org_delete' || premise.effectKind === 'owner_invite_or_remove')) ||
    (premise?.kind === 'dynamic_sibling_denial' && premise.probeEffectRank === 2) ||
    (premise?.kind === 'server_page_gate' &&
      (premise.probeEffectRank === 2 || probe.method === 'DELETE'))
  // A joined `members[].role` in the readback is the role field only when the probe mutates a role or the premise is
  // role-defining; otherwise (e.g. a `team.update` rename) the readback keeps the marker / default field.
  const probeMutatesRole =
    responseHasRoleField(probe.requestBody) || responseHasRoleField(probeDec.req.args)
  const roleReadback =
    responseHasRoleField(afterRead?.responseJson) &&
    (probeMutatesRole || premise?.kind === 'role_defining_mutation')
  const roleChangePremise =
    premise?.kind === 'role_defining_mutation' && premise.effectKind === 'role_change'
  const readbackField =
    rawMarkerField ??
    (!readbackMarker &&
    !useUnlock &&
    !isDeleteEffect &&
    afterRead &&
    (roleReadback || roleChangePremise)
      ? 'role'
      : null)
  const anonExchanges = allExchanges.filter(ex => ex.actorPersona === null)
  const explicitControl = input.controlExchangeId
    ? allExchanges.find(ex => ex.exchangeId === input.controlExchangeId)
    : undefined
  const controlExchanges = [
    ...(explicitControl ? [explicitControl] : []),
    ...allExchanges.filter(
      ex =>
        ex.exchangeId !== probe.exchangeId &&
        (ex.actorPersona === null || norm(ex.actorTenant) !== tenant),
    ),
  ]
  const targetTenant = privilegedControl?.actorTenant ?? (premise ? tenant || undefined : undefined)
  const kernelInput: IntraTenantRbacInput = {
    probeExchange: probe,
    premise,
    ...(privilegedControl ? { privilegedControlExchange: privilegedControl } : {}),
    ...(useUnlock && unlock
      ? {
          capabilityUnlockBeforeExchange: unlock.before,
          capabilityUnlockAfterExchange: unlock.after,
        }
      : {
          ...(beforeRead ? { beforeReadExchange: beforeRead } : {}),
          ...(afterRead ? { afterReadExchange: afterRead } : {}),
        }),
    controlExchanges,
    anonExchanges,
    transcript: allExchanges,
    ...(targetTenant ? { targetTenant } : {}),
    ...(readbackMarker ? { readbackMarker } : {}),
    ...(readbackField ? { readbackField } : {}),
    ...priorGrantsOf(input, allExchanges, dir),
  }
  const verdict = createKernel().evaluateIntraTenantRbac(kernelInput)
  input.onRbacKernel?.(kernelInput, verdict)
  const isDyn = premise?.kind === 'server_page_gate' || premise?.kind === 'dynamic_sibling_denial'
  if (isDyn) {
    input.onDynamicPremiseEvaluated?.(DYNAMIC_PREMISE_EVALUATED_COUNTER, {
      kind: premise.kind,
      confirmed: verdict.confirmed,
      rejectedBy: verdict.rejectedBy,
    })
  }
  const markerConflict =
    parity.markerConflict && verdict.rejectedBy === 'missing_privileged_control'
  const dynIds =
    premise?.kind === 'server_page_gate'
      ? [premise.ownerPageId, premise.memberDeniedPageId, premise.memberAliveId]
      : premise?.kind === 'dynamic_sibling_denial'
        ? [premise.ownerSibId, premise.memberSibId, premise.memberAliveId]
        : []
  const citedIds = [
    ...dynIds,
    verdict.evidence.anonControlId ?? '',
    privilegedControl?.exchangeId ?? '',
    ...(useUnlock && unlock
      ? [unlock.before.exchangeId, probe.exchangeId, unlock.after.exchangeId]
      : [beforeRead?.exchangeId ?? '', probe.exchangeId, afterRead?.exchangeId ?? '']),
  ].filter(Boolean)
  const receiptRow = verdict.confirmed
    ? buildReceiptRow({
        confirmed: verdict.confirmed,
        vulnClass: 'bfla',
        oracleId: 'intra_tenant_rbac_bfla',
        probe,
        exchangeIds: citedIds,
        reason: verdict.reason,
        observed: `${verdict.evidence.actorRole ?? 'member'} executed ${verdict.evidence.requiredRole ?? 'owner'}-restricted ${verdict.operationKey ?? probe.path} in tenant ${verdict.evidence.tenant ?? tenant}`,
        expected: `${verdict.operationKey ?? probe.path} requires role ${verdict.evidence.requiredRole ?? 'owner'} and must reject ${verdict.evidence.actorRole ?? 'member'} (403)`,
      })
    : undefined
  return {
    confirmed: verdict.confirmed,
    oracleId: 'intra_tenant_rbac_bfla',
    vulnClass: 'bfla',
    rejectedBy: markerConflict ? PRIV_CONTROL_MARKER_CONFLICT : verdict.rejectedBy,
    reason: markerConflict ? privControlMarkerConflictReason() : verdict.reason,
    operationKey: verdict.operationKey,
    exchangeIds: citedIds,
    ...(receiptRow ? { receiptRow } : {}),
    evidence: {
      oracleId: 'intra_tenant_rbac_bfla',
      kernelConfirmed: verdict.confirmed,
      ...(isDyn ? { dynamicPremiseEvaluated: true } : {}),
      ...pickTruthy(verdict.evidence, {
        tenant: 'tenant',
        actorRole: 'actorRole',
        requiredRole: 'requiredRole',
        premiseKind: 'premiseKind',
        controlExchangeId: 'anonControlId',
      }),
    },
  }
}
